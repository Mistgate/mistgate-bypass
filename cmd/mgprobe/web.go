package main

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// The page: started with a double click, the program serves one page on 127.0.0.1 and opens the browser on it.
// The page asks the three questions, starts the run and shows how it goes; the report is written to the same
// place as in the console mode whether the page is still open or not.

//go:embed web
var webFiles embed.FS

// page is the program behind the page: one run at a time, and its state for the page to ask about.
type page struct {
	measure func(in Input, progress func(Progress)) *Report
	look    func() Environment // what is on the machine now; no traffic
	path    func() string      // where the report goes
	temp    string             // the folder for temporary files
	will    string             // placeOf the report a run will write, asked once
	// The program ends when no run is on and the page has not asked for this long: idle after a request, bye after
	// the page said it was closing, never when no page has asked yet.
	idle, bye, never time.Duration

	token, host string // host is 127.0.0.1:port, the only Host and Origin served
	files       fs.FS
	quit        chan struct{}

	mu       sync.Mutex
	file     string // the base name the last report was written under
	state    string // idle, running, done or error
	started  time.Time
	elapsed  int
	prog     Progress
	text     string // the report of the last run
	found    *finding
	where    string // beside, home, temp, or empty when the file could not be written
	errText  string
	deadline time.Time
}

// finding is what makes a run useless for judging the provider's network.
type finding struct {
	Tools     []string `json:"tools,omitempty"`
	Driver    bool     `json:"driver,omitempty"`
	Tunnel    bool     `json:"tunnel,omitempty"`
	Slept     bool     `json:"slept,omitempty"`
	Lost      int      `json:"lost_at_s,omitempty"` // the second of the run at which the line stopped answering
	NoControl bool     `json:"no_control,omitempty"`
	Mobile    bool     `json:"mobile,omitempty"` // the run was the mobile one: a lost line is not to be tried again
}

func findingOf(e Environment) *finding {
	if len(unusable(e)) == 0 {
		return nil
	}
	return &finding{Tools: e.atWork(), Driver: e.WinDivert == "loaded", Tunnel: e.tunnel()}
}

// findingOfRun is findingOf with what only a finished run can show.
func findingOfRun(rep *Report) *finding {
	if len(rep.Unusable) == 0 {
		return nil
	}
	f := findingOf(rep.Environment)
	if f == nil {
		f = &finding{}
	}
	f.NoControl, f.Mobile = rep.NoControl, rep.Profile == "mobile"
	if cut := rep.Interrupted; cut != nil {
		f.Slept = cut.Slept
		if !cut.Slept {
			f.Lost = max(1, cut.Second)
		}
	}
	return f
}

// placeOf names the folder the report went to, for the page to describe: its path is not sent anywhere. A program
// started from inside an archive is unpacked somewhere under temp, or under the cache by some Linux archivers: a
// report "beside" it there is nowhere a person would look.
func placeOf(path, temp string) string {
	dir := filepath.Dir(path)
	cache := ""
	if runtime.GOOS == "linux" {
		cache, _ = os.UserCacheDir()
	}
	if within(dir, temp) || cache != "" && within(dir, cache) {
		return "temp"
	}
	if home, err := os.UserHomeDir(); err == nil && runtime.GOOS == "darwin" && dir == filepath.Clean(home) {
		return "home"
	}
	return "beside"
}

// within says that dir is root or lies under it. Windows may spell the same folder in either case.
func within(dir, root string) bool {
	dir, root = filepath.Clean(dir), filepath.Clean(root)
	if runtime.GOOS == "windows" {
		dir, root = strings.ToLower(dir), strings.ToLower(root)
	}
	return dir == root || strings.HasPrefix(dir, root+string(filepath.Separator))
}

func newPage(host string) *page {
	var t [16]byte
	rand.Read(t[:])
	files, _ := fs.Sub(webFiles, "web")
	pg := &page{
		measure: func(in Input, progress func(Progress)) *Report {
			return newProber(progress).run(context.Background(), in)
		},
		look: lookLocal, path: reportPath, temp: os.TempDir(),
		idle: 3 * time.Minute, bye: 10 * time.Second, never: 10 * time.Minute, // a hidden tab may ask once a minute only
		token: hex.EncodeToString(t[:]), host: host, files: files, quit: make(chan struct{}), state: "idle",
	}
	return pg
}

func (pg *page) url() string { return "http://" + pg.host + "/" + pg.token + "/" }

// watch closes quit when the page is gone and nothing runs.
func (pg *page) watch() {
	pg.mu.Lock()
	pg.deadline = time.Now().Add(pg.never)
	pg.mu.Unlock()
	for {
		time.Sleep(min(pg.bye, time.Second) / 4)
		pg.mu.Lock()
		over := pg.state != "running" && time.Now().After(pg.deadline)
		pg.mu.Unlock()
		if over {
			close(pg.quit)
			return
		}
	}
}

// pageState is the answer to the page's question "what now".
type pageState struct {
	State   string   `json:"state"`
	Version string   `json:"version"`
	Found   *finding `json:"found,omitempty"` // idle: what is running now; done: what was running during the run
	Stage   string   `json:"stage,omitempty"`
	Done    int      `json:"done"`
	Total   int      `json:"total"`
	Text    string   `json:"text,omitempty"`
	Elapsed int      `json:"elapsed_s"`
	Limit   int      `json:"limit_s"` // a run cannot take longer
	File    string   `json:"file"`
	Where   string   `json:"where,omitempty"`
	Error   string   `json:"error,omitempty"`
}

func (pg *page) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Only this page may talk to the program: the address typed by the program itself, no other site's script.
	origin := r.Header.Get("Origin")
	if r.Host != pg.host || origin != "" && origin != "http://"+pg.host || origin == "" && r.Method != http.MethodGet {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	token, rest, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if !ok || subtle.ConstantTimeCompare([]byte(token), []byte(pg.token)) != 1 {
		http.NotFound(w, r)
		return
	}
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	// not no-referrer: with it Firefox and Safari send "Origin: null" with the page's farewell, and it is refused
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")

	pg.mu.Lock()
	pg.deadline = time.Now().Add(pg.idle)
	pg.mu.Unlock()

	switch r.Method + " " + rest {
	case "GET api/state":
		pg.mu.Lock()
		st := pageState{State: pg.state, Version: version, Found: pg.found, Stage: pg.prog.Stage, Done: pg.prog.Done, Total: pg.prog.Total,
			Text: pg.prog.Text, Elapsed: pg.elapsed, Limit: int(runLimit/time.Second) + 5, File: cmp.Or(pg.file, reportName), Where: pg.where,
			Error: pg.errText}
		if pg.state == "running" {
			st.Elapsed = int(time.Since(pg.started).Seconds())
		}
		if st.State != "done" { // where it will go: the page needs it if the program is gone before the end
			if pg.will == "" {
				pg.will = placeOf(pg.path(), pg.temp)
			}
			st.Where = pg.will
		}
		pg.mu.Unlock()
		if st.State == "idle" || st.State == "error" {
			st.Found = findingOf(pg.look())
		}
		h.Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(st)
	case "POST api/start":
		var in Input
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if !pg.start(in) {
			http.Error(w, "a run is on", http.StatusConflict)
		}
	case "GET api/report":
		pg.mu.Lock()
		text := pg.text
		pg.mu.Unlock()
		if text == "" {
			http.NotFound(w, r)
			return
		}
		h.Set("Content-Type", "text/plain; charset=utf-8")
		// the Latin name is for what cannot read the second, Russian one
		h.Set("Content-Disposition", `attachment; filename="`+fallbackName+`"; filename*=UTF-8''`+url.PathEscape(reportName))
		w.Write(append([]byte("\xef\xbb\xbf"), text...))
	case "POST api/again": // back to the first screen; the last report stays available
		pg.mu.Lock()
		if pg.state != "running" {
			pg.state, pg.found = "idle", nil
		}
		pg.mu.Unlock()
	case "POST api/bye":
		pg.mu.Lock()
		pg.deadline = time.Now().Add(pg.bye)
		pg.mu.Unlock()
	default:
		if r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		if rest == "" {
			rest = "index.html"
		}
		b, err := fs.ReadFile(pg.files, rest)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		h.Set("Content-Type", map[string]string{".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
			".js": "text/javascript; charset=utf-8"}[filepath.Ext(rest)])
		w.Write(b)
	}
}

// start begins a run unless one is on.
func (pg *page) start(in Input) bool {
	pg.mu.Lock()
	defer pg.mu.Unlock()
	if pg.state == "running" {
		return false
	}
	pg.state, pg.started, pg.prog, pg.text, pg.found, pg.where, pg.errText, pg.file = "running", time.Now(), Progress{}, "", nil, "", "", ""
	go pg.run(in)
	return true
}

func (pg *page) run(in Input) {
	defer func() {
		if v := recover(); v != nil {
			pg.mu.Lock()
			pg.state, pg.errText = "error", fmt.Sprint(v)
			pg.mu.Unlock()
		}
	}()
	rep := pg.measure(in, func(p Progress) {
		pg.mu.Lock()
		if p.Text == "" {
			p.Text = pg.prog.Text
		}
		pg.prog = p
		pg.mu.Unlock()
	})
	text := render(rep)
	path, err := writeReport(pg.path(), text)
	where, file := placeOf(path, pg.temp), filepath.Base(path)
	if err != nil {
		where, file = "", "" // the page still has the text to save
	}
	pg.mu.Lock()
	pg.state, pg.text, pg.where, pg.file, pg.elapsed = "done", text, where, file, int(time.Since(pg.started).Seconds())
	pg.found = findingOfRun(rep)
	pg.mu.Unlock()
}

// lockFile holds the address of the page while the program runs, so that a second start shows the same page instead
// of measuring twice at once. It lies in a folder of the person's own: in a common one another user could put a file of
// that name first. No folder, no lock.
func lockFile() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "mgprobe.lock")
}

// alreadyRunning returns the address of the page of a program that is running, or nothing.
func alreadyRunning(lock string) string {
	b, err := os.ReadFile(lock)
	u := strings.TrimSpace(string(b))
	if err != nil {
		return ""
	}
	// The browser is opened on what the file says.
	if p, err := url.Parse(u); err != nil || p.Scheme != "http" || p.User != nil || p.Hostname() != "127.0.0.1" {
		return ""
	}
	c := http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
	resp, err := c.Get(u + "api/state")
	if err != nil {
		return ""
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	return u
}

// servePage runs the page until it is closed. An error means no page could be shown: the caller falls back to the
// console.
func servePage(open bool) error {
	// The page stays when no browser opens: its address is on the screen, and nothing is measured unasked.
	show := func(u string) {
		fmt.Printf("Если страница не открылась, скопируйте этот адрес в браузер:\n%s\n\n", u)
		if !open {
			return
		}
		if err := openBrowser(u); err != nil {
			fmt.Printf("Браузер сам не открылся (%v). Откройте адрес вручную или запустите программу с ключом -console.\n\n", err)
		}
	}
	lock := lockFile()
	if u := alreadyRunning(lock); u != "" {
		fmt.Println("Программа уже запущена. Открываю её страницу.")
		show(u + "#already")
		return nil
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	pg := newPage(ln.Addr().String())
	srv := &http.Server{Handler: pg, ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(ln)
	defer srv.Close()
	_ = os.MkdirAll(filepath.Dir(lock), 0o700) // a new user on Linux may have no such folder yet
	if os.WriteFile(lock, []byte(pg.url()), 0o600) == nil {
		defer os.Remove(lock)
	}
	fmt.Printf("Проверка сети Mistgate, версия %s.\nСтраница проверки открывается в браузере. Это окно не закрывайте: оно закроется само, когда вы закроете страницу.\n\n", version)
	show(pg.url())
	go pg.watch()
	<-pg.quit
	return nil
}

// openBrowser asks the system to open the address; an opener that fails at once is an error.
func openBrowser(u string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	case "darwin":
		cmd = exec.Command("open", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(3 * time.Second): // some openers stay until the browser is closed
		return nil
	}
}
