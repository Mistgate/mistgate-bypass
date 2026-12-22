package main

import (
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testPage is a page whose run is a stand-in: it reports one step, waits for release and returns the synthetic
// report. The report goes into a temporary folder.
func testPage(t *testing.T) (pg *page, release chan struct{}, file string) {
	pg = newPage("")
	srv := httptest.NewServer(pg)
	t.Cleanup(srv.Close)
	pg.host = srv.Listener.Addr().String()
	release = make(chan struct{})
	file = filepath.Join(t.TempDir(), reportName)
	pg.path = func() string { return file }
	pg.temp = filepath.Join(t.TempDir(), "temp") // so that the report's own folder does not count as temporary
	pg.look = func() Environment { return Environment{Tools: []string{"winws"}} }
	pg.measure = func(in Input, progress func(Progress)) *Report {
		progress(Progress{Stage: "dns", Done: 3, Total: 10, Text: "шаг"})
		progress(Progress{Stage: "tls", Done: 4, Total: 10})
		<-release
		rep := syntheticReport()
		rep.Input = in.clean()
		rep.Unusable = unusable(rep.Environment)
		return rep
	}
	return pg, release, file
}

// ask makes one request the way the page does, unless edit changes it.
func ask(t *testing.T, pg *page, method, path string, edit func(*http.Request)) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(method, pg.url()+path, strings.NewReader(`{"provider":"Тест","city":"Город","link":"home"}`))
	if err != nil {
		t.Fatal(err)
	}
	if method != http.MethodGet {
		req.Header.Set("Origin", "http://"+pg.host)
	}
	if edit != nil {
		edit(req)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func stateOf(t *testing.T, pg *page) (st pageState) {
	t.Helper()
	code, body, _ := ask(t, pg, "GET", "api/state", nil)
	if code != 200 || json.Unmarshal([]byte(body), &st) != nil {
		t.Fatalf("state: %d %s", code, body)
	}
	return st
}

func waitState(t *testing.T, pg *page, want string) pageState {
	t.Helper()
	for range 200 {
		if st := stateOf(t, pg); st.State == want {
			return st
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("state %q never came", want)
	return pageState{}
}

// Only the page itself is served: its token, its Host, its Origin.
func TestPageGuards(t *testing.T) {
	pg, _, _ := testPage(t)
	port := pg.host[strings.LastIndex(pg.host, ":"):]
	for name, c := range map[string]struct {
		method string
		edit   func(*http.Request)
		want   int
	}{
		"the page":         {"GET", nil, 200},
		"no token":         {"GET", func(r *http.Request) { r.URL.Path = "/" }, 404},
		"token alone":      {"GET", func(r *http.Request) { r.URL.Path = "/" + pg.token }, 404},
		"wrong token":      {"GET", func(r *http.Request) { r.URL.Path = "/" + strings.Repeat("0", 32) + "/" }, 404},
		"a path out":       {"GET", func(r *http.Request) { r.URL.Path += "../web.go" }, 404},
		"another name":     {"GET", func(r *http.Request) { r.Host = "localhost" + port }, 403},
		"a rebound name":   {"GET", func(r *http.Request) { r.Host = "evil.example" + port }, 403},
		"another site":     {"GET", func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }, 403},
		"another port":     {"POST", func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:1") }, 403},
		"post, no origin":  {"POST", func(r *http.Request) { r.Header.Del("Origin") }, 403},
		"post to the page": {"POST", nil, 404},
	} {
		if code, _, _ := ask(t, pg, c.method, "", c.edit); code != c.want {
			t.Errorf("%s: %d, want %d", name, code, c.want)
		}
	}
	if code, _, _ := ask(t, pg, "POST", "api/start", func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }); code != 403 || stateOf(t, pg).State != "idle" {
		t.Errorf("another site started a run: %d", code)
	}
	_, body, h := ask(t, pg, "GET", "", nil)
	if !strings.Contains(body, "Начать проверку") || !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'none'") || h.Get("Cache-Control") != "no-store" {
		t.Errorf("the page or its headers: %v", h)
	}
	// Nothing on the page comes from outside: no address of another host in any embedded file.
	fs.WalkDir(pg.files, ".", func(name string, d fs.DirEntry, _ error) error {
		if !d.IsDir() {
			b, _ := fs.ReadFile(pg.files, name)
			s := strings.ReplaceAll(string(b), "http://www.w3.org/2000/svg", "")
			for _, bad := range []string{"http://", "https://", "url(//", `src="//`, "@import"} {
				if strings.Contains(s, bad) {
					t.Errorf("%s has %q", name, bad)
				}
			}
		}
		return nil
	})
}

// One run through the states the page shows, a second start in the middle, a repeat, and a run that fails.
func TestPageRun(t *testing.T) {
	pg, release, file := testPage(t)
	if st := stateOf(t, pg); st.State != "idle" || st.Found == nil || strings.Join(st.Found.Tools, ",") != "winws" {
		t.Fatalf("before the run: %+v", st)
	}
	if code, _, _ := ask(t, pg, "GET", "api/report", nil); code != 404 {
		t.Errorf("a report before the run: %d", code)
	}
	if code, _, _ := ask(t, pg, "POST", "api/start", nil); code != 200 {
		t.Fatalf("start: %d", code)
	}
	if st := waitState(t, pg, "running"); st.Limit == 0 {
		t.Errorf("running: %+v", st)
	}
	for range 200 { // the stand-in's two steps: the count moves on, the line stays
		if st := stateOf(t, pg); st.Done == 4 {
			if st.Total != 10 || st.Stage != "tls" || st.Text != "шаг" {
				t.Errorf("progress: %+v", st)
			}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if code, _, _ := ask(t, pg, "POST", "api/start", nil); code != 409 {
		t.Errorf("a second start during a run: %d", code)
	}
	release <- struct{}{}
	st := waitState(t, pg, "done")
	if st.Found == nil || st.Where != "beside" || st.File != reportName {
		t.Errorf("done: %+v", st)
	}
	code, body, h := ask(t, pg, "GET", "api/report", nil)
	onDisk, _ := os.ReadFile(file)
	if code != 200 || !strings.HasPrefix(body, "\xef\xbb\xbfmgprobe v") || !strings.Contains(body, "Провайдер: Тест") || body != string(onDisk) ||
		!strings.Contains(h.Get("Content-Disposition"), "attachment") ||
		!strings.Contains(h.Get("Content-Disposition"), "filename*=UTF-8''%D0%9E%D1%82%D1%87%D1%91%D1%82%20") ||
		h.Get("Referrer-Policy") != "same-origin" {
		t.Errorf("report: %d, %d bytes, %d on disk", code, len(body), len(onDisk))
	}
	if strings.Contains(strings.Join([]string{st.Text, st.Where, st.File, st.Error}, " "), filepath.Dir(file)) {
		t.Error("the state shows a folder of the machine")
	}

	if ask(t, pg, "POST", "api/again", nil); stateOf(t, pg).State != "idle" {
		t.Error("no way back to the first screen")
	}

	// again, and this time the page is told when the report cannot be written
	pg.path = func() string { return filepath.Join(file, "no", "such") }
	if code, _, _ := ask(t, pg, "POST", "api/start", nil); code != 200 {
		t.Fatalf("repeat: %d", code)
	}
	release <- struct{}{}
	if st := waitState(t, pg, "done"); st.Where != "" {
		t.Errorf("unwritten report: %+v", st)
	}
	if code, _, _ := ask(t, pg, "GET", "api/report", nil); code != 200 {
		t.Errorf("the text of an unwritten report: %d", code)
	}

	pg.measure = func(Input, func(Progress)) *Report { panic("сломалось") }
	ask(t, pg, "POST", "api/start", nil)
	if st := waitState(t, pg, "error"); st.Error != "сломалось" {
		t.Errorf("error: %+v", st)
	}
}

// The page is closed in the middle of a run: the run goes on, the report is written, and only then the program ends.
func TestPageClosedDuringRun(t *testing.T) {
	pg, release, file := testPage(t)
	pg.bye, pg.idle = 20*time.Millisecond, time.Minute
	go pg.watch()
	ask(t, pg, "POST", "api/start", nil)
	waitState(t, pg, "running")
	pg.idle = 20 * time.Millisecond // the page's last question was the one above
	if code, _, _ := ask(t, pg, "POST", "api/bye", nil); code != 200 {
		t.Fatalf("bye: %d", code)
	}
	select {
	case <-pg.quit:
		t.Fatal("the program ended during a run")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	select {
	case <-pg.quit:
	case <-time.After(5 * time.Second):
		t.Fatal("the program did not end after the page was closed")
	}
	if b, err := os.ReadFile(file); err != nil || !strings.Contains(string(b), "=== Сводка ===") {
		t.Errorf("the report of a run whose page was closed: %v", err)
	}
}

// A page that never asked and a page that stopped asking both end the program.
func TestPageGone(t *testing.T) {
	pg, _, _ := testPage(t)
	pg.never = 20 * time.Millisecond
	go pg.watch()
	select {
	case <-pg.quit:
	case <-time.After(5 * time.Second):
		t.Fatal("the program did not end with no page")
	}
}

// A second start of the program finds the first one's page; a file left by a program that is gone is not believed.
func TestSecondProgram(t *testing.T) {
	pg, _, _ := testPage(t)
	lock := filepath.Join(t.TempDir(), "lock")
	if u := alreadyRunning(lock); u != "" {
		t.Errorf("no file: %q", u)
	}
	os.WriteFile(lock, []byte(pg.url()), 0o600)
	if u := alreadyRunning(lock); u != pg.url() {
		t.Errorf("a running program: %q", u)
	}
	for _, stale := range []string{"http://127.0.0.1:1/" + pg.token + "/", "http://" + pg.host + "/" + strings.Repeat("0", 32) + "/", "https://example.com/",
		"http://127.0.0.1:1@" + pg.host + "/" + pg.token + "/"} {
		os.WriteFile(lock, []byte(stale), 0o600)
		if u := alreadyRunning(lock); u != "" {
			t.Errorf("believed %q", stale)
		}
	}
}
