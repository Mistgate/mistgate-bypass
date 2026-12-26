// mgprobe is a reachability probe: it tries ordinary-socket connection strategies against a fixed list of public
// hosts and writes a report of what worked. It makes outgoing connections only, needs no rights and changes
// nothing on the machine. The strategies themselves live in package dpi.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/mistgate/mistgate-bypass/sets"
)

// Report is everything the run measured. It holds no machine name, user name, local or external address. Times are UTC.
type Report struct {
	Tool        string           `json:"tool"`
	Version     string           `json:"version"`
	Time        string           `json:"time"`
	OS          string           `json:"os"`
	ElapsedSec  int              `json:"elapsed_s"`
	Seed        int              `json:"seed"`       // of the random cut points of the strategies
	OrderSeed   int64            `json:"order_seed"` // of this run's order of the strategies
	Profile     string           `json:"profile"`    // home, or mobile: the shorter and slower run
	Interrupted *Interruption    `json:"interrupted,omitempty"`
	NoControl   bool             `json:"no_control,omitempty"` // not one of the control sites opened
	Dials       Dials            `json:"connections"`
	Input       Input            `json:"input"`
	Unusable    []string         `json:"unusable,omitempty"` // why nothing can be concluded from this run
	SetSeq      uint64           `json:"set_seq"`            // the embedded set whose strategies 21 and up were measured
	Environment Environment      `json:"environment"`
	DoH         []DoHStatus      `json:"doh_endpoints"`
	DNS         []DNSResult      `json:"dns"`
	TLS         []TLSResult      `json:"tls"`
	Big         []BigResult      `json:"big_files"`
	Stall       StallReport      `json:"stall"`
	Speed       []SpeedResult    `json:"speed"`
	QUIC        []QUICResult     `json:"quic"`
	MTProto     []MTResult       `json:"mtproto"`
	VoiceTLS    []VoiceTLSResult `json:"voice_tls"`
	Voice       VoiceUDP         `json:"voice_udp"`
	Fake        FakeReport       `json:"fake"`
}

func main() {
	console := flag.Bool("console", false, "спросить и показать всё в этом окне, без страницы в браузере")
	browser := flag.Bool("browser", true, "открыть страницу в браузере; -browser=false только печатает её адрес")
	flag.Parse()
	setupConsole()
	if !*console {
		err := servePage(*browser)
		if err == nil {
			return
		}
		fmt.Printf("Страницу в браузере открыть не удалось (%v). Проверка пройдёт в этом окне.\n\n", err)
	}
	in := bufio.NewReader(os.Stdin)
	fmt.Printf("mgprobe v%s: проверка доступности сервисов. Это займёт от 1 до 7 минут: чем больше закрыто, тем дольше.\n", version)
	fmt.Print("Программа несколько сотен раз попробует открыть YouTube, Discord, Telegram и несколько десятков других адресов.\n" +
		"Провайдер видит такие попытки. Трафика обычно до 20 МБ.\n" +
		"На мобильном интернете оператор может после этого ненадолго ограничить связь. Может помочь режим полёта на телефоне: включите и выключите.\n" +
		"Настройки компьютера не меняются, отчёт программа никуда не отправляет.\n" +
		"VPN и программы обхода на это время выключите.\n\n")
	input := askInput(in, os.Stdout)
	p := newProber(func(pr Progress) {
		if pr.Text != "" {
			fmt.Printf("[%3d%%] %s\n", pr.Done*100/max(1, pr.Total), pr.Text)
		}
	})
	rep := p.run(context.Background(), input)
	text := render(rep)
	path, err := writeReport(reportPath(), text)
	if err != nil {
		fmt.Println("Не удалось записать отчёт:", err)
		fmt.Println(text) // better on the screen than lost
	} else {
		fmt.Printf("\nГотово. Отчёт: %s\n", path)
	}
	if a := lostAdvice(rep); a != "" {
		fmt.Println("Сеть перестала отвечать. " + a)
	}
	fmt.Print("Нажмите Enter, чтобы закрыть окно.")
	in.ReadString('\n')
}

// writeReport writes the report as a text file, under the Latin name when the system refuses the Russian one, and
// says where it went. The BOM lets Notepad read UTF-8.
func writeReport(path, text string) (string, error) {
	b := append([]byte("\xef\xbb\xbf"), text...)
	err := os.WriteFile(path, b, 0o644)
	if err != nil {
		path = filepath.Join(filepath.Dir(path), fallbackName)
		err = os.WriteFile(path, b, 0o644)
	}
	return path, err
}

// askInput asks the questions of the header; Enter alone leaves a field empty.
func askInput(in *bufio.Reader, out io.Writer) Input {
	ask := func(q string) string {
		fmt.Fprint(out, q+" (Enter - пропустить): ")
		s, _ := in.ReadString('\n')
		return strings.TrimSpace(s)
	}
	i := Input{Provider: ask("Провайдер"), City: ask("Город"), Link: ask("Интернет домашний (д) или мобильный (м)?"),
		Filter: ask("Есть ли обход или VPN на роутере, AdGuard или антивирус, который проверяет сайты? (да, нет, не знаю)")}
	fmt.Fprintln(out)
	return i.clean()
}

// clean bounds what was typed and takes out anything that looks like an address.
func (i Input) clean() Input {
	field := func(s string) string {
		s = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return -1
			}
			return r
		}, strings.ToValidUTF8(s, ""))
		r := []rune(strings.TrimSpace(scrub(s)))
		return string(r[:min(64, len(r))])
	}
	link := ""
	switch l := strings.ToLower(strings.TrimSpace(i.Link)); {
	case strings.HasPrefix(l, "д"), strings.HasPrefix(l, "h"):
		link = "home"
	case strings.HasPrefix(l, "м"), strings.HasPrefix(l, "m"):
		link = "mobile"
	}
	filter := ""
	switch f := strings.ToLower(strings.TrimSpace(i.Filter)); {
	case strings.HasPrefix(f, "да"), strings.HasPrefix(f, "y"):
		filter = "yes"
	case strings.HasPrefix(f, "нет"), strings.HasPrefix(f, "no"):
		filter = "no"
	case strings.HasPrefix(f, "не"), strings.HasPrefix(f, "u"):
		filter = "unknown"
	}
	return Input{Provider: field(i.Provider), City: field(i.City), Link: link, Filter: filter}
}

// unusable says why a run tells nothing about the provider: a VPN or another bypass program was at work.
func unusable(e Environment) (why []string) {
	if tools := e.atWork(); len(tools) > 0 {
		why = append(why, "запущены программы обхода или VPN: "+strings.Join(tools, ", "))
	}
	if e.WinDivert == "loaded" {
		why = append(why, "загружен драйвер WinDivert")
	}
	if e.tunnel() {
		why = append(why, "интернет идёт через туннель (VPN)")
	}
	return why
}

// conclude says, after the measurements, what more makes the run useless, and collects what the certificates showed.
func conclude(rep *Report, cut *Interruption) {
	rep.Unusable = unusable(rep.Environment)
	switch {
	case cut != nil:
		voidAfter(rep, cut.fromMs)
		rep.Interrupted = cut
		if cut.Slept {
			rep.Unusable = append(rep.Unusable, fmt.Sprintf("компьютер засыпал во время проверки, примерно на %d-й секунде", cut.Second))
		} else {
			rep.Unusable = append(rep.Unusable, fmt.Sprintf("сеть перестала отвечать на %d-й секунде проверки", cut.Second))
		}
	case !controlOpened(rep):
		rep.NoControl = true
		rep.Unusable = append(rep.Unusable,
			"не открылся ни один из обычных сайтов (Википедия, Microsoft, Яндекс): похоже, нет интернета или он идёт только через прокси")
	}
	rep.Fake.Unusable = len(rep.Unusable) > 0

	var seen []string
	see := func(r TLSResult) {
		if r.Inspector != "" && !slices.Contains(seen, r.Inspector) {
			seen = append(seen, r.Inspector)
		}
	}
	for _, r := range rep.TLS {
		see(r)
	}
	for _, r := range rep.VoiceTLS {
		see(r.TLSResult)
	}
	slices.Sort(seen)
	rep.Environment.Inspector = seen
}

// lostAdvice is what to do after a mobile line stopped answering: the silence may be the operator's answer to the
// run itself, so the run is not to be repeated that day.
func lostAdvice(rep *Report) string {
	if rep.Interrupted == nil || rep.Interrupted.Slept || rep.Profile != "mobile" {
		return ""
	}
	return "Возможно, оператор ограничил связь из-за проверки. Не повторяйте её сегодня: сохраните этот отчёт и отправьте."
}

func controlOpened(rep *Report) bool {
	return slices.ContainsFunc(rep.TLS, func(r TLSResult) bool {
		return r.Outcome == outOK && slices.Contains(services[0].Hosts, r.Host)
	})
}

// reportPath puts the report next to the executable, on macOS in the home folder, since the executable is inside the
// program's bundle there; in the temp directory when the folder is read-only.
func reportPath() string {
	exe, _ := os.Executable()
	home, _ := os.UserHomeDir()
	return filepath.Join(reportDir(runtime.GOOS, exe, home), reportName)
}

func reportDir(goos, exe, home string) string {
	dir := filepath.Dir(exe)
	if goos == "darwin" {
		dir = home
	}
	if dir != "" && dir != "." {
		if f, err := os.CreateTemp(dir, ".w"); err == nil {
			f.Close()
			os.Remove(f.Name())
			return dir
		}
	}
	return os.TempDir()
}

// voiceAfter is the Discord host whose turn the voice gateway shares: the two go one after the other, so the number
// of connections open to Discord at a time stays what it was.
const voiceAfter = "cdn.discordapp.com"

// run does the measurements. The environment and DNS come first because everything else depends on them; then
// the TLS matrix, the voice gateway and servers, the foreign-hosting downloads, QUIC and the messenger checks run
// side by side; the speed test follows, and last the experiment with a decoy (Windows), on what the matrix found.
// The time budget: environment 5 s, DNS 20 s, the matrix 285 s, speed 14 s, the decoy 75 s, all inside 400 s.
func (p *prober) run(ctx context.Context, input Input) *Report {
	start := time.Now()
	p.t0 = start
	input, profile := input.clean(), "home"
	if input.Link != "home" { // the person did not say: the careful way
		p.gentle()
		profile = "mobile"
	}
	p.orderSeed = start.UnixNano() % 1_000_000_000
	rep := &Report{Tool: "mgprobe", Version: version, Time: start.UTC().Format(time.RFC3339), OS: osVersion(), Seed: probeSeed,
		OrderSeed: p.orderSeed, Profile: profile, Input: input, SetSeq: sets.Embedded().Seq}
	defer keepAwake()()
	ctx, cancel := context.WithTimeout(ctx, runLimit)
	defer cancel()
	finished := make(chan struct{})
	var watchers sync.WaitGroup
	watchers.Add(1)
	go func() {
		defer watchers.Done()
		p.watchClock(finished, cancel)
	}()

	var names []string
	add := func(h string) {
		if !slices.Contains(names, h) {
			names = append(names, h)
		}
	}
	var hosts []string
	for _, s := range services {
		hosts = append(hosts, s.Hosts...)
	}
	for _, h := range hosts {
		add(h)
		p.expect("tls", p.planned(p.tiers[h]))
	}
	for _, t := range speedTargets {
		add(t.Host)
	}
	for _, h := range quicHosts {
		add(h)
	}
	for _, h := range bigHosts() {
		add(h)
	}
	add(p.voice.host)
	for _, s := range p.voice.stun {
		add(s.Name)
	}
	p.expect("env", 1)
	p.expect("dns", len(names))
	p.expect("big", 2*len(bigFiles))
	p.expect("stall", stallTries)
	p.expect("quic", len(quicHosts)*len(quicVariants()))
	p.expect("mtproto", len(telegramDCs)*len(mtVariants))
	p.expect("voice-tls", len(p.voice.tcpPorts))
	p.expect("voice-udp", 4*len(p.voice.udpPorts)) // two regions of two addresses
	p.expect("voice-hold", p.voice.hold)
	p.expect("speed", len(speedTargets))
	if p.canFake {
		p.expect("fake", p.fakeLimit)
	}

	// The machine itself
	p.emit("env", 0, "Проверяю среду: программы, маршрут, DNS")
	rep.Environment = p.checkEnvironment(ctx)
	for _, l := range rep.Environment.lines() {
		p.emit("env", 0, l)
	}
	p.finish("env")

	// DNS
	p.emit("dns", 0, "DNS: системный резолвер и DNS поверх HTTPS")
	dctx, dcancel := context.WithTimeout(ctx, 20*time.Second)
	defer dcancel()
	rep.DoH = p.probeDoH(dctx)
	p.emit("dns", 0, dohLine(rep.DoH))
	rep.DNS = make([]DNSResult, len(names))
	addrs := map[string][]netip.Addr{}
	var wg sync.WaitGroup
	for i, n := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := p.resolve(dctx, n)
			rep.DNS[i] = d
			p.logf("dns", "DNS %s: адреса из %s", d.Name, d.Used)
		}()
	}
	wg.Wait()
	markBlockPage(rep.DNS)
	for _, d := range rep.DNS {
		addrs[d.Name] = d.addrs
	}

	// A VPN that takes only some addresses through its tunnel shows in the routes to the probed ones.
	var probed []netip.Addr
	for _, n := range names {
		probed = append(probed, addrs[n]...)
	}
	for _, dc := range telegramDCs {
		probed = append(probed, netip.MustParseAddr(dc.Addr))
	}
	if types, err := routeTypes(probed); err == nil {
		rep.Environment.addRoutes(types)
		rep.Environment.judge()
	}

	lineCtx, lineCancel := context.WithCancel(ctx)
	defer lineCancel()
	watchers.Add(1)
	go func() {
		defer watchers.Done()
		p.watchLine(lineCtx, cancel, addrs)
	}()

	// Everything that runs side by side
	var mu sync.Mutex
	tlsCtx, tlsCancel := context.WithTimeout(ctx, matrixLimit)
	defer tlsCancel()
	regions := make(chan []voiceRegion, 1)
	voice := func() {
		r := p.voiceTLS(tlsCtx, addrs[p.voice.host], regions)
		mu.Lock()
		rep.VoiceTLS = r
		mu.Unlock()
	}
	// The hosts with the whole list start first, then the one whose turn brings the voice servers: with few at a
	// time (the mobile profile) they are the ones that must not be left to the end.
	first := func(h string) int {
		switch {
		case p.tiers[h] == tierFull:
			return 0
		case h == voiceAfter:
			return 1
		}
		return 2
	}
	turns := slices.Clone(hosts)
	slices.SortStableFunc(turns, func(a, b string) int { return first(a) - first(b) })
	wg.Add(1)
	go func() {
		defer wg.Done()
		slots := make(chan struct{}, p.together)
		var matrix sync.WaitGroup
		for _, h := range turns {
			slots <- struct{}{}
			matrix.Add(1)
			go func() {
				defer func() {
					<-slots
					matrix.Done()
				}()
				if h == voiceAfter {
					voice()
				}
				r := p.hostMatrix(tlsCtx, h, addrs[h])
				mu.Lock()
				rep.TLS = append(rep.TLS, r...)
				mu.Unlock()
			}()
		}
		matrix.Wait()
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		rep.Voice = p.voiceUDP(ctx, <-regions, addrs)
	}()
	bigCtx, bigCancel := context.WithTimeout(ctx, 90*time.Second)
	defer bigCancel()
	wg.Add(1)
	go func() {
		defer wg.Done()
		r := p.runBig(bigCtx, addrs)
		mu.Lock()
		rep.Big = r
		mu.Unlock()
		s := p.stalls(tlsCtx, r, addrs)
		mu.Lock()
		rep.Stall = s
		mu.Unlock()
	}()
	quicCtx, quicCancel := context.WithTimeout(ctx, 75*time.Second)
	defer quicCancel()
	for _, h := range quicHosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := p.quicHost(quicCtx, h, addrs[h])
			mu.Lock()
			rep.QUIC = append(rep.QUIC, r...)
			mu.Unlock()
		}()
	}
	mtCtx, mtCancel := context.WithTimeout(ctx, 40*time.Second)
	defer mtCancel()
	for i, dc := range telegramDCs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := p.mtDC(mtCtx, dc.Name, dc.Addr, i+1)
			mu.Lock()
			rep.MTProto = append(rep.MTProto, r...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	for _, s := range []string{"tls", "big", "stall", "quic", "mtproto", "voice-tls", "voice-udp", "voice-hold"} {
		p.finish(s)
	}

	// Speed, on what the matrix found
	p.emit("speed", 0, "Скорость загрузки")
	speedCtx, speedCancel := context.WithTimeout(ctx, 14*time.Second)
	defer speedCancel()
	rep.Speed = make([]SpeedResult, len(speedTargets))
	for i, t := range speedTargets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rep.Speed[i] = p.speed(speedCtx, t, addrs[t.Host], rep.TLS)
		}()
	}
	wg.Wait()
	p.finish("speed")

	rep.Fake = p.fakeSection(ctx, rep, addrs)
	p.finish("fake")
	p.emit("fake", 0, "Проверка закончена")

	lineCancel()
	close(finished)
	watchers.Wait()
	rep.Dials = p.dialled()
	conclude(rep, p.cut)

	rep.ElapsedSec = int(time.Since(start).Seconds())
	sortReport(rep)
	return rep
}

// sortReport puts the concurrently collected rows in the order of the lists they came from.
func sortReport(rep *Report) {
	hostPos := map[string]int{}
	for _, s := range services {
		for _, h := range s.Hosts {
			hostPos[h] = len(hostPos)
		}
	}
	stratPos := map[string]int{}
	for i, s := range probeLadder() {
		stratPos[s.Name] = i
	}
	facePos := map[string]int{}
	for i, f := range faces {
		facePos[f.Name] = i
	}
	slices.SortStableFunc(rep.TLS, func(a, b TLSResult) int {
		switch {
		case a.Host != b.Host:
			return hostPos[a.Host] - hostPos[b.Host]
		case a.Strategy != b.Strategy:
			return stratPos[a.Strategy] - stratPos[b.Strategy]
		}
		return facePos[a.Face] - facePos[b.Face]
	})
	bigPos := map[string]int{}
	for i, b := range bigFiles {
		bigPos[b.Name] = i
	}
	slices.SortStableFunc(rep.Big, func(a, b BigResult) int {
		if a.Provider != b.Provider {
			return bigPos[a.Provider] - bigPos[b.Provider]
		}
		return strings.Compare(b.TLS, a.TLS) // 1.3 first
	})
	qPos := map[string]int{}
	for i, v := range quicVariants() {
		qPos[v.name()] = i
	}
	hostIdx := func(h string) int { return slices.Index(quicHosts, h) }
	slices.SortStableFunc(rep.QUIC, func(a, b QUICResult) int {
		if a.Host != b.Host {
			return hostIdx(a.Host) - hostIdx(b.Host)
		}
		return qPos[a.Variant] - qPos[b.Variant]
	})
	mPos := map[string]int{}
	for i, v := range mtVariants {
		mPos[v] = i
	}
	slices.SortStableFunc(rep.MTProto, func(a, b MTResult) int {
		if a.DC != b.DC {
			return strings.Compare(a.DC, b.DC)
		}
		return mPos[a.Variant] - mPos[b.Variant]
	})
}
