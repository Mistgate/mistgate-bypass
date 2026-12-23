package main

import (
	"context"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

// Environment says whether the machine itself distorts the measurement: a resolver or a program that answers for
// the whole system with made-up addresses, bypass tools and VPN clients that are running, a default route that
// leaves through a tunnel, a packet-diverting driver. Only names from fixed lists and interface types as numbers
// go in: no process list, no interface names, no addresses of the machine.
type Environment struct {
	Distorted bool     `json:"distorted"`
	Reasons   []string `json:"reasons,omitempty"`      // why nothing can be concluded
	Notes     []string `json:"notes,omitempty"`        // worth knowing, but the run holds
	DNSStub   []string `json:"dns_stub,omitempty"`     // "name: kind of address" for names answered with a stub
	Tools     []string `json:"tools,omitempty"`        // running programs from bypassTools
	VPN       []string `json:"vpn_programs,omitempty"` // running programs from vpnTools
	Routes    []IfType `json:"route_interfaces,omitempty"`
	WinDivert string   `json:"windivert"`                  // loaded, not-loaded or unknown
	Inspector []string `json:"certificate_from,omitempty"` // antivirus or filter that signed certificates
	Unknown   []string `json:"unknown,omitempty"`          // what could not be checked
}

// tunnel says that traffic of the probe leaves through a virtual adapter or a tunnel.
func (e Environment) tunnel() bool {
	return slices.ContainsFunc(e.Routes, func(t IfType) bool { return t.Type == 53 || t.Type == 131 })
}

// pastTunnel says that the traffic of the probe leaves past any VPN: the routes were read, and every interface in them is
// of a known kind. One of an unknown kind may be a VPN's: on Linux it is told by its name, and that can be anything.
func (e Environment) pastTunnel() bool {
	return len(e.Routes) > 0 && !slices.ContainsFunc(e.Routes, func(t IfType) bool { return !t.Normal && t.Type != 23 })
}

// atWork are the running programs that spoil the run: a VPN client unless the traffic is known to go past its tunnel.
func (e Environment) atWork() []string {
	if !e.pastTunnel() {
		return append(slices.Clone(e.Tools), e.VPN...)
	}
	return e.Tools
}

func (e *Environment) addRoutes(types []int) {
	for _, t := range types {
		if !slices.ContainsFunc(e.Routes, func(r IfType) bool { return r.Type == t }) {
			e.Routes = append(e.Routes, newIfType(t))
		}
	}
}

// judge sets what follows from the findings: Reasons, why nothing can be concluded, and Notes.
func (e *Environment) judge() {
	e.Reasons = unusable(*e)
	e.Distorted = len(e.Reasons) > 0
	e.Notes = nil
	if len(e.DNSStub) > 0 {
		e.Notes = append(e.Notes, "системный DNS отвечает на часть имён служебными адресами ("+strings.Join(e.DNSStub, "; ")+
			"): так делают прокси на компьютере, роутер или провайдер. Такие адреса для проверок не используются.")
	}
	if len(e.VPN) > 0 && e.pastTunnel() {
		e.Notes = append(e.Notes, "запущены программы VPN или прокси ("+strings.Join(e.VPN, ", ")+"), но проверка идёт не через их туннель.")
	}
	for _, r := range e.Routes {
		switch {
		case r.Type == 23:
			e.Notes = append(e.Notes, "интернет идёт через PPP-подключение: для домашнего интернета с PPPoE это нормально; если это VPN (L2TP, PPTP), выключите его и повторите проверку.")
		case !r.Normal && r.Type != 53 && r.Type != 131:
			e.Notes = append(e.Notes, fmt.Sprintf("интернет идёт через необычное подключение: тип %d (%s).", r.Type, r.Word))
		}
	}
}

// publicSplit is one address from each half of the address space, so that a VPN's pair of half routes is seen too.
var publicSplit = []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("200.1.1.1")}

func defaultRouteTypes() ([]int, error) { return routeTypes(publicSplit) }

// IfType is the type of an interface a default route leaves through.
type IfType struct {
	Type   int    `json:"type"`
	Word   string `json:"word"`
	Normal bool   `json:"normal"` // Ethernet, Wi-Fi or mobile
}

// ifTypeWords names the interface types that matter (IANA ifType numbers).
var ifTypeWords = map[int]string{1: "other", 6: "Ethernet", 23: "PPP (PPPoE or a VPN)", 24: "loopback", 53: "virtual", 71: "Wi-Fi",
	131: "tunnel", 243: "mobile", 244: "mobile"}

func newIfType(t int) IfType {
	w, ok := ifTypeWords[t]
	if !ok {
		w = "unknown type"
	}
	if t == 6 && runtime.GOOS == "darwin" {
		w = "Ethernet или Wi-Fi" // macOS calls both "enN", see ifTypeOfName
	}
	return IfType{Type: t, Word: w, Normal: t == 6 || t == 71 || t == 243 || t == 244}
}

// matchTools returns, sorted and without repeats, the entries of list that are among the running programs.
// The comparison ignores case and a trailing .exe, and takes a name of 15 characters for the start of a longer one:
// Linux cuts them there.
func matchTools(running, list []string) []string {
	var out []string
	for _, n := range running {
		n = strings.TrimSuffix(strings.ToLower(n), ".exe")
		for _, t := range list {
			if (t == n || len(n) == 15 && strings.HasPrefix(t, n)) && !slices.Contains(out, t) {
				out = append(out, t)
			}
		}
	}
	slices.Sort(out)
	return out
}

// lookLocal is the part of the check that reads local state only (programs, route, driver) and sends nothing: the
// page asks it before a run.
func lookLocal() Environment {
	var e Environment
	e.WinDivert = "unknown"
	if procs, err := listProcesses(); err != nil {
		e.Unknown = append(e.Unknown, "список программ")
	} else {
		e.Tools, e.VPN = matchTools(procs, bypassTools), matchTools(procs, vpnTools)
	}
	if types, err := defaultRouteTypes(); err != nil {
		e.Unknown = append(e.Unknown, "маршрут по умолчанию")
	} else {
		for _, t := range types {
			e.Routes = append(e.Routes, newIfType(t))
		}
	}
	if loaded, err := windivertLoaded(); err != nil {
		e.Unknown = append(e.Unknown, "драйвер WinDivert")
	} else if loaded {
		e.WinDivert = "loaded"
	} else {
		e.WinDivert = "not-loaded"
	}
	return e
}

// checkEnvironment looks at the machine; what the platform cannot tell is listed in Unknown.
func (p *prober) checkEnvironment(ctx context.Context) Environment {
	e := lookLocal()

	// The system resolver on every probed name: a real answer is a public address. A stub for a service name only is
	// how a router or a proxy that takes that service over shows itself.
	var hosts []string
	for _, s := range services {
		hosts = append(hosts, s.Hosts...)
	}
	stubs := make([]string, len(hosts))
	var wg sync.WaitGroup
	for i, h := range hosts { // all at once: a dead resolver must not eat the run's time name by name
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			addrs, err := p.system(c, h)
			if err != nil {
				return
			}
			for _, a := range addrs {
				if k := stubKind(a.Unmap()); k != "" {
					stubs[i] = h + ": " + k
					return
				}
			}
		}()
	}
	wg.Wait()
	for _, s := range stubs {
		if s != "" {
			e.DNSStub = append(e.DNSStub, s)
		}
	}
	e.judge()
	return e
}

// lines is the environment as report and console lines.
func (e Environment) lines() []string {
	var out []string
	if e.Distorted {
		out = append(out,
			"ВНИМАНИЕ. Результаты искажены: на этом компьютере есть то, что меняет трафик проверки. Проверка всё равно выполняется,",
			"но выводы о сети провайдера по этому отчёту делать нельзя. Выключите перечисленное и запустите пробник ещё раз.")
		for _, r := range e.Reasons {
			out = append(out, "  - "+r)
		}
	} else {
		out = append(out, "Ничего, что портит замер, не найдено: ни программ обхода, ни туннеля VPN, ни драйвера WinDivert (из того, что удалось проверить).")
	}
	for _, n := range e.Notes {
		out = append(out, "Заметка: "+n)
	}
	if len(e.Inspector) > 0 {
		out = append(out, "Заметка: соединения на этом компьютере проверяет "+strings.Join(e.Inspector, ", ")+
			" (видно по сертификату). Сервер тогда получает не тот первый пакет, и способы 2-28 мало что значат.")
	}
	routes := "не удалось определить"
	if len(e.Routes) > 0 {
		var w []string
		for _, r := range e.Routes {
			w = append(w, fmt.Sprintf("%d (%s)", r.Type, r.Word))
		}
		routes = strings.Join(w, ", ")
	}
	windivert := map[string]string{"loaded": "загружен", "not-loaded": "не загружен", "unknown": "не удалось узнать"}[e.WinDivert]
	out = append(out, "Типы интерфейсов, через которые идёт проверка: "+routes+". Драйвер WinDivert: "+windivert+".")
	if len(e.Unknown) > 0 {
		out = append(out, "Не удалось проверить: "+strings.Join(e.Unknown, ", ")+".")
	}
	return out
}
