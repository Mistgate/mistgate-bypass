package main

import (
	"fmt"
	"slices"
	"strings"
)

// fullHosts are the hosts that get every strategy, in the order of the report.
func fullHosts() (out []string) {
	for _, s := range services {
		for _, h := range s.Hosts {
			if hostTiers[h] == tierFull {
				out = append(out, h)
			}
		}
	}
	return out
}

// voicePorts puts the rows of the gateway by port: which opened as they are, which only with a strategy, which not.
func voicePorts(res []VoiceTLSResult) (direct []int, ways []string, none, untested []int) {
	var ports []int
	byPort := map[int][]VoiceTLSResult{}
	for _, r := range res {
		if byPort[r.Port] == nil {
			ports = append(ports, r.Port)
		}
		byPort[r.Port] = append(byPort[r.Port], r)
	}
	for _, port := range ports {
		var opened []string
		tried := false
		for _, r := range byPort[port] {
			tried = tried || r.Outcome != outSkipped && r.Outcome != outNoAddr
			if r.Outcome == outOK {
				opened = append(opened, r.Strategy)
			}
		}
		switch {
		case slices.Contains(opened, "plain"):
			direct = append(direct, port)
		case len(opened) > 0:
			ways = append(ways, fmt.Sprintf("%d (%s)", port, strings.Join(opened, ", ")))
		case !tried:
			untested = append(untested, port)
		default:
			none = append(none, port)
		}
	}
	return
}

func portList(p []int) string {
	if len(p) == 0 {
		return "никакие"
	}
	return strings.Trim(strings.ReplaceAll(fmt.Sprint(p), " ", ", "), "[]")
}

// voiceSummary is the lines of the summary about Discord voice.
func voiceSummary(rep *Report) []string {
	direct, ways, none, untested := voicePorts(rep.VoiceTLS)
	line := "Discord, голосовой шлюз по TCP (latency.discord.media): без обхода открываются порты " + portList(direct)
	if len(ways) > 0 {
		line += "; только способами: " + strings.Join(ways, ", ")
	}
	if len(none) > 0 {
		line += "; не открываются: " + portList(none)
	}
	if len(untested) > 0 {
		line += "; не проверены: " + portList(untested)
	}
	if len(direct)+len(ways)+len(none) == 0 {
		line = "Discord, голосовой шлюз по TCP (latency.discord.media): не проверено"
	}
	out := []string{line + "."}

	v := rep.Voice
	var stun, asked int
	for _, s := range v.STUN {
		if s.Outcome != outSkipped && s.Outcome != outNoAddr {
			asked++
		}
		if s.Outcome == outOK {
			stun++
		}
	}
	control := fmt.Sprintf("отвечают %d из %d", stun, asked)
	if asked == 0 {
		control = "не проверено"
	}
	out = append(out, "Контроль UDP (STUN Google и Cloudflare): "+control+".")

	n := map[string]int{}
	revived := map[string]int{}
	answers := map[string]bool{} // addresses with a port that answered something
	for _, t := range v.Targets {
		n[t.Verdict]++
		answers[t.Addr] = answers[t.Addr] || t.Verdict == "open" || t.Verdict == "shape"
	}
	// A server need not listen on both ports, so a silent port speaks of a block only when its address is silent too.
	var deadPorts int
	deadAddrs := map[string]bool{}
	for _, t := range v.Targets {
		switch {
		case t.Verdict != "closed":
		case answers[t.Addr]:
			deadPorts++
		default:
			deadAddrs[t.Addr] = true
		}
	}
	for _, t := range v.Targets {
		if t.Verdict == "shape" {
			for _, w := range t.revived() {
				revived[w]++
			}
		}
	}
	tested := len(v.Targets) - n["skipped"]
	line = fmt.Sprintf("Discord, голос по UDP: без обхода отвечают %d из %d адресов и портов", n["open"], tested)
	if tested == 0 {
		line = "Discord, голос по UDP: не проверено"
	} else if n["skipped"] > 0 {
		line += fmt.Sprintf("; не проверено %d", n["skipped"])
	}
	if n["shape"] > 0 {
		var l []string
		for _, w := range udpWays {
			if revived[w.Name] > 0 {
				l = append(l, fmt.Sprintf("%s на %d", w.Name, revived[w.Name]))
			}
		}
		if len(l) == 0 {
			l = []string{"ни один способ не помог"}
		}
		line += fmt.Sprintf("; режут по виду пакета %d (%s)", n["shape"], strings.Join(l, ", "))
	}
	if len(deadAddrs) > 0 {
		// One silent server may simply be down: closed is said only when every one is silent while UDP gets out.
		// The list built into the program ages: silence from it proves nothing.
		what := "молчат, и по этому нельзя сказать, закрыты ли они"
		switch {
		case v.List != "discord":
			what = "молчат; это адреса из запаса в программе, они могли устареть"
		case len(deadAddrs) == len(answers) && len(answers) > 1 && stun > 0:
			what = "закрыты: без VPN голос по этим адресам не заработает"
		}
		line += fmt.Sprintf("; адресов, не отвечающих ни на одном порту: %d из %d (%s)", len(deadAddrs), len(answers), what)
	}
	if deadPorts > 0 {
		line += fmt.Sprintf("; молчит порт на отвечающем адресе: %d (сервер может его не слушать)", deadPorts)
	}
	if asked > 0 && stun == 0 && n["open"] == 0 && n["shape"] == 0 && tested > 0 {
		line += ". UDP наружу не проходит вовсе, поэтому про Discord по этому выводов нет"
	}
	out = append(out, line+".")

	switch h := v.Hold; {
	case h == nil:
		why := "ни один адрес не ответил на запрос"
		switch {
		case rep.Interrupted != nil || tested == 0:
			why = "проверка прервана"
		case n["open"] > 0 || len(revived) > 0:
			why = "поток открыть не получилось"
		}
		out = append(out, "Discord, голос, удержание потока: не проводилось, "+why+".")
	default:
		how := "без обхода"
		if h.Way != "" {
			how = "способ " + h.Way
		}
		end := "ответы шли до конца"
		if h.LostFrom > 0 {
			end = fmt.Sprintf("с %d-й секунды ответы пропали", h.LostFrom)
		}
		out = append(out, fmt.Sprintf("Discord, голос, удержание потока %d с (%s): %s, отвечено %d из %d.", h.Seconds, how, end, h.Answered, h.Seconds))
	}
	return out
}

// voiceTables are the two sections of the report about Discord voice.
func voiceTables(rep *Report) []string {
	out := []string{"", "=== Discord: голосовой шлюз по TCP (latency.discord.media) ===",
		"Без обхода дважды; если не открылось, то первые способы набора. Лицо chrome."}
	for _, r := range rep.VoiceTLS {
		o := outcomeCode[r.Outcome]
		if len(r.Attempts) > 1 {
			var l []string
			for _, a := range r.Attempts {
				l = append(l, outcomeCode[a])
			}
			o = strings.Join(l, ", ")
		}
		out = append(out, fmt.Sprintf("порт %-6d%-20s%s", r.Port, r.Strategy, o))
	}

	v := rep.Voice
	list := "получен от Discord"
	if v.List != "discord" {
		list = "запасной из программы (от Discord получить не удалось)"
	}
	out = append(out, "", "=== Discord: голос по UDP ===", "Список голосовых серверов: "+list+".")
	for _, s := range v.STUN {
		out = append(out, fmt.Sprintf("STUN %s: %s", s.Server, outcomeCode[s.Outcome]))
	}
	out = append(out, "Каждый запрос идёт с нового сокета: дважды как есть, затем за подделками каждого способа; QUIC - проверка самого адреса и порта.")
	head := fmt.Sprintf("%-14s%-24s%-10s", "регион", "адрес и порт", "как есть")
	for _, w := range udpWays {
		head += fmt.Sprintf("%-16s", w.Name)
	}
	out = append(out, head+fmt.Sprintf("%-13s%-13s%s", "QUIC google", "QUIC нейтр.", "вывод"))
	for _, t := range v.Targets {
		var plain []string
		for _, o := range t.Plain {
			plain = append(plain, outcomeCode[o])
		}
		row := fmt.Sprintf("%-14s%-24s%-10s", t.Region, fmt.Sprintf("%s:%d", t.Addr, t.Port), strings.Join(plain, ","))
		for _, w := range udpWays {
			o := ""
			for _, r := range t.Ways {
				if r.Way == w.Name {
					o = r.Outcome
				}
			}
			row += fmt.Sprintf("%-16s", outcomeCode[o])
		}
		out = append(out, row+fmt.Sprintf("%-13s%-13s%s", outcomeCode[t.QUICGoogle], outcomeCode[t.QUICNeutral], voiceWords[t.Verdict]))
	}
	if h := v.Hold; h != nil {
		out = append(out, fmt.Sprintf("Удержание: %s:%d, отправлено запросов %d, отвечено %d, потеряны с секунды: %d (0 - не терялись до конца).",
			h.Addr, h.Port, h.Seconds, h.Answered, h.LostFrom))
	}
	return out
}
