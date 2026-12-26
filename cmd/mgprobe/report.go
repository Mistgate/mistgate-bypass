package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/mistgate/mistgate-bypass/dpi"
	"github.com/mistgate/mistgate-bypass/sets"
)

// render builds the report: the environment first, then a human summary, then the tables and the raw results.
func render(rep *Report) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	ladder := probeLadder()

	w("mgprobe v%s: отчёт о доступности сервисов", rep.Version)
	if len(rep.Unusable) > 0 {
		next := "Устраните причину и запустите проверку ещё раз."
		if a := lostAdvice(rep); a != "" {
			next = a
		}
		w("РЕЗУЛЬТАТ НЕПРИГОДЕН: %s. %s", strings.Join(rep.Unusable, "; "), next)
	}
	w("Дата и время (UTC): %s    Система: %s    Длительность: %d с", rep.Time, rep.OS, rep.ElapsedSec)
	w("Зерно случайных разрезов: %d    Зерно порядка способов: %d", rep.Seed, rep.OrderSeed)
	w("Соединений TCP: %d, к одному адресу не больше %d, пауза между соединениями к одному адресу от %d с; попыток QUIC: %d.",
		rep.Dials.TCP, rep.Dials.Busiest, rep.Dials.GapMs/1000, rep.Dials.QUIC)
	w("")
	w("Провайдер: %s", rep.Input.Provider)
	w("Город: %s", rep.Input.City)
	w("Домашний или мобильный: %s", map[string]string{"home": "домашний", "mobile": "мобильный",
		"": "не указано, проверка шла как на мобильном"}[rep.Input.Link])
	w("Обход или VPN на роутере, AdGuard, антивирус с проверкой сайтов: %s",
		map[string]string{"yes": "да", "no": "нет", "unknown": "не знаю", "": "не ответили"}[rep.Input.Filter])
	w("")
	w("=== Среда ===")
	for _, l := range rep.Environment.lines() {
		w("%s", l)
	}

	w("")
	w("=== Сводка ===")
	for _, l := range summarize(rep) {
		w("%s", l)
	}

	w("")
	w("=== DNS ===")
	w("%s", dohLine(rep.DoH))
	for _, d := range rep.DNS {
		w("%-30s система: %-34s DoH: %-34s %s; адреса для проверок: %s", d.Name, firstN(d.System, d.SystemErr), firstN(d.DoH, ""), dnsVerdict[d.Verdict], d.Used)
	}

	w("")
	w("=== TLS по TCP 443: хост x способ, по «лицам» ===")
	w("Лицо chrome: ClientHello как у текущего Chrome (с постквантовым ключом, не влезает в один сегмент). chrome-small: как у Chrome старой версии, около 500 байт.")
	if rep.Profile == "mobile" {
		w("Бережная проверка (мобильный интернет или вид не указан): только лицо chrome. Полный набор способов (%d) получают www.youtube.com и discord.com,", len(ladder))
		w("остальные хосты только %s. Непроверенное помечено -.", strings.Join(strategyNames(leading(ladder)[:2]), ", "))
	} else {
		w("tls12: то же, но не выше TLS 1.2. Если хост открылся без обхода, способы проверены только на chrome (нет ли поломки).")
		w("Полный набор способов (%d) получают: %s; контрольные сайты, когда открываются без обхода. На лице tls12 у них только первые.", len(ladder), strings.Join(fullHosts(), ", "))
		w("Остальные хосты получают только первые способы набора для России (%s). Непроверенное помечено -.", strings.Join(strategyNames(leading(ladder)), ", "))
	}
	w("Порядок способов в каждом запуске свой. Между ними повторяется обычное соединение: если его исход по ходу изменился, это отмечено в сводке.")
	for _, f := range faces {
		if !slices.ContainsFunc(rep.TLS, func(r TLSResult) bool { return r.Face == f.Name }) {
			continue // a sparing run asks one face only
		}
		w("")
		w("Лицо %s", f.Name)
		hdr := fmt.Sprintf("%-28s", "")
		for _, st := range ladder {
			hdr += fmt.Sprintf("%-6d", st.Num)
		}
		w("%s", hdr)
		for _, s := range services {
			for _, h := range s.Hosts {
				row := fmt.Sprintf("%-28s", h)
				for _, st := range ladder {
					row += fmt.Sprintf("%-6s", outcomeCode[tlsOutcome(rep.TLS, h, f.Name, st.Name)])
				}
				w("%s", row)
			}
		}
	}
	var legend []string
	for _, s := range ladder {
		name := s.Name
		if s.Experimental {
			name += "*"
		}
		legend = append(legend, fmt.Sprintf("%d=%s", s.Num, name))
	}
	w("")
	w("Способы: %s", strings.Join(legend, ", "))
	w("* = использует TTL=1 (эксперимент: на пути без роутеров, как loopback, ничего не делает, на настоящем пути куски переотправляются по таймауту).")
	w("Исходы: ok=открылось, c-tmo=нет ответа на соединение, c-ref=соединение отвергнуто, rst=сброс (RST), fin=закрыто (FIN), sil=тишина,")
	w("        stall=открылось и оборвалось, alert=ошибка TLS от сервера, cert=чужой сертификат, oth=другое, skip=пропущено,")
	w("        noadr=нет адреса, -=не проверялось")

	w("")
	w("=== Зарубежные датацентры: обрыв после 16-20 КБ ===")
	w("Скачивание до 256 КБ без обхода, одним соединением; на TLS 1.3 (лицо chrome-small) и на TLS 1.2 (лицо tls12).")
	w("Где скачивание оборвалось, КБ считаются по всему соединению, вместе с рукопожатием TLS.")
	for _, l := range bigLines(rep.Big) {
		w("%s", l)
	}
	if len(rep.Stall.Tries) > 0 {
		w("Где скачивание оборвалось, оно повторено без обхода и со способами, по %d КБ, до %d раз каждый. Способ помог, если файл пришёл %d раза.", stallLimit>>10, stallTries, stallSure)
	}
	for _, l := range stallLines(rep.Stall) {
		w("%s", l)
	}

	w("")
	w("=== Скорость загрузки ===")
	for _, s := range rep.Speed {
		w("%s", speedLine(s))
	}

	w("")
	w("=== QUIC (UDP 443, HTTP/3) ===")
	row := fmt.Sprintf("%-18s", "вариант")
	for _, h := range quicHosts {
		row += fmt.Sprintf("%-18s", h)
	}
	w("%s", row)
	for _, v := range quicVariants() {
		row = fmt.Sprintf("%-18s", v.name())
		for _, h := range quicHosts {
			o := "-"
			for _, r := range rep.QUIC {
				if r.Host == h && r.Variant == v.name() {
					o = outcomeCode[r.Outcome]
				}
			}
			row += fmt.Sprintf("%-18s", o)
		}
		w("%s", row)
	}

	w("")
	w("=== Серверы Telegram (TCP 443, MTProto) ===")
	row = fmt.Sprintf("%-6s", "")
	for _, v := range mtVariants {
		row += fmt.Sprintf("%-20s", v)
	}
	w("%s", row)
	for _, dc := range telegramDCs {
		row = fmt.Sprintf("%-6s", dc.Name)
		for _, v := range mtVariants {
			o := "-"
			for _, r := range rep.MTProto {
				if r.DC == dc.Name && r.Variant == v {
					o = outcomeCode[r.Outcome]
					if r.Detail != "" && r.Outcome == outOther {
						o += " (" + r.Detail + ")"
					}
				}
			}
			row += fmt.Sprintf("%-20s", o)
		}
		w("%s", row)
	}
	w("ok = получен корректный ответ resPQ.")

	for _, l := range voiceTables(rep) {
		w("%s", l)
	}
	for _, l := range fakeTable(rep.Fake) {
		w("%s", l)
	}

	w("")
	w("=== Чего пробник не проверяет ===")
	w("Голос Discord проверен только до ответа голосового сервера: слышно ли в звонке, покажет только настоящий звонок.")
	w("Пробник к аккаунтам не подключается.")
	w("")
	w("=== Как читать, ограничения ===")
	for _, l := range caveats {
		w("- %s", l)
	}

	w("")
	w("--- JSON ---")
	j, _ := json.MarshalIndent(rep, "", " ")
	w("%s", j)
	return b.String()
}

var caveats = []string{
	"Каждый способ на каждом лице проверен один раз (обычное соединение без обхода на chrome - дважды и ещё повторяется между способами): единичная неудача может быть случайной.",
	"Рукопожатие делает uTLS по образцу Chrome; настоящий браузер может отличаться (порядок расширений, QUIC, ECH), и сеть может отнестись к нему иначе.",
	"Проверяется только IPv4. Один запуск в одной сети в одно время суток: вечером и днём результат может отличаться.",
	"Скорость измерена на одном файле небольшого размера; при малом объёме (менее 256 КБ) число только ориентировочное.",
	"Способы с TTL=1 и с срочным байтом (oob) зависят от пути до сервера и от того, как сервер читает срочные данные; сбой тут не всегда означает блокировку.",
	"Адреса дата-центров Telegram и тестовых файлов хостеров взяты из публичных списков и могут устареть: сбой одного адреса при исправных остальных ничего не говорит о сети.",
	"Одновременные проверки делят канал: на очень медленном соединении часть таймаутов может быть вызвана самой нагрузкой.",
	"Если в «Среде» сказано, что результаты искажены, их нельзя приписывать сети провайдера.",
}

var outcomeCode = map[string]string{
	outOK: "ok", outConnTimeout: "c-tmo", outRefused: "c-ref", outReset: "rst", outClosed: "fin", outSilence: "sil",
	outAlert: "alert", outCert: "cert", outOther: "oth", outSkipped: "skip", outNoAddr: "noadr", outFakeReached: "reach", "": "-",
	outStall: "stall",
}

var dnsVerdict = map[string]string{
	"same":              "совпадают",
	"overlap":           "частично совпадают (для CDN это нормально)",
	"differ":            "РАЗНЫЕ (подмена или другой регион)",
	"system-empty":      "системный DNS пуст, а DoH ответил",
	"system-suspicious": "системный DNS вернул адрес-заглушку (частный/служебный)",
	"system-blockpage":  "ПОДМЕНА: системный DNS даёт один и тот же адрес для разных сайтов, похоже на страницу-заглушку провайдера или на DNS, который ведёт сайты через свой сервер",
	"doh-unavailable":   "DoH недоступен, верим системному ответу",
	"unresolved":        noRealAddr,
}

func firstN(addrs []string, errText string) string {
	if len(addrs) == 0 {
		if errText != "" {
			return "пусто (" + errText + ")"
		}
		return "пусто"
	}
	s := strings.Join(addrs[:min(2, len(addrs))], ",")
	if len(addrs) > 2 {
		s += fmt.Sprintf(",+%d", len(addrs)-2)
	}
	return s
}

// dohLine says which DoH endpoints answered, telling "closed by address" from "closed altogether".
func dohLine(st []DoHStatus) string {
	var ok, bad []string
	var addrOK, nameOK, addrTotal, nameTotal int
	for _, s := range st {
		if s.ByAddr {
			addrTotal++
		} else {
			nameTotal++
		}
		switch {
		case s.OK && s.ByAddr:
			addrOK++
			ok = append(ok, s.Name)
		case s.OK:
			nameOK++
			ok = append(ok, s.Name)
		default:
			bad = append(bad, s.Name+" ("+outcomeCode[s.Error]+")")
		}
	}
	var verdict string
	switch {
	case len(ok) == 0:
		verdict = "DoH закрыт совсем: ни по адресу, ни по имени"
	case addrOK == 0 && nameOK > 0:
		verdict = "DoH закрыт по адресам (1.1.1.1, 8.8.8.8), но доступен по именам"
	case nameOK == 0 && addrOK > 0:
		verdict = "DoH доступен по адресам, по именам нет (возможно, системный DNS подменяет имена серверов)"
	default:
		verdict = "DoH доступен"
	}
	s := fmt.Sprintf("DoH: %s. Ответили: %s.", verdict, orNone(ok))
	if len(bad) > 0 {
		s += " Не ответили: " + strings.Join(bad, ", ") + "."
	}
	return s
}

func orNone(l []string) string {
	if len(l) == 0 {
		return "никто"
	}
	return strings.Join(l, ", ")
}

func tlsOutcome(res []TLSResult, host, face, strategy string) string {
	for _, r := range res {
		if r.Host == host && r.Face == face && r.Strategy == strategy {
			return r.Outcome
		}
	}
	return ""
}

func speedLine(s SpeedResult) string {
	kind := ""
	if s.Control {
		kind = " (контроль)"
	}
	if s.Outcome != outOK {
		return fmt.Sprintf("%s%s: не измерено (%s %s)", s.Host, kind, outcomeCode[s.Outcome], s.Detail)
	}
	note := ""
	if s.Bytes < 256<<10 {
		note = ", мало данных: цифра ориентировочная"
	}
	return fmt.Sprintf("%s%s: %d кбит/с (%d байт, ответ через %d мс, чтение %d мс, способ %s на лице %s, конец чтения: %s%s)",
		s.Host, kind, s.Kbps, s.Bytes, s.TTFBMs, s.ReadMs, s.Strategy, s.Face, s.End, note)
}

// bigLines is the table of the foreign-hosting downloads and its summary line.
func bigLines(big []BigResult) []string {
	var out []string
	var tested, froze, broke []string
	var stops []int64
	byProv := map[string]map[string]BigResult{}
	var order []string
	for _, r := range big {
		if byProv[r.Provider] == nil {
			byProv[r.Provider] = map[string]BigResult{}
			order = append(order, r.Provider)
		}
		byProv[r.Provider][r.TLS] = r
	}
	cell := func(r BigResult) string {
		if r.Outcome != outOK {
			return outcomeCode[r.Outcome] + " " + r.Detail
		}
		s := fmt.Sprintf("%d КБ, %s", r.came()>>10, r.End)
		if r.Freeze {
			s += " FREEZE-16K"
		}
		return s
	}
	for _, p := range order {
		a, b := byProv[p]["1.3"], byProv[p]["1.2"]
		out = append(out, fmt.Sprintf("%-14s TLS 1.3: %-32s TLS 1.2: %s", p, cell(a), cell(b)))
		got := false
		for _, r := range []BigResult{a, b} {
			if r.Outcome == outOK {
				got = true
			}
		}
		if got {
			tested = append(tested, p)
		}
		brokeOff := func(r BigResult) bool {
			return r.Outcome == outOK && !slices.Contains([]string{"limit", "eof", "timeout"}, r.End)
		}
		if !a.Freeze && !b.Freeze && (brokeOff(a) || brokeOff(b)) {
			broke = append(broke, p)
		}
		if a.Freeze || b.Freeze {
			froze = append(froze, p)
			for _, r := range []BigResult{a, b} {
				if r.Freeze {
					stops = append(stops, r.came()>>10)
					break
				}
			}
		}
	}
	if len(order) == 0 {
		return []string{"не проверялось"}
	}
	if !slices.ContainsFunc(big, func(r BigResult) bool { return r.Outcome != outSkipped && r.Outcome != outNoAddr }) {
		return append(out, "Зарубежные датацентры: не проверено.")
	}
	if len(tested) == 0 {
		return append(out, fmt.Sprintf("Зарубежные датацентры: ни один из %d не удалось проверить (нет соединения или файла).", len(order)))
	}
	sort.Slice(stops, func(i, j int) bool { return stops[i] < stops[j] })
	line := fmt.Sprintf("Зарубежные датацентры: скачивание не обрывается, проверено %d", len(tested))
	elsewhere := fmt.Sprintf("оборвалось в другом месте у %d из %d (%s)", len(broke), len(tested), strings.Join(broke, ", "))
	switch {
	case len(froze) == 0 && len(broke) > 0:
		line = "Зарубежные датацентры: обрыва после ~16 КБ нет, но скачивание " + elsewhere
	case len(froze) > 0:
		line = fmt.Sprintf("Зарубежные датацентры: обрыв после ~%d КБ у %d из %d (%s)", stops[len(stops)/2], len(froze), len(tested), strings.Join(froze, ", "))
		if len(broke) > 0 {
			line += "; " + elsewhere
		}
	}
	if len(tested) < len(order) {
		line += fmt.Sprintf("; ещё %d не удалось проверить (нет соединения или файла)", len(order)-len(tested))
	}
	return append(out, line+".")
}

// hostFacts is what the matrix found for one host.
type hostFacts struct {
	direct   []string            // faces that open it with no strategy
	ways     map[string][]string // strategy -> faces that open it
	order    []string            // strategies of ways, ladder order
	tried    map[string]bool     // strategies tried, the ordinary connection aside
	outcomes map[string]int      // outcomes of everything tried, skipped rows aside
	connFail int                 // attempts that never connected
	noAddr   bool
	first    string // outcome of the ordinary connection that opened the host's turn
	again    int    // repeats of it that were made
	changed  int    // of them, those that opened when it had not, or the other way round
}

func collect(rep *Report, host string) hostFacts {
	f := hostFacts{ways: map[string][]string{}, tried: map[string]bool{}, outcomes: map[string]int{}}
	names := ladderNames()
	for _, r := range rep.TLS {
		if r.Host != host {
			continue
		}
		if r.Strategy == "plain" && r.Face == faces[0].Name {
			if !r.Again {
				f.first = r.Outcome
			} else if r.Outcome != outSkipped {
				f.again++
				if f.first != outSkipped && (r.Outcome == outOK) != (f.first == outOK) {
					f.changed++
				}
				continue
			}
		}
		if r.Again {
			continue
		}
		if r.Strategy != "plain" && r.Outcome != outSkipped && r.Outcome != outNoAddr {
			f.tried[r.Strategy] = true
		}
		switch r.Outcome {
		case outNoAddr:
			f.noAddr = true
		case outSkipped:
		case outOK:
			if r.Strategy == "plain" {
				f.direct = append(f.direct, r.Face)
			} else {
				f.ways[r.Strategy] = append(f.ways[r.Strategy], r.Face)
			}
		default:
			f.outcomes[r.Outcome]++
			if connectFail(r.Outcome) {
				f.connFail++
			}
		}
	}
	for _, n := range names {
		if _, ok := f.ways[n]; ok {
			f.order = append(f.order, n)
		}
	}
	return f
}

func ladderNames() []string { return strategyNames(probeLadder()) }

func strategyNames(l []dpi.Strategy) (n []string) {
	for _, s := range l {
		n = append(n, s.Name)
	}
	return
}

// describe is the verdict on a host in one phrase, with a warning when the ordinary connection did not stay the same.
func (f hostFacts) describe() string {
	if f.changed == 0 {
		return f.verdict()
	}
	return fmt.Sprintf("%s. ВНИМАНИЕ: по ходу проверки обычное соединение стало вести себя иначе (%d из %d повторов): "+
		"возможно, фильтр запомнил этот компьютер, и неудачам способов здесь верить нельзя", f.verdict(), f.changed, f.again)
}

// untested says that not one attempt on the host came to an end: that is no block.
func (f hostFacts) untested() bool {
	return !f.noAddr && len(f.direct) == 0 && len(f.ways) == 0 && len(f.outcomes) == 0
}

func (f hostFacts) verdict() string {
	switch {
	case f.noAddr:
		return noRealAddr + ": выводов нет"
	case f.untested():
		return "не проверено"
	case slices.Contains(f.direct, "chrome"):
		return "открывается без обхода"
	case len(f.direct) > 0:
		return "без обхода открывается только на лице " + strings.Join(f.direct, ", ")
	case len(f.order) > 0:
		var parts []string
		for i, n := range f.order {
			if i == 4 {
				parts = append(parts, fmt.Sprintf("ещё %d", len(f.order)-4))
				break
			}
			fs := strings.Join(f.ways[n], ",")
			if len(f.ways[n]) == len(faces) {
				fs = "все лица"
			}
			parts = append(parts, n+" ["+fs+"]")
		}
		return "открывается способами: " + strings.Join(parts, ", ")
	}
	var oc []string
	total := 0
	for o, n := range f.outcomes {
		oc = append(oc, fmt.Sprintf("%s x%d", outcomeCode[o], n))
		total += n
	}
	sort.Strings(oc)
	if total > 0 && f.connFail == total {
		return "не открывается: адрес недоступен, соединения нет (" + strings.Join(oc, ", ") + ")"
	}
	// not every host gets every strategy: "by none" would say too much
	return fmt.Sprintf("не открывается: соединение есть, но дальше режут (%s), проверено способов: %d", strings.Join(oc, ", "), len(f.tried))
}

// summarize says, per host and per service, how it opens, then the best strategies and the other measurements.
func summarize(rep *Report) []string {
	var out []string
	if rep.Environment.Distorted || len(rep.Unusable) > 0 {
		out = append(out, "ВНИМАНИЕ. Результаты искажены (см. первую строку и раздел «Среда»): выводы о сети провайдера делать нельзя.", "")
	}
	if rep.Input.Filter == "yes" {
		out = append(out, "ВНИМАНИЕ. Человек отметил, что есть обход или фильтр, который программа не видит (роутер, AdGuard, антивирус): "+
			"«открывается без обхода» может быть его работой.", "")
	}
	breaks := map[string][]string{} // strategy -> hosts that open as they are but not with it
	opened := map[string]map[string]bool{}
	notDirect := 0
	asIs := map[string]bool{} // hosts that need no strategy
	askedAsIs := false        // some strategy was tried on a host that opens as it is
	for _, svc := range services {
		var nDirect, nWays, nNone, nNoAddr, nUntested int
		var lines []string
		for _, h := range svc.Hosts {
			f := collect(rep, h)
			asIs[h] = slices.Contains(f.direct, "chrome")
			switch {
			case f.noAddr:
				nNoAddr++
			case f.untested():
				nUntested++
			case len(f.direct) > 0:
				nDirect++
				for _, r := range rep.TLS {
					if r.Host != h || r.Strategy == "plain" || r.Outcome == outSkipped || r.Outcome == outNoAddr {
						continue
					}
					askedAsIs = true
					if r.Outcome != outOK {
						breaks[r.Strategy] = append(breaks[r.Strategy], h)
					}
				}
			case len(f.order) > 0:
				nWays++
			default:
				nNone++
			}
			if !f.noAddr && !f.untested() && !slices.Contains(f.direct, "chrome") {
				notDirect++
				for _, n := range f.order {
					if opened[n] == nil {
						opened[n] = map[string]bool{}
					}
					opened[n][h] = true
				}
			}
			lines = append(lines, fmt.Sprintf("    %s: %s", h, f.describe()))
		}
		head := fmt.Sprintf("%s: без обхода открывается %d из %d хостов", svc.Name, nDirect, len(svc.Hosts)-nUntested)
		if nWays > 0 {
			head += fmt.Sprintf(", ещё %d открываются только с обходом", nWays)
		}
		if nNone > 0 {
			head += fmt.Sprintf(", не открывается %d", nNone)
		}
		if nNoAddr > 0 {
			head += fmt.Sprintf(", без настоящего адреса %d", nNoAddr)
		}
		if nUntested > 0 {
			head += fmt.Sprintf("; не проверено %d", nUntested)
		}
		if nUntested == len(svc.Hosts) {
			head = svc.Name + ": не проверено"
		}
		out = append(out, head+".")
		out = append(out, lines...)
	}

	// The strategies that opened the most hosts that did not open as they were. Not every host gets every strategy,
	// so the count is of the hosts it was tried on.
	tried := map[string]map[string]bool{}
	for _, r := range rep.TLS {
		if r.Strategy == "plain" || r.Outcome == outSkipped || r.Outcome == outNoAddr || asIs[r.Host] {
			continue
		}
		if tried[r.Strategy] == nil {
			tried[r.Strategy] = map[string]bool{}
		}
		tried[r.Strategy][r.Host] = true
	}
	type best struct {
		name     string
		n, tried int
	}
	var bs []best
	for _, n := range ladderNames() {
		if len(opened[n]) > 0 {
			bs = append(bs, best{n, len(opened[n]), max(len(tried[n]), len(opened[n]))})
		}
	}
	sort.SliceStable(bs, func(i, j int) bool { return bs[i].n > bs[j].n })
	if len(bs) > 0 {
		var l []string
		for _, b := range bs[:min(5, len(bs))] {
			l = append(l, fmt.Sprintf("%s (%d из %d)", b.name, b.n, b.tried))
		}
		out = append(out, "Лучшие способы (сколько хостов они открыли из тех не открывавшихся без обхода, где проверялись): "+strings.Join(l, ", ")+".")
	} else if notDirect > 0 && len(tried) > 0 {
		out = append(out, "Лучшие способы: ни один способ не открыл ни одного хоста из тех, что не открывались без обхода.")
	}
	var fromSet []string
	for _, s := range probeLadder() {
		if s.Num >= sets.FirstCustom && len(tried[s.Name]) > 0 {
			fromSet = append(fromSet, fmt.Sprintf("%s %d из %d", s.Name, len(opened[s.Name]), len(tried[s.Name])))
		}
	}
	if len(fromSet) > 0 {
		out = append(out, "Способы набора (21 и дальше), открыли из проверенных на них не открывавшихся хостов: "+strings.Join(fromSet, ", ")+".")
	} else {
		out = append(out, "Способы набора (21 и дальше): не открывшихся без обхода хостов, где их проверять, не было.")
	}
	var names []string
	for _, n := range ladderNames() {
		if h := breaks[n]; len(h) > 0 {
			slices.Sort(h)
			names = append(names, fmt.Sprintf("%s (%s)", n, strings.Join(slices.Compact(h), ", ")))
		}
	}
	if len(names) == 0 {
		if askedAsIs {
			out = append(out, "Способы не ломали ни одного хоста, который открывался без обхода.")
		}
	} else {
		out = append(out, "Способы, при которых не открылся хост, работавший без обхода: "+strings.Join(names, "; ")+".")
	}

	// DNS
	var empty, suspicious, differ, unresolved int
	for _, d := range rep.DNS {
		switch d.Verdict {
		case "system-empty":
			empty++
		case "system-suspicious", "system-blockpage":
			suspicious++
		case "differ":
			differ++
		case "unresolved":
			unresolved++
		}
	}
	out = append(out, dohLine(rep.DoH))
	out = append(out, fmt.Sprintf("DNS, имён всего %d: системный DNS пуст у %d, вернул заглушку у %d, расходится с DoH у %d; настоящий адрес не получен у %d.",
		len(rep.DNS), empty, suspicious, differ, unresolved))

	big := bigLines(rep.Big)
	out = append(out, big[len(big)-1])
	if rep.Stall.Frozen > 0 {
		out = append(out, stallLines(rep.Stall)...)
	}

	// QUIC
	for _, h := range quicHosts {
		var bare string
		var fakes []string
		tried := 0 // variants with a decoy that were asked
		for _, r := range rep.QUIC {
			switch {
			case r.Host != h || r.Outcome == outSkipped || r.Outcome == outNoAddr:
			case r.Variant == "bare":
				bare = r.Outcome
			default:
				tried++
				if r.Outcome == outOK {
					fakes = append(fakes, r.Variant)
				}
			}
		}
		switch {
		case bare == "" && tried == 0:
			out = append(out, fmt.Sprintf("QUIC %s: не проверено.", h))
		case bare == outOK:
			out = append(out, fmt.Sprintf("QUIC %s: работает без подделок (с подделками успешно %d из %d вариантов).", h, len(fakes), len(quicVariants())-1))
		case len(fakes) > 0:
			out = append(out, fmt.Sprintf("QUIC %s: без подделок не работает (%s), с подделками работают: %s.", h, outcomeCode[bare], strings.Join(fakes, ", ")))
		case tried == 0:
			out = append(out, fmt.Sprintf("QUIC %s: без подделок не работает (%s), с подделками не проверено.", h, outcomeCode[bare]))
		default:
			out = append(out, fmt.Sprintf("QUIC %s: не работает ни без подделок (%s), ни с ними.", h, outcomeCode[bare]))
		}
	}

	// Messenger servers
	for _, v := range mtVariants {
		var ok, n int
		for _, r := range rep.MTProto {
			if r.Variant == v && r.Outcome != outSkipped && r.Outcome != outNoAddr {
				n++
				if r.Outcome == outOK {
					ok++
				}
			}
		}
		if n == 0 {
			out = append(out, fmt.Sprintf("Telegram, серверы, вариант %s: не проверено.", v))
			continue
		}
		out = append(out, fmt.Sprintf("Telegram, серверы, вариант %s: ответили %d из %d.", v, ok, n))
	}
	out = append(out, voiceSummary(rep)...)
	out = append(out, fakeLine(rep))
	return out
}
