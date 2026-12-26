package main

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mistgate/mistgate-bypass/dpi"
)

// Does a strategy help a download that stops after its first kilobytes? The hosting check finds the providers where the
// ordinary connection stops; here each of them is asked again, as it is and with the strategies, in rounds, so that all
// of them see the same minutes of the network. After a round a provider that has given its whole file is asked again
// as it is, until it too is settled: when that works, a silence is the path's doing and not the line's.

const (
	stallTries = 5 // of one strategy at most
	stallSure  = 3 // whole downloads that count as help; as many failures end the strategy's turn sooner
	stallLimit = 64 << 10
	stallIdle  = 6 * time.Second
	stallTotal = 12 * time.Second
)

// StallTry is what one strategy did against one provider. It names nothing but the provider of the fixed list.
type StallTry struct {
	Provider string   `json:"provider"`
	TLS      string   `json:"tls"`
	Strategy string   `json:"strategy"`
	Good     int      `json:"good"`  // whole downloads
	Tries    int      `json:"tries"` // of so many that were made
	Bytes    []int64  `json:"bytes"` // the connection brought, the handshake among them, by try
	Ends     []string `json:"ends"`  // why each try ended: limit is a whole download
}

func (s *StallTry) helps() bool   { return s.Good >= stallSure }
func (s *StallTry) settled() bool { return s.helps() || s.Tries-s.Good >= stallSure }

// StallReport is the whole experiment. Tries is empty when there was nothing to ask, or nothing to compare with.
type StallReport struct {
	Frozen  int        `json:"frozen"`        // providers whose download stopped
	Cut     bool       `json:"cut,omitempty"` // the run was interrupted: its rounds are one comparison, so none is kept
	Control *StallTry  `json:"control,omitempty"`
	Tries   []StallTry `json:"tries,omitempty"`
}

// stallSpot is a provider's file on one TLS version.
type stallSpot struct {
	r   BigResult
	req fetchReq
}

func spotOf(r BigResult, addrs map[string][]netip.Addr) (stallSpot, bool) {
	u, err := url.Parse(r.URL)
	if err != nil || len(addrs[u.Hostname()]) == 0 {
		return stallSpot{}, false
	}
	face := "chrome-small"
	if r.TLS == "1.2" {
		face = "tls12"
	}
	return stallSpot{r, fetchReq{Host: u.Hostname(), Path: u.RequestURI(), IPs: addrs[u.Hostname()], Face: faceByName(face),
		Limit: stallLimit, Total: stallTotal, Idle: stallIdle, Partial: true, Agent: "curl/8.5.0",
		Range: true}}, true // the server sends no more than is read
}

// stallTry makes one download and writes it down; false when the run's time cut it short.
func (p *prober) stallTry(ctx context.Context, at stallSpot, s dpi.Strategy, t *StallTry) bool {
	q := at.req
	q.Strat = s
	if p.stallIdle > 0 {
		q.Idle = p.stallIdle
	}
	r := p.fetch(ctx, q)
	if r.Outcome == outSkipped {
		return false
	}
	end := r.End
	if r.Outcome != outOK {
		end = r.Outcome
	} else if r.Status != 200 && r.Status != 206 {
		end = outOther
	}
	t.Tries++
	t.Bytes, t.Ends = append(t.Bytes, r.Wire), append(t.Ends, end)
	if end == "limit" { // a line too slow for that fails the control too
		t.Good++
	}
	return true
}

// stalls runs the experiment on what the hosting check found.
func (p *prober) stalls(ctx context.Context, big []BigResult, addrs map[string][]netip.Addr) (rep StallReport) {
	var spots []stallSpot
	var control *stallSpot
	for _, b := range bigFiles { // in the order of the list: big comes in the order the downloads ended
		frozen, whole := -1, -1
		for i, r := range big {
			switch {
			case r.Provider != b.Name:
			case r.Freeze && (frozen < 0 || r.TLS == "1.3"):
				frozen = i
			case r.Outcome == outOK && r.End == "limit":
				whole = i
			}
		}
		if frozen >= 0 {
			rep.Frozen++
			if at, ok := spotOf(big[frozen], addrs); ok && len(spots) < p.stallHosts {
				spots = append(spots, at)
			}
		} else if whole >= 0 && control == nil {
			if at, ok := spotOf(big[whole], addrs); ok {
				control = &at
			}
		}
	}
	if len(spots) == 0 || control == nil {
		return rep
	}

	ways := p.ladder
	if p.stallTogether == 1 { // the sparing run
		ways = append([]dpi.Strategy{p.ladder[0]}, p.lead...)
	}
	rows := make([][]StallTry, len(spots))
	for i, at := range spots {
		for _, s := range ways {
			rows[i] = append(rows[i], StallTry{Provider: at.r.Provider, TLS: at.r.TLS, Strategy: s.Name})
		}
	}
	rep.Control = &StallTry{Provider: control.r.Provider, TLS: control.r.TLS, Strategy: p.ladder[0].Name}
	for round := range stallTries {
		var hosts sync.WaitGroup
		for i, at := range spots {
			if rows[i][0].helps() {
				continue // it downloads as it is now: there is nothing to help
			}
			hosts.Add(1)
			go func() {
				defer hosts.Done()
				slots := make(chan struct{}, p.stallTogether)
				var tries sync.WaitGroup
				for k, s := range ways {
					if rows[i][k].settled() {
						continue
					}
					slots <- struct{}{}
					tries.Add(1)
					go func() {
						defer func() { <-slots; tries.Done() }()
						p.stallTry(ctx, at, s, &rows[i][k])
					}()
				}
				tries.Wait()
			}()
		}
		hosts.Wait()
		if over(ctx) {
			break
		}
		if !rep.Control.settled() {
			p.stallTry(ctx, *control, p.ladder[0], rep.Control)
		}
		p.logf("stall", "Обрыв загрузки: круг %d из %d", round+1, stallTries)
		if rep.Control.settled() && !slices.ContainsFunc(rows, func(r []StallTry) bool {
			return !r[0].helps() && slices.ContainsFunc(r, func(t StallTry) bool { return !t.settled() })
		}) {
			break
		}
	}
	for _, r := range rows {
		rep.Tries = append(rep.Tries, r...)
	}
	return rep
}

// stallLines is what the experiment says, a line for each provider.
func stallLines(rep StallReport) []string {
	switch {
	case rep.Cut:
		return []string{"Помощь от обрыва загрузки: не проверена, проверка прервалась."}
	case rep.Frozen == 0:
		return []string{"Помощь от обрыва загрузки: не проверялась, датацентров с обрывом не найдено."}
	case rep.Control == nil:
		return []string{"Помощь от обрыва загрузки: не проверена, не нашлось датацентра, с которого файл скачался нормально, сравнить не с чем."}
	case !rep.Control.settled():
		return []string{"Помощь от обрыва загрузки: вывода нет, не хватило времени."}
	case !rep.Control.helps():
		return []string{fmt.Sprintf("Помощь от обрыва загрузки: вывода нет, контрольная загрузка (%s) прошла %d из %d раз.",
			rep.Control.Provider, rep.Control.Good, rep.Control.Tries)}
	}
	var out []string
	for i := 0; i < len(rep.Tries); {
		plain := rep.Tries[i]
		var helped []string
		failed, open := 0, 0
		for i++; i < len(rep.Tries) && rep.Tries[i].Provider == plain.Provider; i++ {
			switch t := rep.Tries[i]; {
			case t.helps():
				helped = append(helped, fmt.Sprintf("%s (%d из %d)", t.Strategy, t.Good, t.Tries))
			case t.settled():
				failed++
			default:
				open++
			}
		}
		line := "Обрыв загрузки, " + plain.Provider + ": "
		switch {
		case plain.helps():
			out = append(out, line+fmt.Sprintf("вывода нет, при повторе файл скачался и без обхода (%d из %d).", plain.Good, plain.Tries))
			continue
		case !plain.settled():
			out = append(out, line+"вывода нет, не хватило времени.")
			continue
		case len(helped) > 0:
			line += "помогли способы " + strings.Join(helped, ", ")
			if failed > 0 {
				line += fmt.Sprintf("; не помогли %d", failed)
			}
		case failed > 0:
			line += fmt.Sprintf("ни один из проверенных способов не помог (%d)", failed)
		default:
			line += "способы проверить не успели"
		}
		if open > 0 && failed+len(helped) > 0 {
			line += fmt.Sprintf("; не успели проверить %d", open)
		}
		out = append(out, line+fmt.Sprintf(". Без обхода %d из %d.", plain.Good, plain.Tries))
	}
	return out
}
