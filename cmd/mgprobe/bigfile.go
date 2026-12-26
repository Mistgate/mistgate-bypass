package main

import (
	"context"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
)

// BigResult is one download of up to 256 KB from a foreign hosting provider, on one TLS version, without any
// strategy. Some paths let a connection to such hosts carry about 16 KB and then stop answering.
type BigResult struct {
	Provider string `json:"provider"`
	URL      string `json:"url"` // the address that was used: the first, or the spare when the first gave nothing
	TLS      string `json:"tls"` // requested: 1.3 or 1.2
	Outcome  string `json:"outcome"`
	Detail   string `json:"detail,omitempty"`
	Bytes    int64  `json:"bytes"`
	Wire     int64  `json:"wire_bytes,omitempty"` // what the connection has brought in all, the handshake among it
	End      string `json:"end,omitempty"`        // limit, eof, idle-timeout, timeout, reset, closed or other
	Ms       int64  `json:"ms,omitempty"`
	AtMs     int64  `json:"at_ms"` // from the start of the run
	Freeze   bool   `json:"freeze_16k,omitempty"`
}

// bigHosts lists the host names of bigFiles, for the DNS stage.
func bigHosts() (hosts []string) {
	seen := map[string]bool{}
	for _, b := range bigFiles {
		for _, u := range b.URLs {
			if pu, err := url.Parse(u); err == nil && !seen[pu.Hostname()] {
				seen[pu.Hostname()] = true
				hosts = append(hosts, pu.Hostname())
			}
		}
	}
	return
}

// came is how much of a frozen download arrived. The filter counts what the connection carries, not the body.
func (r BigResult) came() int64 {
	if r.Freeze {
		return max(r.Wire, r.Bytes)
	}
	return r.Bytes
}

// isFreeze says a transfer stopped for good inside the window where the stall shows. A finished download, one
// that was cut by the size limit, or one that was still coming when its time ran out, is not a stall.
func isFreeze(end string, n int64) bool {
	return end != "limit" && end != "eof" && end != "timeout" && n >= freezeFrom && n <= freezeTo
}

// bigFile downloads one provider's file on both TLS versions. TLS 1.3 uses the small browser-like face, TLS 1.2
// the one with a 1.2 maximum.
func (p *prober) bigFile(ctx context.Context, b bigFile, addrs map[string][]netip.Addr) []BigResult {
	var out []BigResult
	for _, f := range []struct{ tls, face string }{{"1.3", "chrome-small"}, {"1.2", "tls12"}} {
		var r BigResult
		for _, raw := range b.URLs {
			u, err := url.Parse(raw)
			if err != nil {
				continue
			}
			r = BigResult{Provider: b.Name, URL: raw, TLS: f.tls}
			ips := addrs[u.Hostname()]
			if len(ips) == 0 {
				r.Outcome, r.Detail = outNoAddr, noRealAddr
				continue
			}
			t := p.fetch(ctx, fetchReq{Host: u.Hostname(), Path: u.RequestURI(), IPs: ips, Face: faceByName(f.face), Strat: p.ladder[0],
				Limit: freezeLimit, Total: freezeTotal, Idle: p.freeze, Partial: true,
				// Hetzner's file servers close the connection on a request that says it is Chrome and give the file to
				// curl. The name is inside TLS, so no filter on the way sees it.
				Agent: "curl/8.5.0"})
			r.Outcome, r.Detail, r.Bytes, r.End, r.Ms, r.AtMs, r.Wire = t.Outcome, t.Detail, t.Bytes, t.End, t.ReadMs, t.AtMs, t.Wire
			if t.Outcome == outOK && t.Status != 200 {
				r.Outcome, r.Detail = outOther, "http status "+strconv.Itoa(t.Status) // a missing file is not a test result
			}
			// A stop inside the first TLS record hides the headers too: the answer began, and nothing of it can be read.
			if t.Outcome == outSilence && t.TLS != "" && isFreeze("idle-timeout", t.Wire) {
				r.Outcome, r.Detail, r.End = outOK, "", "idle-timeout"
			}
			if r.Outcome == outOK {
				r.Freeze = isFreeze(r.End, r.Wire)
				break
			}
		}
		p.logf("big", "%s, TLS %s: %s, %d КБ", b.Name, f.tls, outcomeCode[r.Outcome], r.came()>>10)
		out = append(out, r)
	}
	return out
}

// runBig runs all providers side by side.
func (p *prober) runBig(ctx context.Context, addrs map[string][]netip.Addr) []BigResult {
	var mu sync.Mutex
	var wg sync.WaitGroup
	var res []BigResult
	for _, b := range bigFiles {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := p.bigFile(ctx, b, addrs)
			mu.Lock()
			res = append(res, r...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	return res
}
