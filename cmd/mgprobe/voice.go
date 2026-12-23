package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
)

// Discord voice opens in two steps: a WebSocket over TLS to a *.discord.media name, on 443 or one of the other
// ports of voiceConfig, and then UDP to an address it names. This file is the first step and the list of voice
// servers, voiceudp.go the second.

// VoiceTLSResult is one port of the voice gateway with one strategy.
type VoiceTLSResult struct {
	Port int `json:"port"`
	TLSResult
}

// voiceRegion is one entry of the list Discord serves to anyone at https://latency.discord.media/rtc.
type voiceRegion struct {
	Region string   `json:"region"`
	IPs    []string `json:"ips"`
}

var regionName = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// parseRTC takes from the answer the nearest two regions with two addresses each. Only public IPv4 addresses and
// plain region names pass, since both are written into the report.
func parseRTC(body []byte) (out []voiceRegion) {
	var list []voiceRegion
	if json.Unmarshal(body, &list) != nil {
		return nil
	}
	for _, r := range list {
		var ips []string
		for _, s := range r.IPs {
			if a, err := netip.ParseAddr(s); err == nil && a.Is4() && !suspicious(a) && len(ips) < 2 {
				ips = append(ips, a.String())
			}
		}
		if regionName.MatchString(r.Region) && len(ips) > 0 && len(out) < 2 {
			out = append(out, voiceRegion{r.Region, ips})
		}
	}
	return out
}

// voiceTLS tries the gateway on every port, one connection at a time: plain twice and, unless that opened both
// times, the leading strategies. It asks for /rtc, so the first port (443) also brings the list of voice servers:
// it is sent to found as soon as that port is done, nil when none was read.
func (p *prober) voiceTLS(ctx context.Context, ips []netip.Addr, found chan<- []voiceRegion) (res []VoiceTLSResult) {
	var regions []voiceRegion
	sent := false
	send := func() {
		if !sent {
			sent = true
			found <- regions
		}
	}
	defer send()
	for _, port := range p.voice.tcpPorts {
		add := func(r TLSResult) {
			res = append(res, VoiceTLSResult{port, r})
			p.emit("voice-tls", 0, fmt.Sprintf("Discord, голосовой шлюз, порт %d, способ %s: %s", port, r.Strategy, short(r)))
		}
		if len(ips) == 0 {
			add(TLSResult{Host: p.voice.host, Strategy: p.ladder[0].Name, Outcome: outNoAddr, Detail: noRealAddr})
			p.emit("voice-tls", 1, "")
			continue
		}
		strat := p.ladder[0]
		try := func() TLSResult {
			var body bytes.Buffer
			r := p.fetch(ctx, fetchReq{Host: p.voice.host, Path: "/rtc", IPs: ips, Port: port, Face: faces[0], Strat: strat,
				Body: &body, Limit: 16 << 10, Total: bodyTime, Idle: p.quiet})
			if r.Outcome == outOK && r.Status == 200 && regions == nil {
				regions = parseRTC(body.Bytes())
			}
			return r
		}
		var seq []string
		var plain TLSResult
		for i := 0; i < 2 && !over(ctx); i++ {
			a := try()
			seq = append(seq, a.Outcome)
			if plain.Outcome != outOK {
				plain = a
			}
		}
		if len(seq) == 0 {
			plain = TLSResult{Host: p.voice.host, Strategy: strat.Name, Outcome: outSkipped, Detail: outOfTime}
		}
		plain.Attempts = seq
		add(plain)
		works := len(seq) == 2 && seq[0] == outOK && seq[1] == outOK
		unreachable := len(seq) == 2 && connectFail(seq[0]) && connectFail(seq[1])
		var leads []attempt
		for _, s := range p.lead {
			leads = append(leads, attempt{s, faces[0]})
		}
		for _, a := range p.shuffled(fmt.Sprint("voice ", port), leads) {
			if works || unreachable || over(ctx) {
				break
			}
			strat = a.s
			add(try())
		}
		p.emit("voice-tls", 1, "")
		if port == p.voice.tcpPorts[0] {
			send()
		}
	}
	return res
}
