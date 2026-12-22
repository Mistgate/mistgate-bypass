package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	_ "embed"
	"encoding/binary"
	mrand "math/rand"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/apernet/quic-go"
)

// Discord voice over UDP can be asked without an account: a voice server answers IP discovery (74 bytes) from
// anyone. The answer carries the address and port the asker is seen from, so nothing of it past the SSRC is kept:
// every function here returns only an outcome and a time, and wipes its receive buffer.

// quicSteamBlob is a captured QUIC Initial used as a decoy before IP discovery.
// Source: zapret-discord-youtube by Flowseal, bin/quic_initial_steamcommunity_com.bin, MIT License
// (see fake/LICENSE.flowseal.txt).
//
//go:embed fake/quic_initial_steamcommunity_com.bin
var quicSteamBlob []byte

// neutralSNI is a name that nobody has a reason to filter, for the second QUIC control.
const neutralSNI = "example.com"

// voiceConfig is what the voice checks talk to; a test points it at loopback.
type voiceConfig struct {
	host     string
	tcpPorts []int // the first brings the list of servers
	udpPorts []int
	fallback []voiceRegion // used when the list cannot be read
	stun     []stunServer  // the network control
	wait     time.Duration // for one UDP answer
	hold     int           // seconds of the held flow
	tick     time.Duration // between two packets of the held flow; 50 of them make a "second"
}

type stunServer struct {
	Name string
	Port int
}

func defaultVoice() voiceConfig {
	return voiceConfig{
		host:     "latency.discord.media",
		tcpPorts: []int{443, 2053, 2083, 2087, 2096, 8443},
		udpPorts: []int{19294, 19320},
		fallback: []voiceRegion{ // from /rtc on 2026-12-22
			{"frankfurt", []string{"104.29.147.49", "104.29.146.153"}},
			{"warsaw", []string{"104.29.159.132", "104.29.159.47"}},
		},
		stun: []stunServer{{"stun.l.google.com", 19302}, {"stun.cloudflare.com", 3478}},
		wait: 1500 * time.Millisecond, hold: 60, tick: 20 * time.Millisecond,
	}
}

// udpWay is a set of decoys sent from the flow's socket before the discovery.
type udpWay struct {
	Name   string
	decoys func() [][]byte
}

func repeat(n int, f func() []byte) (out [][]byte) {
	for range n {
		out = append(out, f())
	}
	return out
}

func steam() []byte { return quicSteamBlob }

var udpWays = []udpWay{
	{"stun*6", func() [][]byte { return repeat(6, stunRequest) }},
	{"steam*6", func() [][]byte { return repeat(6, steam) }},
	{"stun*3+steam*3", func() [][]byte { return append(repeat(3, stunRequest), repeat(3, steam)...) }},
	{"zero64*6", func() [][]byte { return repeat(6, func() []byte { return make([]byte, 64) }) }},
}

// stunRequest is a STUN binding request with a fresh transaction id.
func stunRequest() []byte {
	b := make([]byte, 20)
	b[1] = 1
	binary.BigEndian.PutUint32(b[4:], 0x2112A442)
	rand.Read(b[8:])
	return b
}

// discovery is Discord's IP discovery request: type 1, length 70, the SSRC, zeros.
func discovery(ssrc uint32) []byte {
	b := make([]byte, 74)
	b[1], b[3] = 1, 70
	binary.BigEndian.PutUint32(b[4:], ssrc)
	return b
}

// replySSRC is the SSRC of a discovery answer (type 2, length 70).
func replySSRC(b []byte) (uint32, bool) {
	if len(b) != 74 || binary.BigEndian.Uint32(b) != 0x00020046 {
		return 0, false
	}
	return binary.BigEndian.Uint32(b[4:]), true
}

func randomSSRC() uint32 {
	var b [4]byte
	rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}

// udpAwait reads until a datagram from to satisfies match or the time is up.
func udpAwait(c *net.UDPConn, to netip.AddrPort, wait time.Duration, match func([]byte) bool) string {
	buf := make([]byte, 2048)
	defer clear(buf)
	c.SetReadDeadline(time.Now().Add(wait))
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			o, _ := classify(err) // the error text names the local address and is dropped
			return o
		}
		if from.Port() == to.Port() && from.Addr().Unmap() == to.Addr() && match(buf[:n]) {
			return outOK
		}
	}
}

// udpExchange sends the packets from a new socket and waits for the answer. With again set, the packets go once
// more halfway through a silent wait, so that one lost datagram does not pass for a block.
func (p *prober) udpExchange(ctx context.Context, to netip.AddrPort, send [][]byte, again bool, match func([]byte) bool) (string, int64) {
	if ctx.Err() != nil {
		return outSkipped, 0
	}
	c, err := net.ListenUDP("udp4", nil)
	if err != nil {
		o, _ := classify(err)
		return o, 0
	}
	defer c.Close()
	rounds := 1
	if again {
		rounds = 2
	}
	start := time.Now()
	o := outSilence
	for range rounds {
		for _, b := range send {
			if _, err := c.WriteToUDPAddrPort(b, to); err != nil {
				o, _ = classify(err)
				return o, 0
			}
		}
		if o = udpAwait(c, to, p.voice.wait/time.Duration(rounds), match); o != outSilence {
			break
		}
	}
	return o, time.Since(start).Milliseconds()
}

// discover sends the decoys and then one discovery from a new socket.
func (p *prober) discover(ctx context.Context, to netip.AddrPort, decoys [][]byte) (string, int64) {
	ssrc := randomSSRC()
	return p.udpExchange(ctx, to, append(slices.Clone(decoys), discovery(ssrc)), false, func(b []byte) bool {
		s, ok := replySSRC(b)
		return ok && s == ssrc
	})
}

// seenConn tells whether anything came back from the server, whatever it was.
type seenConn struct {
	net.PacketConn
	once sync.Once
	seen chan struct{}
}

func (c *seenConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, err := c.PacketConn.ReadFrom(b)
	if err == nil {
		c.once.Do(func() { close(c.seen) })
	}
	return n, a, err
}

// quicNeutral starts a QUIC handshake with a neutral name and says whether the server sent anything back. A voice
// server that answers QUIC on the port is reachable, so a silent discovery there was cut for what it looks like.
func (p *prober) quicNeutral(ctx context.Context, to netip.AddrPort) string {
	if ctx.Err() != nil {
		return outSkipped
	}
	udp, err := net.ListenUDP("udp4", nil)
	if err != nil {
		o, _ := classify(err)
		return o
	}
	pc := &seenConn{PacketConn: udp, seen: make(chan struct{})}
	tr := &quic.Transport{Conn: pc}
	defer func() { tr.Close(); udp.Close() }()
	ctx, cancel := context.WithTimeout(ctx, p.voice.wait)
	defer cancel()
	go func() {
		select {
		case <-pc.seen:
			cancel()
		case <-ctx.Done():
		}
	}()
	conn, err := tr.Dial(ctx, net.UDPAddrFromAddrPort(to), &tls.Config{ServerName: neutralSNI, NextProtos: []string{"h3"}},
		&quic.Config{HandshakeIdleTimeout: p.voice.wait})
	if err == nil {
		conn.CloseWithError(0, "")
	}
	select {
	case <-pc.seen:
		return outOK
	default:
		return outSilence
	}
}

// STUNResult is the network control: does UDP get out at all.
type STUNResult struct {
	Server  string `json:"server"`
	Outcome string `json:"outcome"`
}

// WayResult is one discovery behind the decoys of one way.
type WayResult struct {
	Way     string `json:"way"`
	Outcome string `json:"outcome"`
	Ms      int64  `json:"ms,omitempty"`
	AtMs    int64  `json:"at_ms"` // from the start of the run
}

// VoiceTarget is everything asked of one address and port of a voice server.
type VoiceTarget struct {
	Region      string      `json:"region"`
	Addr        string      `json:"addr"` // Discord's
	Port        int         `json:"port"`
	AtMs        int64       `json:"at_ms"`        // of the first discovery, from the start of the run
	Plain       []string    `json:"plain"`        // two discoveries as they are
	Ms          int64       `json:"ms,omitempty"` // of the first that was answered
	Ways        []WayResult `json:"ways"`         // in the order they ran
	QUICGoogle  string      `json:"quic_google"`  // controls: does the server answer QUIC here
	QUICNeutral string      `json:"quic_neutral"`
	Verdict     string      `json:"verdict"` // open, shape (cut for what it looks like), closed or skipped
}

// HoldResult is one flow held with packets shaped like a call, with a discovery every second.
type HoldResult struct {
	Addr     string `json:"addr"`
	Port     int    `json:"port"`
	Way      string `json:"way,omitempty"` // empty: as it is
	Seconds  int    `json:"seconds"`       // one discovery was sent in each
	Answered int    `json:"answered"`
	LostFrom int    `json:"lost_from_s,omitempty"` // the second from which no discovery was answered any more
}

// VoiceUDP is the whole UDP part.
type VoiceUDP struct {
	List    string        `json:"list"` // discord, or built-in when the list could not be read
	STUN    []STUNResult  `json:"stun"`
	Targets []VoiceTarget `json:"targets"`
	Hold    *HoldResult   `json:"hold,omitempty"`
}

func (t VoiceTarget) addrPort() netip.AddrPort {
	a, _ := netip.ParseAddr(t.Addr)
	return netip.AddrPortFrom(a, uint16(t.Port))
}

// revived are the ways that were answered.
func (t VoiceTarget) revived() (out []string) {
	for _, w := range t.Ways {
		if w.Outcome == outOK {
			out = append(out, w.Way)
		}
	}
	return out
}

func voiceVerdict(t VoiceTarget) string {
	switch {
	case slices.Contains(t.Plain, outOK):
		return "open"
	case t.QUICGoogle == outOK || t.QUICNeutral == outOK || len(t.revived()) > 0:
		return "shape"
	case slices.Contains(t.Plain, outSkipped) || t.QUICGoogle == outSkipped || t.QUICNeutral == outSkipped ||
		slices.ContainsFunc(t.Ways, func(w WayResult) bool { return w.Outcome == outSkipped }):
		return "skipped" // not all of it was asked
	}
	return "closed"
}

// voiceTarget asks one address and port: twice as it is, then every way in a mixed order, then the two QUIC
// controls, every time from a new socket.
func (p *prober) voiceTarget(ctx context.Context, t VoiceTarget, seed int64) VoiceTarget {
	to := t.addrPort()
	t.AtMs = p.since()
	for range 2 {
		o, ms := p.discover(ctx, to, nil)
		t.Plain = append(t.Plain, o)
		if o == outOK && t.Ms == 0 {
			t.Ms = ms
		}
	}
	for _, i := range mrand.New(mrand.NewSource(seed)).Perm(len(udpWays)) {
		at := p.since()
		o, ms := p.discover(ctx, to, udpWays[i].decoys())
		t.Ways = append(t.Ways, WayResult{udpWays[i].Name, o, ms, at})
	}
	t.QUICGoogle, _ = p.udpExchange(ctx, to, [][]byte{quicFakeBlob}, true, func([]byte) bool { return true })
	t.QUICNeutral = p.quicNeutral(ctx, to)
	t.Verdict = voiceVerdict(t)
	return t
}

// stunControl asks two public STUN servers, to tell a network without UDP from a closed Discord.
func (p *prober) stunControl(ctx context.Context, addrs map[string][]netip.Addr) []STUNResult {
	res := make([]STUNResult, len(p.voice.stun))
	var wg sync.WaitGroup
	for i, s := range p.voice.stun {
		res[i] = STUNResult{Server: s.Name, Outcome: outNoAddr}
		if len(addrs[s.Name]) == 0 {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := stunRequest()
			to := netip.AddrPortFrom(addrs[s.Name][0], uint16(s.Port))
			res[i].Outcome, _ = p.udpExchange(ctx, to, [][]byte{req}, true, func(b []byte) bool { // a success answer with our id
				return len(b) >= 20 && b[0] == 1 && b[1] == 1 && string(b[4:20]) == string(req[4:20])
			})
		}()
	}
	wg.Wait()
	return res
}

var voiceWords = map[string]string{"open": "отвечает без обхода", "shape": "режут по виду пакета",
	"closed": "не отвечает ничему", "skipped": "не проверено"}

// voiceUDP runs the control, the targets (the addresses side by side, the ports of one address in turn) and then the
// held flow.
func (p *prober) voiceUDP(ctx context.Context, regions []voiceRegion, addrs map[string][]netip.Addr) VoiceUDP {
	v := VoiceUDP{List: "discord"}
	if len(regions) == 0 {
		v.List, regions = "built-in", p.voice.fallback
	}
	var groups [][]int // indexes of v.Targets, by address
	for _, r := range regions {
		for _, ip := range r.IPs {
			var g []int
			for _, port := range p.voice.udpPorts {
				g = append(g, len(v.Targets))
				v.Targets = append(v.Targets, VoiceTarget{Region: r.Region, Addr: ip, Port: port})
			}
			groups = append(groups, g)
		}
	}
	v.STUN = p.stunControl(ctx, addrs)
	var wg sync.WaitGroup
	for _, g := range groups {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, i := range g {
				t := p.voiceTarget(ctx, v.Targets[i], probeSeed+int64(i))
				v.Targets[i] = t
				p.logf("voice-udp", "Discord, голос, %s %s:%d: %s", t.Region, t.Addr, t.Port, voiceWords[t.Verdict])
			}
		}()
	}
	wg.Wait()
	v.Hold = p.holdBest(ctx, v.Targets)
	return v
}

// holdBest holds a flow on the first target that answered as it is, or else behind the way that revived one.
func (p *prober) holdBest(ctx context.Context, targets []VoiceTarget) *HoldResult {
	for _, t := range targets {
		if t.Verdict == "open" {
			return p.hold(ctx, t, "", nil)
		}
	}
	for _, t := range targets {
		if w := t.revived(); len(w) > 0 {
			i := slices.IndexFunc(udpWays, func(u udpWay) bool { return u.Name == w[0] })
			return p.hold(ctx, t, w[0], udpWays[i].decoys())
		}
	}
	return nil
}

// hold sends packets shaped like RTP, 50 to a second, and one discovery a second on one socket, and notes which
// discoveries were answered. It is the only way here to see a flow being cut some time after it started.
func (p *prober) hold(ctx context.Context, t VoiceTarget, way string, decoys [][]byte) *HoldResult {
	c, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil
	}
	defer c.Close()
	to := t.addrPort()
	base := randomSSRC()
	for _, d := range decoys {
		c.WriteToUDPAddrPort(d, to)
	}
	got := make([]bool, p.voice.hold)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		defer clear(buf)
		for {
			n, _, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					return
				}
				if isReset(err) || isRefused(err) {
					continue // an ICMP error on the way does not end the flow
				}
				return
			}
			if s, ok := replySSRC(buf[:n]); ok && s-base < uint32(len(got)) {
				got[s-base] = true
			}
		}
	}()

	rtp := make([]byte, 100)
	rtp[0], rtp[1] = 0x80, 0x78
	rand.Read(rtp[8:])
	sent := 0
	tick := time.NewTicker(p.voice.tick)
	defer tick.Stop()
loop:
	for i := 0; i < p.voice.hold*50; i++ {
		if i%50 == 0 {
			c.WriteToUDPAddrPort(discovery(base+uint32(sent)), to)
			sent++
			p.logf("voice-hold", "Discord, голос: держу поток, секунда %d из %d", sent, p.voice.hold)
		}
		binary.BigEndian.PutUint16(rtp[2:], uint16(i))
		binary.BigEndian.PutUint32(rtp[4:], uint32(i*960))
		c.WriteToUDPAddrPort(rtp, to)
		select {
		case <-ctx.Done():
			break loop
		case <-tick.C:
		}
	}
	c.SetReadDeadline(time.Now().Add(p.voice.wait)) // for the last answers
	<-done
	return holdResult(t, way, got[:sent])
}

func holdResult(t VoiceTarget, way string, got []bool) *HoldResult {
	h := &HoldResult{Addr: t.Addr, Port: t.Port, Way: way, Seconds: len(got)}
	last := 0
	for i, ok := range got {
		if ok {
			h.Answered++
			last = i + 1
		}
	}
	if len(got)-last >= 3 { // three silent seconds at the end are more than loss
		h.LostFrom = last + 1
	}
	return h
}
