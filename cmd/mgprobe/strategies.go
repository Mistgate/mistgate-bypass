package main

import (
	"cmp"
	"hash/fnv"
	mrand "math/rand"
	"slices"

	"github.com/mistgate/mistgate-bypass/dpi"
	"github.com/mistgate/mistgate-bypass/sets"
)

// probeLadder is what the matrix measures: the permanent ladder of dpi, then the strategies the embedded set adds
// (21 and up), with the numbers they have in the set.
func probeLadder() []dpi.Strategy {
	l := dpi.LadderSeed(probeSeed)
	n := len(l)
	for _, s := range sets.Embedded().Site("ru") { // the set's list for Russia names every strategy it adds
		if s.Num >= sets.FirstCustom {
			l = append(l, s)
		}
	}
	slices.SortFunc(l[n:], func(a, b dpi.Strategy) int { return cmp.Compare(a.Num, b.Num) })
	return l
}

// leadingCount is how many strategies a host outside the full list gets.
const leadingCount = 4

// leading are the first strategies the set tries in Russia.
func leading(ladder []dpi.Strategy) (out []dpi.Strategy) {
	for _, s := range sets.Embedded().Site("ru")[:leadingCount] {
		if i := slices.IndexFunc(ladder, func(o dpi.Strategy) bool { return o.Num == s.Num }); i >= 0 {
			out = append(out, ladder[i])
		}
	}
	return out
}

// tier says how much of the ladder a host gets.
type tier int

const (
	tierLead    tier = iota // plain and the leading strategies
	tierFull                // every strategy on the two faces a browser can look like, the leading ones on TLS 1.2
	tierControl             // a site that should open as it is: every strategy, to see which of them break it
)

// hostTiers: the full list goes to the names whose order the set decides (the site and video servers of YouTube,
// its API, Discord's site and gateway). No host gets more connections than the 61 of the version before.
var hostTiers = map[string]tier{
	"www.youtube.com": tierFull, "redirector.googlevideo.com": tierFull, "youtubei.googleapis.com": tierFull,
	"discord.com": tierFull, "gateway.discord.gg": tierFull,
	"www.wikipedia.org": tierControl, "www.microsoft.com": tierControl, "ya.ru": tierControl,
}

// attempt is one connection of the matrix.
type attempt struct {
	s dpi.Strategy
	f face
}

// attempts is what follows the two plain connections of a host. A host that opens as it is only answers whether a
// strategy breaks it, so it is asked on the browser face alone.
func (p *prober) attempts(t tier, plainWorks bool) (list []attempt) {
	if plainWorks {
		ss := p.ladder[1:]
		if t == tierLead {
			ss = p.lead
		}
		for _, s := range ss {
			list = append(list, attempt{s, faces[0]})
		}
		return list
	}
	short := append([]dpi.Strategy{p.ladder[0]}, p.lead...)
	byFace := [][]dpi.Strategy{short, short, short} // chrome, chrome-small, tls12
	if t == tierFull {
		byFace = [][]dpi.Strategy{p.ladder, p.ladder, short[:min(4, len(short))]}
	}
	// strategy by strategy, so that running out of time cuts every face alike
	for _, s := range p.ladder {
		for i, f := range p.faces {
			if (s.Num != 1 || i != 0) && slices.ContainsFunc(byFace[i], func(o dpi.Strategy) bool { return o.Num == s.Num }) {
				list = append(list, attempt{s, f})
			}
		}
	}
	return list
}

// shuffled puts the attempts in this run's order: the strategies change places between runs and between hosts, so
// that "the late ones failed" cannot pass for a property of those strategies. The faces of one strategy stay
// together, and the plain connections that open a host's turn are not part of the list.
func (p *prober) shuffled(key string, list []attempt) []attempt {
	h := fnv.New64a()
	h.Write([]byte(key))
	perm := mrand.New(mrand.NewSource(p.orderSeed ^ int64(h.Sum64()))).Perm(len(p.ladder))
	rank := map[int]int{}
	for i, s := range p.ladder {
		rank[s.Num] = perm[i]
	}
	slices.SortStableFunc(list, func(a, b attempt) int { return rank[a.s.Num] - rank[b.s.Num] })
	return list
}

// again says whether the ordinary connection is repeated after attempt i of n.
func again(i, n int) bool { return n > 4 && ((i+1)%againEvery == 0 || i+1 == n) }

// planned is the most connections a host of the tier can get.
func (p *prober) planned(t tier) int {
	var most int
	for _, works := range []bool{true, false} {
		n := len(p.attempts(t, works))
		total := n
		for i := range n {
			if again(i, n) {
				total++
			}
		}
		most = max(most, total)
	}
	return 2 + most
}
