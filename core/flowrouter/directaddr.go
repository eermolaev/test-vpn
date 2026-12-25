package flowrouter

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	// directLookupTimeout bounds the DNS query made before a direct flow is
	// dialed; without an answer the app's own address is used.
	directLookupTimeout = time.Second
	// Answers are remembered so that the many connections of one page cost
	// one query. Failures are retried sooner.
	directAnswerTTL   = time.Minute
	directFailureTTL  = 10 * time.Second
	directAnswerLimit = 1024
)

// sharedAddrs is the carrier-grade NAT range, as local as RFC 1918 ones.
var sharedAddrs = netip.MustParsePrefix("100.64.0.0/10")

// directAnswers remembers the addresses that direct queries gave for names.
type directAnswers struct {
	mu sync.Mutex
	m  map[string]directAnswer
}

type directAnswer struct {
	ips []netip.Addr
	exp time.Time
}

func (a *directAnswers) get(host string) ([]netip.Addr, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.m[host]
	if !ok || time.Now().After(e.exp) {
		return nil, false
	}
	return e.ips, true
}

func (a *directAnswers) put(host string, ips []netip.Addr) {
	ttl := directAnswerTTL
	if len(ips) == 0 {
		ttl = directFailureTTL
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.m == nil || len(a.m) >= directAnswerLimit {
		a.m = map[string]directAnswer{}
	}
	a.m[host] = directAnswer{ips, time.Now().Add(ttl)}
}

func (a *directAnswers) clear() {
	a.mu.Lock()
	a.m = nil
	a.mu.Unlock()
}

// directDst returns the address to dial for a flow the app opened to dst.
//
// An app that uses encrypted DNS resolves an excluded name through the
// tunnel, unseen by the resolver, and gets the address meant for the exit
// country. That address may not serve the user's own network: it can even
// accept the connection and then stay silent, so waiting for the dial to fail
// is not enough. When the DNS cache does not tie dst to the flow's name, the
// name is resolved directly, and dst is replaced if the answer lacks it.
//
// Only flows that go direct because of their name are changed. Local
// addresses are kept: they come from a hosts file or a private DNS server.
func (r *Router) directDst(dst netip.AddrPort, d Decision) netip.AddrPort {
	ip := dst.Addr().Unmap()
	if d.Route != Direct || d.Host == "" || r.cache.Lookup(ip) == d.Host ||
		!r.settings.Load().Policy().Direct(d.Host) ||
		ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || sharedAddrs.Contains(ip) {
		return dst
	}
	ips, ok := r.answers.get(d.Host)
	if !ok {
		ctx, cancel := context.WithTimeout(context.Background(), directLookupTimeout)
		ips = r.resolver.LookupA(ctx, d.Host)
		cancel()
		r.answers.put(d.Host, ips)
	}
	if slices.Contains(ips, ip) {
		return dst
	}
	for _, a := range ips {
		alt := netip.AddrPortFrom(a, dst.Port())
		if a.IsUnspecified() || a.IsLoopback() || r.Decide(alt, d.Host, d.Source).Route != Direct {
			continue
		}
		return alt
	}
	return dst
}
