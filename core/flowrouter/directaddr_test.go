package flowrouter

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/eermolaev/test-vpn/core/dnsintercept"
)

// The app got the address of an excluded site over encrypted DNS through the
// tunnel; the site gives this network another one.
func TestDirectDst(t *testing.T) {
	const app, local, second = "203.0.113.70:443", "203.0.113.71:443", "203.0.113.72:443"
	setup := func(t *testing.T) *harness {
		dns := startDNS(t, [4]byte{203, 0, 113, 71}, [4]byte{203, 0, 113, 72})
		h := newHarness(t, []string{"shop.example"}, func(c *dnsintercept.Config) {
			c.DirectServers = []netip.AddrPort{dns}
		})
		h.router.SetEngine(h.tunnel)
		return h
	}
	check := func(t *testing.T, h *harness, dst, host, route string, want ...string) {
		t.Helper()
		resp, err := h.tcp(t, dst, tlsHello(host))
		if err != nil || path(resp) != route {
			t.Fatalf("%q %v, want route %s", resp, err, route)
		}
		f := h.direct
		if route == "T" {
			f = h.tunnel
		}
		var w []netip.AddrPort
		for _, a := range want {
			w = append(w, netip.MustParseAddrPort(a))
		}
		// On a loaded machine a slow dial also starts the next address of the
		// site; the app's own one must not appear unless it is wanted.
		foreign := netip.MustParseAddrPort(app)
		got := f.dialed()
		if len(got) == 0 || got[0] != w[0] || slices.Contains(got, foreign) != slices.Contains(w, foreign) {
			t.Fatalf("dials %v, want %v", got, w)
		}
	}
	t.Run("foreign address is replaced", func(t *testing.T) {
		h := setup(t)
		check(t, h, app, "shop.example", "D", local)
		check(t, h, app, "shop.example", "D", local) // remembered
		if n := h.router.resolver.Stats.Direct.Load(); n != 1 {
			t.Errorf("%d DNS queries for two connections, want 1", n)
		}
	})
	t.Run("address in the direct answer is kept", func(t *testing.T) {
		check(t, setup(t), second, "shop.example", "D", second)
	})
	t.Run("intercepted answer is kept without a query", func(t *testing.T) {
		h := setup(t)
		h.cache.Put(netip.MustParseAddr("203.0.113.70"), "shop.example", time.Minute)
		check(t, h, app, "shop.example", "D", app)
		if n := h.router.resolver.Stats.Direct.Load(); n != 0 {
			t.Errorf("%d DNS queries, want 0", n)
		}
	})
	t.Run("private address is kept", func(t *testing.T) {
		check(t, setup(t), "192.168.7.7:443", "shop.example", "D", "192.168.7.7:443")
	})
	t.Run("tunneled site is untouched", func(t *testing.T) {
		check(t, setup(t), app, "news.example", "T", app)
	})
	t.Run("app address is the last resort", func(t *testing.T) {
		h := setup(t)
		h.direct.dead = addrSet("203.0.113.71", "203.0.113.72")
		check(t, h, app, "shop.example", "D", local, second, app)
	})
}
