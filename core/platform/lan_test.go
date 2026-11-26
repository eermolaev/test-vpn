package platform

import (
	"net/netip"
	"slices"
	"testing"
)

func TestLANPrefixes(t *testing.T) {
	lan := netip.MustParsePrefix("192.168.1.139/24")
	if got := (KillSwitch{LAN: lan}).LANPrefixes(); got != nil {
		t.Fatalf("off: %v", got)
	}
	got := KillSwitch{AllowLAN: true, LAN: lan}.LANPrefixes()
	want := append([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, lanExtras...)
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	// Without a known subnet (or an IPv6 one) only the extras are opened.
	for _, l := range []netip.Prefix{{}, netip.MustParsePrefix("fd00::/64")} {
		if got := (KillSwitch{AllowLAN: true, LAN: l}).LANPrefixes(); !slices.Equal(got, lanExtras) {
			t.Fatalf("LAN %v: got %v", l, got)
		}
	}
}
