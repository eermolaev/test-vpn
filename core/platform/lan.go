package platform

import "net/netip"

// lanExtras are opened with "allow local network" besides the local subnet:
// link-local, multicast (printers, casting, mDNS) and broadcast.
var lanExtras = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
}

// LANPrefixes returns the IPv4 prefixes the kill switch lets through when
// AllowLAN is on (nil otherwise): the local subnet and lanExtras.
func (k KillSwitch) LANPrefixes() []netip.Prefix {
	if !k.AllowLAN {
		return nil
	}
	var out []netip.Prefix
	if k.LAN.IsValid() && k.LAN.Addr().Is4() {
		out = append(out, k.LAN.Masked())
	}
	return append(out, lanExtras...)
}
