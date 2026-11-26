// Package winfw is the kill switch on Windows: a dynamic WFP session that
// blocks everything except the tunnel, this service, loopback, DHCP and NDP.
//
// It is a copy of golang.zx2c4.com/wireguard/windows/tunnel/firewall
// (v1.1.1, MIT, see LICENSE) with one addition: EnableFirewall takes
// prefixes to permit both ways (the local network when "allow LAN" is on),
// which the upstream package has no way to express.
package winfw
