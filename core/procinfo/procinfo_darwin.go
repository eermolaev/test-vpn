//go:build darwin && !ios

package procinfo

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// The socket list comes from net.inet.{tcp,udp}.pcblist_n, as netstat reads
// it. It is a struct xinpgen followed by a group of records per socket, each
// record starting with its length and kind and padded to 8 bytes, and ends
// with another xinpgen. The record layouts are private xnu structures
// (bsd/netinet/in_pcb.h, bsd/sys/socketvar.h), declared under #pragma
// pack(4), so 64-bit fields are only 4-byte aligned; only the fields below
// are used. TestLookupOwnSocket checks the offsets against the running kernel.
const (
	xinpgenSize = 24

	xsoSocket = 0x001 // struct xsocket_n
	xsoInpcb  = 0x010 // struct xinpcb_n

	// struct xinpcb_n
	inpLport  = 18 // u_short, network order
	inpVflag  = 44 // u_char: INP_IPV4 0x1, INP_IPV6 0x2
	inpLaddr  = 64 // 16 bytes: in_addr_4in6 (IPv4 in the last 4) or in6_addr
	inpMinLen = inpLaddr + 16

	// struct xsocket_n
	soLastPID = 68 // pid_t: last process to use the socket
	soEPID    = 72 // pid_t: process the socket was delegated for (0: none)
	soMinLen  = soEPID + 4

	inpIPv4 = 0x1
)

func readSockets(proto string) ([]socket, error) {
	var name string
	switch proto {
	case "tcp":
		name = "net.inet.tcp.pcblist_n"
	case "udp":
		name = "net.inet.udp.pcblist_n"
	default:
		return nil, fmt.Errorf("procinfo: unknown protocol %q", proto)
	}
	buf, err := unix.SysctlRaw(name)
	if err != nil {
		return nil, fmt.Errorf("procinfo: %s: %w", name, err)
	}
	return parsePcblist(buf)
}

// parsePcblist extracts the local address and owner of every socket.
func parsePcblist(buf []byte) ([]socket, error) {
	le := binary.LittleEndian
	if len(buf) < xinpgenSize {
		return nil, fmt.Errorf("procinfo: short pcblist (%d bytes)", len(buf))
	}
	var (
		out     []socket
		cur     socket
		haveInp bool
		havePID bool
	)
	flush := func() {
		if haveInp && havePID {
			out = append(out, cur)
		}
		cur, haveInp, havePID = socket{}, false, false
	}
	off := int(le.Uint32(buf))
	// The closing xinpgen is the only thing left when fewer bytes remain.
	for off+xinpgenSize < len(buf) {
		n := int(le.Uint32(buf[off:]))
		if n < 8 || off+n > len(buf) {
			return nil, fmt.Errorf("procinfo: bad record length %d at %d", n, off)
		}
		rec := buf[off : off+n]
		switch le.Uint32(rec[4:]) {
		case xsoInpcb:
			flush()
			if n >= inpMinLen {
				port := binary.BigEndian.Uint16(rec[inpLport:])
				var addr netip.Addr
				if rec[inpVflag]&inpIPv4 != 0 {
					addr = netip.AddrFrom4([4]byte(rec[inpLaddr+12 : inpLaddr+16]))
				} else {
					addr = netip.AddrFrom16([16]byte(rec[inpLaddr : inpLaddr+16])).Unmap()
				}
				cur.local, haveInp = netip.AddrPortFrom(addr, port), true
			}
		case xsoSocket:
			if n >= soMinLen {
				pid := int(int32(le.Uint32(rec[soEPID:])))
				if pid <= 0 {
					pid = int(int32(le.Uint32(rec[soLastPID:])))
				}
				cur.pid, havePID = pid, true
			}
		}
		off += (n + 7) &^ 7
	}
	flush()
	return out, nil
}

func processInfo(pid int) Process {
	var p Process
	// kern.procargs2: int32 argc, then the executable path.
	if b, err := unix.SysctlRaw("kern.procargs2", pid); err == nil && len(b) > 4 {
		b = b[4:]
		if i := bytes.IndexByte(b, 0); i > 0 {
			p.Path = string(b[:i])
		}
	}
	if p.Path != "" {
		p.Name = filepath.Base(p.Path)
	} else if k, err := unix.SysctlKinfoProc("kern.proc.pid", pid); err == nil {
		// Truncated to 16 bytes, but readable for any process.
		p.Name = unix.ByteSliceToString(k.Proc.P_comm[:])
	}
	p.App = appName(p.Path, p.Name)
	return p
}

func socketOwner(socket) int { return 0 }
