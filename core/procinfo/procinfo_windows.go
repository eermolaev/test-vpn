//go:build windows

package procinfo

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = iphlpapi.NewProc("GetExtendedUdpTable")
)

const (
	tcpTableOwnerPIDAll = 5 // TCP_TABLE_OWNER_PID_ALL
	udpTableOwnerPID    = 1 // UDP_TABLE_OWNER_PID

	// Row sizes and field offsets of MIB_{TCP,UDP}{,6}ROW_OWNER_PID.
	tcp4Row, tcp4Addr, tcp4Port, tcp4PID = 24, 4, 8, 20
	tcp6Row, tcp6Addr, tcp6Port, tcp6PID = 56, 0, 20, 52
	udp4Row, udp4Addr, udp4Port, udp4PID = 12, 0, 4, 8
	udp6Row, udp6Addr, udp6Port, udp6PID = 28, 0, 20, 24
)

func readSockets(proto string) ([]socket, error) {
	var out []socket
	for _, family := range []uint32{windows.AF_INET, windows.AF_INET6} {
		var (
			proc  *windows.LazyProc
			class uint32
			row   int
			addr  int
			port  int
			pid   int
		)
		switch {
		case proto == "tcp" && family == windows.AF_INET:
			proc, class, row, addr, port, pid = procGetExtendedTcpTable, tcpTableOwnerPIDAll, tcp4Row, tcp4Addr, tcp4Port, tcp4PID
		case proto == "tcp":
			proc, class, row, addr, port, pid = procGetExtendedTcpTable, tcpTableOwnerPIDAll, tcp6Row, tcp6Addr, tcp6Port, tcp6PID
		case proto == "udp" && family == windows.AF_INET:
			proc, class, row, addr, port, pid = procGetExtendedUdpTable, udpTableOwnerPID, udp4Row, udp4Addr, udp4Port, udp4PID
		case proto == "udp":
			proc, class, row, addr, port, pid = procGetExtendedUdpTable, udpTableOwnerPID, udp6Row, udp6Addr, udp6Port, udp6PID
		default:
			return nil, fmt.Errorf("procinfo: unknown protocol %q", proto)
		}
		buf, err := extendedTable(proc, family, class)
		if err != nil {
			if family == windows.AF_INET6 {
				continue // IPv6 may be off
			}
			return nil, err
		}
		if len(buf) < 4 {
			continue
		}
		n := int(binary.LittleEndian.Uint32(buf))
		// Rows start after the 4-byte count; 8-byte aligned is not needed:
		// every field is a DWORD or a byte array.
		for i := 0; i < n && 4+(i+1)*row <= len(buf); i++ {
			r := buf[4+i*row : 4+(i+1)*row]
			var a netip.Addr
			if family == windows.AF_INET {
				a = netip.AddrFrom4([4]byte(r[addr : addr+4]))
			} else {
				a = netip.AddrFrom16([16]byte(r[addr : addr+16])).Unmap()
			}
			// The port is in network order in the low 16 bits of a DWORD.
			p := binary.BigEndian.Uint16(r[port:])
			out = append(out, socket{local: netip.AddrPortFrom(a, p), pid: int(binary.LittleEndian.Uint32(r[pid:]))})
		}
	}
	return out, nil
}

// extendedTable calls GetExtended{Tcp,Udp}Table, growing the buffer until
// the table fits.
func extendedTable(proc *windows.LazyProc, family, class uint32) ([]byte, error) {
	size := uint32(64 << 10)
	for range 5 {
		buf := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(class), 0)
		switch windows.Errno(r) {
		case 0:
			return buf[:size], nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			size += 16 << 10 // the table may grow between the calls
			continue
		default:
			return nil, fmt.Errorf("procinfo: %s: %w", proc.Name, windows.Errno(r))
		}
	}
	return nil, fmt.Errorf("procinfo: %s: table keeps growing", proc.Name)
}

func socketOwner(socket) int { return 0 }

func processInfo(pid int) Process {
	var p Process
	switch pid {
	case 0:
		return Process{Name: "System Idle Process"}
	case 4:
		return Process{Name: "System"}
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return p
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) == nil {
		p.Path = windows.UTF16ToString(buf[:n])
		p.Name = filepath.Base(strings.ReplaceAll(p.Path, `\`, "/"))
	}
	return p
}
