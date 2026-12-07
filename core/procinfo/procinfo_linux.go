//go:build linux

package procinfo

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// readSockets reads /proc/net/{tcp,udp}{,6}. The tables carry the socket
// inode, not the process: socketOwner finds the process holding it.
func readSockets(proto string) ([]socket, error) {
	if proto != "tcp" && proto != "udp" {
		return nil, fmt.Errorf("procinfo: unknown protocol %q", proto)
	}
	var out []socket
	var firstErr error
	for _, name := range []string{proto, proto + "6"} {
		socs, err := readProcNet("/proc/net/" + name)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue // IPv6 may be disabled
		}
		out = append(out, socs...)
	}
	if out == nil && firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

func readProcNet(path string) ([]socket, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []socket
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		// sl local_address rem_address st tx:rx tr:when retrnsmt uid timeout inode
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		local, err := parseProcAddr(fields[1])
		if err != nil {
			continue
		}
		inode, err := strconv.ParseUint(fields[9], 10, 64)
		if err != nil || inode == 0 {
			continue // time-wait sockets have no inode
		}
		out = append(out, socket{local: local, inode: inode})
	}
	return out, sc.Err()
}

// parseProcAddr decodes "0100007F:1F90": the address as 32-bit words in
// host (little-endian) order, the port in hex.
func parseProcAddr(s string) (netip.AddrPort, error) {
	a, p, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("bad address %q", s)
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	raw, err := hex.DecodeString(a)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.AddrPort{}, fmt.Errorf("bad address %q", s)
	}
	for i := 0; i < len(raw); i += 4 {
		binary.BigEndian.PutUint32(raw[i:], binary.LittleEndian.Uint32(raw[i:]))
	}
	addr, _ := netip.AddrFromSlice(raw)
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), nil
}

// socketOwner scans the open files of every process for the socket inode.
func socketOwner(s socket) int {
	want := "socket:[" + strconv.FormatUint(s.inode, 10) + "]"
	procs, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	for _, p := range procs {
		pid, err := strconv.Atoi(p.Name())
		if err != nil {
			continue
		}
		dir := filepath.Join("/proc", p.Name(), "fd")
		fds, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			if l, err := os.Readlink(filepath.Join(dir, fd.Name())); err == nil && l == want {
				return pid
			}
		}
	}
	return 0
}

func processInfo(pid int) Process {
	var p Process
	base := "/proc/" + strconv.Itoa(pid)
	if exe, err := os.Readlink(base + "/exe"); err == nil {
		p.Path = strings.TrimSuffix(exe, " (deleted)")
		p.Name = filepath.Base(p.Path)
	}
	if b, err := os.ReadFile(base + "/comm"); err == nil && p.Name == "" {
		p.Name = strings.TrimSpace(string(b))
	}
	return p
}
