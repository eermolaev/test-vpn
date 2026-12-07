// Package procinfo finds the local process that owns a socket, so that a
// connection seen on the TUN device can be attributed to the program that
// opened it. It reads the system socket tables (no packet capture) and needs
// the privileges of the service to see every user's processes.
package procinfo

import (
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Process describes the program that owns a socket.
type Process struct {
	PID  int    `json:"pid"`
	Name string `json:"name"`           // executable name
	Path string `json:"path,omitempty"` // full executable path, when readable
	// App is the application the executable belongs to when it differs from
	// Name: the outermost .app bundle on macOS ("Google Chrome" for its
	// helpers).
	App string `json:"app,omitempty"`
}

// ErrUnsupported is returned where the socket tables cannot be read.
var ErrUnsupported = errors.New("process lookup is not supported on this system")

// errNotFound means no socket matches the address.
var errNotFound = errors.New("no socket with this local address")

// socket is one entry of a system socket table.
type socket struct {
	local netip.AddrPort // address may be unspecified (bound to any)
	pid   int
	inode uint64 // Linux: the owner is found from the inode when pid is 0
}

// Resolver looks up socket owners. It keeps the last socket table of each
// protocol for a short while, because new connections come in bursts and a
// table read lists every socket of the system.
type Resolver struct {
	mu     sync.Mutex
	tables map[string]table
	procs  map[int]procEntry
	now    func() time.Time
	read   func(proto string) ([]socket, error)
	owner  func(s socket) int // pid of a socket listed without one
	info   func(pid int) Process
}

type table struct {
	at   time.Time
	socs []socket
}

type procEntry struct {
	at time.Time
	p  Process
}

const (
	tableFresh   = 250 * time.Millisecond // reuse a table this young
	tableRetry   = 20 * time.Millisecond  // re-read on a miss when older
	procCacheTTL = 30 * time.Second       // PIDs are reused, names change on exec
)

// NewResolver returns a resolver over the system socket tables.
func NewResolver() *Resolver {
	return &Resolver{read: readSockets, owner: socketOwner, info: processInfo, now: time.Now}
}

var defaultResolver = NewResolver()

// Owner is Lookup for callers that only show the result: nil when the
// owner cannot be found.
func Owner(proto string, local netip.AddrPort) *Process {
	p, err := Lookup(proto, local)
	if err != nil {
		return nil
	}
	return p
}

// Lookup finds the process owning the local end of a connection with the
// default resolver. proto is tcp, udp or quic (UDP).
func Lookup(proto string, local netip.AddrPort) (*Process, error) {
	return defaultResolver.Lookup(proto, local)
}

// Lookup finds the process owning the local end of a connection.
func (r *Resolver) Lookup(proto string, local netip.AddrPort) (*Process, error) {
	if proto == "quic" {
		proto = "udp"
	}
	local = netip.AddrPortFrom(local.Addr().Unmap(), local.Port())
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	t, ok := r.tables[proto]
	if !ok || now.Sub(t.at) > tableFresh {
		if err := r.refresh(proto, now); err != nil {
			return nil, err
		}
	}
	s, ok := match(r.tables[proto].socs, local)
	if !ok && now.Sub(r.tables[proto].at) > tableRetry {
		// The socket may be newer than the table.
		if err := r.refresh(proto, now); err != nil {
			return nil, err
		}
		s, ok = match(r.tables[proto].socs, local)
	}
	pid := s.pid
	if ok && pid == 0 && r.owner != nil {
		pid = r.owner(s)
	}
	if pid <= 0 {
		return nil, errNotFound
	}
	if e, ok := r.procs[pid]; ok && now.Sub(e.at) < procCacheTTL {
		p := e.p
		return &p, nil
	}
	p := r.info(pid)
	p.PID = pid
	if r.procs == nil || len(r.procs) > 1024 {
		r.procs = map[int]procEntry{}
	}
	r.procs[pid] = procEntry{at: now, p: p}
	return &p, nil
}

func (r *Resolver) refresh(proto string, now time.Time) error {
	socs, err := r.read(proto)
	if err != nil {
		return err
	}
	if r.tables == nil {
		r.tables = map[string]table{}
	}
	r.tables[proto] = table{at: now, socs: socs}
	return nil
}

// match returns the socket bound to local: an exact address match wins over
// a socket bound to any address on the same port.
func match(socs []socket, local netip.AddrPort) (socket, bool) {
	var wild socket
	found := false
	for _, s := range socs {
		if s.local.Port() != local.Port() || (s.pid <= 0 && s.inode == 0) {
			continue
		}
		a := s.local.Addr().Unmap()
		switch {
		case a == local.Addr():
			return s, true
		case a.IsUnspecified() && !found:
			wild, found = s, true
		}
	}
	return wild, found
}

// appName returns the outermost .app bundle in path, without the suffix,
// when it names something other than the executable itself.
func appName(path, name string) string {
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if app, ok := strings.CutSuffix(part, ".app"); ok && app != "" {
			if app == name {
				return ""
			}
			return app
		}
	}
	return ""
}
