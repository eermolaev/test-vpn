package flowrouter

import (
	"io"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eermolaev/test-vpn/core/engine"
	"github.com/eermolaev/test-vpn/core/netstack"
	"github.com/eermolaev/test-vpn/core/procinfo"
)

// FlowInfo is a snapshot of an active flow (for the connection tables and
// their detail views).
type FlowInfo struct {
	ID    uint64 `json:"id"`
	Proto string `json:"proto"` // tcp | udp | quic
	Src   string `json:"src,omitempty"`
	Dst   string `json:"dst"`
	Host  string `json:"host,omitempty"`
	// HostSource tells how Host was learned: sni | http | quic | dns | none.
	HostSource string    `json:"hostSource,omitempty"`
	Route      string    `json:"route"`               // tunnel | direct
	Transport  string    `json:"transport,omitempty"` // engine kind for tunnel flows
	Start      time.Time `json:"start"`
	// End is when the flow closed; zero while it is active.
	End  time.Time `json:"end,omitzero"`
	Up   int64     `json:"up"`
	Down int64     `json:"down"`
	// ClosedBy is "user" when the connection was cut with CloseFlow.
	ClosedBy string `json:"closedBy,omitempty"`
	// Process is the local program that opened the connection, when the
	// platform can tell (it is looked up right after the flow starts).
	Process *procinfo.Process `json:"process,omitempty"`
}

type flowEntry struct {
	info     FlowInfo
	up, down atomic.Int64
	direct   bool
	r        *Router
	// close cuts both sides of the connection (CloseFlow).
	close func()
}

// add counts bytes in both the flow and the router totals.
func (f *flowEntry) addUp(n int) {
	f.up.Add(int64(n))
	if f.direct {
		f.r.Stats.BytesDirectUp.Add(int64(n))
	} else {
		f.r.Stats.BytesTunnelUp.Add(int64(n))
	}
}

func (f *flowEntry) addDown(n int) {
	f.down.Add(int64(n))
	if f.direct {
		f.r.Stats.BytesDirectDown.Add(int64(n))
	} else {
		f.r.Stats.BytesTunnelDown.Add(int64(n))
	}
}

// flowSeq numbers flows across routers, so that IDs stay unique (and keep
// growing) when the tunnel is rebuilt on reconnect: a monitor started before
// a reconnect still sees only newer flows.
var flowSeq atomic.Uint64

// LastFlowID returns the ID of the newest flow so far (0: none yet).
// FlowsSince(LastFlowID()) then lists only flows that start later.
func LastFlowID() uint64 { return flowSeq.Load() }

// closedKeep is how many closed flows are kept for FlowsSince, so that a
// monitor polling once a second also sees connections shorter than that.
const closedKeep = 2048

// flowTable holds active flows and a ring of recently closed ones. Both are
// bounded: by the number of open connections and by closedKeep.
type flowTable struct {
	mu     sync.Mutex
	m      map[uint64]*flowEntry
	closed []*flowEntry // ring, oldest first once full
	next   int          // ring write position once full
}

func (r *Router) track(proto string, f netstack.Flow, d Decision, eng engine.Engine, closeFn func()) *flowEntry {
	t := &r.flows
	e := &flowEntry{
		info: FlowInfo{ID: flowSeq.Add(1), Proto: proto, Src: f.Src.String(), Dst: f.Dst.String(), Host: d.Host,
			HostSource: string(d.Source), Route: d.Route.String(), Start: time.Now()},
		direct: d.Route == Direct,
		r:      r,
		close:  closeFn,
	}
	if eng != nil {
		e.info.Transport = eng.Name()
	}
	t.mu.Lock()
	if t.m == nil {
		t.m = map[uint64]*flowEntry{}
	}
	t.m[e.info.ID] = e
	t.mu.Unlock()
	if r.Owner != nil {
		go r.lookupOwner(e, proto, f.Src)
	}
	return e
}

// lookupOwner finds the program behind a flow off the packet path: reading
// the socket tables takes a system call per burst of new flows.
func (r *Router) lookupOwner(e *flowEntry, proto string, src netip.AddrPort) {
	p := r.Owner(proto, src)
	if p == nil {
		return
	}
	r.flows.mu.Lock()
	e.info.Process = p
	r.flows.mu.Unlock()
}

func (r *Router) untrack(e *flowEntry) {
	t := &r.flows
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.m, e.info.ID)
	e.info.End = time.Now()
	if len(t.closed) < closedKeep {
		t.closed = append(t.closed, e)
		return
	}
	t.closed[t.next] = e
	t.next = (t.next + 1) % closedKeep
}

// snapshot copies the info of e with its current counters; t.mu is held.
func (e *flowEntry) snapshot() FlowInfo {
	fi := e.info
	fi.Up, fi.Down = e.up.Load(), e.down.Load()
	return fi
}

// Flows returns up to n active flows, busiest first (n <= 0: all).
func (r *Router) Flows(n int) []FlowInfo {
	r.flows.mu.Lock()
	out := make([]FlowInfo, 0, len(r.flows.m))
	for _, e := range r.flows.m {
		out = append(out, e.snapshot())
	}
	r.flows.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		ti, tj := out[i].Up+out[i].Down, out[j].Up+out[j].Down
		if ti != tj {
			return ti > tj
		}
		return out[i].ID < out[j].ID
	})
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

// FlowsSince returns the flows with an ID above after, both active and
// recently closed (End set), oldest first. Closed flows are kept only for
// the last closedKeep connections of this router.
func (r *Router) FlowsSince(after uint64) []FlowInfo {
	t := &r.flows
	t.mu.Lock()
	var out []FlowInfo
	for _, e := range t.m {
		if e.info.ID > after {
			out = append(out, e.snapshot())
		}
	}
	for _, e := range t.closed {
		if e.info.ID > after {
			out = append(out, e.snapshot())
		}
	}
	t.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// CloseFlow cuts an active connection: a TCP connection is reset towards
// the app and closed towards the server, a UDP flow stops being relayed. It
// reports whether the flow was active.
func (r *Router) CloseFlow(id uint64) bool {
	r.flows.mu.Lock()
	e, ok := r.flows.m[id]
	if ok {
		e.info.ClosedBy = "user"
	}
	r.flows.mu.Unlock()
	if !ok || e.close == nil {
		return false
	}
	e.close()
	return true
}

// ActiveFlows returns the number of active flows.
func (r *Router) ActiveFlows() int {
	r.flows.mu.Lock()
	defer r.flows.mu.Unlock()
	return len(r.flows.m)
}

// copyCounting copies src to dst, reporting progress as it goes so that
// traffic graphs are live, not updated only when a connection ends.
func copyCounting(dst, src net.Conn, buf []byte, add func(int)) error {
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			}
			add(n)
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
