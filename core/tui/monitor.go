package tui

import (
	"path/filepath"
	"sort"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"github.com/eermolaev/test-vpn/core/daemon"
	"github.com/eermolaev/test-vpn/core/flowrouter"
)

// monitorLimit bounds the connections one capture keeps.
const monitorLimit = 5000

// monitor collects every connection that starts after a chosen moment,
// including those shorter than the refresh interval: the daemon keeps
// recently closed flows, and each refresh asks for all flows newer than the
// start (daemon.CmdFlowsSince).
type monitor struct {
	after   uint64 // flows with a higher ID are captured
	started time.Time
	stopped time.Time // zero while recording
	flows   map[uint64]flowrouter.FlowInfo
	dropped int // flows not kept because of monitorLimit
}

func newMonitor(after uint64, now time.Time) *monitor {
	return &monitor{after: after, started: now, flows: map[uint64]flowrouter.FlowInfo{}}
}

func (mo *monitor) recording() bool { return mo.stopped.IsZero() }

// merge takes a CmdFlowsSince answer. A captured flow the daemon no longer
// reports (its ring of closed flows overflowed, or the tunnel was rebuilt)
// is marked closed at now with its last counters.
func (mo *monitor) merge(fl daemon.FlowList, now time.Time) {
	if fl.Last < mo.after {
		mo.after = 0 // the service restarted and numbers flows from 1 again
	}
	seen := make(map[uint64]bool, len(fl.Flows))
	for _, f := range fl.Flows {
		if f.ID <= mo.after {
			continue
		}
		seen[f.ID] = true
		if _, ok := mo.flows[f.ID]; !ok && len(mo.flows) >= monitorLimit {
			mo.dropped++
			continue
		}
		mo.flows[f.ID] = f
	}
	for id, f := range mo.flows {
		if f.End.IsZero() && !seen[id] {
			f.End = now
			mo.flows[id] = f
		}
	}
}

// stop ends the capture; the connections stay listed. Flows still open keep
// their counters from the last refresh.
func (mo *monitor) stop(now time.Time) { mo.stopped = now }

// list returns the captured flows, newest first.
func (mo *monitor) list() []flowrouter.FlowInfo {
	out := make([]flowrouter.FlowInfo, 0, len(mo.flows))
	for _, f := range mo.flows {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out
}

// --- dump of a whole list ---------------------------------------------------

// listDumpDialog saves the connections of the current view (all active ones,
// or a monitor capture) as one JSON file.
type listDumpDialog struct {
	data  []byte
	count int
	what  string // "active connections" or "monitor capture"
	path  textinput.Model
	err   string
}

func newListDumpDialog(m *Model, data []byte, count int, what, name string) (*listDumpDialog, tea.Cmd) {
	ti := textinput.New()
	ti.Prompt = ""
	ti.CharLimit = 0
	ti.SetWidth(pathWidth(dialogWidth(m.w)))
	ti.SetValue(filepath.Join(DefaultDumpDir(), name))
	ti.CursorEnd()
	d := &listDumpDialog{data: data, count: count, what: what, path: ti}
	return d, d.path.Focus()
}

func (d *listDumpDialog) Update(m *Model, msg tea.Msg) (bool, tea.Cmd) {
	if k, ok := msg.(tea.KeyPressMsg); ok {
		switch keyName(k) {
		case "esc":
			return true, nil
		case "enter":
			path, err := WriteDumpFile(d.path.Value(), d.data)
			if err != nil {
				d.err = err.Error()
				return false, nil
			}
			m.setFlash("Saved "+plural(d.count, "connection")+": "+path, false)
			return true, nil
		case "ctrl+y":
			if err := writeClipboard(string(d.data)); err != nil {
				m.setFlash("Dump sent to the terminal clipboard (OSC 52)", false)
			} else {
				m.setFlash("Dump of "+plural(d.count, "connection")+" copied to the clipboard", false)
			}
			return true, tea.SetClipboard(string(d.data))
		}
	}
	var cmd tea.Cmd
	d.path, cmd = d.path.Update(msg)
	return false, cmd
}

func (d *listDumpDialog) View(m *Model, w, h int) string {
	d.path.SetWidth(pathWidth(w))
	lines := []string{"",
		"  " + stMain.Render(plural(d.count, "connection")) + stDim.Render(" ("+d.what+")"),
		"",
		"  " + stTitle.Render("Save JSON dump to:"), "  " + d.path.View(), "",
		"  " + hints("enter", "save", "ctrl+y", "copy instead", "esc", "cancel"),
	}
	if d.err != "" {
		lines = append(lines, "", "  "+stBad.Render(d.err))
	}
	return box("dump connections", "", lines, w, min(h, len(lines)+2), boxDialog)
}

// --- closing a connection ---------------------------------------------------

// closeFlowDialog asks before cutting a connection.
type closeFlowDialog struct {
	flow   flowrouter.FlowInfo
	parent dialog // the details it was opened from, or nil
}

func (d *closeFlowDialog) back(m *Model) bool {
	if d.parent != nil {
		m.dialog = d.parent
		return false
	}
	return true
}

func (d *closeFlowDialog) Update(m *Model, msg tea.Msg) (bool, tea.Cmd) {
	k, ok := keyOf(msg)
	if !ok {
		return false, nil
	}
	switch k {
	case "y", "enter":
		id, name := d.flow.ID, flowName(d.flow)
		if fd, ok := d.parent.(*flowDialog); ok {
			fd.err, fd.saved = "", "Closing the connection…"
		}
		return d.back(m), m.op("close "+name, func() error { return m.be.CloseFlow(id) })
	case "n", "esc", "q":
		return d.back(m), nil
	}
	return false, nil
}

func (d *closeFlowDialog) View(m *Model, w, h int) string {
	f := d.flow
	lines := []string{"",
		"  " + stMain.Render(flowName(f)) + stDim.Render("  "+f.Proto+" · "+f.Route),
		"  " + kv("program", processView(f.Process), 8),
		"",
		"  " + stDim.Render("TCP is reset towards the program and closed towards the server;"),
		"  " + stDim.Render("a UDP/QUIC flow stops being relayed. The program may reconnect."),
		"",
		"  " + hints("y", "close the connection", "n", "cancel"),
	}
	return box("close connection", "", lines, w, min(h, len(lines)+2), boxDialog)
}

// flowName is the host of a flow, or its destination address.
func flowName(f flowrouter.FlowInfo) string {
	if f.Host != "" {
		return f.Host
	}
	return f.Dst
}
