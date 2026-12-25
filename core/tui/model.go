package tui

import (
	"context"
	"fmt"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"github.com/eermolaev/test-vpn/core/daemon"
	"github.com/eermolaev/test-vpn/core/egress"
	"github.com/eermolaev/test-vpn/core/flowrouter"
	"github.com/eermolaev/test-vpn/core/speedtest"
)

const historyLen = 240 // samples kept for graphs (one per second)

// Model is the root Bubble Tea model.
type Model struct {
	be Backend
	w  int
	h  int

	status    daemon.Status
	statusErr error
	flows     []flowrouter.FlowInfo
	logs      []daemon.LogLine
	lastLog   uint64
	settings  daemon.Settings
	profiles  []daemon.ProfileEntry

	down, up   []float64
	lastDown   int64
	lastUp     int64
	lastSample time.Time
	peakDown   float64
	peakUp     float64

	check    *egress.Result
	checking bool
	busy     string

	sel       int    // index into visibleFlows()
	selID     uint64 // flow under the cursor, kept across re-sorting
	filter    textinput.Model
	filtering bool // the filter field has the keyboard

	// monitor captures new connections from a chosen moment; while monView
	// is set the connection list shows the capture instead of open flows.
	monitor *monitor
	monView bool

	dialog   dialog
	speed    *speedView // the speed test screen, over the dashboard
	flash    string
	flashErr bool
	now      func() time.Time
}

// New returns a model using be.
func New(be Backend) *Model {
	fi := textinput.New()
	fi.Prompt = ""
	fi.Placeholder = "host, IP, tcp/udp/quic, tunnel/direct, transport"
	fi.CharLimit = 120
	return &Model{be: be, now: time.Now, w: 120, h: 40, filter: fi}
}

// viewFlows is the connection list before the filter: the open
// connections, or the monitor capture.
func (m *Model) viewFlows() []flowrouter.FlowInfo {
	if m.monView && m.monitor != nil {
		return m.monitor.list()
	}
	return m.flows
}

// visibleFlows is the connection list after the filter.
func (m *Model) visibleFlows() []flowrouter.FlowInfo {
	return FilterFlows(m.viewFlows(), m.filter.Value())
}

// syncSelection keeps the cursor on the same flow after the list changed,
// or clamps it when that flow is gone or filtered out.
func (m *Model) syncSelection() {
	vis := m.visibleFlows()
	for i, f := range vis {
		if f.ID == m.selID {
			m.sel = i
			return
		}
	}
	m.sel = min(m.sel, max(0, len(vis)-1))
	m.selID = 0
	if m.sel < len(vis) {
		m.selID = vis[m.sel].ID
	}
}

func (m *Model) moveSelection(delta int) {
	vis := m.visibleFlows()
	if len(vis) == 0 {
		return
	}
	m.sel = min(max(0, m.sel+delta), len(vis)-1)
	m.selID = vis[m.sel].ID
}

// filterKey handles a key while the filter field is being edited.
func (m *Model) filterKey(k tea.KeyPressMsg) tea.Cmd {
	switch keyName(k) {
	case "ctrl+c":
		return tea.Quit
	case "esc":
		m.filter.SetValue("")
		fallthrough
	case "enter":
		m.filtering = false
		m.filter.Blur()
	case "up":
		m.moveSelection(-1)
		return nil
	case "down":
		m.moveSelection(1)
		return nil
	default:
		var cmd tea.Cmd
		m.filter, cmd = m.filter.Update(k)
		m.syncSelection()
		return cmd
	}
	m.syncSelection()
	return nil
}

type (
	tickMsg   time.Time
	updateMsg struct {
		status   daemon.Status
		err      error
		flows    []flowrouter.FlowInfo
		logs     []daemon.LogLine
		settings *daemon.Settings
		profiles []daemon.ProfileEntry
		since    *daemon.FlowList // monitor capture update
	}
	// monitorStartMsg carries the newest flow ID when a capture starts.
	monitorStartMsg struct {
		last uint64
		err  error
	}
	// listDumpMsg carries all open connections for a dump.
	listDumpMsg struct {
		flows []flowrouter.FlowInfo
		err   error
	}
	opMsg struct {
		label string
		err   error
	}
	checkMsg egress.Result
)

func tick() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg { return tickMsg(t) })
}

// refresh fetches everything from the daemon in the background.
func (m *Model) refresh(full bool) tea.Cmd {
	be, after := m.be, m.lastLog
	monAfter, mon := uint64(0), m.monitor != nil && m.monitor.recording()
	if mon {
		monAfter = m.monitor.after
	}
	return func() tea.Msg {
		u := updateMsg{}
		u.status, u.err = be.Status()
		if u.err != nil {
			return u
		}
		u.flows, _ = be.Flows(200)
		u.logs, _ = be.Logs(after)
		if mon {
			if fl, err := be.FlowsSince(monAfter); err == nil {
				u.since = &fl
			}
		}
		if full {
			if s, err := be.Settings(); err == nil {
				u.settings = &s
			}
			u.profiles, _ = be.Profiles()
		}
		return u
	}
}

// op runs a daemon action in the background and reports the result.
func (m *Model) op(label string, f func() error) tea.Cmd {
	m.busy = label
	return func() tea.Msg { return opMsg{label: label, err: f()} }
}

func (m *Model) Init() tea.Cmd { return tea.Batch(m.refresh(true), tick()) }

func (m *Model) setFlash(s string, isErr bool) {
	m.flash, m.flashErr = s, isErr
}

func (m *Model) sample(st daemon.Status) {
	now := m.now()
	var down, up int64
	if t := st.Tunnel; t != nil {
		down = t.Stats.BytesTunnelDown + t.Stats.BytesDirectDown
		up = t.Stats.BytesTunnelUp + t.Stats.BytesDirectUp
	}
	if !m.lastSample.IsZero() {
		dt := now.Sub(m.lastSample).Seconds()
		if dt > 0 && down >= m.lastDown && up >= m.lastUp {
			rd, ru := float64(down-m.lastDown)/dt, float64(up-m.lastUp)/dt
			m.down = append(m.down, rd)
			m.up = append(m.up, ru)
			if len(m.down) > historyLen {
				m.down, m.up = m.down[1:], m.up[1:]
			}
		}
	}
	m.lastDown, m.lastUp, m.lastSample = down, up, now
	m.peakDown, m.peakUp = 0, 0
	for i := range m.down {
		m.peakDown = max(m.peakDown, m.down[i])
		m.peakUp = max(m.peakUp, m.up[i])
	}
}

func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
		if m.speed != nil {
			m.speed.Update(msg)
		}
		return m, nil
	case tickMsg:
		return m, tea.Batch(m.refresh(m.dialog == nil), tick())
	case updateMsg:
		m.statusErr = msg.err
		if msg.err == nil {
			m.status = msg.status
			m.flows = msg.flows
			m.sample(msg.status)
			if len(msg.logs) > 0 {
				m.logs = append(m.logs, msg.logs...)
				if len(m.logs) > 300 {
					m.logs = m.logs[len(m.logs)-300:]
				}
				m.lastLog = msg.logs[len(msg.logs)-1].Seq
			}
			if msg.settings != nil {
				m.settings = *msg.settings
			}
			if msg.profiles != nil {
				m.profiles = msg.profiles
			}
			if msg.since != nil && m.monitor != nil && m.monitor.recording() {
				m.monitor.merge(*msg.since, m.now())
			}
			m.syncSelection()
			if d, ok := m.dialog.(*flowDialog); ok {
				d.sync(m.viewFlows(), m.now())
			}
		}
		return m, nil
	case monitorStartMsg:
		m.busy = ""
		if msg.err != nil {
			m.setFlash("monitor: "+msg.err.Error(), true)
			return m, nil
		}
		m.monitor, m.monView = newMonitor(msg.last, m.now()), true
		m.sel, m.selID = 0, 0
		m.setFlash("monitor started: new connections are listed as they open", false)
		return m, m.refresh(false)
	case listDumpMsg:
		m.busy = ""
		if msg.err != nil {
			m.setFlash("dump: "+msg.err.Error(), true)
			return m, nil
		}
		flows := FilterFlows(msg.flows, m.filter.Value())
		now := m.now()
		what := "all open connections"
		if m.filter.Value() != "" {
			what = "open connections matching “" + m.filter.Value() + "”"
		}
		d, cmd := newListDumpDialog(m, MarshalFlowListDump("active", flows, time.Time{}, time.Time{}, now),
			len(flows), what, FlowListDumpName("connections", now))
		m.dialog = d
		return m, cmd
	case opMsg:
		m.busy = ""
		if msg.err != nil {
			m.setFlash(msg.label+": "+msg.err.Error(), true)
		} else {
			m.setFlash(msg.label+": done", false)
		}
		return m, m.refresh(true)
	case checkMsg:
		res := egress.Result(msg)
		m.check, m.checking = &res, false
		return m, nil
	}
	if m.speed != nil {
		_, cmd := m.speed.Update(msg)
		if m.speed.closed {
			m.speed = nil
		}
		return m, cmd
	}
	if m.dialog != nil {
		closed, cmd := m.dialog.Update(m, msg)
		if closed {
			m.dialog = nil
			return m, tea.Batch(cmd, m.refresh(true))
		}
		return m, cmd
	}
	if k, ok := msg.(tea.KeyPressMsg); ok {
		if m.filtering {
			return m, m.filterKey(k)
		}
		return m, m.handleKey(keyName(k))
	}
	if m.filtering { // cursor blink and the like
		var cmd tea.Cmd
		m.filter, cmd = m.filter.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m *Model) handleKey(k string) tea.Cmd {
	switch k {
	case "q", "ctrl+c":
		return tea.Quit
	case "c":
		if m.status.Connected {
			return m.op("disconnect", m.be.Disconnect)
		}
		return m.op("connect", m.be.Connect)
	case "r":
		return m.op("reconnect", m.be.Reconnect)
	case "x":
		if m.checking {
			return nil
		}
		m.checking = true
		be, st, n := m.be, m.status, len(m.settings.Exclusions)
		return func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			return checkMsg(be.Check(ctx, st, n))
		}
	case "t":
		m.speed = newSpeedView(speedtest.Options{}, false, true)
		m.speed.w, m.speed.h = m.w, m.h
		return m.speed.Init()
	case "p":
		m.dialog = newProfilesDialog(m)
	case "e":
		m.dialog = newExclusionsDialog(m)
		return m.dialog.(*exclusionsDialog).focus()
	case "v":
		m.dialog = newListDialog(m, listVPNOnly)
		return m.dialog.(*exclusionsDialog).focus()
	case "s":
		m.dialog = newSettingsDialog(m)
	case "?", "h", "f1":
		m.dialog = &helpDialog{}
	case "/", "f":
		m.filtering = true
		return m.filter.Focus()
	case "esc":
		switch {
		case m.filter.Value() != "":
			m.filter.SetValue("")
		case m.monView:
			m.monView, m.monitor = false, nil
			m.sel, m.selID = 0, 0
			m.setFlash("monitor closed", false)
		}
		m.syncSelection()
	case "m":
		switch {
		case m.monitor != nil && m.monitor.recording():
			m.monitor.stop(m.now())
			m.setFlash(fmt.Sprintf("monitor stopped: %s captured (w saves them, m starts again, esc closes)",
				plural(len(m.monitor.flows), "connection")), false)
			return nil
		}
		m.busy = "starting monitor"
		be := m.be
		return func() tea.Msg {
			fl, err := be.FlowsSince(^uint64(0))
			return monitorStartMsg{last: fl.Last, err: err}
		}
	case "d", "delete":
		vis := m.visibleFlows()
		if m.sel < len(vis) {
			if !vis[m.sel].End.IsZero() {
				m.setFlash("this connection is already closed", true)
				return nil
			}
			m.dialog = &closeFlowDialog{flow: vis[m.sel]}
		}
	case "w":
		return m.dumpList()
	case "enter":
		vis := m.visibleFlows()
		if m.sel < len(vis) {
			m.dialog = newFlowDialog(vis[m.sel])
		}
	case "a":
		vis := m.visibleFlows()
		if m.sel < len(vis) {
			m.dialog = newExcludeDialog(m, vis[m.sel], nil)
		}
	case "up", "k":
		m.moveSelection(-1)
	case "down", "j":
		m.moveSelection(1)
	case "pgup":
		m.moveSelection(-10)
	case "pgdown":
		m.moveSelection(10)
	case "home":
		m.moveSelection(-len(m.viewFlows()))
	case "end":
		m.moveSelection(len(m.viewFlows()))
	}
	return nil
}

// dumpList opens the save dialog for the connections in view (after the
// filter): the monitor capture, or every open connection (not only the 200
// busiest the list shows), fetched first.
func (m *Model) dumpList() tea.Cmd {
	if m.monView && m.monitor != nil {
		mo, now := m.monitor, m.now()
		flows := m.visibleFlows()
		what := "monitor capture since " + mo.started.Local().Format("15:04:05")
		if m.filter.Value() != "" {
			what += ", filter “" + m.filter.Value() + "”"
		}
		d, cmd := newListDumpDialog(m, MarshalFlowListDump("monitor", flows, mo.started, mo.stopped, now),
			len(flows), what, FlowListDumpName("monitor", now))
		m.dialog = d
		return cmd
	}
	m.busy = "reading connections"
	be := m.be
	return func() tea.Msg {
		flows, err := be.Flows(0)
		return listDumpMsg{flows: flows, err: err}
	}
}

func (m *Model) View() tea.View {
	if m.speed != nil {
		return m.speed.View()
	}
	v := tea.NewView(m.render())
	v.AltScreen = true
	v.WindowTitle = "TestVPN"
	return v
}
