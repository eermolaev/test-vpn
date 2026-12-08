package tui

import (
	"fmt"
	"path/filepath"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"github.com/eermolaev/test-vpn/core/flowrouter"
	"github.com/eermolaev/test-vpn/core/procinfo"
)

// flowDialog shows one connection. It follows the flow while the daemon
// lists it and keeps the last snapshot after the connection closes, so the
// details (and the dump) stay available.
type flowDialog struct {
	flow   flowrouter.FlowInfo
	active bool
	// closedAt is when the flow was first missing from the list (zero while
	// active): the open time and the dump's age stop there.
	closedAt time.Time

	// Current rate in bytes per second, from the last two samples.
	sampled          time.Time
	rateDown, rateUp float64

	saving bool // the file name field is open
	path   textinput.Model
	saved  string // where the dump was saved, or that it was copied
	err    string
}

func newFlowDialog(f flowrouter.FlowInfo) *flowDialog {
	ti := textinput.New()
	ti.Prompt = ""
	ti.CharLimit = 0
	return &flowDialog{flow: f, active: f.End.IsZero(), closedAt: f.End, path: ti}
}

// sync takes the fresh counters of the flow from the latest list and
// derives the current rate from the previous sample.
func (d *flowDialog) sync(flows []flowrouter.FlowInfo, now time.Time) {
	if !d.active {
		return // flow IDs are never reused
	}
	for _, f := range flows {
		if f.ID != d.flow.ID {
			continue
		}
		if !f.End.IsZero() { // a monitor capture keeps closed flows
			d.flow, d.active, d.closedAt = f, false, f.End
			d.rateDown, d.rateUp = 0, 0
			return
		}
		// The first sample only sets the base: the snapshot the dialog
		// opened with has no known time.
		if dt := now.Sub(d.sampled).Seconds(); !d.sampled.IsZero() && dt > 0 {
			d.rateDown = float64(max(0, f.Down-d.flow.Down)) / dt
			d.rateUp = float64(max(0, f.Up-d.flow.Up)) / dt
		}
		d.flow, d.sampled = f, now
		return
	}
	d.active, d.closedAt = false, now
	d.rateDown, d.rateUp = 0, 0
}

// endTime is the moment the flow's age is measured to.
func (d *flowDialog) endTime(now time.Time) time.Time {
	if d.active {
		return now
	}
	return d.closedAt
}

func (d *flowDialog) Update(m *Model, msg tea.Msg) (bool, tea.Cmd) {
	k, isKey := msg.(tea.KeyPressMsg)
	if d.saving {
		if isKey {
			switch keyName(k) {
			case "esc":
				d.saving = false
				d.path.Blur()
				return false, nil
			case "enter":
				path, err := WriteDumpFile(d.path.Value(), MarshalFlowDump(d.flow, d.closedAt, m.now()))
				if err != nil {
					d.err = err.Error()
					return false, nil
				}
				d.saving, d.saved, d.err = false, "Saved: "+path, ""
				d.path.Blur()
				return false, nil
			}
		}
		var cmd tea.Cmd
		d.path, cmd = d.path.Update(msg)
		return false, cmd
	}
	if !isKey {
		return false, nil
	}
	switch keyName(k) {
	case "esc", "q", "enter":
		return true, nil
	case "c", "y":
		return false, d.copyDump(m)
	case "a":
		m.dialog = newExcludeDialog(m, d.flow, d)
		return false, nil
	case "d", "delete":
		if !d.active {
			d.err, d.saved = "This connection is already closed", ""
			return false, nil
		}
		m.dialog = &closeFlowDialog{flow: d.flow, parent: d}
		return false, nil
	case "w", "ctrl+s":
		d.saving, d.err, d.saved = true, "", ""
		// The width must be known before the cursor moves to the end, or the
		// field shows the start of a long path instead of the file name.
		d.path.SetWidth(pathWidth(dialogWidth(m.w)))
		d.path.SetValue(filepath.Join(DefaultDumpDir(), FlowDumpName(d.flow, m.now())))
		d.path.CursorEnd()
		return false, d.path.Focus()
	}
	return false, nil
}

func (d *flowDialog) View(m *Model, w, h int) string {
	f := d.flow
	const kw = 13
	row := func(k, v string) string { return "  " + kv(k, v, kw) }
	val := func(s string) string {
		if s == "" {
			return stDim.Render("—")
		}
		return stMain.Render(s)
	}
	state := stOK.Render("active")
	if !d.active {
		by := ""
		if f.ClosedBy == "user" {
			by = " by you"
		}
		state = stWarn.Render("closed"+by) + stDim.Render(" at "+d.closedAt.Local().Format("15:04:05")+" (last known values)")
	}
	route := fg(colTunnel).Render(f.Route)
	if f.Route == "direct" {
		route = fg(colDirect).Render(f.Route)
	}
	host := val(f.Host)
	if f.Host != "" {
		host += stDim.Render("  via " + HostSourceText(f.HostSource))
	}
	started := stDim.Render("—")
	if !f.Start.IsZero() {
		started = stMain.Render(f.Start.Local().Format("2006-01-02 15:04:05")) +
			stDim.Render("  · open for "+humanDuration(d.endTime(m.now()).Sub(f.Start)))
	}
	lines := []string{"",
		row("program", processView(f.Process)),
	}
	if p := f.Process; p != nil && p.Path != "" {
		lines = append(lines, row("path", stDim.Render(fitLeft(p.Path, w-kw-6))))
	} else if p == nil && d.active && m.now().Sub(f.Start) < 3*time.Second {
		lines = append(lines, row("", stDim.Render("looking up the program…")))
	}
	lines = append(lines,
		row("state", state),
		row("protocol", val(f.Proto)),
		row("route", route),
		row("transport", val(f.Transport)),
		row("host", host),
		row("destination", val(f.Dst)),
		row("source", val(f.Src)),
		row("started", started),
		row("received ↓", stMain.Render(humanBytes(float64(f.Down)))+stDim.Render(fmt.Sprintf("  (%d B)", f.Down))),
		row("sent ↑", stMain.Render(humanBytes(float64(f.Up)))+stDim.Render(fmt.Sprintf("  (%d B)", f.Up))),
		row("rate", d.rateView()),
		row("flow id", stDim.Render(fmt.Sprint(f.ID))),
		"",
	)
	switch {
	case d.saving:
		d.path.SetWidth(pathWidth(w))
		lines = append(lines, "  "+stTitle.Render("Save JSON dump to:"), "  "+d.path.View(), "",
			"  "+hints("enter", "save", "esc", "cancel"))
	case d.active:
		lines = append(lines, "  "+hints("w", "save dump", "c", "copy dump", "a", "exclude from VPN", "d", "close connection", "esc", "back"))
	default:
		lines = append(lines, "  "+hints("w", "save dump", "c", "copy dump", "a", "exclude from VPN", "esc", "back"))
	}
	if d.saved != "" {
		lines = append(lines, "", "  "+stOK.Render(d.saved))
	}
	if d.err != "" {
		lines = append(lines, "", "  "+stBad.Render(d.err))
	}
	name := flowName(f)
	if prog := programName(f.Process); prog != "" {
		name = prog + " → " + name
	}
	return box("connection", name, lines, w, min(h, len(lines)+2), boxDialog)
}

// copyDump puts the JSON dump on the clipboard: the system one, and the
// terminal's through OSC 52, which also reaches the local clipboard when the
// dashboard runs over SSH.
func (d *flowDialog) copyDump(m *Model) tea.Cmd {
	text := string(MarshalFlowDump(d.flow, d.closedAt, m.now()))
	d.err = ""
	if err := writeClipboard(text); err != nil {
		d.saved = "Sent to the terminal clipboard (OSC 52): the system clipboard is unavailable"
	} else {
		d.saved = "Dump copied to the clipboard"
	}
	return tea.SetClipboard(text)
}

// programName is the short name of a connection's program: its app when
// the executable is a helper inside one, else the executable ("" unknown).
func programName(p *procinfo.Process) string {
	switch {
	case p == nil:
		return ""
	case p.App != "":
		return p.App
	}
	return p.Name
}

// fitLeft shortens s to w cells by dropping its start, so a long path keeps
// the file name.
func fitLeft(s string, w int) string {
	r := []rune(s)
	if w <= 1 || len(r) <= w {
		return s
	}
	return "…" + string(r[len(r)-w+1:])
}

// processView shows the program that opened a connection.
func processView(p *procinfo.Process) string {
	if p == nil {
		return stDim.Render("unknown")
	}
	name := p.Name
	if name == "" {
		name = "?"
	}
	s := stMain.Render(name) + stDim.Render(fmt.Sprintf("  pid %d", p.PID))
	if p.App != "" {
		s += stDim.Render("  · ") + stMain.Render(p.App)
	}
	return s
}

func (d *flowDialog) rateView() string {
	if !d.active || d.sampled.IsZero() {
		return stDim.Render("—")
	}
	return stMain.Render("↓ "+humanRate(d.rateDown)) + stDim.Render("  ") + stMain.Render("↑ "+humanRate(d.rateUp))
}

// dialogWidth is the width render() gives a dialog on a screen
// w cells wide.
func dialogWidth(w int) int { return min(max(w, 40)-4, 86) }

func pathWidth(dialogW int) int { return max(10, dialogW-8) }
