package tui

import (
	"fmt"

	tea "charm.land/bubbletea/v2"

	"github.com/eermolaev/test-vpn/core/flowrouter"
)

// excludeDialog adds a rule for one connection to the exclusions: its host,
// a parent domain or its address, picked from ExclusionChoices.
type excludeDialog struct {
	flow    flowrouter.FlowInfo
	choices []ExclusionChoice
	cursor  int
	err     string
	// parent is the dialog to return to (the connection details), or nil.
	parent dialog
}

func newExcludeDialog(m *Model, f flowrouter.FlowInfo, parent dialog) *excludeDialog {
	ch, def := ExclusionChoices(m.settings, f)
	return &excludeDialog{flow: f, choices: ch, cursor: def, parent: parent}
}

// back closes the dialog: to the details it was opened from, if any.
func (d *excludeDialog) back(m *Model) bool {
	if d.parent != nil {
		m.dialog = d.parent
		return false
	}
	return true
}

func (d *excludeDialog) Update(m *Model, msg tea.Msg) (bool, tea.Cmd) {
	k, ok := keyOf(msg)
	if !ok {
		return false, nil
	}
	switch k {
	case "esc", "q":
		return d.back(m), nil
	case "up", "k":
		d.cursor = max(0, d.cursor-1)
	case "down", "j":
		d.cursor = min(len(d.choices)-1, d.cursor+1)
	case "enter":
		if d.cursor >= len(d.choices) {
			return d.back(m), nil
		}
		rule := d.choices[d.cursor].Rule
		s, check, err := AddExclusion(m.settings, rule)
		note := check.Note
		if err != nil {
			d.err = err.Error()
			return false, nil
		}
		m.settings = s
		if fd, ok := d.parent.(*flowDialog); ok {
			fd.err, fd.saved = "", "Added to exclusions: "+rule+" (new connections bypass the VPN)"
			if note != "" {
				fd.saved += "; " + note
			}
		}
		label := "exclude " + rule
		if note != "" {
			label += " (" + note + ")"
		}
		return d.back(m), m.op(label, func() error { return m.be.SetSettings(s) })
	}
	return false, nil
}

func (d *excludeDialog) View(m *Model, w, h int) string {
	name := d.flow.Host
	if name == "" {
		name = d.flow.Dst
	}
	lines := []string{"",
		"  " + stDim.Render("Traffic to the chosen domain or address will bypass the VPN and"),
		"  " + stDim.Render("see your real IP. New connections follow it; open ones keep their route."),
	}
	if d.flow.Route == "direct" {
		lines = append(lines, "  "+stWarn.Render("This connection already goes direct."))
	}
	lines = append(lines, "")
	if len(d.choices) == 0 {
		lines = append(lines, "  "+stDim.Render("Nothing to exclude: neither a host name nor an IPv4 address is known."))
	}
	for i, c := range d.choices {
		cur := "  "
		if i == d.cursor {
			cur = stKey.Render("▶ ")
		}
		rule := stMain.Render(c.Rule)
		switch {
		case c.Blocked:
			rule = stDim.Render(c.Rule)
		case i == d.cursor:
			rule = stTitle.Render(c.Rule)
		}
		line := "  " + cur + rule + stDim.Render(choiceKind(c.Rule, d.flow.Host))
		if c.Note != "" {
			st := stWarn
			if c.Blocked {
				st = stDim
			}
			line += "  " + st.Render(c.Note)
		}
		lines = append(lines, line)
	}
	lines = append(lines, "")
	if d.err != "" {
		lines = append(lines, "  "+stBad.Render(d.err), "")
	}
	lines = append(lines, "  "+hints("↑↓", "choose", "enter", "add to exclusions", "esc", "cancel"))
	return box("exclude from vpn", name, lines, w, min(h, len(lines)+2), boxDialog)
}

// choiceKind describes what a rule covers.
func choiceKind(rule, host string) string {
	switch {
	case rule == host:
		return "  (this host and its subdomains)"
	case len(rule) > 0 && (rule[0] >= '0' && rule[0] <= '9'):
		return "  (this address, any name)"
	default:
		return fmt.Sprintf("  (all of %s)", rule)
	}
}
