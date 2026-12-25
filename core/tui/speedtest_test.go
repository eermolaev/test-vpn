package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/eermolaev/test-vpn/core/speedtest"
)

// openSpeed presses the shortcut without running the test itself.
func openSpeed(t *testing.T, m *Model, k string) *speedView {
	t.Helper()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	m.Update(key(k))
	if m.speed == nil {
		t.Fatalf("%s did not open the speed test", k)
	}
	return m.speed
}

func TestSpeedTestOverDashboard(t *testing.T) {
	m := New(connectedBackend())
	run(m, tea.WindowSizeMsg{Width: 120, Height: 40})
	v := openSpeed(t, m, "t")
	if out := ansi.Strip(m.View().Content); !strings.Contains(out, "speed test") || !strings.Contains(out, "back to the dashboard") {
		t.Fatalf("speed test not shown:\n%s", out)
	}
	m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
	if v.w != 90 || v.h != 30 {
		t.Fatalf("size = %dx%d, want the resized 90x30", v.w, v.h)
	}
	run(m, key("c")) // must not reach the dashboard and disconnect
	if m.busy != "" || m.speed == nil {
		t.Fatalf("dashboard handled a key of the speed test, busy = %q", m.busy)
	}
	if _, cmd := m.Update(key("q")); cmd != nil || m.speed != nil {
		t.Fatal("q must return to the dashboard, not quit")
	}
	// A late tick of the closed screen must not drive a new one.
	n := openSpeed(t, m, "е") // t in the Russian layout
	if _, cmd := m.Update(speedTickMsg{v}); cmd != nil || n.frame != 0 {
		t.Fatal("tick of a closed screen was used")
	}
	m.Update(key("esc"))
	if m.speed != nil {
		t.Fatal("esc must return to the dashboard")
	}
}

func TestSpeedTestLayout(t *testing.T) {
	v := newSpeedView(speedtest.Options{}, false, true)
	v.st.Servers = []speedtest.ServerState{{Server: speedtest.Server{ID: "a", Name: "Falkenstein", Operator: "Hetzner"}, Status: speedtest.Selected}}
	v.st.DownGraph = []float64{1e6, 5e7, 1e8}
	v.st.Result.Down = &speedtest.Speed{Bps: 1e8, Peak: 1.2e8, Bytes: 1e8}
	for _, size := range [][2]int{{160, 48}, {100, 30}, {60, 20}} {
		v.w, v.h = size[0], size[1]
		out := v.render()
		lines := strings.Split(out, "\n")
		if len(lines) != v.h {
			t.Fatalf("%v: %d lines", size, len(lines))
		}
		for i, l := range lines {
			if w := ansi.StringWidth(l); w != v.w {
				t.Fatalf("%v: line %d width %d", size, i, w)
			}
		}
		for _, want := range []string{"100 Mbps", "Hetzner"} {
			if !strings.Contains(ansi.Strip(out), want) {
				t.Errorf("%v: missing %q", size, want)
			}
		}
	}
}
