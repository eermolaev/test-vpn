package tui

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/eermolaev/test-vpn/core/daemon"
	"github.com/eermolaev/test-vpn/core/flowrouter"
	"github.com/eermolaev/test-vpn/core/procinfo"
)

func TestFlowMatches(t *testing.T) {
	f := flowrouter.FlowInfo{ID: 42, Proto: "quic", Src: "10.8.0.2:51000", Dst: "203.0.113.50:443",
		Host: "online.bank.example", HostSource: "quic", Route: "direct"}
	for filter, want := range map[string]bool{
		"":                  true,
		"BANK":              true,
		"bank direct":       true,
		"bank tunnel":       false,
		"203.0.113":         true,
		"10.8.0.2":          true,
		"quic":              true,
		"tcp":               false,
		"  example   quic ": true,
		"42":                true,
		"chrome":            false,
	} {
		if got := FlowMatches(f, filter); got != want {
			t.Errorf("FlowMatches(%q) = %v, want %v", filter, got, want)
		}
	}
	f.Process = &procinfo.Process{PID: 1, Name: "Google Chrome Helper", App: "Google Chrome"}
	if !FlowMatches(f, "chrome bank") {
		t.Error("the program name must match")
	}
}

func TestFlowDumpFile(t *testing.T) {
	now := time.Date(2026, 12, 7, 15, 30, 5, 0, time.UTC)
	f := flowrouter.FlowInfo{ID: 7, Proto: "tcp", Dst: "142.250.1.1:443", Host: "www.youtube.com/x?y", HostSource: "sni",
		Route: "tunnel", Transport: "hysteria2", Start: now.Add(-90 * time.Second), Down: 100, Up: 5}
	if got := FlowDumpName(f, now); got != "testvpn-flow-7-www.youtube.com_x_y-20261207-153005.json" {
		t.Fatalf("name %q", got)
	}
	path, err := WriteDumpFile(filepath.Join(t.TempDir(), "sub", "d.json"), MarshalFlowDump(f, now.Add(-30*time.Second), now))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	var d FlowDump
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	if d.Active || d.AgeSeconds != 60 || d.ClosedAt == nil || d.HostSource != "TLS SNI" || d.Flow.Transport != "hysteria2" || d.Flow.Down != 100 {
		t.Fatalf("dump %+v", d)
	}
	if _, err := WriteDumpFile(t.TempDir(), nil); err == nil {
		t.Fatal("writing over a folder must fail")
	}
}

func TestConnectionFilterAndDetails(t *testing.T) {
	orig := writeClipboard
	be := connectedBackend()
	m := New(be)
	exec(m, m.Init(), 0)

	// Filter: only the bank flow remains, the cursor follows it.
	run(m, key("/"))
	typeText(m, "bank")
	text := checkGeometry(t, m, 120, 40)
	if !strings.Contains(text, "1 of 2") || strings.Contains(text, "youtube.com") {
		t.Fatalf("filter not applied:\n%s", text)
	}
	run(m, key("enter")) // leave the field, keep the filter
	if m.filtering || m.filter.Value() != "bank" {
		t.Fatalf("filtering=%v value=%q", m.filtering, m.filter.Value())
	}
	// Shortcuts typed in the Russian layout still reach the field as text.
	run(m, key("а")) // f on the ЙЦУКЕН layout: edit the filter again
	if !m.filtering {
		t.Fatal("f must focus the filter")
	}
	typeText(m, "zzz")
	if !strings.Contains(checkGeometry(t, m, 120, 40), "no connections match the filter") {
		t.Fatal("empty filter result not shown")
	}
	run(m, key("esc")) // clears the filter
	if m.filtering || m.filter.Value() != "" || len(m.visibleFlows()) != 2 {
		t.Fatal("esc must clear the filter")
	}

	// Details of the second flow.
	run(m, key("down"))
	run(m, key("enter"))
	d, ok := m.dialog.(*flowDialog)
	if !ok || d.flow.ID != 2 {
		t.Fatalf("details dialog: %#v", m.dialog)
	}
	text = checkGeometry(t, m, 120, 40)
	for _, want := range []string{"online.bank.example", "203.0.113.50:443", "direct", "active", "save dump", "copy dump",
		"Google Chrome Helper", "pid 812", "Google Chrome"} {
		if !strings.Contains(text, want) {
			t.Errorf("details: missing %q\n%s", want, text)
		}
	}

	// The flow closes: the dialog keeps its last values.
	be.flows = be.flows[:1]
	exec(m, m.refresh(false), 0)
	if d.active || !strings.Contains(checkGeometry(t, m, 120, 40), "closed") {
		t.Fatal("closed flow not marked")
	}

	// Save the dump.
	run(m, key("w"))
	if !d.saving || !strings.HasSuffix(d.path.Value(), ".json") {
		t.Fatalf("save field: %v %q", d.saving, d.path.Value())
	}
	out := filepath.Join(t.TempDir(), "dump.json")
	d.path.SetValue(out)
	run(m, key("enter"))
	if d.err != "" || d.saved != "Saved: "+out {
		t.Fatalf("save: err=%q saved=%q", d.err, d.saved)
	}
	b, err := os.ReadFile(out)
	if err != nil || !strings.Contains(string(b), `"host": "online.bank.example"`) || !strings.Contains(string(b), `"active": false`) ||
		!strings.Contains(string(b), `"pid": 812`) {
		t.Fatalf("dump: %v\n%s", err, b)
	}

	// Copy the dump: the system clipboard, or the terminal's when that fails.
	var clip string
	writeClipboard = func(s string) error { clip = s; return nil }
	defer func() { writeClipboard = orig }()
	_, cmd := d.Update(m, key("c"))
	if !strings.Contains(clip, `"host": "online.bank.example"`) || !strings.Contains(d.saved, "copied") || cmd == nil {
		t.Fatalf("copy: saved=%q clip=%q", d.saved, clip)
	}
	writeClipboard = func(string) error { return errors.New("no xclip") }
	d.Update(m, key("c"))
	if !strings.Contains(d.saved, "OSC 52") {
		t.Fatalf("copy without a system clipboard: %q", d.saved)
	}
	run(m, key("esc"))
	if m.dialog != nil {
		t.Fatal("esc must close the details")
	}
}

func TestFlowDialogRateAndClose(t *testing.T) {
	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	f := flowrouter.FlowInfo{ID: 3, Proto: "tcp", Dst: "1.2.3.4:443", Route: "tunnel", Start: t0.Add(-time.Minute), Down: 1000, Up: 100}
	d := newFlowDialog(f)

	// The first sample only sets the base.
	d.sync([]flowrouter.FlowInfo{f}, t0)
	if d.rateDown != 0 || d.rateUp != 0 {
		t.Fatalf("first sample gave a rate: %v %v", d.rateDown, d.rateUp)
	}
	f.Down, f.Up = 5000, 300
	d.sync([]flowrouter.FlowInfo{f}, t0.Add(2*time.Second))
	if d.rateDown != 2000 || d.rateUp != 100 {
		t.Fatalf("rate %v %v, want 2000 100", d.rateDown, d.rateUp)
	}

	// Closing freezes the age; a later list does not revive the dialog.
	closed := t0.Add(3 * time.Second)
	d.sync(nil, closed)
	d.sync([]flowrouter.FlowInfo{f}, t0.Add(time.Hour))
	if d.active || !d.closedAt.Equal(closed) || d.rateDown != 0 {
		t.Fatalf("after close: active=%v closedAt=%v rate=%v", d.active, d.closedAt, d.rateDown)
	}
	if got := d.endTime(t0.Add(time.Hour)).Sub(f.Start); got != 63*time.Second {
		t.Fatalf("age %v, want 63s", got)
	}
}

func TestExclusionChoices(t *testing.T) {
	s := daemon.Settings{Exclusions: []string{"bank.example"}}
	names := func(ch []ExclusionChoice) []string {
		var out []string
		for _, c := range ch {
			out = append(out, c.Rule)
		}
		return out
	}
	ch, def := ExclusionChoices(s, flowrouter.FlowInfo{Host: "cs3.pikabu.ru", Dst: "91.228.153.1:443"})
	if got := strings.Join(names(ch), " "); got != "cs3.pikabu.ru pikabu.ru 91.228.153.1" || def != 1 {
		t.Fatalf("choices %q default %d", got, def)
	}
	// Public suffixes are never offered; IPv6 destinations cannot be excluded.
	ch, def = ExclusionChoices(s, flowrouter.FlowInfo{Host: "news.bbc.co.uk", Dst: "[2a04::1]:443"})
	if got := strings.Join(names(ch), " "); got != "news.bbc.co.uk bbc.co.uk" || def != 1 {
		t.Fatalf("choices %q default %d", got, def)
	}
	ch, _ = ExclusionChoices(s, flowrouter.FlowInfo{Host: "app.github.io", Dst: "185.199.108.1:443"})
	if got := strings.Join(names(ch), " "); got != "app.github.io 185.199.108.1" {
		t.Fatalf("choices %q", got)
	}
	// Covered and protected rules are shown but blocked; the default moves
	// to one that can be added.
	ch, def = ExclusionChoices(s, flowrouter.FlowInfo{Host: "online.bank.example", Dst: "203.0.113.50:443"})
	if !ch[0].Blocked || !ch[1].Blocked || ch[1].Code != "covered" || ch[1].By != "bank.example" || def != 2 {
		t.Fatalf("covered: %+v default %d", ch, def)
	}
	ch, _ = ExclusionChoices(s, flowrouter.FlowInfo{Host: "api.ipify.org", Dst: "1.2.3.4:443"})
	if !ch[0].Blocked || !strings.Contains(ch[0].Note, "self-check") {
		t.Fatalf("protected: %+v", ch)
	}

	// Adding: appended in canonical form; the VPN list may still win.
	s2, c, err := AddExclusion(daemon.Settings{VPNOnly: []string{"music.pikabu.ru"}}, "Pikabu.RU")
	if err != nil || strings.Join(s2.Exclusions, ",") != "pikabu.ru" || c.Note != "" {
		t.Fatalf("add: %v %+v %v", s2.Exclusions, c, err)
	}
	_, c, err = AddExclusion(daemon.Settings{VPNOnly: []string{"pikabu.ru"}}, "pikabu.ru")
	if err != nil || c.Code != "vpnlist" {
		t.Fatalf("vpn list wins: %+v %v", c, err)
	}
	if _, _, err := AddExclusion(s, "www.bank.example"); err == nil {
		t.Fatal("a covered host must be refused")
	}
}

func TestExcludeFromConnections(t *testing.T) {
	be := connectedBackend()
	m := New(be)
	exec(m, m.Init(), 0)

	// From the list: the youtube flow is first; the default is youtube.com.
	run(m, key("a"))
	d, ok := m.dialog.(*excludeDialog)
	if !ok || d.choices[d.cursor].Rule != "youtube.com" {
		t.Fatalf("dialog %#v", m.dialog)
	}
	text := checkGeometry(t, m, 120, 40)
	for _, want := range []string{"exclude from vpn", "www.youtube.com", "youtube.com", "142.250.1.1"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q\n%s", want, text)
		}
	}
	run(m, key("enter"))
	if m.dialog != nil || strings.Join(be.settings.Exclusions, ",") != "bank.example,youtube.com" {
		t.Fatalf("after add: dialog=%v exclusions=%v", m.dialog, be.settings.Exclusions)
	}

	// From the details, Russian layout: back to the details afterwards.
	run(m, key("enter"))
	fd := m.dialog.(*flowDialog)
	run(m, key("ф"))
	if _, ok := m.dialog.(*excludeDialog); !ok {
		t.Fatalf("a in the details: %#v", m.dialog)
	}
	run(m, key("esc"))
	if m.dialog != fd {
		t.Fatal("esc must return to the details")
	}
}
