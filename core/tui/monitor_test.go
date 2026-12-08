package tui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/eermolaev/test-vpn/core/daemon"
	"github.com/eermolaev/test-vpn/core/flowrouter"
	"github.com/eermolaev/test-vpn/core/procinfo"
)

func TestMonitorMerge(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	mo := newMonitor(10, t0)
	mo.merge(daemon.FlowList{Last: 13, Flows: []flowrouter.FlowInfo{
		{ID: 9, Host: "old.example"}, // started before the capture
		{ID: 11, Host: "a.example"},
		{ID: 12, Host: "b.example", End: t0.Add(time.Second)}, // shorter than a refresh
		{ID: 13, Host: "c.example"},
	}}, t0.Add(time.Second))
	if got := mo.list(); len(got) != 3 || got[0].ID != 13 || got[2].ID != 11 {
		t.Fatalf("list: %+v", got)
	}
	// 13 is no longer reported (and not in the closed ring): closed at now.
	now := t0.Add(2 * time.Second)
	mo.merge(daemon.FlowList{Last: 13, Flows: []flowrouter.FlowInfo{{ID: 11, Host: "a.example", Down: 50}}}, now)
	if f := mo.flows[13]; !f.End.Equal(now) {
		t.Fatalf("vanished flow: %+v", f)
	}
	if f := mo.flows[11]; f.Down != 50 || !f.End.IsZero() {
		t.Fatalf("counters not updated: %+v", f)
	}
	// The service restarted: IDs start from 1 again.
	mo.merge(daemon.FlowList{Last: 2, Flows: []flowrouter.FlowInfo{{ID: 1, Host: "new.example"}}}, now)
	if mo.after != 0 || mo.flows[1].Host != "new.example" {
		t.Fatalf("restart not handled: after=%d %+v", mo.after, mo.flows[1])
	}
}

func TestMonitorCloseAndDump(t *testing.T) {
	orig := writeClipboard
	defer func() { writeClipboard = orig }()
	writeClipboard = func(string) error { return nil }
	be := connectedBackend()
	be.last = 2
	m := New(be)
	exec(m, m.Init(), 0)

	// The program is in the list and first in the details, its app in the title.
	text := checkGeometry(t, m, 140, 40)
	if !strings.Contains(text, "program") || !strings.Contains(text, "Google Chrome") {
		t.Fatalf("program column missing:\n%s", text)
	}
	run(m, key("down"))
	run(m, key("enter"))
	text = checkGeometry(t, m, 140, 40)
	if !strings.Contains(text, "Google Chrome → online.bank.example") {
		t.Fatalf("details title:\n%s", text)
	}

	// Close the connection from the details: confirm, then the daemon is asked.
	run(m, key("d"))
	if _, ok := m.dialog.(*closeFlowDialog); !ok {
		t.Fatalf("confirm dialog: %#v", m.dialog)
	}
	if !strings.Contains(checkGeometry(t, m, 140, 40), "close the connection") {
		t.Fatal("confirm text missing")
	}
	run(m, key("y"))
	if !slices.Contains(be.calls, "close:2") {
		t.Fatalf("calls %v", be.calls)
	}
	if _, ok := m.dialog.(*flowDialog); !ok {
		t.Fatalf("must return to the details: %#v", m.dialog)
	}
	run(m, key("esc"))

	// From the list, "d" (or the Russian "в") closes the selected connection.
	run(m, key("в"))
	run(m, key("n")) // cancelled
	if m.dialog != nil || slices.Contains(be.calls, "close:1") {
		t.Fatalf("cancel: %#v", m.dialog)
	}

	// Dump all open connections.
	run(m, key("w"))
	ld, ok := m.dialog.(*listDumpDialog)
	if !ok || ld.count != 2 {
		t.Fatalf("dump dialog: %#v", m.dialog)
	}
	out := filepath.Join(t.TempDir(), "all.json")
	ld.path.SetValue(out)
	run(m, key("enter"))
	var dump FlowListDump
	b, _ := os.ReadFile(out)
	if err := json.Unmarshal(b, &dump); err != nil || dump.Kind != "active" || dump.Count != 2 || len(dump.Connections) != 2 ||
		dump.Connections[1].Flow.Process == nil {
		t.Fatalf("dump: %v %s", err, b)
	}

	// Monitor: only connections newer than the start are listed.
	run(m, key("m"))
	if m.monitor == nil || !m.monView || m.monitor.after != 2 {
		t.Fatalf("monitor not started: %+v", m.monitor)
	}
	if !strings.Contains(checkGeometry(t, m, 140, 40), "no new connections yet") {
		t.Fatal("empty capture not explained")
	}
	be.flows = append(be.flows,
		flowrouter.FlowInfo{ID: 3, Proto: "tcp", Dst: "151.101.1.140:443", Host: "telemetry.example", Route: "tunnel", Start: time.Now(),
			Process: &procinfo.Process{PID: 7, Name: "updater"}},
		flowrouter.FlowInfo{ID: 4, Proto: "udp", Dst: "9.9.9.9:443", Route: "tunnel", Start: time.Now(), End: time.Now()})
	be.last = 4
	exec(m, m.refresh(false), 0)
	text = checkGeometry(t, m, 140, 40)
	if !strings.Contains(text, "monitor") || !strings.Contains(text, "telemetry.example") || !strings.Contains(text, "9.9.9.9") ||
		strings.Contains(text, "youtube") || !strings.Contains(text, "● rec") {
		t.Fatalf("capture:\n%s", text)
	}
	// A closed connection cannot be closed again.
	run(m, key("d"))
	if m.dialog != nil || !m.flashErr {
		t.Fatalf("closing a closed flow: %#v %q", m.dialog, m.flash)
	}
	run(m, key("m")) // stop
	if m.monitor.recording() || !strings.Contains(checkGeometry(t, m, 140, 40), "■ stopped") {
		t.Fatal("monitor not stopped")
	}
	run(m, key("w"))
	ld, ok = m.dialog.(*listDumpDialog)
	if !ok || ld.count != 2 {
		t.Fatalf("capture dump dialog: %#v", m.dialog)
	}
	out = filepath.Join(t.TempDir(), "mon.json")
	ld.path.SetValue(out)
	run(m, key("enter"))
	b, _ = os.ReadFile(out)
	dump = FlowListDump{}
	if err := json.Unmarshal(b, &dump); err != nil || dump.Kind != "monitor" || dump.MonitorStarted == nil || dump.MonitorStopped == nil ||
		dump.Count != 2 || dump.Connections[0].Flow.ID != 4 || dump.Connections[0].Active {
		t.Fatalf("capture dump: %v %s", err, b)
	}
	run(m, key("esc"))
	if m.monView || m.monitor != nil || len(m.visibleFlows()) != 4 {
		t.Fatalf("esc must leave the monitor: %v", m.monView)
	}
}
