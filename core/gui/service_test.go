package gui

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"image/png"
	"strings"
	"testing"

	"github.com/eermolaev/test-vpn/core/daemon"
	"github.com/eermolaev/test-vpn/core/flowrouter"
	"github.com/eermolaev/test-vpn/core/ipc"
	"github.com/eermolaev/test-vpn/core/tui"
)

// flaky fails Status with err once, then behaves like the fake.
type flaky struct {
	*FakeBackend
	err error
}

func (f *flaky) Status() (daemon.Status, error) {
	if f.err != nil {
		err := f.err
		f.err = nil
		return daemon.Status{}, err
	}
	return f.FakeBackend.Status()
}

func newService(t *testing.T, backends ...tui.Backend) (*Service, *int) {
	t.Helper()
	dials := 0
	return &Service{Dial: func() (tui.Backend, func(), error) {
		if dials >= len(backends) {
			return nil, nil, errors.New("no more backends")
		}
		be := backends[dials]
		dials++
		return be, func() {}, nil
	}}, &dials
}

func call(t *testing.T, s *Service, method string, args any) (any, error) {
	t.Helper()
	var raw json.RawMessage
	if args != nil {
		raw, _ = json.Marshal(args)
	}
	return s.Call(context.Background(), method, raw)
}

func TestConnectAndProfiles(t *testing.T) {
	s, _ := newService(t, NewFakeBackend())
	if _, err := call(t, s, "connect", nil); err != nil {
		t.Fatal(err)
	}
	res, err := call(t, s, "status", nil)
	if err != nil {
		t.Fatal(err)
	}
	if st := res.(daemon.Status); !st.Connected || st.Profile == nil || st.Profile.ID != "p1" {
		t.Fatalf("status = %+v", st)
	}
	if _, err := call(t, s, "selectProfile", map[string]string{"id": "p2"}); err != nil {
		t.Fatal(err)
	}
	res, _ = call(t, s, "profiles", nil)
	for _, p := range res.([]daemon.ProfileEntry) {
		if p.Selected != (p.ID == "p2") {
			t.Fatalf("profile %s selected=%v", p.ID, p.Selected)
		}
	}
	name := "Дом"
	if _, err := call(t, s, "updateProfile", daemon.UpdateProfile{ID: "p2", Name: &name}); err != nil {
		t.Fatal(err)
	}
	res, _ = call(t, s, "profiles", nil)
	if res.([]daemon.ProfileEntry)[1].Name != name {
		t.Fatal("rename was not applied")
	}
}

func TestSettingsRoundTrip(t *testing.T) {
	s, _ := newService(t, NewFakeBackend())
	set := daemon.DefaultSettings()
	set.Exclusions = []string{"example.com"}
	set.FailoverAttempts = -1
	if _, err := call(t, s, "setSettings", set); err != nil {
		t.Fatal(err)
	}
	res, _ := call(t, s, "settings", nil)
	got := res.(daemon.Settings)
	if len(got.Exclusions) != 1 || got.Exclusions[0] != "example.com" || got.FailoverAttempts != -1 {
		t.Fatalf("settings = %+v", got)
	}
}

func TestRedialAfterTransportError(t *testing.T) {
	first := &flaky{FakeBackend: NewFakeBackend(), err: errors.New("daemon closed the connection")}
	s, dials := newService(t, first, NewFakeBackend())
	if _, err := call(t, s, "status", nil); err == nil {
		t.Fatal("want the transport error")
	}
	if _, err := call(t, s, "status", nil); err != nil {
		t.Fatalf("after redial: %v", err)
	}
	if *dials != 2 {
		t.Fatalf("dials = %d, want 2", *dials)
	}
}

func TestDaemonErrorKeepsConnection(t *testing.T) {
	first := &flaky{FakeBackend: NewFakeBackend(), err: &ipc.RemoteError{Msg: "profile not found"}}
	s, dials := newService(t, first)
	if _, err := call(t, s, "status", nil); err == nil || err.Error() != "profile not found" {
		t.Fatalf("err = %v", err)
	}
	if _, err := call(t, s, "status", nil); err != nil {
		t.Fatal(err)
	}
	if *dials != 1 {
		t.Fatalf("dials = %d, want 1", *dials)
	}
}

func TestUnknownCallAndBadArgs(t *testing.T) {
	s, _ := newService(t, NewFakeBackend())
	if _, err := s.Call(context.Background(), "format_disk", nil); err == nil {
		t.Fatal("unknown call accepted")
	}
	if _, err := s.Call(context.Background(), "selectProfile", json.RawMessage(`[1,2]`)); err == nil {
		t.Fatal("bad arguments accepted")
	}
}

type memAutostart struct{ on bool }

func (m *memAutostart) Enabled() (bool, error)   { return m.on, nil }
func (m *memAutostart) SetEnabled(on bool) error { m.on = on; return nil }

func TestAutostart(t *testing.T) {
	s, dials := newService(t)
	if res, err := call(t, s, "autostart", nil); err != nil || res != nil {
		t.Fatalf("without support: %v %v", res, err)
	}
	m := &memAutostart{}
	s.Autostart = m
	if _, err := call(t, s, "setAutostart", map[string]bool{"on": true}); err != nil || !m.on {
		t.Fatalf("setAutostart: %v on=%v", err, m.on)
	}
	if *dials != 0 {
		t.Fatal("autostart must not need the daemon")
	}
}

func TestReplyJS(t *testing.T) {
	if got := ReplyJS(7, map[string]int{"a": 1}, nil); got != `window.__done(7,true,{"a":1})` {
		t.Fatal(got)
	}
	if got := ReplyJS(8, nil, errors.New(`bad "quote"</script>`)); got != `window.__done(8,false,"bad \"quote\"\u003c/script\u003e")` {
		t.Fatal(got)
	}
}

func TestIcons(t *testing.T) {
	for st := IconOff; st <= IconFailed; st++ {
		ico := TrayIcon(st)
		var hdr [3]uint16
		binary.Read(bytes.NewReader(ico), binary.LittleEndian, &hdr)
		if hdr != [3]uint16{0, 1, 3} {
			t.Fatalf("ico header %v", hdr)
		}
		img, err := png.Decode(bytes.NewReader(IconPNG(st, 32)))
		if err != nil {
			t.Fatal(err)
		}
		// Centre of the key hole is white, the corner is transparent.
		if r, g, b, _ := img.At(16, 13).RGBA(); r>>8 < 250 || g>>8 < 250 || b>>8 < 250 {
			t.Errorf("state %d: key hole not white", st)
		}
		if _, _, _, a := img.At(0, 0).RGBA(); a != 0 {
			t.Errorf("state %d: corner not transparent", st)
		}
	}
}

func TestPageHasBridge(t *testing.T) {
	for _, s := range []string{"window.__done", "__send", `lang="ru"`} {
		if !strings.Contains(Page, s) {
			t.Errorf("page lacks %q", s)
		}
	}
}

func TestFlowCalls(t *testing.T) {
	s, _ := newService(t, NewFakeBackend())
	if _, err := call(t, s, "connect", nil); err != nil {
		t.Fatal(err)
	}
	res, err := call(t, s, "flow", map[string]uint64{"ID": 3})
	if f, ok := res.(*flowrouter.FlowInfo); err != nil || !ok || f.Host != "yandex.ru" {
		t.Fatalf("flow 3: %#v %v", res, err)
	}
	if res, err := call(t, s, "flow", map[string]uint64{"ID": 99}); err != nil || res != nil {
		t.Fatalf("closed flow: %#v %v", res, err)
	}

	f := flowrouter.FlowInfo{ID: 3, Proto: "tcp", Dst: "77.88.55.88:443", Host: "yandex.ru", Route: "direct"}
	res, err = call(t, s, "flowDump", map[string]any{"Flow": f, "Active": true})
	d, ok := res.(FlowDumpFile)
	if err != nil || !ok || !strings.HasPrefix(d.Name, "testvpn-flow-3-yandex.ru-") || !strings.Contains(d.Text, `"active": true`) {
		t.Fatalf("flowDump: %#v %v", res, err)
	}

	// Without a window host openFlow reports it, so the page can fall back.
	if _, err := call(t, s, "openFlow", map[string]any{"Flow": f}); !errors.Is(err, ErrNoWindows) {
		t.Fatalf("openFlow without host: %v", err)
	}
	var opened flowrouter.FlowInfo
	s.OpenFlow = func(f flowrouter.FlowInfo) error { opened = f; return nil }
	if _, err := call(t, s, "openFlow", map[string]any{"Flow": f}); err != nil || opened.Host != "yandex.ru" {
		t.Fatalf("openFlow: %v %+v", err, opened)
	}

	// Exclude the site of a connection.
	f.Host = "cdn.example.net"
	res, err = call(t, s, "exclusionChoices", map[string]any{"Flow": f})
	b, _ := json.Marshal(res)
	if err != nil || !strings.Contains(string(b), `"rule":"example.net"`) || !strings.Contains(string(b), `"default":1`) {
		t.Fatalf("exclusionChoices: %s %v", b, err)
	}
	if _, err := call(t, s, "addExclusion", map[string]string{"Rule": "example.net"}); err != nil {
		t.Fatal(err)
	}
	set, _ := call(t, s, "settings", nil)
	if ex := set.(daemon.Settings).Exclusions; ex[len(ex)-1] != "example.net" {
		t.Fatalf("exclusions %v", ex)
	}
	if _, err := call(t, s, "addExclusion", map[string]string{"Rule": "cdn.example.net"}); err == nil || !strings.Contains(err.Error(), "already excluded") {
		t.Fatalf("covered rule: %v", err)
	}
}

func TestFlowPageHasBridge(t *testing.T) {
	for _, s := range []string{"window.__done", "__send", "__flowID", "__save", `"flowDump"`, `lang="ru"`} {
		if !strings.Contains(FlowPage, s) {
			t.Errorf("flow page lacks %q", s)
		}
	}
	for _, s := range []string{"flowFilter", `"openFlow"`} {
		if !strings.Contains(Page, s) {
			t.Errorf("page lacks %q", s)
		}
	}
}

func TestFlowCloseMonitorAndListDump(t *testing.T) {
	s, _ := newService(t, NewFakeBackend())
	if _, err := call(t, s, "connect", nil); err != nil {
		t.Fatal(err)
	}
	// Close a connection: it is then reported closed by the user.
	if _, err := call(t, s, "closeFlow", map[string]any{"ID": 3}); err != nil {
		t.Fatal(err)
	}
	if _, err := call(t, s, "closeFlow", map[string]any{"ID": 3}); err == nil {
		t.Fatal("closing twice must fail")
	}
	res, err := call(t, s, "flow", map[string]any{"ID": 3})
	f, _ := res.(*flowrouter.FlowInfo)
	if err != nil || f == nil || f.End.IsZero() || f.ClosedBy != "user" {
		t.Fatalf("closed flow: %+v %v", f, err)
	}
	// A monitor start point from a number the page can send.
	res, err = call(t, s, "flowsSince", map[string]any{"After": 9007199254740991})
	if fl, ok := res.(daemon.FlowList); err != nil || !ok || len(fl.Flows) != 0 {
		t.Fatalf("flowsSince: %#v %v", res, err)
	}
	// Dump of every open connection, filtered on the service side.
	res, err = call(t, s, "flowListDump", map[string]any{"Kind": "active", "Filter": "tunnel"})
	d, ok := res.(FlowDumpFile)
	if err != nil || !ok || !strings.HasPrefix(d.Name, "testvpn-connections-") || !strings.Contains(d.Text, `"count": 2`) ||
		strings.Contains(d.Text, "yandex.ru") {
		t.Fatalf("active dump: %#v %v", res, err)
	}
	res, err = call(t, s, "flowListDump", map[string]any{"Kind": "monitor", "Flows": []flowrouter.FlowInfo{*f},
		"Started": "2026-12-08T12:00:00Z"})
	d, ok = res.(FlowDumpFile)
	if err != nil || !ok || !strings.Contains(d.Text, `"kind": "monitor"`) || !strings.Contains(d.Text, `"monitorStarted": "2026-12-08T12:00:00Z"`) ||
		!strings.Contains(d.Text, `"closedBy": "user"`) {
		t.Fatalf("monitor dump: %s %v", d.Text, err)
	}
	for _, want := range []string{`"flowsSince"`, `"closeFlow"`, `"flowListDump"`, "monBtn", "__save"} {
		if !strings.Contains(Page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if !strings.Contains(FlowPage, `"closeFlow"`) {
		t.Error("flow page cannot close the connection")
	}
}
