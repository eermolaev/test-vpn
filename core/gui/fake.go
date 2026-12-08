package gui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/eermolaev/test-vpn/core/daemon"
	"github.com/eermolaev/test-vpn/core/egress"
	"github.com/eermolaev/test-vpn/core/flowrouter"
	"github.com/eermolaev/test-vpn/core/ipc"
	"github.com/eermolaev/test-vpn/core/procinfo"
	"github.com/eermolaev/test-vpn/core/profile"
	"github.com/eermolaev/test-vpn/core/tunnel"
)

// FakeBackend is an in-memory daemon for tests and for previewing the page
// (internal/guidev). Traffic grows while it is connected.
type FakeBackend struct {
	mu        sync.Mutex
	profiles  []daemon.ProfileEntry
	settings  daemon.Settings
	connected bool
	since     time.Time
	logs      []daemon.LogLine
	seq       uint64
	nextID    int
	closed    map[uint64]time.Time // flows cut with CloseFlow
}

// NewFakeBackend returns a fake daemon with two profiles.
func NewFakeBackend() *FakeBackend {
	f := &FakeBackend{settings: daemon.DefaultSettings()}
	f.settings.Exclusions = []string{"ru", "yandex.ru", "gosuslugi.ru"}
	f.profiles = []daemon.ProfileEntry{
		{ID: "p1", Name: "Нидерланды", ExpectedCountry: "NL", Selected: true, Summary: profile.Summary{Name: "Нидерланды", Transports: []profile.TransportSummary{
			{ID: "awg:1", Kind: profile.KindAmneziaWG, Policy: profile.PolicyPrimary},
			{ID: "vless:1", Kind: profile.KindVLESSReality, Policy: profile.PolicyFallback, Detail: "raw+vision"},
		}}},
		{ID: "p2", Name: "Финляндия", ExpectedCountry: "FI", Summary: profile.Summary{Name: "Финляндия", Transports: []profile.TransportSummary{
			{ID: "hy2:1", Kind: profile.KindHysteria2, Policy: profile.PolicyFallback},
		}}},
	}
	f.nextID = 3
	f.logf("service started")
	return f
}

func (f *FakeBackend) logf(format string, a ...any) {
	f.seq++
	f.logs = append(f.logs, daemon.LogLine{Seq: f.seq, Time: time.Now(), Text: fmt.Sprintf(format, a...)})
}

func (f *FakeBackend) selected() *daemon.ProfileEntry {
	for i := range f.profiles {
		if f.profiles[i].Selected {
			return &f.profiles[i]
		}
	}
	return nil
}

func (f *FakeBackend) Status() (daemon.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := daemon.Status{Version: daemon.Version, Build: "fake", Connected: f.connected, DNSServers: []string{"8.8.8.8", "8.8.4.4"}}
	if p := f.selected(); p != nil {
		e := *p
		st.Profile = &e
	}
	if f.connected {
		st.KillSwitch, st.Interface, st.Since = true, "TestVPN", f.since
		secs := time.Since(f.since).Seconds()
		ts := &tunnel.Status{State: tunnel.StateConnected, TransportKind: "amneziawg", Since: f.since, Exclusions: len(f.settings.Exclusions)}
		if secs < 2 {
			ts.State = tunnel.StateConnecting
		}
		ts.Stats.BytesTunnelDown = int64(secs * 2.5e6)
		ts.Stats.BytesTunnelUp = int64(secs * 1.8e5)
		ts.Stats.BytesDirectDown = int64(secs * 4e5)
		ts.Stats.BytesDirectUp = int64(secs * 3e4)
		ts.Stats.ActiveFlows = 3
		st.Tunnel = ts
	}
	return st, nil
}

func (f *FakeBackend) Flows(limit int) ([]flowrouter.FlowInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []flowrouter.FlowInfo
	for _, fl := range f.flowsLocked() {
		if fl.End.IsZero() {
			out = append(out, fl)
		}
	}
	return out, nil
}

// fakeFlowEvery is how often the fake opens a short connection (to preview
// the monitor); each lasts a second.
const fakeFlowEvery = 3 * time.Second

// flowsLocked lists the long connections and the recent short ones.
func (f *FakeBackend) flowsLocked() []flowrouter.FlowInfo {
	if !f.connected {
		return nil
	}
	now := time.Now()
	out := f.longFlows(now.Sub(f.since).Seconds())
	n := int(now.Sub(f.since) / fakeFlowEvery)
	for i := max(0, n-50); i < n; i++ {
		start := f.since.Add(time.Duration(i+1) * fakeFlowEvery)
		fl := flowrouter.FlowInfo{ID: uint64(100 + i), Proto: "tcp", Dst: "151.101.1.140:443", Src: fmt.Sprintf("10.111.0.2:%d", 53000+i),
			Host: "telemetry.example.com", HostSource: "sni", Route: "tunnel", Transport: "hysteria2", Start: start, Up: 900, Down: 2400,
			Process: &procinfo.Process{PID: 512, Name: "Updater", Path: "/usr/local/bin/updater"}}
		if end := start.Add(time.Second); end.Before(now) {
			fl.End = end
		}
		out = append(out, fl)
	}
	for i := range out {
		if at, ok := f.closed[out[i].ID]; ok && (out[i].End.IsZero() || at.Before(out[i].End)) {
			out[i].End, out[i].ClosedBy = at, "user"
		}
	}
	return out
}

func (f *FakeBackend) FlowsSince(after uint64) (daemon.FlowList, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fl := daemon.FlowList{}
	for _, x := range f.flowsLocked() {
		fl.Last = max(fl.Last, x.ID)
		if x.ID > after {
			fl.Flows = append(fl.Flows, x)
		}
	}
	return fl, nil
}

func (f *FakeBackend) CloseFlow(id uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, x := range f.flowsLocked() {
		if x.ID == id && x.End.IsZero() {
			if f.closed == nil {
				f.closed = map[uint64]time.Time{}
			}
			f.closed[id] = time.Now()
			f.logf("connection %d closed by the user", id)
			return nil
		}
	}
	return &ipc.RemoteError{Msg: "the connection is already closed"}
}

func (f *FakeBackend) longFlows(secs float64) []flowrouter.FlowInfo {
	return []flowrouter.FlowInfo{
		{ID: 1, Proto: "tcp", Dst: "142.250.74.14:443", Src: "10.111.0.2:52814", Host: "www.youtube.com", HostSource: "sni", Route: "tunnel", Transport: "hysteria2", Start: f.since, Up: int64(secs * 1e5), Down: int64(secs * 2e6),
			Process: &procinfo.Process{PID: 4812, Name: "Google Chrome Helper", App: "Google Chrome",
				Path: "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"}},
		{ID: 2, Proto: "quic", Dst: "104.16.0.1:443", Src: "10.111.0.2:61002", Host: "discord.com", HostSource: "quic", Route: "tunnel", Transport: "hysteria2", Start: f.since, Up: 4000, Down: 52000,
			Process: &procinfo.Process{PID: 977, Name: "Discord", Path: "/Applications/Discord.app/Contents/MacOS/Discord"}},
		{ID: 3, Proto: "tcp", Dst: "77.88.55.88:443", Src: "10.111.0.2:52990", Host: "yandex.ru", HostSource: "dns", Route: "direct", Start: f.since, Up: 3000, Down: int64(secs * 4e5)},
	}
}

func (f *FakeBackend) Logs(after uint64) ([]daemon.LogLine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []daemon.LogLine
	for _, l := range f.logs {
		if l.Seq > after {
			out = append(out, l)
		}
	}
	return out, nil
}

func (f *FakeBackend) Profiles() ([]daemon.ProfileEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]daemon.ProfileEntry(nil), f.profiles...), nil
}

func (f *FakeBackend) Import(text, into string) (daemon.ProfileEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	text = strings.TrimSpace(text)
	if !strings.Contains(text, "://") && !strings.Contains(text, "[Interface]") {
		return daemon.ProfileEntry{}, &ipc.RemoteError{Msg: "unrecognised profile format"}
	}
	t := profile.TransportSummary{ID: fmt.Sprintf("t:%d", f.nextID), Kind: profile.KindVLESSReality, Policy: profile.PolicyPrimary, Detail: "xhttp"}
	if into != "" {
		for i := range f.profiles {
			if f.profiles[i].ID == into {
				f.profiles[i].Summary.Transports = append(f.profiles[i].Summary.Transports, t)
				f.nextID++
				return f.profiles[i], nil
			}
		}
		return daemon.ProfileEntry{}, &ipc.RemoteError{Msg: "profile not found"}
	}
	name := fmt.Sprintf("Профиль %d", f.nextID)
	p := daemon.ProfileEntry{ID: fmt.Sprintf("p%d", f.nextID), Name: name, Summary: profile.Summary{Name: name, Transports: []profile.TransportSummary{t}}}
	f.nextID++
	f.profiles = append(f.profiles, p)
	f.logf("imported profile %q", name)
	return p, nil
}

func (f *FakeBackend) find(id string) (*daemon.ProfileEntry, error) {
	for i := range f.profiles {
		if f.profiles[i].ID == id {
			return &f.profiles[i], nil
		}
	}
	return nil, &ipc.RemoteError{Msg: "profile not found"}
}

func (f *FakeBackend) UpdateProfile(u daemon.UpdateProfile) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, err := f.find(u.ID)
	if err != nil {
		return err
	}
	if u.Name != nil {
		p.Name = *u.Name
	}
	if u.ExpectedCountry != nil {
		p.ExpectedCountry = *u.ExpectedCountry
	}
	if u.ManualTransport != nil {
		p.ManualTransport = *u.ManualTransport
	}
	return nil
}

func (f *FakeBackend) DeleteProfile(id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.profiles {
		if f.profiles[i].ID == id {
			f.profiles = append(f.profiles[:i], f.profiles[i+1:]...)
			return nil
		}
	}
	return &ipc.RemoteError{Msg: "profile not found"}
}

func (f *FakeBackend) SelectProfile(id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := f.find(id); err != nil {
		return err
	}
	for i := range f.profiles {
		f.profiles[i].Selected = f.profiles[i].ID == id
	}
	return nil
}

func (f *FakeBackend) Connect() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.selected() == nil {
		return &ipc.RemoteError{Msg: "no profile selected"}
	}
	if !f.connected {
		f.connected, f.since = true, time.Now()
		f.logf("connecting to %s", f.selected().Name)
	}
	return nil
}

func (f *FakeBackend) Disconnect() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.connected = false
	f.logf("disconnected")
	return nil
}

func (f *FakeBackend) Reconnect() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.connected {
		return errors.New("not connected")
	}
	f.since = time.Now()
	f.logf("reconnecting")
	return nil
}

func (f *FakeBackend) Settings() (daemon.Settings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.settings, nil
}

func (f *FakeBackend) SetSettings(s daemon.Settings) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.settings = s
	f.logf("settings saved")
	return nil
}

func (f *FakeBackend) Check(ctx context.Context, st daemon.Status, exclusions int) egress.Result {
	select {
	case <-time.After(1500 * time.Millisecond):
	case <-ctx.Done():
	}
	r := egress.Result{CheckedAt: time.Now(), ExpectedCountry: "NL", Exclusions: exclusions}
	r.IPv4.IP, r.IPv4.Confirmed = "203.0.113.7", true
	r.Country = egress.Country{ISO: "NL", Name: "Netherlands", Source: "DB-IP Lite"}
	match := true
	r.CountryMatch = &match
	r.IPv6.Blocked = true
	r.STUN.IP = "203.0.113.7"
	r.Bypass.Checked, r.Bypass.Blocked = true, true
	r.TimeZone.Zone, r.TimeZone.Country = "Europe/Moscow", "RU"
	r.Findings = []egress.Finding{{Code: "TZ_MISMATCH", Severity: egress.Warning, Message: "the time zone (Europe/Moscow) does not match the exit country"}}
	return r
}
