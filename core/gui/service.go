// Package gui is the platform-independent part of the desktop window: the
// web page (embedded) and the calls it makes to the daemon. The window and
// the tray icon themselves live in cmd/testvpn-gui.
package gui

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/eermolaev/test-vpn/core/daemon"
	"github.com/eermolaev/test-vpn/core/flowrouter"
	"github.com/eermolaev/test-vpn/core/ipc"
	"github.com/eermolaev/test-vpn/core/tui"
)

// Page is the whole user interface: one HTML file with inline CSS and JS.
//
//go:embed web/index.html
var Page string

// FlowPage is the window with the details of one connection. The opener
// tells it which flow to show by setting window.__flowID (or, in a browser,
// the #id in the address).
//
//go:embed web/flow.html
var FlowPage string

// Autostart starts the window at logon (per user). Nil hides the option.
type Autostart interface {
	Enabled() (bool, error)
	SetEnabled(on bool) error
}

// Service answers the page's calls. It dials the daemon lazily and dials
// again after the connection breaks (for example after the service was
// updated), so the window keeps working across service restarts.
type Service struct {
	// Dial connects to the daemon; the returned func closes the connection.
	Dial      func() (tui.Backend, func(), error)
	Autostart Autostart
	// OpenFlow opens the detail window of a connection. Nil: the page opens
	// the details itself (browser preview).
	OpenFlow func(f flowrouter.FlowInfo) error

	mu      sync.Mutex
	be      tui.Backend
	closeBE func()

	checkMu sync.Mutex // one exit check at a time
}

// Close drops the daemon connection.
func (s *Service) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropLocked()
}

func (s *Service) dropLocked() {
	if s.closeBE != nil {
		s.closeBE()
	}
	s.be, s.closeBE = nil, nil
}

func (s *Service) backend() (tui.Backend, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.be == nil {
		be, closeFn, err := s.Dial()
		if err != nil {
			return nil, err
		}
		s.be, s.closeBE = be, closeFn
	}
	return s.be, nil
}

// broken forgets the connection be if the error came from the transport
// rather than from the daemon.
func (s *Service) broken(be tui.Backend, err error) {
	var re *ipc.RemoteError
	if err == nil || errors.As(err, &re) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.be == be {
		s.dropLocked()
	}
}

// Call runs one named call from the page. args is the JSON the page sent
// (may be empty).
func (s *Service) Call(ctx context.Context, method string, args json.RawMessage) (any, error) {
	switch method {
	case "autostart":
		if s.Autostart == nil {
			return nil, nil
		}
		return s.Autostart.Enabled()
	case "setAutostart":
		var a struct{ On bool }
		if err := decode(args, &a); err != nil {
			return nil, err
		}
		if s.Autostart == nil {
			return nil, errors.New("autostart is not supported here")
		}
		return nil, s.Autostart.SetEnabled(a.On)
	case "openFlow":
		var a struct{ Flow flowrouter.FlowInfo }
		if err := decode(args, &a); err != nil {
			return nil, err
		}
		if s.OpenFlow == nil {
			return nil, ErrNoWindows
		}
		return nil, s.OpenFlow(a.Flow)
	case "flowDump":
		var a struct {
			Flow     flowrouter.FlowInfo
			Active   bool
			ClosedAt time.Time // when the page saw the flow close
		}
		if err := decode(args, &a); err != nil {
			return nil, err
		}
		now := time.Now()
		closed := time.Time{}
		if !a.Active {
			closed = a.ClosedAt
			if closed.IsZero() {
				closed = now
			}
		}
		return FlowDumpFile{Name: tui.FlowDumpName(a.Flow, now), Text: string(tui.MarshalFlowDump(a.Flow, closed, now))}, nil
	}
	be, err := s.backend()
	if err != nil {
		return nil, err
	}
	res, err := s.call(ctx, be, method, args)
	s.broken(be, err)
	return res, err
}

func (s *Service) call(ctx context.Context, be tui.Backend, method string, args json.RawMessage) (any, error) {
	switch method {
	case "status":
		return be.Status()
	case "flows":
		var a struct{ Limit int }
		if err := decode(args, &a); err != nil {
			return nil, err
		}
		if a.Limit <= 0 {
			a.Limit = 100
		}
		return be.Flows(a.Limit)
	case "flow":
		var a struct{ ID uint64 }
		if err := decode(args, &a); err != nil {
			return nil, err
		}
		all, err := be.Flows(0)
		if err != nil {
			return nil, err
		}
		for _, f := range all {
			if f.ID == a.ID {
				return &f, nil
			}
		}
		// Closed: the daemon still knows it for a while (End is set).
		if a.ID > 0 {
			if fl, err := be.FlowsSince(a.ID - 1); err == nil {
				for _, f := range fl.Flows {
					if f.ID == a.ID && !f.End.IsZero() {
						return &f, nil
					}
				}
			}
		}
		return nil, nil // closed and forgotten
	case "flowsSince":
		var a struct{ After uint64 }
		if err := decode(args, &a); err != nil {
			return nil, err
		}
		return be.FlowsSince(a.After)
	case "closeFlow":
		var a struct{ ID uint64 }
		if err := decode(args, &a); err != nil {
			return nil, err
		}
		return nil, be.CloseFlow(a.ID)
	case "flowListDump":
		// Kind "active": every open connection matching Filter (the page
		// lists only the busiest); "monitor": the Flows a capture collected.
		var a struct {
			Kind             string
			Filter           string
			Flows            []flowrouter.FlowInfo
			Started, Stopped time.Time
		}
		if err := decode(args, &a); err != nil {
			return nil, err
		}
		now := time.Now()
		if a.Kind != "monitor" {
			all, err := be.Flows(0)
			if err != nil {
				return nil, err
			}
			flows := tui.FilterFlows(all, a.Filter)
			return FlowDumpFile{Name: tui.FlowListDumpName("connections", now),
				Text: string(tui.MarshalFlowListDump("active", flows, time.Time{}, time.Time{}, now))}, nil
		}
		return FlowDumpFile{Name: tui.FlowListDumpName("monitor", now),
			Text: string(tui.MarshalFlowListDump("monitor", a.Flows, a.Started, a.Stopped, now))}, nil
	case "logs":
		var a struct{ After uint64 }
		if err := decode(args, &a); err != nil {
			return nil, err
		}
		return be.Logs(a.After)
	case "profiles":
		return be.Profiles()
	case "import":
		var a daemon.ImportArgs
		if err := decode(args, &a); err != nil {
			return nil, err
		}
		return be.Import(a.Text, a.Into)
	case "updateProfile":
		var a daemon.UpdateProfile
		if err := decode(args, &a); err != nil {
			return nil, err
		}
		return nil, be.UpdateProfile(a)
	case "deleteProfile", "selectProfile":
		var a struct{ ID string }
		if err := decode(args, &a); err != nil {
			return nil, err
		}
		if method == "deleteProfile" {
			return nil, be.DeleteProfile(a.ID)
		}
		return nil, be.SelectProfile(a.ID)
	case "connect":
		return nil, be.Connect()
	case "disconnect":
		return nil, be.Disconnect()
	case "reconnect":
		return nil, be.Reconnect()
	case "settings":
		return be.Settings()
	case "exclusionChoices":
		var a struct{ Flow flowrouter.FlowInfo }
		if err := decode(args, &a); err != nil {
			return nil, err
		}
		set, err := be.Settings()
		if err != nil {
			return nil, err
		}
		ch, def := tui.ExclusionChoices(set, a.Flow)
		return struct {
			Choices []tui.ExclusionChoice `json:"choices"`
			Default int                   `json:"default"`
		}{ch, def}, nil
	case "addExclusion":
		var a struct{ Rule string }
		if err := decode(args, &a); err != nil {
			return nil, err
		}
		set, err := be.Settings()
		if err != nil {
			return nil, err
		}
		set, check, err := tui.AddExclusion(set, a.Rule)
		if err != nil {
			return nil, err
		}
		return check, be.SetSettings(set)
	case "setSettings":
		var a daemon.Settings
		if err := decode(args, &a); err != nil {
			return nil, err
		}
		return nil, be.SetSettings(a)
	case "check":
		if !s.checkMu.TryLock() {
			return nil, errors.New("a check is already running")
		}
		defer s.checkMu.Unlock()
		st, err := be.Status()
		if err != nil {
			return nil, err
		}
		set, err := be.Settings()
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		return be.Check(ctx, st, len(set.Exclusions)), nil
	}
	return nil, fmt.Errorf("unknown call %q", method)
}

// ErrNoWindows is returned by openFlow when the host cannot open windows.
var ErrNoWindows = errors.New("separate windows are not supported here")

// FlowDumpFile is a connection dump ready to be saved.
type FlowDumpFile struct {
	Name string `json:"name"` // suggested file name
	Text string `json:"text"`
}

func decode(args json.RawMessage, v any) error {
	if len(args) == 0 || string(args) == "null" {
		return nil
	}
	if err := json.Unmarshal(args, v); err != nil {
		return fmt.Errorf("bad arguments: %w", err)
	}
	return nil
}

// ReplyJS is the script that hands a call's result back to the page:
// window.__done(id, ok, value), where value is the result or the error text.
func ReplyJS(id int, res any, err error) string {
	ok, v := true, any(res)
	if err != nil {
		ok, v = false, err.Error()
	}
	b, merr := json.Marshal(v)
	if merr != nil {
		ok, b = false, []byte(strconv.Quote(merr.Error()))
	}
	return "window.__done(" + strconv.Itoa(id) + "," + strconv.FormatBool(ok) + "," + string(b) + ")"
}
