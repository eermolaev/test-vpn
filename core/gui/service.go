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
	"github.com/eermolaev/test-vpn/core/ipc"
	"github.com/eermolaev/test-vpn/core/tui"
)

// Page is the whole user interface: one HTML file with inline CSS and JS.
//
//go:embed web/index.html
var Page string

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
