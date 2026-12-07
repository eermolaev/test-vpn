package tui

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/eermolaev/test-vpn/core/flowrouter"
)

// FlowMatches reports whether f matches a connection filter: every
// whitespace-separated word must occur, case ignored, in one of the flow's
// fields (protocol, route, transport, host, addresses, how the host was
// learned, program, ID). The empty filter matches everything.
func FlowMatches(f flowrouter.FlowInfo, filter string) bool {
	words := strings.Fields(strings.ToLower(filter))
	if len(words) == 0 {
		return true
	}
	fields := []string{f.Proto, f.Route, f.Transport, f.Host, f.Dst, f.Src, f.HostSource, fmt.Sprint(f.ID)}
	if p := f.Process; p != nil {
		fields = append(fields, p.Name, p.App)
	}
	hay := strings.ToLower(strings.Join(fields, "\x00"))
	for _, w := range words {
		if !strings.Contains(hay, w) {
			return false
		}
	}
	return true
}

// FilterFlows returns the flows matching filter, keeping their order.
func FilterFlows(flows []flowrouter.FlowInfo, filter string) []flowrouter.FlowInfo {
	if strings.TrimSpace(filter) == "" {
		return flows
	}
	var out []flowrouter.FlowInfo
	for _, f := range flows {
		if FlowMatches(f, filter) {
			out = append(out, f)
		}
	}
	return out
}

// HostSourceText explains how a flow's host name was learned.
func HostSourceText(src string) string {
	switch src {
	case "sni":
		return "TLS SNI"
	case "http":
		return "HTTP Host header"
	case "quic":
		return "QUIC Initial (SNI)"
	case "dns":
		return "DNS cache"
	case "none", "":
		return "unknown (no name seen)"
	}
	return src
}

// FlowDump is the file written when a connection is saved from a detail
// view. Flow holds the raw fields as the daemon reported them.
type FlowDump struct {
	DumpedAt time.Time `json:"dumpedAt"`
	Active   bool      `json:"active"` // still listed by the daemon when dumped
	// ClosedAt is when the flow was first seen missing (approximate, to the
	// refresh interval); absent while active.
	ClosedAt *time.Time `json:"closedAt,omitempty"`
	// AgeSeconds runs from the flow's start to now, or to ClosedAt.
	AgeSeconds float64             `json:"ageSeconds"`
	HostSource string              `json:"hostSourceText"`
	Flow       flowrouter.FlowInfo `json:"flow"`
}

// MarshalFlowDump renders the dump of f as indented JSON. A zero closedAt
// means the flow is still active.
func MarshalFlowDump(f flowrouter.FlowInfo, closedAt, now time.Time) []byte {
	d := FlowDump{DumpedAt: now, Active: closedAt.IsZero(), HostSource: HostSourceText(f.HostSource), Flow: f}
	end := now
	if !d.Active {
		end = closedAt
		d.ClosedAt = &closedAt
	}
	if !f.Start.IsZero() {
		d.AgeSeconds = end.Sub(f.Start).Round(time.Millisecond).Seconds()
	}
	b, _ := json.MarshalIndent(d, "", "  ")
	return append(b, '\n')
}

// FlowDumpName is the default file name for the dump of f.
func FlowDumpName(f flowrouter.FlowInfo, now time.Time) string {
	name := f.Host
	if name == "" {
		name = f.Dst
	}
	clean := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-':
			return r
		}
		return '_'
	}, name)
	if len(clean) > 60 {
		clean = clean[:60]
	}
	return fmt.Sprintf("testvpn-flow-%d-%s-%s.json", f.ID, clean, now.Format("20060102-150405"))
}

// DefaultDumpDir is where dumps go unless the user picks another place: the
// Downloads folder if there is one, else the home folder, else the current
// one.
func DefaultDumpDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "."
	}
	if st, err := os.Stat(filepath.Join(home, "Downloads")); err == nil && st.IsDir() {
		return filepath.Join(home, "Downloads")
	}
	return home
}

// WriteDumpFile writes data to path, expanding a leading "~" and creating
// missing folders. It returns the absolute path written.
func WriteDumpFile(path string, data []byte) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", fmt.Errorf("no file name")
	}
	if path == "~" || strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		path = filepath.Join(home, path[1:])
	}
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	if st, err := os.Stat(path); err == nil && st.IsDir() {
		return "", fmt.Errorf("%s is a folder", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return "", err
	}
	return path, nil
}
