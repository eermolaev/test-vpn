package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/eermolaev/test-vpn/core/daemon"
	"github.com/eermolaev/test-vpn/core/ipc"
)

// transportCmd lists the transports of the selected profile or pins one:
//
//	testvpn transport          list, marking the pinned and the active one
//	testvpn transport N        pin transport N (no automatic fallback)
//	testvpn transport auto     unpin: choose and fall back automatically
//
// A running tunnel reconnects so the choice takes effect at once.
func transportCmd(c *ipc.Client, args []string) error {
	var profiles []daemon.ProfileEntry
	if err := c.Call(daemon.CmdProfiles, nil, &profiles); err != nil {
		return err
	}
	var p *daemon.ProfileEntry
	for i := range profiles {
		if profiles[i].Selected {
			p = &profiles[i]
		}
	}
	if p == nil {
		return errors.New("no profile is selected")
	}
	ts := p.Summary.Transports
	if len(args) == 0 {
		var st daemon.Status
		_ = c.Call(daemon.CmdStatus, nil, &st)
		active := ""
		if st.Tunnel != nil && st.Profile != nil && st.Profile.ID == p.ID {
			active = st.Tunnel.TransportID
		}
		mode := "auto"
		if p.ManualTransport != "" {
			mode = "pinned"
		}
		fmt.Printf("profile %s, mode %s\n", p.Name, mode)
		for i, t := range ts {
			var marks []string
			if t.ID == p.ManualTransport {
				marks = append(marks, "pinned")
			}
			if t.ID == active {
				marks = append(marks, "active")
			}
			name := string(t.Kind)
			if t.Label != "" {
				name += " " + t.Label
			}
			if t.Detail != "" {
				name += " (" + t.Detail + ")"
			}
			mark := ""
			if len(marks) > 0 {
				mark = "  [" + strings.Join(marks, ", ") + "]"
			}
			fmt.Printf("  %d  %-40s %s%s\n", i+1, name, t.Policy, mark)
		}
		return nil
	}
	if len(args) != 1 {
		return errors.New("usage: testvpn transport [N|auto]")
	}
	pin := ""
	if args[0] != "auto" {
		n, err := strconv.Atoi(args[0])
		if err != nil || n < 1 || n > len(ts) {
			return fmt.Errorf("transport must be auto or 1..%d", len(ts))
		}
		pin = ts[n-1].ID
	}
	if err := c.Call(daemon.CmdUpdateProfile, daemon.UpdateProfile{ID: p.ID, ManualTransport: &pin}, nil); err != nil {
		return err
	}
	var st daemon.Status
	if c.Call(daemon.CmdStatus, nil, &st) == nil && st.Connected && st.Profile != nil && st.Profile.ID == p.ID {
		return c.Call(daemon.CmdReconnect, nil, nil)
	}
	return nil
}
