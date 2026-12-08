package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/eermolaev/test-vpn/core/daemon"
	"github.com/eermolaev/test-vpn/core/flowrouter"
	"github.com/eermolaev/test-vpn/core/ipc"
	"github.com/eermolaev/test-vpn/core/tui"
)

const flowsUsage = `usage:
  testvpn flows [--json] [FILTER…]     list open connections (--json: full dump)
  testvpn flows watch [--json] [FILTER…]
                                       print each new connection until Ctrl+C
                                       (--json: one JSON object per line)
  testvpn flows close ID               close a connection (ID from the list)`

// flowsCmd lists, watches or closes connections.
func flowsCmd(c *ipc.Client, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "watch":
			return flowsWatch(c, args[1:], os.Stdout)
		case "close":
			if len(args) != 2 {
				return fmt.Errorf("%s", flowsUsage)
			}
			id, err := strconv.ParseUint(args[1], 10, 64)
			if err != nil {
				return fmt.Errorf("bad connection ID %q", args[1])
			}
			if err := c.Call(daemon.CmdCloseFlow, daemon.FlowIDArgs{ID: id}, nil); err != nil {
				return err
			}
			fmt.Printf("connection %d closed\n", id)
			return nil
		case "help", "-h", "--help":
			fmt.Println(flowsUsage)
			return nil
		}
	}
	fs := flag.NewFlagSet("flows", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print a JSON dump")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%s", flowsUsage)
	}
	var fl daemon.FlowList
	if err := c.Call(daemon.CmdFlows, daemon.FlowsArgs{}, &fl); err != nil {
		return err
	}
	flows := tui.FilterFlows(fl.Flows, strings.Join(fs.Args(), " "))
	if *asJSON {
		_, err := os.Stdout.Write(tui.MarshalFlowListDump("active", flows, time.Time{}, time.Time{}, time.Now()))
		return err
	}
	printFlowHeader(os.Stdout)
	for _, f := range flows {
		printFlow(os.Stdout, f)
	}
	return nil
}

// flowsWatch prints the connections that start from now on, polling the
// daemon twice a second (it keeps recently closed flows, so short ones are
// not missed).
func flowsWatch(c *ipc.Client, args []string, w io.Writer) error {
	fs := flag.NewFlagSet("flows watch", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "JSON lines")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%s", flowsUsage)
	}
	filter := strings.Join(fs.Args(), " ")
	var start daemon.FlowList
	if err := c.Call(daemon.CmdFlowsSince, daemon.FlowsSinceArgs{After: ^uint64(0)}, &start); err != nil {
		return err
	}
	after, started := start.Last, time.Now()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	defer signal.Stop(stop)
	if !*asJSON {
		fmt.Fprintf(os.Stderr, "watching new connections since %s, Ctrl+C to stop\n", started.Format("15:04:05"))
		printFlowHeader(w)
	}
	enc := json.NewEncoder(w)
	seen := map[uint64]bool{}
	var captured []flowrouter.FlowInfo
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		var fl daemon.FlowList
		if err := c.Call(daemon.CmdFlowsSince, daemon.FlowsSinceArgs{After: after}, &fl); err != nil {
			return err
		}
		if fl.Last < after { // the service restarted
			after = 0
		}
		for _, f := range fl.Flows {
			// Wait a moment for the program lookup unless the flow is over.
			if seen[f.ID] || !tui.FlowMatches(f, filter) || (f.Process == nil && f.End.IsZero() && time.Since(f.Start) < time.Second) {
				continue
			}
			seen[f.ID] = true
			captured = append(captured, f)
			if *asJSON {
				enc.Encode(f)
			} else {
				printFlow(w, f)
			}
		}
		select {
		case <-stop:
			if !*asJSON {
				fmt.Fprintf(os.Stderr, "\n%d new connections\n", len(captured))
			}
			return nil
		case <-tick.C:
		}
	}
}

func printFlowHeader(w io.Writer) {
	fmt.Fprintf(w, "%-6s %-8s %-4s %-7s %-34s %-22s %-24s %9s %9s\n", "ID", "STARTED", "PROT", "ROUTE", "HOST", "DESTINATION", "PROGRAM", "DOWN", "UP")
}

func printFlow(w io.Writer, f flowrouter.FlowInfo) {
	prog := "?"
	if p := f.Process; p != nil {
		prog = p.Name
		if p.App != "" {
			prog = p.App
		}
		prog += fmt.Sprintf(" (%d)", p.PID)
	}
	host := f.Host
	if host == "" {
		host = "-"
	}
	state := ""
	if !f.End.IsZero() {
		state = "  closed"
		if f.ClosedBy == "user" {
			state = "  closed by user"
		}
	}
	fmt.Fprintf(w, "%-6d %-8s %-4s %-7s %-34s %-22s %-24s %9d %9d%s\n", f.ID, f.Start.Local().Format("15:04:05"),
		f.Proto, f.Route, clip(host, 34), f.Dst, clip(prog, 24), f.Down, f.Up, state)
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
