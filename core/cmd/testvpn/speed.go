package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/charmbracelet/x/term"
	"github.com/eermolaev/test-vpn/core/speedtest"
	"github.com/eermolaev/test-vpn/core/tui"
)

const speedUsage = `usage: testvpn speed [options]

  -t SECONDS     length of each direction, 3-60 (default 10)
  -server NAME   test only servers matching an ID, city or operator
  -url URL       test your own LibreSpeed server
  -no-download   skip the download test
  -no-upload     skip the upload test
  -bytes         show MB/s instead of Mbps
  -plain         plain text output, no full-screen interface
  -json          JSON output for scripts
  -list          list known servers

Without a terminal the output is plain text.
`

// speedCmd measures the connection as programs see it, through the VPN or
// not. It does not need the service.
func speedCmd(args []string) error {
	fs := flag.NewFlagSet("speed", flag.ExitOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, speedUsage) }
	secs := fs.Int("t", 10, "")
	server := fs.String("server", "", "")
	custom := fs.String("url", "", "")
	noDown := fs.Bool("no-download", false, "")
	noUp := fs.Bool("no-upload", false, "")
	bytes := fs.Bool("bytes", false, "")
	plain := fs.Bool("plain", false, "")
	asJSON := fs.Bool("json", false, "")
	list := fs.Bool("list", false, "")
	fs.Parse(args)

	switch {
	case fs.NArg() > 0:
		return fmt.Errorf("unexpected argument %q, see testvpn speed -help", fs.Arg(0))
	case *secs < 3 || *secs > 60:
		return errors.New("-t must be from 3 to 60 seconds")
	case *noDown && *noUp:
		return errors.New("nothing to measure")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	if *list {
		for _, s := range speedtest.Servers(ctx) {
			dir := "↓↑"
			if s.Up == "" {
				dir = "↓ "
			}
			fmt.Printf("%-16s %s  %-24.24s %s\n", s.ID, dir, s.Operator, s.Name)
		}
		return nil
	}
	opt := speedtest.Options{Duration: time.Duration(*secs) * time.Second, NoDown: *noDown, NoUp: *noUp}
	if *custom != "" {
		s, err := speedtest.Custom(*custom)
		if err != nil {
			return err
		}
		opt.Servers = []speedtest.Server{s}
	} else if *server != "" {
		if opt.Servers = speedtest.Match(speedtest.Servers(ctx), *server); len(opt.Servers) == 0 {
			return fmt.Errorf("no server matches %q, see -list", *server)
		}
	}
	if !*plain && !*asJSON && term.IsTerminal(os.Stdout.Fd()) && term.IsTerminal(os.Stdin.Fd()) {
		return tui.RunSpeedTest(opt, *bytes)
	}

	r := speedtest.New(opt)
	if !*asJSON {
		fmt.Println("Testing, this takes about", (time.Duration(2**secs+10)*time.Second).String()+"...")
	}
	if err := r.Start(ctx); err != nil {
		return err
	}
	res := r.Snapshot().Result
	if err := speedtest.AppendHistory(res); err != nil {
		fmt.Fprintln(os.Stderr, "testvpn: history not saved:", err)
	}
	if *asJSON {
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		return e.Encode(res)
	}
	printSpeed(res, *bytes)
	return nil
}

func printSpeed(r speedtest.Result, bytes bool) {
	var who []string
	for _, x := range []string{r.Client.ISP, r.Client.City, r.Client.Country} {
		if x != "" {
			who = append(who, x)
		}
	}
	fmt.Println("Provider  ", cmp.Or(strings.Join(who, ", "), "unknown"))
	if r.Client.Tunnel {
		fmt.Printf("Via        %s (VPN tunnel)\n", r.Client.Interface)
	}
	lat := func(name string, p *speedtest.Ping) {
		if p != nil {
			fmt.Printf("%-10s %.0f ms, jitter %.1f ms\n", name, p.Median, p.Jitter)
		}
	}
	speed := func(name string, s *speedtest.Speed, fail string, servers []string) {
		if s != nil {
			fmt.Printf("%-10s %s (peak %s, used %s)\n", name, tui.Rate(s.Bps, bytes), tui.Rate(s.Peak, bytes), tui.Size(s.Bytes))
			if s.Rising {
				fmt.Println("           ! still rising at the end: the link can do more, run it again")
			}
			for _, x := range servers {
				fmt.Println("           -", x)
			}
		} else if fail != "" {
			fmt.Printf("%-10s not measured: %s\n", name, fail)
		}
	}
	lat("Latency", r.Idle)
	speed("Download", r.Down, r.DownloadError, r.DownServers)
	lat("  loaded", r.DownPing)
	speed("Upload", r.Up, r.UploadError, r.UpServers)
	lat("  loaded", r.UpPing)
}
