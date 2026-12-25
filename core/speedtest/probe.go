package speedtest

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// newClient returns a client limited to HTTP/1.1, so that every parallel
// stream is a TCP connection of its own.
func newClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout:   6 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{},
		MaxIdleConnsPerHost:   64,
		DisableCompression:    true,
		ReadBufferSize:        128 << 10,
		WriteBufferSize:       64 << 10,
	}}
}

func newRequest(ctx context.Context, method, u string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err == nil {
		req.Header.Set("User-Agent", userAgent)
		req.Header.Set("Cache-Control", "no-cache")
	}
	return req, err
}

// ping times one HTTP round trip. On a warm connection this is the real
// network latency: a TCP connect would be answered locally by many VPN
// clients and show a few milliseconds whatever the distance.
func ping(ctx context.Context, c *http.Client, s Server) (time.Duration, http.Header, error) {
	req, err := newRequest(ctx, http.MethodGet, s.Ping, nil)
	if err != nil {
		return 0, nil, err
	}
	if s.Up == "" {
		req.Header.Set("Range", "bytes=0-0")
	}
	start := time.Now()
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	d := time.Since(start)
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return 0, nil, errors.New(resp.Status)
	}
	// Read to the end, or the connection is not reused.
	if n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10)); n >= 64<<10 {
		return 0, nil, errors.New("server ignores range requests")
	}
	return d, resp.Header, nil
}

// probeLatency returns the best of a few round trips on a warm connection.
func probeLatency(ctx context.Context, s Server) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c := newClient()
	defer c.CloseIdleConnections()
	if _, _, err := ping(ctx, c, s); err != nil {
		return 0, err
	}
	best := time.Duration(0)
	for range 3 {
		d, _, err := ping(ctx, c, s)
		if err != nil {
			break
		}
		if best == 0 || d < best {
			best = d
		}
	}
	if best == 0 {
		return 0, errors.New("no stable reply")
	}
	return best, nil
}

var errFrozen = errors.New("traffic is frozen after the first bytes")

const (
	probeBytes = 1 << 20
	probeTime  = 4 * time.Second
	freezeTime = 2500 * time.Millisecond
)

// probeBulk checks that data really flows. Some networks let a connection
// open and answer, then silently drop everything after the first ~16 KB.
// A slow but moving transfer passes.
func probeBulk(ctx context.Context, s Server) (rate float64, err error) {
	ctx, cancel := context.WithTimeout(ctx, probeTime+6*time.Second)
	defer cancel()
	c := newClient()
	defer c.CloseIdleConnections()
	req, err := newRequest(ctx, http.MethodGet, s.Down, nil)
	if err != nil {
		return 0, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return 0, errors.New(resp.Status)
	}
	frozen := time.AfterFunc(freezeTime, cancel)
	defer frozen.Stop()
	start, buf, n := time.Now(), make([]byte, 32<<10), 0
	for n < probeBytes && time.Since(start) < probeTime {
		k, err := resp.Body.Read(buf)
		if k > 0 {
			n += k
			frozen.Reset(freezeTime)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, errFrozen
		}
	}
	if n < 64<<10 && time.Since(start) < probeTime {
		return 0, errors.New("unexpected short reply") // a block page, not test data
	}
	return float64(n) / time.Since(start).Seconds(), nil
}

// probeUpload checks that the server accepts and confirms a POST.
func probeUpload(ctx context.Context, s Server) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	c := newClient()
	defer c.CloseIdleConnections()
	return post(ctx, c, s, 64<<10, func(int) {})
}

type candidate struct {
	Server
	latency time.Duration
	rate    float64
}

func byLatency(a, b candidate) int { return cmp.Compare(a.latency, b.latency) }

// byPreference puts Cloudflare first, then the nearest: small servers may be
// closer but slower than the link being measured.
func byPreference(a, b candidate) int {
	rank := func(c candidate) int {
		if c.ID == "cloudflare" {
			return 0
		}
		return 1
	}
	return cmp.Or(cmp.Compare(rank(a), rank(b)), byLatency(a, b))
}

// choose picks up to n servers from candidates sorted by latency: different
// operators first, skipping ones much farther or slower than the best.
func choose(cs []candidate, n int) []candidate {
	if len(cs) == 0 {
		return nil
	}
	slices.SortStableFunc(cs, byLatency)
	limit := cs[0].latency*3 + 60*time.Millisecond
	cs = slices.Clone(cs)
	slices.SortStableFunc(cs, byPreference)
	top := 0.0
	for _, c := range cs {
		top = max(top, c.rate)
	}
	var out []candidate
	seen := map[string]bool{}
	for _, c := range cs {
		if len(out) == n {
			break
		}
		if c.latency > limit || seen[c.Operator] || c.rate < top/10 {
			continue
		}
		seen[c.Operator] = true
		out = append(out, c)
	}
	return out
}

// parallel runs f for every index with at most limit running at once.
func parallel(n, limit int, f func(int)) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, limit)
	for i := range n {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			f(i)
		})
	}
	wg.Wait()
}

// Client describes the connection as the outside world sees it.
type Client struct {
	IP        string `json:"ip,omitempty"`
	ISP       string `json:"isp,omitempty"`
	City      string `json:"city,omitempty"`
	Country   string `json:"country,omitempty"`
	Interface string `json:"interface,omitempty"`
	Tunnel    bool   `json:"tunnel"`
}

// lookupClient asks Cloudflare, then any reachable LibreSpeed servers.
func lookupClient(ctx context.Context, alive []candidate) Client {
	var cl Client
	cl.Interface, cl.Tunnel = localInterface()
	c := newClient()
	defer c.CloseIdleConnections()
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	meta := cloudflare()
	meta.Ping = "https://speed.cloudflare.com/__down?bytes=0"
	if _, h, err := ping(cctx, c, meta); err == nil && h.Get("cf-meta-ip") != "" {
		cl.IP = Clean(h.Get("cf-meta-ip"))
		cl.City = Clean(h.Get("cf-meta-city"))
		cl.Country = Clean(h.Get("cf-meta-country"))
		if asn := Clean(h.Get("cf-meta-asn")); asn != "" {
			cl.ISP = "AS" + asn
		}
	}
	// A single chosen server may not know the provider: ask others as well.
	spare, _ := parseLibre(embeddedList)
	for _, s := range spare {
		if s.Operator == "CESNET" || s.Operator == "Turris" || s.Operator == "FS IT-Systeme GmbH" {
			alive = append(alive[:len(alive):len(alive)], candidate{Server: s})
		}
	}
	tries := 0
	for _, s := range alive {
		if s.IPInfo == "" {
			continue
		}
		if tries++; tries > 4 {
			break
		}
		tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		data, err := fetch(tctx, c, s.IPInfo)
		cancel()
		var r struct {
			Text string `json:"processedString"`
		}
		if err != nil || json.Unmarshal(data, &r) != nil {
			continue
		}
		// "1.2.3.4 - AS123 Some ISP, DE"
		ip, isp, _ := strings.Cut(Clean(r.Text), " - ")
		if net.ParseIP(ip) == nil {
			continue
		}
		if cl.IP == "" {
			cl.IP = ip
		}
		if isp != "" && !strings.HasPrefix(isp, "Unknown") {
			if i := strings.LastIndex(isp, ", "); i > 0 {
				if cl.Country == "" {
					cl.Country = isp[i+2:]
				}
				isp = isp[:i]
			}
			cl.ISP = isp
			break
		}
	}
	return cl
}

// localInterface finds the interface of the default route; no packet is sent.
func localInterface() (name string, tunnel bool) {
	conn, err := net.Dial("udp", "1.1.1.1:53")
	if err != nil {
		return "", false
	}
	defer conn.Close()
	local := conn.LocalAddr().(*net.UDPAddr).IP
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(local) {
				return i.Name, i.Flags&net.FlagPointToPoint != 0
			}
		}
	}
	return "", false
}
