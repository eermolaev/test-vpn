// Package speedtest measures latency, download and upload speed against several
// independent networks at once, so that a block in one country or one network
// does not break or skew the result.
package speedtest

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
)

// Server is one measurement target. Up is empty for download-only servers.
type Server struct {
	ID       string
	Name     string // location
	Operator string // servers of one operator share its fate when blocked
	Down     string
	Up       string
	Ping     string
	IPInfo   string // LibreSpeed getIP endpoint, optional
}

//go:embed librespeed.json
var embeddedList []byte

const (
	listURL   = "https://librespeed.org/backend-servers/servers.php"
	userAgent = "netspeed/0.2.0"
)

func cloudflare() Server {
	return Server{
		ID: "cloudflare", Name: "nearest edge", Operator: "Cloudflare",
		Down: "https://speed.cloudflare.com/__down?bytes=50000000",
		Up:   "https://speed.cloudflare.com/__up",
		Ping: "https://speed.cloudflare.com/cdn-cgi/trace",
	}
}

// Large public files; they cover regions with no LibreSpeed server and
// countries where foreign networks are throttled.
func files() []Server {
	f := func(id, name, op, u string) Server {
		return Server{ID: id, Name: name, Operator: op, Down: u, Ping: u}
	}
	return []Server{
		f("selectel", "Saint Petersburg, Russia", "Selectel", "https://speedtest.selectel.ru/1GB"),
		f("yandex", "Moscow, Russia", "Yandex", "https://mirror.yandex.ru/ubuntu/ls-lR.gz"),
		f("arvan", "Iran", "ArvanCloud", "https://mirror.arvancloud.ir/debian/ls-lR.gz"),
		f("aliyun", "China", "Alibaba", "https://mirrors.aliyun.com/debian/ls-lR.gz"),
		f("tuna", "Beijing, China", "Tsinghua", "https://mirrors.tuna.tsinghua.edu.cn/debian/ls-lR.gz"),
		f("hetzner-de", "Falkenstein, Germany", "Hetzner", "https://fsn1-speed.hetzner.com/1GB.bin"),
		f("hetzner-us-east", "Ashburn, USA", "Hetzner", "https://ash-speed.hetzner.com/1GB.bin"),
		f("hetzner-us-west", "Hillsboro, USA", "Hetzner", "https://hil-speed.hetzner.com/1GB.bin"),
		f("hetzner-sg", "Singapore", "Hetzner", "https://sin-speed.hetzner.com/1GB.bin"),
		f("ovh-fr", "France", "OVH", "https://proof.ovh.net/files/1Gb.dat"),
		f("ovh-ca", "Canada", "OVH", "https://proof.ovh.ca/files/1Gb.dat"),
		f("ovh-sg", "Singapore", "OVH", "https://sgp.proof.ovh.net/files/1Gb.dat"),
		f("ovh-in", "Mumbai, India", "OVH", "https://bom.proof.ovh.net/files/1Gb.dat"),
		f("ovh-au", "Sydney, Australia", "OVH", "https://syd.proof.ovh.net/files/1Gb.dat"),
	}
}

type libreEntry struct {
	ID      int    `json:"id"`
	Name    string `json:"name"`
	Server  string `json:"server"`
	DL      string `json:"dlURL"`
	UL      string `json:"ulURL"`
	Ping    string `json:"pingURL"`
	GetIP   string `json:"getIpURL"`
	Sponsor string `json:"sponsorName"`
}

func parseLibre(data []byte) ([]Server, error) {
	var list []libreEntry
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, err
	}
	var out []Server
	for _, e := range list {
		base := e.Server
		if strings.HasPrefix(base, "//") {
			base = "https:" + base
		}
		if !strings.HasPrefix(base, "https://") || e.DL == "" || e.UL == "" || e.Ping == "" {
			continue
		}
		name, op := Clean(e.Name), Clean(e.Sponsor)
		if op == "" {
			op = name
		} else {
			name = strings.TrimSpace(strings.TrimSuffix(name, "("+op+")"))
		}
		out = append(out, libre(fmt.Sprintf("libre-%d", e.ID), name, op, base, e.DL, e.UL, e.Ping, e.GetIP))
	}
	if len(out) == 0 {
		return nil, errors.New("empty server list")
	}
	return out, nil
}

func libre(id, name, op, base, dl, ul, ping, getIP string) Server {
	base = strings.TrimRight(base, "/") + "/"
	s := Server{ID: id, Name: name, Operator: op,
		Down: base + dl + "?ckSize=50", Up: base + ul, Ping: base + ping}
	if getIP != "" {
		s.IPInfo = base + getIP + "?isp=true"
	}
	return s
}

// Custom builds a server from the URL of any LibreSpeed instance.
func Custom(raw string) (Server, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return Server{}, fmt.Errorf("invalid server URL %q", raw)
	}
	return libre("custom", u.Host, "custom", strings.TrimRight(raw, "/"),
		"backend/garbage.php", "backend/empty.php", "backend/empty.php", "backend/getIP.php"), nil
}

// Servers returns every known target. The LibreSpeed list is refreshed online
// when possible; the embedded copy is used where librespeed.org is blocked.
func Servers(ctx context.Context) []Server {
	libreList, _ := parseLibre(embeddedList)
	ctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	if data, err := fetch(ctx, newClient(), listURL); err == nil {
		if l, err := parseLibre(data); err == nil {
			libreList = l
		}
	}
	return append(append([]Server{cloudflare()}, libreList...), files()...)
}

// Match filters servers by ID, location or operator.
func Match(all []Server, q string) []Server {
	q = strings.ToLower(q)
	var out []Server
	for _, s := range all {
		if s.ID == q {
			return []Server{s}
		}
		if strings.Contains(strings.ToLower(s.ID+" "+s.Name+" "+s.Operator), q) {
			out = append(out, s)
		}
	}
	return out
}

func fetch(ctx context.Context, c *http.Client, u string) ([]byte, error) {
	req, err := newRequest(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New(resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

// Clean strips control characters: remote text goes to the terminal.
func Clean(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s))
}
