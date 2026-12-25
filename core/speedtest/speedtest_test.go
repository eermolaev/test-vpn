package speedtest

import (
	"context"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// link is a shared bottleneck of a fixed rate.
type link struct {
	mu   sync.Mutex
	next time.Time
	bps  float64
}

func (l *link) wait(n int) {
	l.mu.Lock()
	now := time.Now()
	if l.next.Before(now) {
		l.next = now
	}
	l.next = l.next.Add(time.Duration(float64(n) * 8 / l.bps * 1e9))
	d := l.next.Sub(now)
	l.mu.Unlock()
	time.Sleep(d)
}

func fakeServer(t *testing.T, id string, l *link, freeze bool) Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	mux.HandleFunc("/down", func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 8<<10)
		for i := 0; i < 50<<20/len(buf); i++ {
			if freeze && i == 2 {
				w.(http.Flusher).Flush()
				<-r.Context().Done()
				return
			}
			l.wait(len(buf))
			if _, err := w.Write(buf); err != nil {
				return
			}
		}
	})
	mux.HandleFunc("/up", func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 8<<10)
		for {
			n, err := r.Body.Read(buf)
			l.wait(n)
			if err != nil {
				return
			}
		}
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return Server{ID: id, Name: id, Operator: id, Down: s.URL + "/down", Up: s.URL + "/up", Ping: s.URL + "/ping"}
}

func near(t *testing.T, what string, got, want float64) {
	t.Helper()
	if math.Abs(got-want)/want > 0.12 {
		t.Errorf("%s = %.1f Mbps, want about %.1f", what, got/1e6, want/1e6)
	}
}

func TestMeasuresKnownRateAndSkipsFrozenServer(t *testing.T) {
	t.Parallel()
	for _, mbps := range []float64{4, 80} {
		l := &link{bps: mbps * 1e6}
		dead := Server{ID: "dead", Operator: "dead", Down: "http://127.0.0.1:1/", Up: "http://127.0.0.1:1/", Ping: "http://127.0.0.1:1/"}
		r := New(Options{Duration: 5 * time.Second, Servers: []Server{
			fakeServer(t, "frozen", l, true), dead, fakeServer(t, "a", l, false), fakeServer(t, "b", l, false)}})
		if err := r.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		s := r.Snapshot()
		if s.Servers[0].Status != Blocked || s.Servers[1].Status != Down {
			t.Errorf("statuses: %v %v", s.Servers[0].Status, s.Servers[1].Status)
		}
		if s.Result.Down == nil || s.Result.Up == nil || s.Result.Idle == nil {
			t.Fatalf("incomplete result: %+v", s.Result)
		}
		near(t, "download", s.Result.Down.Bps, mbps*1e6)
		near(t, "upload", s.Result.Up.Bps, mbps*1e6)
	}
}

func TestNothingReachable(t *testing.T) {
	t.Parallel()
	r := New(Options{Servers: []Server{{ID: "x", Ping: "http://127.0.0.1:1/"}}})
	if r.Start(context.Background()) == nil || r.Snapshot().Phase != Failed {
		t.Error("want a failure")
	}
}

func TestConfirmedRateCountsOnlyTheWindow(t *testing.T) {
	t0 := time.Now()
	at := func(s float64) time.Time { return t0.Add(time.Duration(s * 1e9)) }
	got := confirmedRate([]confirmed{{at(0), at(2), 200}, {at(2), at(4), 200}, {at(5), at(6), 999}}, at(1), at(3))
	if math.Abs(got-100) > 1e-6 {
		t.Errorf("got %v, want 100", got)
	}
}

func TestChoosePrefersDifferentOperators(t *testing.T) {
	c := func(id, op string, ms int, rate float64) candidate {
		return candidate{Server{ID: id, Operator: op}, time.Duration(ms) * time.Millisecond, rate}
	}
	got := choose([]candidate{c("far", "z", 900, 9), c("a1", "a", 10, 9), c("a2", "a", 11, 9), c("slow", "s", 12, 0.1), c("b", "b", 20, 9)}, 4)
	if len(got) != 2 || got[0].ID != "a1" || got[1].ID != "b" {
		t.Errorf("got %+v", got)
	}
}

func TestEmbeddedList(t *testing.T) {
	l, err := parseLibre(embeddedList)
	if err != nil || len(l) < 20 {
		t.Fatalf("%d servers, %v", len(l), err)
	}
}

func TestChooseKeepsCloudflareUnlessFarOrSlow(t *testing.T) {
	c := func(id string, ms int, rate float64) candidate {
		return candidate{Server: Server{ID: id, Operator: id}, latency: time.Duration(ms) * time.Millisecond, rate: rate}
	}
	has := func(cs []candidate) bool {
		for _, x := range cs {
			if x.ID == "cloudflare" {
				return true
			}
		}
		return false
	}
	near := []candidate{c("a", 10, 9), c("b", 11, 9), c("c", 12, 9)}
	if !has(choose(append(near[:3:3], c("cloudflare", 40, 9)), 3)) {
		t.Error("a working Cloudflare must be used")
	}
	if has(choose(append(near[:3:3], c("cloudflare", 400, 9)), 3)) {
		t.Error("a far Cloudflare must be skipped")
	}
	if has(choose(append(near[:3:3], c("cloudflare", 40, 0.1)), 3)) {
		t.Error("a throttled Cloudflare must be skipped")
	}
}

// ramp raises the link speed linearly from 4 Mbps to top over d.
func (l *link) ramp(ctx context.Context, top float64, d time.Duration) {
	start := time.Now()
	for ctx.Err() == nil {
		f := min(1, time.Since(start).Seconds()/d.Seconds())
		l.mu.Lock()
		l.bps = 4e6 + (top-4e6)*f
		l.mu.Unlock()
		time.Sleep(50 * time.Millisecond)
	}
}

func TestExtendsWhileTheSpeedGrows(t *testing.T) {
	for _, up := range []bool{false, true} {
		t.Run(map[bool]string{false: "download", true: "upload"}[up], func(t *testing.T) {
			t.Parallel()
			l := &link{bps: 4e6}
			srv := fakeServer(t, "a", l, false)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go l.ramp(ctx, 40e6, 6*time.Second)
			start := time.Now()
			sp, err := runTransfer(ctx, up, []Server{srv}, 5*time.Second, func(progress) {})
			if err != nil {
				t.Fatal(err)
			}
			if time.Since(start) < 7*time.Second || sp.Rising {
				t.Errorf("took %v, rising %v", time.Since(start), sp.Rising)
			}
			near(t, "speed", sp.Bps, 40e6)
		})
	}
}

func TestRising(t *testing.T) {
	mk := func(rate func(i int) float64) []sample {
		s := []sample{{time.Unix(0, 0), 0}}
		for i := range 60 {
			p := s[len(s)-1]
			s = append(s, sample{p.at.Add(tick), p.bytes + int64(rate(i))})
		}
		return s
	}
	if !rising(mk(func(i int) float64 { return 1000 + 100*float64(i) }), 6*time.Second) {
		t.Error("growth is not detected")
	}
	if rising(mk(func(i int) float64 { return 1000 + 600*float64(i%7) }), 6*time.Second) {
		t.Error("noise is taken for growth")
	}
	if rising(mk(func(i int) float64 { return 1000 })[:20], 6*time.Second) {
		t.Error("too few samples")
	}
}
