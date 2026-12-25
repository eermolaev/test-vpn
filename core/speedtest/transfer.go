package speedtest

import (
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const (
	tick       = 100 * time.Millisecond
	maxStreams = 24
	minChunk   = 64 << 10
	maxChunk   = 20 << 20
	drainTime  = 4 * time.Second
	stallTime  = 4 * time.Second
)

var noise = func() []byte { // incompressible, so VPN compression cannot help
	b := make([]byte, 1<<20)
	r := rand.NewChaCha8([32]byte{1})
	r.Read(b)
	return b
}()

type noiseReader struct {
	left  int
	off   int
	count func(int)
}

func (r *noiseReader) Read(p []byte) (int, error) {
	if r.left == 0 {
		return 0, io.EOF
	}
	n := copy(p[:min(len(p), r.left)], noise[r.off:])
	r.off = (r.off + n) % len(noise)
	r.left -= n
	r.count(n)
	return n, nil
}

func post(ctx context.Context, c *http.Client, s Server, size int, count func(int)) error {
	req, err := newRequest(ctx, http.MethodPost, s.Up, &noiseReader{left: size, count: count})
	if err != nil {
		return err
	}
	req.ContentLength = int64(size)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 != 2 {
		return errors.New(resp.Status)
	}
	return nil
}

// target is a server in use during a transfer.
type target struct {
	Server
	bytes   atomic.Int64
	streams atomic.Int32

	mu    sync.Mutex
	fails int
	until time.Time // cooling down after errors
}

func (t *target) result(err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err == nil {
		t.fails = 0
		return
	}
	t.fails = min(t.fails+1, 4)
	t.until = time.Now().Add(500 * time.Millisecond << t.fails)
}

func (t *target) cooling() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return time.Now().Before(t.until)
}

// confirmed is an upload the server has acknowledged in full.
type confirmed struct {
	start, end time.Time
	bytes      int
}

type transfer struct {
	up       bool
	client   *http.Client
	targets  []*target
	total    atomic.Int64
	deadline time.Time

	mu    sync.Mutex
	posts []confirmed
	open  map[int]time.Time // uploads in flight, by stream
}

// pick returns home, or the server with the fewest streams if home is failing.
func (t *transfer) pick(home *target) *target {
	if !home.cooling() {
		return home
	}
	var best *target
	for _, s := range t.targets {
		if !s.cooling() && (best == nil || s.streams.Load() < best.streams.Load()) {
			best = s
		}
	}
	return best
}

func (t *transfer) stream(ctx context.Context, id int, home *target) {
	chunk := minChunk
	for ctx.Err() == nil {
		s := t.pick(home)
		if s == nil {
			select {
			case <-ctx.Done():
			case <-time.After(200 * time.Millisecond):
			}
			continue
		}
		s.streams.Add(1)
		var err error
		if t.up {
			chunk, err = t.upload(ctx, id, s, chunk)
		} else {
			err = t.download(ctx, s)
		}
		s.streams.Add(-1)
		if ctx.Err() == nil {
			s.result(err)
		}
	}
}

func (t *transfer) download(ctx context.Context, s *target) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := newRequest(ctx, http.MethodGet, s.Down, nil)
	if err != nil {
		return err
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return errors.New(resp.Status)
	}
	stall := time.AfterFunc(stallTime, cancel)
	defer stall.Stop()
	buf := make([]byte, 128<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			s.bytes.Add(int64(n))
			t.total.Add(int64(n))
			stall.Reset(stallTime)
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// upload sends one chunk and returns the size of the next: about a second of
// traffic, so that confirmations keep coming at any speed.
func (t *transfer) upload(ctx context.Context, id int, s *target, chunk int) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	start := time.Now()
	t.mu.Lock()
	t.open[id] = start
	t.mu.Unlock()
	err := post(ctx, t.client, s.Server, chunk, func(n int) {
		s.bytes.Add(int64(n))
		t.total.Add(int64(n))
	})
	end := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.open, id)
	if err != nil {
		return max(chunk/2, minChunk), err
	}
	t.posts = append(t.posts, confirmed{start, end, chunk})
	next := int(float64(chunk) / end.Sub(start).Seconds())
	return min(max(next, minChunk), chunk*4, maxChunk), nil
}

// drained reports whether every upload begun before the deadline has ended.
func (t *transfer) drained() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, at := range t.open {
		if at.Before(t.deadline) {
			return false
		}
	}
	return true
}

// confirmedRate is the acknowledged upload rate within [from, to]. Bytes the
// sender has merely buffered (in the kernel or a VPN client) do not count.
func confirmedRate(posts []confirmed, from, to time.Time) float64 {
	sum := 0.0
	for _, p := range posts {
		a, b := p.start, p.end
		if a.Before(from) {
			a = from
		}
		if b.After(to) {
			b = to
		}
		if d := b.Sub(a); d > 0 {
			sum += float64(p.bytes) * d.Seconds() / p.end.Sub(p.start).Seconds()
		}
	}
	return sum / to.Sub(from).Seconds()
}

// Speed is a transfer result in bits per second.
type Speed struct {
	Bps   float64 `json:"bps"`
	Peak  float64 `json:"peak_bps"`
	Bytes int64   `json:"bytes"`
	// Rising: the speed was still growing at the end, so the link can do more.
	Rising bool `json:"still_rising,omitempty"`
}

const (
	extendStep = 3 * time.Second
	maxExtend  = 12 * time.Second
)

type sample struct {
	at    time.Time
	bytes int64
}

// rising reports whether the speed keeps growing over the last window: each
// third must be clearly faster than the one before, so noise does not count.
func rising(samples []sample, window time.Duration) bool {
	n := int(window/tick) / 3
	if n == 0 || len(samples) < 3*n+1 {
		return false
	}
	var part [3]float64
	for i := range part {
		end := len(samples) - 1 - (2-i)*n
		a, b := samples[end-n], samples[end]
		part[i] = float64(b.bytes-a.bytes) / b.at.Sub(a.at).Seconds()
	}
	return part[1] > part[0]*1.1 && part[2] > part[1]*1.1 && part[2] > part[0]*1.3
}

type progress struct {
	rate    float64 // bytes/s, smoothed
	elapsed time.Duration
	targets []*target
}

// runTransfer loads the link for dur. It starts with two streams per server
// and adds more to the most productive one while the speed keeps growing; the
// result is the mean over the steady part, without the ramp-up. If the speed is
// still growing at the end, the test goes on for up to maxExtend and only its
// last part counts.
func runTransfer(ctx context.Context, up bool, servers []Server, dur time.Duration, report func(progress)) (Speed, error) {
	ctx, cancel := context.WithCancel(ctx)
	t := &transfer{up: up, client: newClient(), open: map[int]time.Time{}}
	defer t.client.CloseIdleConnections()
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	streams := 0
	add := func(s *target) {
		id := streams
		streams++
		wg.Go(func() { t.stream(ctx, id, s) })
	}
	start := time.Now()
	t.deadline = start.Add(dur)
	for _, s := range servers {
		t.targets = append(t.targets, &target{Server: s})
	}
	for _, s := range t.targets {
		add(s)
		add(s)
	}

	samples := []sample{{start, 0}}
	since := func(d time.Duration) float64 { // mean rate over the last d
		last := samples[len(samples)-1]
		first := samples[max(0, len(samples)-1-int(d/tick))]
		if s := last.at.Sub(first.at).Seconds(); s > 0 {
			return float64(last.bytes-first.bytes) / s
		}
		return 0
	}
	steady := start.Add(min(2*time.Second, dur/3))
	latest := start.Add(dur / 2) // the ramp-up may take no more than half
	nextRamp, prev, peak := start.Add(1500*time.Millisecond), 0.0, 0.0
	growing := false
	tk := time.NewTicker(tick)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return Speed{}, ctx.Err()
		case <-tk.C:
		}
		now := time.Now()
		if now.After(t.deadline) {
			growing = rising(samples, min(dur*3/5, 6*time.Second))
			if !growing || t.deadline.Sub(start) >= dur+maxExtend {
				break
			}
			t.deadline = t.deadline.Add(extendStep)
		}
		samples = append(samples, sample{now, t.total.Load()})
		if now.After(steady) {
			peak = max(peak, since(time.Second))
		}
		report(progress{since(500 * time.Millisecond), now.Sub(start), t.targets})
		if now.After(nextRamp) && now.Before(latest) && streams < maxStreams {
			rate := since(700 * time.Millisecond)
			if rate <= prev*1.08 {
				nextRamp = latest // no gain: the link is full
				continue
			}
			prev = rate
			best, bestRate := t.targets[0], 0.0
			for _, s := range t.targets {
				if r := float64(s.bytes.Load()) / float64(max(1, s.streams.Load())); r > bestRate && !s.cooling() {
					best, bestRate = s, r
				}
			}
			for range min(4, maxStreams-streams) {
				add(best)
			}
			nextRamp = now.Add(time.Second)
			if s := now.Add(700 * time.Millisecond); s.After(steady) {
				steady = s
			}
		}
	}

	if t.deadline.Sub(start) > dur {
		steady = t.deadline.Add(-extendStep)
	}
	res := Speed{Bytes: t.total.Load(), Peak: peak * 8, Rising: growing}
	if up {
		// Keep the load on until the server confirms what is in flight.
		for limit := t.deadline.Add(drainTime); time.Now().Before(limit) && !t.drained(); {
			select {
			case <-ctx.Done():
				return Speed{}, ctx.Err()
			case <-time.After(20 * time.Millisecond):
			}
		}
		t.mu.Lock()
		res.Bps = confirmedRate(t.posts, steady, t.deadline) * 8
		t.mu.Unlock()
		res.Bytes = t.total.Load()
		res.Peak = max(res.Peak, res.Bps)
	} else {
		first := samples[0]
		for _, s := range samples {
			if s.at.After(steady) {
				break
			}
			first = s
		}
		last := samples[len(samples)-1]
		if s := last.at.Sub(first.at).Seconds(); s > 0 {
			res.Bps = float64(last.bytes-first.bytes) / s * 8
		}
	}
	if res.Bps == 0 {
		return res, errors.New("no data got through")
	}
	return res, nil
}
