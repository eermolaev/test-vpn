package speedtest

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

type Phase int

const (
	Finding Phase = iota
	Latency
	Download
	Upload
	Done
	Failed
)

func (p Phase) String() string {
	return [...]string{"finding servers", "latency", "download", "upload", "done", "failed"}[p]
}

type Status int

const (
	Pending Status = iota
	Alive
	Selected
	Blocked // answers, but the traffic does not flow
	Down
)

// ServerState is a row of the server table.
type ServerState struct {
	Server
	Status  Status
	Latency time.Duration
	Rate    float64 // current bit/s during a transfer
	last    int64
}

// Ping summarizes round trips in milliseconds.
type Ping struct {
	Median float64 `json:"median_ms"`
	Jitter float64 `json:"jitter_ms"`
	Min    float64 `json:"min_ms"`
}

// Result is the outcome of a run; nil fields were not measured.
type Result struct {
	Time          time.Time `json:"time"`
	Client        Client    `json:"client"`
	Idle          *Ping     `json:"latency,omitempty"`
	DownPing      *Ping     `json:"latency_download,omitempty"`
	UpPing        *Ping     `json:"latency_upload,omitempty"`
	Down          *Speed    `json:"download,omitempty"`
	Up            *Speed    `json:"upload,omitempty"`
	DownServers   []string  `json:"download_servers,omitempty"`
	UpServers     []string  `json:"upload_servers,omitempty"`
	DownloadError string    `json:"download_error,omitempty"`
	UploadError   string    `json:"upload_error,omitempty"`
}

// State is everything the interface shows.
type State struct {
	Phase     Phase
	Err       error
	Servers   []ServerState
	Probed    int
	Elapsed   time.Duration // of the current transfer
	Rate      float64       // current bit/s
	DownGraph []float64
	UpGraph   []float64
	Result    Result
}

type Options struct {
	Servers  []Server // empty: all known, chosen automatically
	Duration time.Duration
	NoDown   bool
	NoUp     bool
}

// Run is one test. Poll it with Snapshot.
type Run struct {
	opt Options
	mu  sync.Mutex
	st  State
}

func New(opt Options) *Run {
	if opt.Duration == 0 {
		opt.Duration = 10 * time.Second
	}
	return &Run{opt: opt, st: State{Result: Result{Time: time.Now()}}}
}

func (r *Run) Snapshot() State {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.st
	s.Servers = slices.Clone(s.Servers)
	s.DownGraph = slices.Clone(s.DownGraph)
	s.UpGraph = slices.Clone(s.UpGraph)
	return s
}

func (r *Run) update(f func(*State)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f(&r.st)
}

func (r *Run) setStatus(id string, st Status) {
	r.update(func(s *State) {
		for i := range s.Servers {
			if s.Servers[i].ID == id {
				s.Servers[i].Status = st
			}
		}
	})
}

// Start performs the test and returns when it is over.
func (r *Run) Start(ctx context.Context) error {
	err := r.run(ctx)
	r.update(func(s *State) {
		s.Rate = 0
		if err != nil {
			s.Phase, s.Err = Failed, err
		} else {
			s.Phase = Done
		}
	})
	return err
}

func (r *Run) run(ctx context.Context) error {
	servers := r.opt.Servers
	if len(servers) == 0 {
		servers = Servers(ctx)
	}
	r.update(func(s *State) {
		for _, x := range servers {
			s.Servers = append(s.Servers, ServerState{Server: x})
		}
	})

	alive := r.findAlive(ctx, servers)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if len(alive) == 0 {
		return errors.New("no test server is reachable: check the connection")
	}
	var clientDone sync.WaitGroup
	clientDone.Go(func() {
		c := lookupClient(ctx, alive)
		r.update(func(s *State) { s.Result.Client = c })
	})
	defer clientDone.Wait()

	down, up := r.verify(ctx, alive)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if len(down) == 0 && len(up) == 0 {
		return errors.New("servers answer, but the network blocks the test traffic")
	}
	// The lookup must not run alongside the latency measurement.
	clientDone.Wait()

	pingServer := slices.MinFunc(append(slices.Clone(down), up...), byLatency).Server
	r.update(func(s *State) { s.Phase = Latency })
	idle := r.pinger(ctx, pingServer, 20, 50*time.Millisecond, func(p Ping) {
		r.update(func(s *State) { s.Result.Idle = &p })
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if idle == nil {
		r.update(func(s *State) { s.Result.Idle = nil })
	}

	var firstErr error
	if !r.opt.NoDown {
		firstErr = r.load(ctx, false, down, pingServer)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var upErr error
	if !r.opt.NoUp {
		upErr = r.load(ctx, true, up, pingServer)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	res := r.Snapshot().Result
	if res.Down == nil && res.Up == nil {
		return cmp.Or(firstErr, upErr)
	}
	return nil
}

// findAlive measures the latency of every server and sorts by preference.
func (r *Run) findAlive(ctx context.Context, servers []Server) []candidate {
	var mu sync.Mutex
	var alive []candidate
	parallel(len(servers), 16, func(i int) {
		d, err := probeLatency(ctx, servers[i])
		r.update(func(s *State) {
			s.Probed++
			s.Servers[i].Status, s.Servers[i].Latency = Alive, d
			if err != nil {
				s.Servers[i].Status = Down
			}
		})
		if err == nil {
			mu.Lock()
			alive = append(alive, candidate{Server: servers[i], latency: d})
			mu.Unlock()
		}
	})
	slices.SortFunc(alive, byPreference)
	return alive
}

// verify checks the nearest servers with real traffic, a few at a time, until
// there are enough working ones in each direction.
func (r *Run) verify(ctx context.Context, alive []candidate) (down, up []candidate) {
	const want, batch = 4, 4
	var okDown, okUp []candidate
	for i := 0; i < len(alive) && ctx.Err() == nil; i += batch {
		enoughDown := r.opt.NoDown || len(choose(okDown, want)) >= 3
		enoughUp := r.opt.NoUp || len(choose(okUp, want)) >= 2
		if (enoughDown && enoughUp) || i >= 6*batch && len(okDown) > 0 && len(okUp) > 0 {
			break
		}
		part := alive[i:min(i+batch, len(alive))]
		var mu sync.Mutex
		parallel(len(part), batch, func(j int) {
			c := part[j]
			var err error
			if c.rate, err = probeBulk(ctx, c.Server); err != nil {
				r.setStatus(c.ID, Blocked)
				return
			}
			upOK := c.Up != "" && !r.opt.NoUp && probeUpload(ctx, c.Server) == nil
			mu.Lock()
			defer mu.Unlock()
			okDown = append(okDown, c)
			if upOK {
				okUp = append(okUp, c)
			}
		})
	}
	return choose(okDown, want), choose(okUp, want)
}

// pinger takes n samples (n <= 0: until ctx ends) and reports as it goes.
func (r *Run) pinger(ctx context.Context, srv Server, n int, gap time.Duration, report func(Ping)) *Ping {
	c := newClient()
	defer c.CloseIdleConnections()
	ping(ctx, c, srv) // opens the connection; not a sample
	var ms []float64
	var last *Ping
	for i := 0; (n <= 0 || i < n) && ctx.Err() == nil; i++ {
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		d, _, err := ping(pctx, c, srv)
		cancel()
		if err == nil {
			ms = append(ms, float64(d.Microseconds())/1000)
			p := summarize(ms)
			last = &p
			report(p)
		} else if ctx.Err() == nil {
			ping(ctx, c, srv) // reopen
		}
		select {
		case <-ctx.Done():
		case <-time.After(gap):
		}
	}
	return last
}

func summarize(ms []float64) Ping {
	jitter := 0.0
	for i := 1; i < len(ms); i++ {
		jitter += max(ms[i]-ms[i-1], ms[i-1]-ms[i])
	}
	if len(ms) > 1 {
		jitter /= float64(len(ms) - 1)
	}
	s := slices.Sorted(slices.Values(ms))
	med := s[len(s)/2]
	if len(s)%2 == 0 {
		med = (med + s[len(s)/2-1]) / 2
	}
	return Ping{Median: med, Jitter: jitter, Min: s[0]}
}

// load runs one direction with a latency probe alongside.
func (r *Run) load(ctx context.Context, up bool, cs []candidate, pingServer Server) error {
	phase := Download
	if up {
		phase = Upload
	}
	var servers []Server
	var names []string
	for _, c := range cs {
		servers = append(servers, c.Server)
		names = append(names, c.Operator+", "+c.Name)
	}
	r.update(func(s *State) {
		s.Phase, s.Rate, s.Elapsed = phase, 0, 0
		for i := range s.Servers {
			x := &s.Servers[i]
			x.Rate, x.last = 0, 0
			if x.Status == Selected {
				x.Status = Alive
			}
			if slices.ContainsFunc(cs, func(c candidate) bool { return c.ID == x.ID }) {
				x.Status = Selected
			}
		}
	})
	var sp Speed
	err := errors.New("no server in reach accepts it")
	if len(servers) > 0 {
		pctx, stop := context.WithCancel(ctx)
		var wg sync.WaitGroup
		wg.Go(func() {
			// Let the load build up first.
			select {
			case <-pctx.Done():
				return
			case <-time.After(time.Second):
			}
			r.pinger(pctx, pingServer, 0, 200*time.Millisecond, func(p Ping) {
				r.update(func(s *State) {
					if up {
						s.Result.UpPing = &p
					} else {
						s.Result.DownPing = &p
					}
				})
			})
		})
		sp, err = runTransfer(ctx, up, servers, r.opt.Duration, func(p progress) { r.progress(up, p) })
		stop()
		wg.Wait()
	}
	r.update(func(s *State) {
		s.Rate = 0
		for i := range s.Servers {
			s.Servers[i].Rate = 0
		}
		switch {
		case err != nil && up:
			s.Result.UploadError = err.Error()
		case err != nil:
			s.Result.DownloadError = err.Error()
		case up:
			s.Result.Up, s.Result.UpServers = &sp, names
		default:
			s.Result.Down, s.Result.DownServers = &sp, names
		}
	})
	return err
}

func (r *Run) progress(up bool, p progress) {
	r.update(func(s *State) {
		s.Rate, s.Elapsed = p.rate*8, p.elapsed
		if up {
			s.UpGraph = append(s.UpGraph, s.Rate)
		} else {
			s.DownGraph = append(s.DownGraph, s.Rate)
		}
		for _, t := range p.targets {
			for i := range s.Servers {
				if x := &s.Servers[i]; x.ID == t.ID {
					b := t.bytes.Load()
					inst := float64(b-x.last) * 8 / tick.Seconds()
					x.last = b
					x.Rate += (inst - x.Rate) * 0.15
				}
			}
		}
	})
}
