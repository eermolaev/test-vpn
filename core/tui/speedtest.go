package tui

import (
	"context"
	"slices"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/eermolaev/test-vpn/core/speedtest"
)

type speedTickMsg struct{ view *speedView }
type speedDoneMsg struct {
	run *speedtest.Run
	err error
}

// speedView is the speed test screen. It runs on its own (testvpn speed) or
// over the dashboard, which then gets closed set instead of a quit.
type speedView struct {
	embedded, closed bool

	opt    speedtest.Options // as given on the command line
	run    *speedtest.Run
	cancel context.CancelFunc
	st     speedtest.State
	hist   []speedtest.Result

	w, h   int
	bytes  bool
	hideIP bool
	frame  int
	sel    string // ID of the selected server, "" for none
	only   string // name of the single server under test
	note   string
}

func newSpeedView(opt speedtest.Options, bytes, embedded bool) *speedView {
	return &speedView{opt: opt, bytes: bytes, embedded: embedded, hist: speedtest.LoadHistory()}
}

// RunSpeedTest shows the speed test screen until the user quits.
func RunSpeedTest(opt speedtest.Options, bytes bool) error {
	m := newSpeedView(opt, bytes, false)
	_, err := tea.NewProgram(m).Run()
	m.stop()
	return err
}

func (m *speedView) stop() {
	if m.cancel != nil {
		m.cancel()
	}
}

func (m *speedView) start(opt speedtest.Options) tea.Cmd {
	m.stop()
	ctx, cancel := context.WithCancel(context.Background())
	run := speedtest.New(opt)
	m.run, m.cancel, m.st, m.note = run, cancel, run.Snapshot(), ""
	return func() tea.Msg { return speedDoneMsg{run, run.Start(ctx)} }
}

func (m *speedView) tick() tea.Cmd {
	return tea.Tick(100*time.Millisecond, func(time.Time) tea.Msg { return speedTickMsg{m} })
}

func (m *speedView) Init() tea.Cmd { return tea.Batch(m.start(m.opt), m.tick()) }

func (m *speedView) running() bool { return m.st.Phase < speedtest.Done }

func (m *speedView) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
	case speedTickMsg:
		if msg.view != m {
			return m, nil // of a closed screen
		}
		m.frame++
		m.st = m.run.Snapshot()
		return m, m.tick()
	case speedDoneMsg:
		if msg.run != m.run {
			return m, nil // replaced by a newer test
		}
		m.st = m.run.Snapshot()
		if msg.err == nil {
			if err := speedtest.AppendHistory(m.st.Result); err != nil {
				m.note = "history not saved: " + err.Error()
			}
			m.hist = append(m.hist, m.st.Result)
		}
	case tea.KeyPressMsg:
		return m, m.key(keyName(msg))
	}
	return m, nil
}

func (m *speedView) key(k string) tea.Cmd {
	switch k {
	case "q", "ctrl+c":
		m.stop()
		if m.embedded && k == "q" {
			m.closed = true
			return nil
		}
		return tea.Quit
	case "r":
		m.only = ""
		return m.start(m.opt)
	case "s":
		if m.running() {
			m.stop()
		}
	case "u":
		m.bytes = !m.bytes
	case "i":
		m.hideIP = !m.hideIP
	case "esc":
		if m.sel == "" && m.embedded {
			m.stop()
			m.closed = true
		}
		m.sel = ""
	case "up", "k":
		m.move(-1)
	case "down", "j":
		m.move(1)
	case "enter":
		for _, s := range m.st.Servers {
			if s.ID == m.sel {
				opt := m.opt
				opt.Servers = []speedtest.Server{s.Server}
				m.only, m.sel = s.Operator+", "+s.Name, ""
				return m.start(opt)
			}
		}
	}
	return nil
}

func (m *speedView) move(d int) {
	rows := sortedServers(m.st.Servers)
	if len(rows) == 0 {
		return
	}
	i := slices.IndexFunc(rows, func(s speedtest.ServerState) bool { return s.ID == m.sel })
	if i < 0 {
		i = 0
	} else {
		i = min(max(i+d, 0), len(rows)-1)
	}
	m.sel = rows[i].ID
}
