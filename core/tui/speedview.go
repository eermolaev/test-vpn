package tui

import (
	"cmp"
	"fmt"
	"image/color"
	"slices"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/eermolaev/test-vpn/core/speedtest"
)

const speedMinW, speedMinH = 60, 20

var (
	stDown = fg(lipgloss.Color("#5fafff")).Bold(true)
	stUp   = fg(lipgloss.Color("#ffaf5f")).Bold(true)
	stSel  = lipgloss.NewStyle().Background(colSelected)
	boxUp  = lipgloss.Color("#87785f")
)

func (m *speedView) View() tea.View {
	v := tea.NewView(m.render())
	v.AltScreen = true
	v.WindowTitle = "TestVPN speed test"
	return v
}

func (m *speedView) render() string {
	w, h := m.w, m.h
	if w == 0 {
		return ""
	}
	if w < speedMinW || h < speedMinH {
		return fmt.Sprintf("Window too small: %d×%d, need %d×%d\n↓ %s  ↑ %s", w, h, speedMinW, speedMinH,
			m.speed(m.st.Result.Down), m.speed(m.st.Result.Up))
	}
	const infoH = 6
	graphH := max(6, (h-infoH-1)/2)
	lowH := h - infoH - 1 - graphH
	left := w / 2
	pingW := min(46, left)
	return joinV(
		joinH(m.infoBox(w-pingW, infoH), m.pingBox(pingW, infoH)),
		joinH(m.speedBox(false, left, graphH), m.speedBox(true, w-left, graphH)),
		m.lower(w, lowH),
		m.footer(w))
}

func (m *speedView) lower(w, h int) string {
	if w < 100 {
		return m.serverBox(w, h)
	}
	hw := 46
	return joinH(m.serverBox(w-hw, h), m.historyBox(hw, h))
}

func (m *speedView) infoBox(w, h int) string {
	c := m.st.Result.Client
	place := strings.Trim(c.City+", "+c.Country, ", ")
	ip := c.IP
	if m.hideIP && ip != "" {
		ip = "hidden"
	}
	via := c.Interface
	if c.Tunnel {
		via += stWarn.Render(" VPN tunnel")
	}
	row := func(k, v string) string { return " " + stDim.Render(fit(k, 10)) + v }
	or := func(s string) string {
		if s != "" {
			return s
		}
		if m.running() {
			return stDim.Render("…")
		}
		return stDim.Render("unknown")
	}
	body := []string{
		row("status", m.status()),
		row("provider", stMain.Render(c.ISP)),
		row("location", or(place)),
		row("address", or(strings.TrimSpace(ip+"  "+via))),
	}
	if c.ISP == "" {
		body[1] = row("provider", or(""))
	}
	return box("speed test", "", body, w, h, boxExit)
}

func (m *speedView) status() string {
	spin := string([]rune("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")[m.frame%10]) + " "
	switch m.st.Phase {
	case speedtest.Finding:
		if n := len(m.st.Servers); n > 0 && m.st.Probed == n {
			return stWarn.Render(spin + "checking that traffic flows")
		} else if n > 0 {
			return stWarn.Render(fmt.Sprintf("%sfinding servers %d/%d", spin, m.st.Probed, n))
		}
		return stWarn.Render(spin + "finding servers")
	case speedtest.Failed:
		if m.st.Err != nil && strings.Contains(m.st.Err.Error(), "context canceled") {
			return stWarn.Render("stopped")
		}
		return stBad.Render(fmt.Sprint(m.st.Err))
	case speedtest.Done:
		return stOK.Render("✓ done")
	}
	return stWarn.Render(spin + "measuring " + m.st.Phase.String())
}

func (m *speedView) pingBox(w, h int) string {
	r := m.st.Result
	row := func(name string, p *speedtest.Ping) string {
		s := " " + stDim.Render(fit(name, 10))
		if p == nil {
			return s + stDim.Render("—")
		}
		st := stOK
		if p.Median > 150 {
			st = stBad
		} else if p.Median > 60 {
			st = stWarn
		}
		return s + st.Render(fit(fmt.Sprintf("%.0f ms", p.Median), 9)) + stDim.Render(fmt.Sprintf("jitter %.1f", p.Jitter))
	}
	body := []string{row("idle", r.Idle), row("download", r.DownPing), row("upload", r.UpPing)}
	if r.Idle != nil && (r.DownPing != nil || r.UpPing != nil) && !m.running() {
		worst := 0.0
		for _, p := range []*speedtest.Ping{r.DownPing, r.UpPing} {
			if p != nil {
				worst = max(worst, p.Median-r.Idle.Median)
			}
		}
		text, st := "low: calls and games stay smooth", stOK
		if worst > 200 {
			text, st = "high: lags while the link is busy", stBad
		} else if worst > 60 {
			text, st = "moderate", stWarn
		}
		body = append(body, " "+stDim.Render(fit("bloat", 10))+st.Render(text))
	}
	return box("latency", "", body, w, h, boxTrans)
}

func (m *speedView) speed(s *speedtest.Speed) string {
	if s == nil {
		return "—"
	}
	return Rate(s.Bps, m.bytes)
}

func (m *speedView) speedBox(up bool, w, h int) string {
	r := m.st.Result
	title, arrow, st, border, grad := "download", "↓ ", stDown, color.Color(boxTraf), gradDown
	res, graph, phase, fail := r.Down, m.st.DownGraph, speedtest.Download, r.DownloadError
	if up {
		title, arrow, st, border, grad = "upload", "↑ ", stUp, boxUp, gradUp
		res, graph, phase, fail = r.Up, m.st.UpGraph, speedtest.Upload, r.UploadError
	}
	head, hint := stDim.Render(" "+arrow+"—"), ""
	switch {
	case fail != "":
		head = " " + stBad.Render(arrow+"not measured: "+fail)
	case res != nil:
		head = " " + st.Render(arrow+Rate(res.Bps, m.bytes)) +
			stDim.Render(fmt.Sprintf("  peak %s  used %s", Rate(res.Peak, m.bytes), Size(res.Bytes)))
		if res.Rising {
			head = " " + st.Render(arrow+Rate(res.Bps, m.bytes)) + stWarn.Render("  still rising, press r to repeat")
		}
	case m.st.Phase == phase:
		head = " " + st.Render(arrow+Rate(m.st.Rate, m.bytes))
		hint = fmt.Sprintf("%.0fs", m.st.Elapsed.Seconds())
		if m.st.Elapsed > m.opt.Duration+time.Second/2 {
			hint = "still rising, extended " + hint
		}
	}
	inner, gh := w-2, h-3
	top := 0.0
	for _, v := range graph {
		top = max(top, v)
	}
	body := append([]string{head}, areaGraph(stretch(graph, inner*2, m.samples()), inner, gh, top*1.05, grad, false)...)
	return box(title, hint, body, w, h, border)
}

// samples is how many points a complete graph has.
func (m *speedView) samples() int {
	d := m.opt.Duration
	if d == 0 {
		d = 10 * time.Second
	}
	return max(1, int(d/(100*time.Millisecond)))
}

// stretch maps a series that will have total points onto n columns, so the
// graph fills the panel from left to right during the test.
func stretch(v []float64, n, total int) []float64 {
	out := make([]float64, n)
	total = max(total, len(v))
	for i := range out {
		if j := i * total / n; j < len(v) {
			out[i] = v[j]
		}
	}
	return out
}

// sortedServers puts servers in use first, then the rest by latency, dead ones last.
func sortedServers(in []speedtest.ServerState) []speedtest.ServerState {
	rank := map[speedtest.Status]int{speedtest.Selected: 0, speedtest.Alive: 1, speedtest.Pending: 2, speedtest.Blocked: 3, speedtest.Down: 4}
	out := slices.Clone(in)
	slices.SortStableFunc(out, func(a, b speedtest.ServerState) int {
		return cmp.Or(cmp.Compare(rank[a.Status], rank[b.Status]), cmp.Compare(a.Latency, b.Latency))
	})
	return out
}

func (m *speedView) serverBox(w, h int) string {
	rows := sortedServers(m.st.Servers)
	alive := 0
	for _, s := range rows {
		if s.Status == speedtest.Alive || s.Status == speedtest.Selected {
			alive++
		}
	}
	const pingW, stateW = 9, 12
	nameW := w - 4 - pingW - stateW
	opW := nameW * 2 / 5
	body := []string{stDim.Render("  " + fit("operator", opW) + fit("location", nameW-opW) + fit("ping", pingW) + "state")}
	visible := h - 3
	first := 0
	if i := slices.IndexFunc(rows, func(s speedtest.ServerState) bool { return s.ID == m.sel }); i >= visible {
		first = i - visible + 1
	}
	for _, s := range rows[min(first, len(rows)):min(first+visible, len(rows))] {
		lat := "—"
		if s.Latency > 0 {
			lat = Millis(s.Latency)
		}
		mark, st, state := "  ", stDim, ""
		switch s.Status {
		case speedtest.Pending:
			state = "…"
		case speedtest.Selected:
			mark, st, state = "● ", stMain, "in use"
			if !m.running() {
				state = "used"
			}
			if s.Rate > 0 {
				state = Rate(s.Rate, m.bytes)
			}
		case speedtest.Blocked:
			st, state = stWarn, "throttled"
		case speedtest.Down:
			state = "unreachable"
		}
		line := st.Render(mark + fit(s.Operator, opW-1) + " " + fit(s.Name, nameW-opW-1) + " " + fit(lat, pingW) + fit(state, stateW))
		if s.ID == m.sel {
			line = stSel.Render(mark + fit(s.Operator, opW-1) + " " + fit(s.Name, nameW-opW-1) + " " + fit(lat, pingW) + fit(state, stateW))
		}
		body = append(body, line)
	}
	title := "servers"
	if m.only != "" {
		title += ": " + m.only
	}
	return box(title, fmt.Sprintf("%d of %d reachable", alive, len(rows)), body, w, h, boxConn)
}

func (m *speedView) historyBox(w, h int) string {
	body := []string{stDim.Render(" " + fit("when", 13) + fit("↓", 11) + fit("↑", 11) + "via")}
	for i := len(m.hist) - 1; i >= 0 && len(body) < h-2; i-- {
		r := m.hist[i]
		via := r.Client.Country
		if r.Client.Tunnel {
			via += " VPN"
		}
		body = append(body, " "+stDim.Render(fit(r.Time.Local().Format("02 Jan 15:04"), 13))+
			stDown.Render(fit(m.speed(r.Down), 11))+stUp.Render(fit(m.speed(r.Up), 11))+stMain.Render(via))
	}
	return box("history", "", body, w, h, boxLog)
}

func (m *speedView) footer(w int) string {
	if m.note != "" {
		return fit(stWarn.Render(" "+m.note), w)
	}
	var parts []string
	add := func(k, name string) { parts = append(parts, stKey.Render(k)+stDim.Render(" "+name)) }
	add("r", "restart")
	if m.running() {
		add("s", "stop")
	}
	add("↑↓", "select")
	if m.sel != "" {
		add("enter", "test this server")
	}
	add("u", "units")
	add("i", "hide IP")
	if m.embedded {
		add("q", "back to the dashboard")
	} else {
		add("q", "quit")
	}
	return fit(" "+strings.Join(parts, "  "), w)
}

// Rate formats bit/s, or byte/s if bytes is set.
func Rate(bps float64, bytes bool) string {
	units := []string{"Kbps", "Mbps", "Gbps"}
	if bytes {
		bps /= 8
		units = []string{"KB/s", "MB/s", "GB/s"}
	}
	v, i := bps/1e3, 0
	for v >= 1000 && i < 2 {
		v /= 1000
		i++
	}
	if v >= 100 {
		return fmt.Sprintf("%.0f %s", v, units[i])
	}
	return fmt.Sprintf("%.1f %s", v, units[i])
}

// Size formats a byte count.
func Size(n int64) string {
	if n >= 1e9 {
		return fmt.Sprintf("%.2f GB", float64(n)/1e9)
	}
	return fmt.Sprintf("%.0f MB", float64(n)/1e6)
}

// Millis formats a latency.
func Millis(d time.Duration) string {
	return fmt.Sprintf("%.0f ms", float64(d.Microseconds())/1000)
}
