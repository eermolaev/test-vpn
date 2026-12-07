package tui

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/eermolaev/test-vpn/core/daemon"
	"github.com/eermolaev/test-vpn/core/flowrouter"
	"github.com/eermolaev/test-vpn/core/rules"
)

// ExclusionChoice is a rule offered to send a connection around the VPN.
type ExclusionChoice struct {
	Rule string `json:"rule"`
	// Note explains why the rule would not help or what to keep in mind;
	// empty when it simply works.
	Note string `json:"note,omitempty"`
	// Blocked: the rule cannot be added (already covered, self-check host).
	Blocked bool `json:"blocked,omitempty"`
	// Code names the note for translated UIs: covered (By holds the rule),
	// protected, vpnlist, invalid.
	Code string `json:"code,omitempty"`
	By   string `json:"by,omitempty"`
}

// ExclusionChoices lists the rules that would exclude flow f, most specific
// first: its host, the parent domains down to the registrable one
// ("cs3.pikabu.ru", "pikabu.ru", never "co.uk" or "github.io"), then the
// IPv4 destination address. Def is the index of the suggested one: the
// registrable domain, which covers a site's other subdomains too.
func ExclusionChoices(s daemon.Settings, f flowrouter.FlowInfo) (choices []ExclusionChoice, def int) {
	var cands []string
	if h := rules.NormalizeHost(f.Host); h != "" {
		if _, err := netip.ParseAddr(h); err != nil {
			reg, err := publicsuffix.EffectiveTLDPlusOne(h)
			if err != nil {
				reg = h // a public suffix itself, or a single label
			}
			for d := h; ; {
				cands = append(cands, d)
				def = len(cands) - 1
				i := strings.IndexByte(d, '.')
				if d == reg || i < 0 {
					break
				}
				d = d[i+1:]
			}
		}
	}
	if ap, err := netip.ParseAddrPort(f.Dst); err == nil && ap.Addr().Unmap().Is4() {
		cands = append(cands, ap.Addr().Unmap().String())
	}
	for _, c := range cands {
		choices = append(choices, checkExclusion(s, c))
	}
	// Prefer a choice that can be added.
	if def < len(choices) && choices[def].Blocked {
		for i, c := range choices {
			if !c.Blocked {
				return choices, i
			}
		}
	}
	return choices, def
}

// AddExclusion returns s with rule appended to the exclusions, and the
// check of the rule: its Note tells when it will not take effect everywhere.
func AddExclusion(s daemon.Settings, rule string) (daemon.Settings, ExclusionChoice, error) {
	c := checkExclusion(s, rule)
	if c.Blocked {
		return s, c, errors.New(c.Note)
	}
	r, _ := rules.ParseRule(rule) // valid: not blocked
	list := append(append([]string(nil), s.Exclusions...), r.String())
	if _, errs := rules.NewSet(list); errs != nil {
		return s, c, errs[0].Err
	}
	s.Exclusions = list
	return s, c, nil
}

// checkExclusion tells whether rule can be added to the exclusions of s, and
// whether the VPN list would still keep the traffic in the tunnel.
func checkExclusion(s daemon.Settings, rule string) ExclusionChoice {
	c := ExclusionChoice{Rule: rule}
	block := func(code, note string) ExclusionChoice {
		c.Blocked, c.Code, c.Note = true, code, note
		return c
	}
	r, err := rules.ParseRule(rule)
	if err != nil {
		if errors.Is(err, rules.ErrProtected) {
			return block("protected", "self-check host: always uses the VPN")
		}
		return block("invalid", err.Error())
	}
	c.Rule = r.String()
	cur, errs := rules.NewSet(s.Exclusions)
	if errs != nil {
		return block("invalid", fmt.Sprintf("the exclusion list is invalid: %v", errs[0]))
	}
	covered := func(e rules.Rule) ExclusionChoice {
		c.By = e.String()
		return block("covered", "already excluded by "+c.By)
	}
	if r.Kind == rules.IPPrefix {
		for _, e := range cur.Rules() {
			if e.Kind == rules.IPPrefix && e.Prefix.Contains(r.Prefix.Addr()) && e.Prefix.Bits() <= r.Prefix.Bits() {
				return covered(e)
			}
		}
		return c
	}
	for _, e := range cur.Rules() {
		if (e.Kind == rules.Suffix || e.Kind == rules.Full) && e.Matches(r.Domain) && (e.Kind == rules.Suffix || r.Kind == rules.Full) {
			return covered(e)
		}
	}
	vpn, errs := rules.NewTunnelSet(s.VPNOnly)
	if errs != nil {
		return c
	}
	next, errs := rules.NewSet(append(append([]string(nil), s.Exclusions...), r.String()))
	if errs != nil {
		return block("invalid", errs[0].Err.Error())
	}
	if !(rules.Policy{Exclusions: next, VPN: vpn}).Direct(r.Domain) {
		c.Code, c.Note = "vpnlist", "the VPN list has a more specific rule: it keeps using the VPN"
	}
	return c
}
