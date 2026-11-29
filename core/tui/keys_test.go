package tui

import (
	"testing"

	tea "charm.land/bubbletea/v2"
)

func TestKeyNameRussianLayout(t *testing.T) {
	cases := []struct {
		k    tea.KeyPressMsg
		want string
	}{
		{tea.KeyPressMsg{Code: 'с', Text: "с"}, "c"},
		{tea.KeyPressMsg{Code: 'й', Text: "й"}, "q"},
		{tea.KeyPressMsg{Code: 'Н', Text: "Н"}, "Y"},
		{tea.KeyPressMsg{Code: 'н', Text: "Н", Mod: tea.ModShift}, "Y"},
		{tea.KeyPressMsg{Code: 'ы', Mod: tea.ModCtrl}, "ctrl+s"},
		{tea.KeyPressMsg{Code: 'с', Mod: tea.ModCtrl}, "ctrl+c"},
		{tea.KeyPressMsg{Code: 'ц', Text: "ц", BaseCode: 'w'}, "w"},
		{tea.KeyPressMsg{Code: 'х', Text: "х"}, "х"},
		{tea.KeyPressMsg{Code: 'c', Text: "c"}, "c"},
		{tea.KeyPressMsg{Code: tea.KeyEnter}, "enter"},
	}
	for _, c := range cases {
		if got := keyName(c.k); got != c.want {
			t.Errorf("keyName(%q) = %q, want %q", c.k.Code, got, c.want)
		}
	}
}

// Shortcuts work in the Russian layout, but text fields still get Cyrillic.
func TestRussianLayoutShortcutsAndText(t *testing.T) {
	m := New(connectedBackend())
	run(m, tea.WindowSizeMsg{Width: 120, Height: 40})
	run(m, key("з")) // p
	if _, ok := m.dialog.(*profilesDialog); !ok {
		t.Fatalf("з did not open profiles, dialog = %T", m.dialog)
	}
	run(m, key("esc"))
	run(m, key("у")) // e
	d, ok := m.dialog.(*exclusionsDialog)
	if !ok {
		t.Fatalf("у did not open exclusions, dialog = %T", m.dialog)
	}
	before := d.ta.Value()
	typeText(m, "пример.рф")
	if v := d.ta.Value(); v != before+"пример.рф" {
		t.Fatalf("text = %q, want Cyrillic kept", v)
	}
}
