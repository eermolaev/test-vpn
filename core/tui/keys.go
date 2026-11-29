package tui

import (
	"unicode"

	tea "charm.land/bubbletea/v2"
)

// ruToLatin maps the letters of the Russian ЙЦУКЕН layout to the Latin
// letters on the same physical keys, so shortcuts work without switching the
// keyboard layout. Only keys that are letters in both layouts are mapped:
// punctuation keys (х ъ ж э б ю ё) would turn into brackets and symbols.
var ruToLatin = map[rune]rune{
	'й': 'q', 'ц': 'w', 'у': 'e', 'к': 'r', 'е': 't', 'н': 'y', 'г': 'u',
	'ш': 'i', 'щ': 'o', 'з': 'p', 'ф': 'a', 'ы': 's', 'в': 'd', 'а': 'f',
	'п': 'g', 'р': 'h', 'о': 'j', 'л': 'k', 'д': 'l', 'я': 'z', 'ч': 'x',
	'с': 'c', 'м': 'v', 'и': 'b', 'т': 'n', 'ь': 'm',
}

// latinKey returns the Latin letter on the same physical key as r, keeping
// its case, or r itself when it is not a mapped Cyrillic letter.
func latinKey(r rune) rune {
	l, ok := ruToLatin[unicode.ToLower(r)]
	if !ok {
		return r
	}
	if unicode.IsUpper(r) {
		return unicode.ToUpper(l)
	}
	return l
}

// keyName is the shortcut name of a key press, with a key typed in a
// non-Latin layout read as the key on the US layout. Text inputs get the
// original message, so typing Cyrillic text is unaffected.
func keyName(k tea.KeyPressMsg) string {
	code := k.Code
	if code > unicode.MaxASCII && unicode.IsLetter(code) {
		// The Kitty keyboard protocol and the Windows console report the
		// US-layout key directly; other terminals need the table.
		if k.BaseCode > ' ' && k.BaseCode <= unicode.MaxASCII {
			code = k.BaseCode
			if unicode.IsUpper(k.Code) {
				code = unicode.ToUpper(code)
			}
		} else {
			code = latinKey(code)
		}
	}
	if code == k.Code {
		return k.String()
	}
	k.Code, k.BaseCode, k.ShiftedCode = code, 0, 0
	if k.Text != "" {
		t := unicode.ToLower(code)
		if r := []rune(k.Text)[0]; unicode.IsUpper(r) {
			t = unicode.ToUpper(t)
		}
		k.Text = string(t)
	}
	return k.String()
}
