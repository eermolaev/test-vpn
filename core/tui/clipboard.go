package tui

import "github.com/atotto/clipboard"

// writeClipboard puts text on the system clipboard (pbcopy, the Windows
// API, or xclip/xsel/wl-copy on Linux). Tests replace it.
var writeClipboard = clipboard.WriteAll
