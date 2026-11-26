package gui

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"math"
)

// IconState selects the colour of the tray icon.
type IconState int

const (
	IconOff        IconState = iota // grey: disconnected
	IconConnecting                  // amber: connecting or reconnecting
	IconOn                          // green: connected
	IconFailed                      // red: failed, traffic blocked
)

var iconColors = map[IconState]color.NRGBA{
	IconOff:        {0x8a, 0x8f, 0x98, 0xff},
	IconConnecting: {0xe0, 0x9a, 0x1b, 0xff},
	IconOn:         {0x23, 0xa5, 0x5a, 0xff},
	IconFailed:     {0xd6, 0x3b, 0x3b, 0xff},
}

// IconPNG draws the app icon (a shield with a key hole) at size×size pixels.
func IconPNG(st IconState, size int) []byte {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	fill := iconColors[st]
	const ss = 4 // supersampling per axis for smooth edges
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var shield, hole int
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					// Normalised coordinates in [0,1].
					u := (float64(x) + (float64(sx)+0.5)/ss) / float64(size)
					v := (float64(y) + (float64(sy)+0.5)/ss) / float64(size)
					if inShield(u, v) {
						shield++
						if inKeyHole(u, v) {
							hole++
						}
					}
				}
			}
			if shield == 0 {
				continue
			}
			n := float64(ss * ss)
			a := float64(shield) / n
			w := float64(hole) / float64(shield) // share of white inside the shield
			mix := func(c uint8) uint8 { return uint8(math.Round(float64(c)*(1-w) + 255*w)) }
			img.SetNRGBA(x, y, color.NRGBA{mix(fill.R), mix(fill.G), mix(fill.B), uint8(math.Round(a * 255))})
		}
	}
	var buf bytes.Buffer
	png.Encode(&buf, img)
	return buf.Bytes()
}

// inShield: flat top with rounded corners, sides curving to a point.
func inShield(u, v float64) bool {
	const top, bottom, half = 0.06, 0.96, 0.42
	if v < top || v > bottom {
		return false
	}
	dx := math.Abs(u - 0.5)
	// Rounded top corners.
	const r = 0.12
	if v < top+r && dx > half-r {
		cx, cy := half-r, top+r
		return math.Hypot(dx-cx, v-cy) <= r
	}
	// Straight sides down to the middle, then a curve to the tip.
	const mid = 0.5
	if v <= mid {
		return dx <= half
	}
	t := (v - mid) / (bottom - mid)
	return dx <= half*math.Sqrt(1-t*t)
}

// inKeyHole: a circle with a tapering slot under it.
func inKeyHole(u, v float64) bool {
	if math.Hypot(u-0.5, v-0.4) <= 0.12 {
		return true
	}
	if v >= 0.4 && v <= 0.72 {
		w := 0.045 + (v-0.4)*0.12
		return math.Abs(u-0.5) <= w
	}
	return false
}

// ICO wraps PNG images (each square, at most 256 px) into a .ico file.
// Windows Vista and later read PNG-compressed icon entries.
func ICO(pngs ...[]byte) []byte {
	var buf bytes.Buffer
	binary.Write(&buf, binary.LittleEndian, [3]uint16{0, 1, uint16(len(pngs))})
	offset := 6 + 16*len(pngs)
	for _, p := range pngs {
		cfg, _ := png.DecodeConfig(bytes.NewReader(p))
		dim := byte(cfg.Width)
		if cfg.Width >= 256 {
			dim = 0
		}
		buf.Write([]byte{dim, dim, 0, 0})
		binary.Write(&buf, binary.LittleEndian, [2]uint16{1, 32})
		binary.Write(&buf, binary.LittleEndian, [2]uint32{uint32(len(p)), uint32(offset)})
		offset += len(p)
	}
	for _, p := range pngs {
		buf.Write(p)
	}
	return buf.Bytes()
}

// TrayIcon returns the .ico for the tray in state st.
func TrayIcon(st IconState) []byte {
	return ICO(IconPNG(st, 16), IconPNG(st, 32), IconPNG(st, 48))
}
