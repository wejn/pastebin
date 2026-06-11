// Generator for static icon assets. Run once to produce embedded files.
// Usage: go run ./cmd/gen-icons
package main

import (
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"math"
	"os"

	"golang.org/x/image/font"
	"golang.org/x/image/font/basicfont"
	"golang.org/x/image/math/fixed"
)

var (
	bg   = color.RGBA{0x0f, 0x0f, 0x0f, 0xff}
	fg   = color.RGBA{0xc0, 0xff, 0x72, 0xff}
	tran = color.RGBA{0, 0, 0, 0}
)

func main() {
	const size = 180
	img := image.NewRGBA(image.Rect(0, 0, size, size))

	// rounded rectangle background, radius proportional to size
	const r = 28.0
	drawRoundedRect(img, size, r, bg)

	// draw "pb" scaled up 4x from basicfont (7x13 per glyph → ~28x52)
	// center the two glyphs in the 180x180 canvas
	const scale = 4
	const glyphW = 7 * scale // 28
	const glyphH = 13 * scale // 52
	const text = "pb"
	const textW = len(text) * glyphW // 56
	startX := (size - textW) / 2     // ~62
	startY := (size-glyphH)/2 + glyphH - scale // baseline

	for i, ch := range text {
		drawScaledGlyph(img, basicfont.Face7x13, ch, startX+i*glyphW, startY, scale, fg)
	}

	out, err := os.Create("internal/server/static/apple-touch-icon.png")
	if err != nil {
		panic(err)
	}
	defer out.Close()
	if err := png.Encode(out, img); err != nil {
		panic(err)
	}
}

func drawRoundedRect(img *image.RGBA, size int, r float64, c color.RGBA) {
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			if inRoundedRect(float64(x), float64(y), float64(size), r) {
				img.SetRGBA(x, y, c)
			}
		}
	}
}

func inRoundedRect(x, y, size, r float64) bool {
	cx := math.Max(r, math.Min(size-r, x))
	cy := math.Max(r, math.Min(size-r, y))
	return math.Sqrt((x-cx)*(x-cx)+(y-cy)*(y-cy)) <= r
}

func drawScaledGlyph(img *image.RGBA, face font.Face, ch rune, x, y, scale int, c color.RGBA) {
	b, a, _ := face.GlyphBounds(ch)
	dr, mask, maskp, _, _ := face.Glyph(fixed.Point26_6{}, ch)

	_ = b
	_ = a

	for py := 0; py < dr.Dy(); py++ {
		for px := 0; px < dr.Dx(); px++ {
			_, _, _, alpha := mask.At(maskp.X+px, maskp.Y+py).RGBA()
			if alpha > 0x8000 {
				for sy := 0; sy < scale; sy++ {
					for sx := 0; sx < scale; sx++ {
						img.SetRGBA(x+px*scale+sx, y+py*scale+sy, c)
					}
				}
			}
		}
	}

	_ = draw.Src
}
