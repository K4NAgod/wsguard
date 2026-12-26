package main

import (
	"image"
	"image/color"
	"math"
)

var (
	active   = color.NRGBA{0x12, 0x8a, 0x7e, 0xff}
	pending  = color.NRGBA{0xe0, 0x9b, 0x1a, 0xff}
	inactive = color.NRGBA{0x8a, 0x8f, 0x98, 0xff}
)

// tunnel is the icon of the program: the mouth of a tunnel.
func tunnel(size int, c color.NRGBA) image.Image {
	return draw(size, func(x, y float64) (color.NRGBA, bool) {
		// A square from 0 to 1 with round corners.
		const r = 0.22
		dx, dy := math.Max(math.Abs(x-0.5)-(0.5-r), 0), math.Max(math.Abs(y-0.5)-(0.5-r), 0)
		if math.Hypot(dx, dy) > r {
			return color.NRGBA{}, false
		}
		// Two arches, one inside the other, on the same ground.
		arch := func(w float64) bool {
			if y > 0.78 {
				return false
			}
			if y > 0.5 {
				return math.Abs(x-0.5) < w
			}
			return math.Hypot(x-0.5, y-0.5) < w
		}
		if arch(0.32) && !arch(0.21) || arch(0.11) {
			return color.NRGBA{0xff, 0xff, 0xff, 0xff}, true
		}
		return c, true
	})
}

// dot is a filled circle.
func dot(size int, c color.NRGBA) image.Image {
	return draw(size, func(x, y float64) (color.NRGBA, bool) {
		return c, math.Hypot(x-0.5, y-0.5) < 0.34
	})
}

// draw samples at several points for each pixel, so that edges are smooth.
func draw(size int, at func(x, y float64) (c color.NRGBA, ok bool)) image.Image {
	const n = 8
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	for py := range size {
		for px := range size {
			var r, g, b, hits int
			for i := range n * n {
				c, ok := at((float64(px)+(float64(i%n)+0.5)/n)/float64(size), (float64(py)+(float64(i/n)+0.5)/n)/float64(size))
				if ok {
					r, g, b, hits = r+int(c.R), g+int(c.G), b+int(c.B), hits+1
				}
			}
			if hits > 0 {
				img.SetNRGBA(px, py, color.NRGBA{uint8(r / hits), uint8(g / hits), uint8(b / hits), uint8(hits * 255 / (n * n))})
			}
		}
	}
	return img
}
