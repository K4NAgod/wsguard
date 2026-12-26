// Command rsrc writes the icons and the manifest that are linked into
// wsguard-gui.exe. It is a module of its own so that wsguard does not need its
// dependency. Run it with "go generate" in the directory above.
package main

import (
	"image"
	"image/color"
	"log"
	"os"

	"github.com/tc-hib/winres"
)

func main() {
	var rs winres.ResourceSet
	// The program has the same numbers. Explorer shows the first icon.
	for i, f := range []struct {
		draw  func(int, color.NRGBA) image.Image
		color color.NRGBA
	}{{tunnel, active}, {tunnel, inactive}, {dot, active}, {dot, pending}, {dot, inactive}} {
		var images []image.Image
		for _, size := range []int{16, 20, 24, 32, 40, 48, 64, 256} {
			images = append(images, f.draw(size, f.color))
		}
		icon, err := winres.NewIconFromImages(images)
		if err != nil {
			log.Fatal(err)
		}
		if err := rs.SetIcon(winres.ID(i+1), icon); err != nil {
			log.Fatal(err)
		}
	}
	// The program asks for administrator rights by itself: with a manifest that
	// demands them, "go test" could not run.
	rs.SetManifest(winres.AppManifest{
		Description:         "wsguard",
		Compatibility:       winres.Win10AndAbove,
		ExecutionLevel:      winres.AsInvoker,
		DPIAwareness:        winres.DPIPerMonitorV2,
		UseCommonControlsV6: true,
	})
	for name, arch := range map[string]winres.Arch{"386": winres.ArchI386, "amd64": winres.ArchAMD64, "arm64": winres.ArchARM64} {
		f, err := os.Create("../rsrc_windows_" + name + ".syso")
		if err != nil {
			log.Fatal(err)
		}
		if err := rs.WriteObject(f, arch); err != nil {
			log.Fatal(err)
		}
		if err := f.Close(); err != nil {
			log.Fatal(err)
		}
	}
}
