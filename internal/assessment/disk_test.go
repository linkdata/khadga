package assessment

import (
	"bytes"
	"maps"
	"strings"
	"testing"
)

func TestDiskImage(t *testing.T) {
	image := diskImage()
	if len(image) != 160<<10 || string(image[54:62]) != "FAT12   " {
		t.Fatal("expected a 160 KiB FAT12 image")
	}
	if hash(string(image)) != "a705d08a56861d4824e8a155c18822d6b8d73cbdfd4562388926dfaf7f8ad48d" {
		t.Fatal("guest disk changed")
	}
	got, err := diskLogs(image)
	want := map[string]string{
		"BOOT.LOG":  "guest: web service started on TCP port 8080\n",
		"AUDIT.LOG": "guest: opened /tmp/isftest-open.txt\nguest: client session established on TCP port 4444\n",
	}
	if err != nil || !maps.Equal(got, want) {
		t.Fatalf("disk logs: %v, %v", got, err)
	}
}

func TestFixtureImages(t *testing.T) {
	for _, want := range []fixtureFiles{
		{Boot: "port=3001\n", Audit: "path=/data/one\nport=4102\n", Config: "destination=one.invalid:3010\n"},
		{Boot: "port=3002", Audit: "path=/srv/å\tport=4103"},
		{Audit: "path=/data/two\n", Config: "destination=two.invalid:3020"},
		{Boot: strings.Repeat("x", sectorBytes), Config: "destination=three.invalid:3030"},
		{Config: "destination=four.invalid:3040"},
		{Boot: guestBoot, Audit: guestAudit, Config: "destination=five.invalid:3050"},
		{Boot: strings.Replace(guestBoot, "8080", "8081", 1), Audit: guestAudit},
		{},
	} {
		disk := fixtureImage(want.Boot, want.Audit, want.Config)
		if got, ok := inspectFixture(disk); !ok || got != want {
			t.Fatalf("unexpected fixture records %+v, want %+v", got, want)
		}
		if _, err := diskLogs(disk); err == nil {
			t.Fatal("guest accepted a different synthetic image")
		}
	}
	// Check the packed FAT12 entries independently of the round trip.
	for _, fat := range []struct{ disk, prefix []byte }{
		{fixtureImage("", "", "config"), []byte{0xfe, 0xff, 0xff, 0xff, 0x0f, 0}},
		{fixtureImage("boot", "audit", "config"), []byte{0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f, 0}},
	} {
		for _, offset := range []int{sectorBytes, 2 * sectorBytes} {
			if !bytes.HasPrefix(fat.disk[offset:], fat.prefix) {
				t.Fatal("bad cluster allocation")
			}
		}
	}
}

func TestInvalidFixtureText(t *testing.T) {
	for _, text := range []string{
		"\n", "ok\n\n", "ok\n \t", "ok\r\n", "x\x00", "\xff",
		"x\u202e", "x\u2028next", "x\u2029next",
	} {
		image := fixtureImage(guestBoot, guestAudit, text)
		want := fixtureFiles{Boot: guestBoot, Audit: guestAudit, Invalid: [3]bool{false, false, true}}
		if got, ok := inspectFixture(image); !ok || got != want {
			t.Fatalf("unsafe config %q yielded %+v", text, got)
		}
		if _, err := diskLogs(image); err == nil {
			t.Fatal("guest accepted an extra unreadable file")
		}
	}
	image := fixtureImage("\x00", "\n", "config")
	want := fixtureFiles{Config: "config", Invalid: [3]bool{true, true, false}}
	if got, ok := inspectFixture(image); !ok || got != want {
		t.Fatalf("unsafe logs yielded %+v", got)
	}
	image = fixtureImage("", "\n", "config")
	want.Invalid[0] = false
	if got, ok := inspectFixture(image); !ok || got != want {
		t.Fatalf("missing boot and unsafe audit yielded %+v", got)
	}
	image[diskBytes-1] = 1
	if got, ok := inspectFixture(image); ok || got != (fixtureFiles{}) {
		t.Fatal("read data from a malformed image with unsafe text")
	}
}

func TestFixtureClusterLimit(t *testing.T) {
	if fixtureImage("", "", strings.Repeat("x", sectorBytes+1)) != nil {
		t.Fatal("generated a file larger than a cluster")
	}
}

func TestRejectDamagedDisk(t *testing.T) {
	for _, n := range []int{0, 511, rootOffset + 31, diskBytes - 1, diskBytes + 1} {
		if got, err := diskLogs(make([]byte, n)); err == nil || got != nil {
			t.Fatalf("accepted %d bytes", n)
		}
	}
	for name, damage := range map[string]func([]byte){
		"signature":        func(b []byte) { b[510] = 0 },
		"geometry":         func(b []byte) { b[13] = 2 },
		"FAT":              func(b []byte) { b[sectorBytes+3] = 0 },
		"FAT copy":         func(b []byte) { b[2*sectorBytes+3] = 0 },
		"duplicate name":   func(b []byte) { copy(b[rootOffset+32:], b[rootOffset:rootOffset+11]) },
		"reserved cluster": func(b []byte) { b[rootOffset+26] = 1 },
		"past disk":        func(b []byte) { b[rootOffset+27] = 0xff },
		"empty":            func(b []byte) { b[rootOffset+28] = 0 },
		"oversized":        func(b []byte) { b[rootOffset+31] = 0xff },
		"unknown file":     func(b []byte) { copy(b[rootOffset:], "OTHER   LOG") },
		"padding":          func(b []byte) { b[dataOffset+sectorBytes-1] = 1 },
		"hidden data":      func(b []byte) { b[len(b)-1] = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			image := diskImage()
			damage(image)
			if got, err := diskLogs(image); err == nil || got != nil {
				t.Fatal("accepted data from a damaged fixture")
			}
			if got, ok := inspectFixture(image); ok || got != (fixtureFiles{}) {
				t.Fatal("read data from a malformed synthetic image")
			}
		})
	}
}
