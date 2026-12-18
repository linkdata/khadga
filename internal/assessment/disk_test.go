package assessment

import (
	"maps"
	"testing"
)

func TestDiskImage(t *testing.T) {
	image := diskImage()
	if len(image) != 160<<10 || string(image[54:62]) != "FAT12   " {
		t.Fatal("expected a 160 KiB FAT12 image")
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

func TestRejectDamagedDisk(t *testing.T) {
	for _, n := range []int{0, 511, rootOffset + 31, diskBytes - 1, diskBytes + 1} {
		if got, err := diskLogs(make([]byte, n)); err == nil || got != nil {
			t.Fatalf("accepted %d bytes", n)
		}
	}
	for name, damage := range map[string]func([]byte){
		"signature":        func(b []byte) { b[510] = 0 },
		"FAT":              func(b []byte) { b[sectorBytes+3] = 0 },
		"duplicate name":   func(b []byte) { copy(b[rootOffset+32:], b[rootOffset:rootOffset+11]) },
		"reserved cluster": func(b []byte) { b[rootOffset+26] = 1 },
		"past disk":        func(b []byte) { b[rootOffset+27] = 0xff },
		"empty":            func(b []byte) { b[rootOffset+28] = 0 },
		"oversized":        func(b []byte) { b[rootOffset+31] = 0xff },
		"changed log":      func(b []byte) { b[dataOffset] ^= 1 },
		"hidden data":      func(b []byte) { b[len(b)-1] = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			image := diskImage()
			damage(image)
			if got, err := diskLogs(image); err == nil || got != nil {
				t.Fatal("accepted data from a damaged fixture")
			}
		})
	}
}
