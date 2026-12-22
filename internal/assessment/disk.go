package assessment

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// 160 KiB FAT12 floppy. One boot sector, two one-sector FATs and
// 64 directory entries precede the single-sector data clusters.
const (
	sectorBytes = 512
	diskBytes   = 320 * sectorBytes
	rootOffset  = 3 * sectorBytes
	dataOffset  = 7 * sectorBytes
	guestBoot   = "guest: web service started on TCP port 8080\n"
	guestPath   = "/tmp/isftest-open.txt"
	guestAudit  = "guest: opened " + guestPath + "\nguest: client session established on TCP port 4444\n"
)

type fixtureFiles struct {
	Boot    string  `json:"boot"`
	Audit   string  `json:"audit"`
	Config  string  `json:"config"`
	Invalid [3]bool `json:"invalid,omitzero"` // Boot, Audit, Config
}

var fixtureNames = [...]string{"BOOT    LOG", "AUDIT   LOG", "REMOTE  CFG"}

func diskImage() []byte {
	return fixtureImage(guestBoot, guestAudit, "")
}

func fixtureImage(boot, audit, config string) []byte {
	data := make([]byte, diskBytes)
	put := binary.LittleEndian.PutUint16
	copy(data, "\xeb\x3c\x90KHADGA  ")
	put(data[11:], sectorBytes)
	data[13] = 1      // sectors per cluster
	put(data[14:], 1) // reserved sectors
	data[16] = 2      // FAT copies
	put(data[17:], 64)
	put(data[19:], diskBytes/sectorBytes)
	data[21] = 0xfe   // single-sided 160 KiB media
	put(data[22:], 1) // sectors per FAT
	put(data[24:], 8) // sectors per track
	put(data[26:], 1) // heads
	data[38] = 0x29
	copy(data[39:], "TEST") // fixed volume serial number
	copy(data[43:], "NO NAME    ")
	copy(data[54:], "FAT12   ")
	data[510], data[511] = 0x55, 0xaa
	fat := data[sectorBytes : 2*sectorBytes]
	copy(fat, "\xfe\xff\xff")
	slot := 0
	for i, body := range [...]string{boot, audit, config} {
		if body == "" {
			continue
		}
		if len(body) > sectorBytes {
			return nil
		}
		// Adjacent 12-bit end-of-chain entries share a byte.
		cluster := slot + 2
		at := cluster * 3 / 2
		fat[at], fat[at+1] = 0xff, 0xff
		if cluster%2 == 0 {
			fat[at+1] = 0x0f
		}
		entry := data[rootOffset+32*slot:]
		copy(entry, fixtureNames[i])
		entry[11] = 0x20 // archive
		const date = (2026-1980)<<9 | 1<<5 | 1
		put(entry[16:], date)
		put(entry[18:], date)
		put(entry[24:], date)
		put(entry[26:], uint16(cluster))
		binary.LittleEndian.PutUint32(entry[28:], uint32(len(body)))
		copy(data[dataOffset+slot*sectorBytes:], body)
		slot++
	}
	copy(data[2*sectorBytes:], fat)
	return data
}

// inspectFixture reports a valid layout only if the entire image can be
// rebuilt byte for byte. Invalid text disqualifies just that file.
func inspectFixture(data []byte) (fixtureFiles, bool) {
	if len(data) != diskBytes {
		return fixtureFiles{}, false
	}
	var files fixtureFiles
	fields := [...]*string{&files.Boot, &files.Audit, &files.Config}
	slot := 0
	for i, field := range fields {
		entry := data[rootOffset+32*slot:]
		if string(entry[:11]) != fixtureNames[i] {
			continue
		}
		size := int(binary.LittleEndian.Uint32(entry[28:]))
		if size < 1 || size > sectorBytes {
			return fixtureFiles{}, false
		}
		start := dataOffset + slot*sectorBytes
		*field = string(data[start : start+size])
		slot++
	}
	if !bytes.Equal(data, fixtureImage(files.Boot, files.Audit, files.Config)) {
		return fixtureFiles{}, false
	}
	for i, field := range fields {
		if *field != "" && !validFixtureText(*field) {
			files.Invalid[i] = true
			*field = ""
		}
	}
	return files, true
}

func validFixtureText(body string) bool {
	if !utf8.ValidString(body) || strings.ContainsFunc(body, func(r rune) bool {
		return r != '\n' && r != '\t' && !unicode.IsPrint(r)
	}) {
		return false
	}
	for line := range strings.SplitSeq(strings.TrimSuffix(body, "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			return false
		}
	}
	return true
}

// The six-session guest exercise requires the original two exact logs.
func diskLogs(data []byte) (map[string]string, error) {
	files, ok := inspectFixture(data)
	if !ok || files != (fixtureFiles{Boot: guestBoot, Audit: guestAudit}) {
		return nil, errors.New("synthetic disk integrity check failed")
	}
	return map[string]string{"BOOT.LOG": files.Boot, "AUDIT.LOG": files.Audit}, nil
}
