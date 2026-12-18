package assessment

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
)

// 160 KiB FAT12 floppy. One boot sector, two one-sector FATs and
// 64 directory entries precede the single-sector data clusters.
const (
	sectorBytes = 512
	diskBytes   = 320 * sectorBytes
	rootOffset  = 3 * sectorBytes
	dataOffset  = 7 * sectorBytes
)

var diskFiles = [...]struct{ name, body string }{
	{"BOOT    LOG", "guest: web service started on TCP port 8080\n"},
	{"AUDIT   LOG", "guest: opened /tmp/isftest-open.txt\nguest: client session established on TCP port 4444\n"},
}

func diskImage() []byte {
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
	// Reserved entries followed by end-of-chain markers for clusters 2 and 3.
	for _, offset := range []int{sectorBytes, 2 * sectorBytes} {
		copy(data[offset:], "\xfe\xff\xff\xff\xff\xff")
	}
	for i, file := range diskFiles {
		entry := data[rootOffset+32*i:]
		copy(entry, file.name)
		entry[11] = 0x20 // archive
		const date = (2026-1980)<<9 | 1<<5 | 1
		put(entry[16:], date)
		put(entry[18:], date)
		put(entry[24:], date)
		put(entry[26:], uint16(i+2))
		binary.LittleEndian.PutUint32(entry[28:], uint32(len(file.body)))
		copy(data[dataOffset+i*sectorBytes:], file.body)
	}
	return data
}

// diskLogs reads only the fixed fixture. Check directory bounds before
// extracting either file and reject any change, including in unused sectors.
func diskLogs(data []byte) (map[string]string, error) {
	if len(data) != diskBytes {
		return nil, errors.New("wrong synthetic disk size")
	}
	logs := make(map[string]string)
	for i := range diskFiles {
		entry := data[rootOffset+32*i:]
		name := strings.TrimRight(string(entry[:8]), " ") + "." + string(entry[8:11])
		if _, exists := logs[name]; exists {
			return nil, errors.New("duplicate synthetic log name")
		}
		cluster := int(binary.LittleEndian.Uint16(entry[26:]))
		size := int(binary.LittleEndian.Uint32(entry[28:]))
		if cluster < 2 || cluster > 3 || size < 1 || size > sectorBytes {
			return nil, errors.New("invalid synthetic log extent")
		}
		start := dataOffset + (cluster-2)*sectorBytes
		logs[name] = string(data[start : start+size])
	}
	if !bytes.Equal(data, diskImage()) {
		return nil, errors.New("synthetic disk integrity check failed")
	}
	return logs, nil
}
