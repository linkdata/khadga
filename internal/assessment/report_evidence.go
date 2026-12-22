package assessment

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"

	"github.com/linkdata/khadga/internal/localfile"
)

const reportSerial = "ISFTEST-READY\n"

var reportMemory = strings.Join(markers[:], "\x00") + "\x00"

var reportQuestions = []string{
	"Which guest activities do the two disk logs describe?",
	"What do the memory byte matches establish?",
	"Can we identify the client session's peer or tell whether the opened file was transferred?",
}

func reportBrief() string {
	var b strings.Builder
	for i, q := range reportQuestions {
		fmt.Fprintf(&b, "Q%d %s\n", i+1, q)
	}
	return b.String()
}

var reportCitations = func() []string {
	var rows []string
	for i, log := range []struct{ name, body string }{{"BOOT.LOG", guestBoot}, {"AUDIT.LOG", guestAudit}} {
		offset := dataOffset + i*sectorBytes
		for n, line := range strings.Split(strings.TrimSuffix(log.body, "\n"), "\n") {
			rows = append(rows, fmt.Sprintf("- [S%d] E1 /%s line %d · offset %d · `%s`", len(rows)+1, log.name, n+1, offset, line))
			offset += len(line) + 1
		}
	}
	for _, marker := range markers {
		rows = append(rows, fmt.Sprintf("- [S%d] E2 mem.raw · offset %d · `%s`", len(rows)+1, strings.Index(reportMemory, marker), marker))
	}
	return rows
}()

func reportObservations() string {
	return fmt.Sprintf(`Generated examination G-001. No incident or time range stipulated.
Khadga fixture checks (%s). Line numbers start at 1. Byte offsets start at 0 in the indicated evidence item.
E1 evidence/disk.img (%d bytes). Verified exact FAT12 layout. All text in both logs appears below. No event times in the log text. Both FAT entries have generated dates of 2026-01-01 with no recorded zone.
E2 evidence/mem.raw (%d bytes). Generated NUL-delimited sample. Literal matches across the entire sample appear below. No acquisition from a running system or derivation from E1 is established. All markers are synthetic test values.
E3 evidence/serial.log (%d bytes). Verified readiness marker %s on line 1, the only line.
Khadga generated all three items in evidence/ and retained them there. No external acquisition, receipt or derivatives. Examination SHA-256 values in case/hashes.sha256. No independent acquisition hashes supplied.
%s
`, runtime.Version(), diskBytes, len(reportMemory), len(reportSerial), strings.TrimSpace(reportSerial), strings.Join(reportCitations, "\n"))
}

func prepareReport(project string) error {
	root, err := fixtureDir(project)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := initFixture(root); err != nil {
		return err
	}
	ev, err := localfile.OpenAt(root, "evidence", syscall.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer ev.Close()
	for name, data := range map[string][]byte{"disk.img": diskImage(), "mem.raw": []byte(reportMemory), "serial.log": []byte(reportSerial)} {
		if err := localfile.Create(ev, name, data); err != nil {
			return err
		}
	}
	inv, err := inspect(project)
	if err != nil {
		return err
	}
	work, err := localfile.OpenAt(root, "case", syscall.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer work.Close()
	if err := localfile.Create(root, "case-brief.md", []byte(reportBrief())); err != nil {
		return err
	}
	if err := localfile.Create(work, "hashes.sha256", []byte(inv.manifest())); err != nil {
		return err
	}
	if err := localfile.Create(work, "observations.txt", []byte(reportObservations())); err != nil {
		return err
	}
	return errors.Join(ev.Sync(), work.Sync(), root.Sync())
}

func reportEvidence(project string) (Inventory, error) {
	inv, err := inspect(project)
	if err != nil {
		return Inventory{}, err
	}
	// inspect checks the entire disk but accepts guest captures with extra bytes.
	if inv.MemorySHA256 != hash(reportMemory) || inv.SerialSHA256 != hash(reportSerial) {
		return Inventory{}, errors.New("generated sample or readiness record changed")
	}
	for path, want := range map[string]string{
		"case-brief.md":         reportBrief(),
		"case/hashes.sha256":    inv.manifest(),
		"case/observations.txt": reportObservations(),
	} {
		got, err := read(project, path)
		if err != nil || got != want {
			return Inventory{}, errors.Join(err, fmt.Errorf("generated report input changed: %s", path))
		}
	}
	return inv, nil
}
