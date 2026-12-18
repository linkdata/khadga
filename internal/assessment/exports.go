package assessment

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/linkdata/khadga/internal/limits"
	"github.com/linkdata/khadga/internal/localfile"
)

const (
	maxExports          = 8
	maxExportBytes      = limits.PreviewBytes / 2
	maxObservationBytes = maxExportBytes + 9*limits.PreviewLines // "S12:200 " and a possible final LF.
)

type export struct {
	Text   string `json:"text"`
	SHA256 string `json:"sha256"`
}

func exportName(i int) string { return fmt.Sprintf("S%d.txt", i+1) }

// Preserve selection order without carrying host paths into the worker.
func prepareProbe(project string, paths []string) (Inventory, error) {
	inv, err := inventoryExports(nil, paths)
	if err != nil {
		return Inventory{}, err
	}
	root, err := fixtureDir(project)
	if err != nil {
		return Inventory{}, err
	}
	defer root.Close()
	for _, name := range []string{"evidence", "case"} {
		if err := syscall.Mkdirat(int(root.Fd()), name, 0700); err != nil {
			return Inventory{}, err
		}
	}
	ev, err := localfile.OpenAt(root, "evidence", syscall.O_DIRECTORY)
	if err != nil {
		return Inventory{}, err
	}
	defer ev.Close()
	for i := range paths {
		if err := localfile.Create(ev, exportName(i), []byte(inv.Exports[i].Text)); err != nil {
			return Inventory{}, err
		}
	}
	work, err := localfile.OpenAt(root, "case", syscall.O_DIRECTORY)
	if err != nil {
		return Inventory{}, err
	}
	defer work.Close()
	for _, path := range []string{findingPath, reviewPath} {
		if err := localfile.Create(work, filepath.Base(path), nil); err != nil {
			return Inventory{}, err
		}
	}
	return inv, nil
}

// Require exactly S1 through Sn regardless of directory enumeration order.
func inspectProbe(project string) (Inventory, error) {
	ev, err := fixtureDir(filepath.Join(project, "evidence"))
	if err != nil {
		return Inventory{}, err
	}
	defer ev.Close()
	names, err := ev.Readdirnames(maxExports + 1)
	if err != nil && err != io.EOF {
		return Inventory{}, err
	}
	slices.Sort(names)
	for i, name := range names {
		if name != exportName(i) {
			return Inventory{}, errors.New("unexpected export inventory")
		}
	}
	return inventoryExports(ev, names)
}

func inventoryExports(evidence *os.File, paths []string) (Inventory, error) {
	if len(paths) < 1 || len(paths) > maxExports {
		return Inventory{}, fmt.Errorf("expected 1 to %d exports", maxExports)
	}
	var inv Inventory
	var seen []os.FileInfo
	remaining := int64(maxExportBytes)
	for i, path := range paths {
		dir := evidence
		if dir == nil {
			var err error
			dir, err = fixtureDir(filepath.Dir(path))
			if err != nil {
				return Inventory{}, err
			}
			defer dir.Close()
		}
		f, size, err := input(dir, filepath.Base(path), remaining)
		if err != nil {
			return Inventory{}, err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return Inventory{}, err
		}
		if slices.ContainsFunc(seen, func(prior os.FileInfo) bool { return os.SameFile(info, prior) }) {
			return Inventory{}, errors.New("duplicate export file")
		}
		seen = append(seen, info)
		data, err := io.ReadAll(io.LimitReader(f, size+1))
		if err != nil || int64(len(data)) != size {
			return Inventory{}, errors.Join(err, errors.New("export size changed during import"))
		}
		remaining -= size
		text := string(data)
		inv.Exports[i] = export{Text: text, SHA256: hash(text)}
	}
	sources, err := inv.observations()
	if err != nil {
		return Inventory{}, err
	}
	inv.Sources = sources
	return inv, nil
}

// Rebuild the same bounded stream from the private inventory on restart.
// Number records before joining files so every citation is source-relative.
func (inv Inventory) observations() (string, error) {
	var text strings.Builder
	var count, size int
	for i, src := range inv.Exports {
		if src == (export{}) {
			continue
		}
		size += len(src.Text)
		if i != count || size > maxExportBytes || src.Text == "" || src.SHA256 != hash(src.Text) {
			return "", errors.New("invalid export inventory")
		}
		count++
		line := 0
		for record := range strings.SplitSeq(strings.TrimSuffix(src.Text, "\n"), "\n") {
			if strings.TrimSpace(record) == "" {
				return "", errors.New("empty export record")
			}
			line++
			fmt.Fprintf(&text, "S%d:%d %s\n", i+1, line, record)
		}
	}
	// Even a one-line project has a continuation after the source header.
	observations := text.String()
	if (len(inv.Files) == 1 || len(inv.Images) > 0) && strings.Count(observations, "\n") == 1 {
		observations = "Source S1 contains one record.\n" + observations
	}
	if _, err := pages(observations); err != nil {
		return "", err
	}
	return observations, nil
}
