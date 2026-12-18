package assessment

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

func generatedExports(t *testing.T, data ...string) []string {
	t.Helper()
	root := t.TempDir()
	paths := make([]string, len(data))
	for i, text := range data {
		paths[i] = filepath.Join(root, fmt.Sprintf("input-%d.log", len(data)-i))
		if err := os.WriteFile(paths[i], []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return paths
}

func TestExportInventory(t *testing.T) {
	const first = "port=9271\npath=/tmp/å"
	const second = "port=3491\n"
	project := testProject(t)
	paths := generatedExports(t, first, second)
	want, err := prepareProbe(project, paths)
	if err != nil {
		t.Fatal(err)
	}
	if want.Sources != "S1:1 port=9271\nS1:2 path=/tmp/å\nS2:1 port=3491\n" {
		t.Fatalf("incorrect source labels: %q", want.Sources)
	}
	for i, original := range []string{first, second} {
		if want.Exports[i] != (export{original, fmt.Sprintf("%x", sha256.Sum256([]byte(original)))}) {
			t.Fatalf("changed bytes or digest for source %d", i+1)
		}
	}
	for _, path := range []string{"evidence/S1.txt", "evidence/S2.txt", findingPath, reviewPath} {
		info, err := os.Stat(filepath.Join(project, path))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 ||
			(path == findingPath || path == reviewPath) && info.Size() != 0 {
			t.Fatalf("invalid private project file %s: %v", path, err)
		}
	}
	if got, err := inspectProbe(project); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("sandbox inventory changed: %v", err)
	}
	reversed, err := prepareProbe(testProject(t), []string{paths[1], paths[0]})
	if err != nil || reversed.Exports[0] != want.Exports[1] || reversed.Exports[1] != want.Exports[0] {
		t.Fatal("source IDs did not follow selection order")
	}
	for _, mutate := range []func(*Inventory){
		func(inv *Inventory) { inv.Exports[0] = export{} },
		func(inv *Inventory) { inv.Exports[1].SHA256 = inv.Exports[0].SHA256 },
		func(inv *Inventory) { inv.Exports[0].Text += "!" },
	} {
		inv := want
		mutate(&inv)
		if _, err := inv.observations(); err == nil {
			t.Fatal("accepted damaged export inventory")
		}
	}
	path := filepath.Join(project, "evidence/S1.txt")
	if err := os.WriteFile(path, []byte(first+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := inspectProbe(project); err != nil || got.Sources != want.Sources || reflect.DeepEqual(got, want) {
		t.Fatal("adding a final LF must change the digest even when the displayed records match")
	}
	if err := os.WriteFile(path+".extra", []byte(second), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := inspectProbe(project); err == nil {
		t.Fatal("accepted an unexpected source file")
	}
}

func TestExportBounds(t *testing.T) {
	for _, data := range [][]string{
		{strings.Repeat("x", maxExportBytes-1), "y"},
		{strings.Repeat("a\n", 199), "b"},
		{"1", "2", "3", "4", "5", "6", "7", "8"},
	} {
		if _, err := prepareProbe(testProject(t), generatedExports(t, data...)); err != nil {
			t.Fatalf("rejected valid %d-file inventory: %v", len(data), err)
		}
	}
	for _, data := range [][]string{nil, {"1", "2", "3", "4", "5", "6", "7", "8", "9"},
		{"a\nb\n", ""}, {"x", " \t"}, {"a", "b\n\n"}, {"one\n"},
		{"x", "\xff"}, {"x", "b\r\n"}, {strings.Repeat("a\n", 200), "b"},
		{strings.Repeat("x", maxExportBytes), "y"},
	} {
		if _, err := prepareProbe(testProject(t), generatedExports(t, data...)); err == nil {
			t.Fatalf("accepted invalid %d-file inventory", len(data))
		}
	}
}

func TestExportSelection(t *testing.T) {
	path := generatedExports(t, "first\nsecond\n")[0]
	for _, missing := range [][]string{{path + ".missing", path}, {path, path + ".missing"}} {
		if _, err := prepareProbe(testProject(t), missing); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("missing source error: %v", err)
		}
	}
	if _, err := prepareProbe(testProject(t), []string{path, filepath.Dir(path) + "/./" + filepath.Base(path)}); err == nil {
		t.Fatal("selected the same file twice")
	}
	for name, create := range map[string]func(string, string) error{
		"symlink":   os.Symlink,
		"hard link": os.Link,
		"fifo":      func(_, dst string) error { return syscall.Mkfifo(dst, 0600) },
	} {
		other := path + "." + name
		if err := create(path, other); err != nil {
			t.Fatal(err)
		}
		if _, err := prepareProbe(testProject(t), []string{other}); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}
