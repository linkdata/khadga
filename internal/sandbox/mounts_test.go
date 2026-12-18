package sandbox

import (
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"testing"
)

func mountFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, name := range []string{"04_case/exports", "05_report", "evidence"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"04_case/log.md", "04_case/findings.md", "04_case/review.md", "05_report/cited-files.sha256"} {
		if err := os.WriteFile(filepath.Join(root, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestActivityMounts(t *testing.T) {
	root := mountFixture(t)
	for activity, writable := range map[Activity][]string{
		Synthetic: {"04_case/exports"},
		Probe:     {"04_case/findings.md"},
		Analysis:  {"04_case/log.md", "04_case/findings.md", "04_case/exports"},
		Draft:     {"05_report"},
		Fix:       {"05_report"},
		Review:    {"04_case/review.md"},
		Validate:  nil,
		Finalize:  nil,
	} {
		t.Run(string(activity), func(t *testing.T) {
			args, files, err := mounts(root, activity)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range files {
				defer f.Close()
			}
			paths := append([]string{"."}, writable...)
			if activity == Draft || activity == Fix {
				paths = append(paths, "05_report/cited-files.sha256")
			}
			if len(paths) != len(files) || len(args) != 3*len(files) {
				t.Fatalf("unexpected mounts %v with %d fds", args, len(files))
			}
			for i, path := range paths {
				flag := "--ro-bind-fd"
				if slices.Contains(writable, path) {
					flag = "--bind-fd"
				}
				want := []string{flag, strconv.Itoa(i + 3), filepath.Join(Project, path)}
				if !slices.Equal(args[i*3:i*3+3], want) {
					t.Fatalf("expected %v in %v", want, args)
				}
				src, err := files[i].Stat()
				if err != nil {
					t.Fatal(err)
				}
				info, err := os.Stat(filepath.Join(root, path))
				if err != nil || !os.SameFile(info, src) {
					t.Fatalf("wrong source for %q: %v", path, err)
				}
			}

			for rel, allowed := range map[string]bool{
				"04_case/log.md":             activity == Analysis,
				"04_case/findings.md":        activity == Analysis || activity == Probe,
				"04_case/exports/nested/out": activity == Analysis || activity == Synthetic,
				"04_case/review.md":          activity == Review,
				"05_report/index.md":         activity == Draft || activity == Fix,
			} {
				if activity.Allows(rel) != allowed {
					t.Errorf("Allows(%q) should be %t", rel, allowed)
				}
			}
			for _, rel := range []string{
				"", ".", "/project/04_case/log.md", "../04_case/log.md",
				"04_case/progress.md", "04_case/REPORT_DONE", "04_case/exports",
				"04_case/exports-old/out", "04_case/exports/../progress.md",
				"04_case/log.md/nested", "05_report//out", "05_report/./out",
				"05_report/bad\x00name", "05_report/..\\other", "05_report/../case-brief.md",
				"05_report/cited-files.sha256", "05_report/cited-files.sha256/nested",
				"case-brief.md", "evidence/a",
			} {
				if activity.Allows(rel) {
					t.Errorf("unexpected write grant for %q", rel)
				}
			}
		})
	}
}

func rejectMount(t *testing.T, root string, activity Activity) {
	t.Helper()
	args, files, err := mounts(root, activity)
	for _, f := range files {
		f.Close()
	}
	if err == nil || len(args) != 0 || len(files) != 0 {
		t.Fatalf("unexpected mount result: %v, %d descriptors, %v", args, len(files), err)
	}
}

func TestUnsafeProjectMounts(t *testing.T) {
	root := mountFixture(t)
	rejectMount(t, root, Activity("unknown"))
	for _, path := range []string{"", "/", ".", root + "/.", root + "/../other"} {
		rejectMount(t, path, Validate)
	}
	link := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	rejectMount(t, link, Validate)
	rejectMount(t, link+"/evidence", Validate)

	for name, create := range map[string]func(string) error{
		"symlink":   func(p string) error { return os.Symlink("../log.md", p) },
		"hard link": func(p string) error { return os.Link(filepath.Join(root, "04_case/log.md"), p) },
		"fifo":      func(p string) error { return syscall.Mkfifo(p, 0600) },
	} {
		t.Run(name, func(t *testing.T) {
			project := mountFixture(t)
			if err := create(filepath.Join(project, "04_case/exports/unexpected")); err != nil {
				t.Fatal(err)
			}
			rejectMount(t, project, Analysis)
			rejectMount(t, project, Validate)
		})
	}
}

func TestMissingOrWrongMountTarget(t *testing.T) {
	for activity, target := range map[Activity]string{
		Probe: "04_case/findings.md",
		Draft: "05_report/cited-files.sha256",
		Fix:   "05_report/cited-files.sha256",
	} {
		root := mountFixture(t)
		path := filepath.Join(root, target)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		rejectMount(t, root, activity)
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		rejectMount(t, root, activity)
	}
}

func TestSwappedMountSource(t *testing.T) {
	root := mountFixture(t)
	_, files, err := mounts(root, Synthetic)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		defer f.Close()
	}
	src := filepath.Join(root, "04_case/exports")
	if err := os.Rename(src, src+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../evidence", src); err != nil {
		t.Fatal(err)
	}
	pinned, err := files[1].Stat()
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.Stat(src + ".old")
	if err != nil || !os.SameFile(pinned, old) {
		t.Fatalf("writable mount lost its original source: %v", err)
	}
	rejectMount(t, root, Synthetic)
}

func TestProjectSocketRejected(t *testing.T) {
	if os.Getenv("KHADGA_SANDBOX_TEST") != "1" {
		t.Skip("requires local sockets")
	}
	root := mountFixture(t)
	socket, err := net.Listen("unix", filepath.Join(root, "evidence/socket"))
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	rejectMount(t, root, Validate)
}
