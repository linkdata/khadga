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
	for _, name := range []string{"case/exports", "report", "evidence"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"case/log.md", "case/findings.md", "case/review.md", "report/cited-files.sha256"} {
		if err := os.WriteFile(filepath.Join(root, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestActivityMounts(t *testing.T) {
	root := mountFixture(t)
	for activity, writable := range map[Activity][]string{
		Synthetic: {"case/exports"},
		Probe:     {"case/findings.md"},
		Analysis:  {"case/log.md", "case/findings.md", "case/exports"},
		Draft:     {"report"},
		Fix:       {"report"},
		Review:    {"case/review.md"},
		Validate:  nil,
		Finalize:  nil,
	} {
		t.Run(string(activity), func(t *testing.T) {
			args, files, err := (Config{Project: root, Activity: activity}).mounts()
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range files {
				defer f.Close()
			}
			paths := append([]string{"."}, writable...)
			if activity == Draft || activity == Fix {
				paths = append(paths, "report/cited-files.sha256")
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
				"case/log.md":             activity == Analysis,
				"case/findings.md":        activity == Analysis || activity == Probe,
				"case/exports/nested/out": activity == Analysis || activity == Synthetic,
				"case/review.md":          activity == Review,
				"report/index.md":         activity == Draft || activity == Fix,
			} {
				if activity.Allows(rel) != allowed {
					t.Errorf("Allows(%q) should be %t", rel, allowed)
				}
			}
			for _, rel := range []string{
				"", ".", "/project/case/log.md", "../case/log.md",
				"case/progress.md", "case/REPORT_DONE", "case/exports",
				"case/exports-old/out", "case/exports/../progress.md",
				"case/log.md/nested", "report//out", "report/./out",
				"report/bad\x00name", "report/..\\other", "report/../case-brief.md",
				"report/cited-files.sha256", "report/cited-files.sha256/nested",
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
	rejectPlan(t, Config{Project: root, Activity: activity})
}

func rejectPlan(t *testing.T, cfg Config) {
	t.Helper()
	args, files, err := cfg.mounts()
	for _, f := range files {
		f.Close()
	}
	if err == nil || len(args) != 0 || len(files) != 0 {
		t.Fatalf("unexpected mount result: %v, %d descriptors, %v", args, len(files), err)
	}
}

func TestProjectModeBindings(t *testing.T) {
	root := mountFixture(t)
	for _, a := range []Activity{Synthetic, Analysis, Draft, Fix, Finalize} {
		rejectPlan(t, Config{Project: root, Activity: a, ProjectMode: true})
	}
	dir := filepath.Join(root, "case")
	if err := os.Rename(dir, dir+".old"); err != nil {
		t.Fatal(err)
	}
	// Validation can run before case/ exists. No parent directory may be exposed.
	cfg := Config{Project: root, Activity: Validate, ProjectMode: true}
	args, files, err := cfg.mounts()
	for _, f := range files {
		defer f.Close()
	}
	if err != nil || len(files) != 1 || !slices.Equal(args, []string{"--dir", "/project/case", "--ro-bind-fd", "3", "/project/evidence"}) {
		t.Fatalf("unexpected validation mounts %v: %v", args, err)
	}
	if err := os.Symlink(dir+".old", dir); err != nil {
		t.Fatal(err)
	}
	cfg.Activity = Probe
	rejectPlan(t, cfg)
	cfg.Activity = Review
	rejectPlan(t, cfg)
	if err := os.Symlink("../case.old", filepath.Join(root, "evidence", "link")); err != nil {
		t.Fatal(err)
	}
	cfg.Activity = Validate
	rejectPlan(t, cfg)
}

func TestIsolatedImageMount(t *testing.T) {
	root := mountFixture(t)
	if err := os.WriteFile(filepath.Join(root, "evidence", "examiner.img"), []byte("example"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Project: root, ProjectMode: true, Activity: Validate, Image: "examiner.img"}
	args, files, err := cfg.mounts()
	for _, f := range files {
		defer f.Close()
	}
	if err != nil || len(files) != 1 || !slices.Equal(args, []string{"--dir", Project + "/case", "--ro-bind-fd", "3", ImagePath}) {
		t.Fatalf("image alias: %v, %v", args, err)
	}
	for _, invalid := range []string{"../case/log.md", ".", "/project/case/log.md", "a/../examiner.img"} {
		bad := cfg
		bad.Image = invalid
		rejectPlan(t, bad)
	}
	cfg.Activity = Review
	rejectPlan(t, cfg)
}

func TestToolMounts(t *testing.T) {
	root, kit, runtime := mountFixture(t), t.TempDir(), t.TempDir()
	venv := filepath.Join(kit, "venv")
	for _, dir := range []string{venv, runtime, filepath.Join(kit, "root/usr")} {
		for _, name := range []string{"bin", "lib"} {
			if err := os.MkdirAll(filepath.Join(dir, name), 0700); err != nil {
				t.Fatal(err)
			}
		}
	}
	python := filepath.Join(runtime, "bin/python3.13")
	if err := os.WriteFile(python, nil, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(python, filepath.Join(venv, "bin/python3")); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Project: root, Activity: Validate, ProjectMode: true, Kit: kit}
	args, files, err := cfg.mounts()
	for _, f := range files {
		defer f.Close()
	}
	if err != nil || len(files) != 6 || !slices.Equal(args[5:], []string{
		"--ro-bind-fd", "4", DissectPython, "--ro-bind-fd", "5", "/opt/python/lib", "--ro-bind-fd", "6", "/opt/venv/lib",
		"--ro-bind-fd", "7", "/opt/kit/bin", "--ro-bind-fd", "8", "/opt/kit/lib",
	}) {
		t.Fatalf("unexpected tool mounts %v: %v", args, err)
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.ProjectMode = false },
		func(c *Config) { c.Activity = Probe },
		func(c *Config) { c.Socket = "socket" },
		func(c *Config) { c.Kit = "relative" },
	} {
		bad := cfg
		mutate(&bad)
		rejectPlan(t, bad)
	}
	if err := os.Rename(kit+"/root", kit+"/temporarily-absent"); err != nil {
		t.Fatal(err)
	}
	_, pyOnly, err := cfg.mounts()
	for _, f := range pyOnly {
		defer f.Close()
	}
	if err != nil || len(pyOnly) != 4 {
		t.Fatalf("Dissect alone: %v", err)
	}
	if err := os.Rename(venv+"/lib", venv+"/old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, venv+"/lib"); err != nil {
		t.Fatal(err)
	}
	rejectPlan(t, cfg)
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
		"hard link": func(p string) error { return os.Link(filepath.Join(root, "case/log.md"), p) },
		"fifo":      func(p string) error { return syscall.Mkfifo(p, 0600) },
	} {
		t.Run(name, func(t *testing.T) {
			project := mountFixture(t)
			if err := create(filepath.Join(project, "case/exports/unexpected")); err != nil {
				t.Fatal(err)
			}
			rejectMount(t, project, Analysis)
			rejectMount(t, project, Validate)
		})
	}
}

func TestMissingOrWrongMountTarget(t *testing.T) {
	for activity, target := range map[Activity]string{
		Probe: "case/findings.md",
		Draft: "report/cited-files.sha256",
		Fix:   "report/cited-files.sha256",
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
	_, files, err := (Config{Project: root, Activity: Synthetic}).mounts()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		defer f.Close()
	}
	src := filepath.Join(root, "case/exports")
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
