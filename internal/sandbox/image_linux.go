package sandbox

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"
)

func (cfg Config) imageMounts(args []string, scratch string) ([]string, error) {
	// procfs exposes host bind sources, including the original evidence name.
	args = append(args, "--dir", "/proc", "--dir", "/project/case/exports", "--tmpfs", "/run")
	dirs := []string{"/tmp", "/home/worker"}
	if cfg.Work == nil {
		dirs = append(dirs, "/work")
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(scratch+dir, 0700); err != nil {
			return nil, err
		}
		args = append(args, "--bind", scratch+dir, dir)
	}
	args = append(args, "--symlink", "/tmp", "/var/tmp")
	for _, name := range []string{"include", "libexec", "share/perl", "share/perl5", "share/zoneinfo", "share/git-core", "share/misc", "share/file"} {
		path := "/usr/" + name
		args = append(args, "--ro-bind-try", path, path)
	}
	for _, name := range []string{"awk", "cc"} {
		if target, err := filepath.EvalSymlinks("/usr/bin/" + name); err == nil && filepath.Dir(target) == "/usr/bin" {
			args = append(args, "--symlink", target, "/etc/alternatives/"+name)
		}
	}
	return args, nil
}

// statmount and listmount can disclose mount roots even without /proc.
// Install the filter before any worker thread starts.
func mountFilter() (*os.File, error) {
	arch := map[string]uint32{"amd64": 0xc000003e, "arm64": 0xc00000b7}[runtime.GOARCH]
	if arch == 0 {
		return nil, errors.New("unsupported analysis architecture")
	}
	const (
		load      = 0x20
		equal     = 0x15
		ret       = 0x06
		statmount = 457
		listmount = 458
	)
	code := []syscall.SockFilter{
		{Code: load, K: 4}, {Code: equal, K: arch, Jt: 1}, {Code: ret, K: 0x80000000},
		{Code: load, K: 0}, {Code: 0x54, K: 0xbfffffff}, // ignore the x32 syscall bit
		{Code: equal, K: statmount, Jt: 1}, {Code: equal, K: listmount, Jf: 1},
		{Code: ret, K: 0x50000 | uint32(syscall.EPERM)}, {Code: ret, K: 0x7fff0000},
	}
	rd, wr, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer wr.Close()
	if err = binary.Write(wr, binary.NativeEndian, code); err != nil {
		rd.Close()
		return nil, err
	}
	return rd, nil
}

// SO_NETNS_COOKIE identifies the network namespace without procfs.
func networkCookie() (string, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer syscall.Close(fd)
	var cookie uint64
	size := uint32(8)
	const soNetnsCookie = 71
	_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, soNetnsCookie, uintptr(unsafe.Pointer(&cookie)), uintptr(unsafe.Pointer(&size)), 0)
	if errno != 0 || size != 8 || cookie == 0 {
		return "", fmt.Errorf("read network namespace cookie: %v", errno)
	}
	return strconv.FormatUint(cookie, 10), nil
}

func checkNamespace(outer string) error {
	inner, err := networkCookie()
	if err != nil || outer == "" || outer == inner {
		return errors.New("worker network was not isolated")
	}
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 1 || interfaces[0].Flags&net.FlagLoopback == 0 {
		return errors.New("expected isolated loopback")
	}
	const prGetNoNewPrivs = 39
	n, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prGetNoNewPrivs, 0, 0, 0, 0, 0)
	if errno != 0 || n != 1 {
		return errors.New("expected no new privileges")
	}
	header := [2]uint32{0x20080522, 0} // Linux capability ABI v3, calling thread
	var caps [2][3]uint32
	_, _, errno = syscall.Syscall(syscall.SYS_CAPGET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&caps)), 0)
	if errno != 0 || caps != [2][3]uint32{} {
		return errors.New("worker capabilities not dropped")
	}
	return nil
}

// Archives and build tools can leave unreadable directories behind. Only
// repair permissions inside this worker's private tree, without following
// symlinks or touching files created outside the sandbox.
func removeScratch(path string) error {
	if err := os.RemoveAll(path); !errors.Is(err, os.ErrPermission) {
		return err
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		return root.Chmod(name, 0700)
	}); err != nil {
		return err
	}
	return os.RemoveAll(path)
}
