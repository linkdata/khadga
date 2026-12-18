package synthetic

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/linkdata/khadga/internal/sandbox"
)

func workerSession(t *testing.T, root string) *session {
	t.Helper()
	s, err := openSession(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.close)
	s.Status, s.Attempts = running, 1
	return s
}

func TestWorkerDiskFull(t *testing.T) {
	root := scratch(t)
	s := workerSession(t, root)
	var wire, control bytes.Buffer
	if err := send(&wire, event{Type: "intent", ID: callID, Turn: 1, Digest: digest([]byte(expected))}); err != nil {
		t.Fatal(err)
	}
	if err := send(&wire, writeStatus{Type: "failed", ID: callID}); err != nil {
		t.Fatal(err)
	}
	writeErr := &os.PathError{Op: "write", Path: "private-detail", Err: syscall.ENOSPC}
	if err := sendTerminal(&wire, writeErr, writeErr); err != nil {
		t.Fatal(err)
	}
	got, err := s.events(sandbox.Synthetic, &wire, &control)
	if err != nil || got.Type != "disk_full" || !errors.Is(got.attemptError(), syscall.ENOSPC) {
		t.Fatalf("lost disk failure over worker pipe: %+v, %v", got, err)
	}
	var ack writeStatus
	if err := receive(bufio.NewReader(&control), &ack); err != nil || ack != (writeStatus{Type: "recorded", ID: callID}) {
		t.Fatalf("write acknowledgement: %+v, %v", ack, err)
	}
	if calls := saved(t, root).Calls; len(calls) != 1 || calls[0].ID != callID || calls[0].Outcome != "failed" {
		t.Fatalf("write journal: %+v", calls)
	}
}

func TestDiskFullBeforeWriteAcknowledgement(t *testing.T) {
	s := workerSession(t, scratch(t))
	s.saveRecord = func(*os.File, string, []byte) error { return syscall.ENOSPC }
	var wire, control bytes.Buffer
	if err := send(&wire, event{Type: "intent", ID: callID, Turn: 1, Digest: digest([]byte(expected))}); err != nil {
		t.Fatal(err)
	}
	_, err := s.events(sandbox.Synthetic, &wire, &control)
	if !errors.Is(err, syscall.ENOSPC) || control.Len() != 0 {
		t.Fatalf("intent not saved, sent %q, got %v", control.String(), err)
	}
}

func TestRejectFalseDiskFull(t *testing.T) {
	for _, writeErr := range []error{nil, errors.New(syscall.ENOSPC.Error())} {
		var wire bytes.Buffer
		if err := sendTerminal(&wire, syscall.ENOSPC, writeErr); err != nil || wire.String() != "{\"type\":\"invalid\"}\n" {
			t.Fatalf("classified an unrelated error as a full disk: %s, %v", wire.String(), err)
		}
	}
	intent := `{"type":"intent","turn":1,"id":"a","sha256":"` + digest([]byte(expected)) + `"}` + "\n"
	const failed = `{"type":"failed","id":"a"}` + "\n"
	const full = `{"type":"disk_full"}` + "\n"
	for _, wire := range []string{
		full,
		intent + full,
		intent + `{"type":"written","id":"a"}` + "\n" + full,
		intent + `{"type":"failed","id":"b"}` + "\n" + full,
		intent + `{"type":"failed","id":"a","turn":0}` + "\n" + full,
		intent + failed + `{"type":"disk_full","id":""}` + "\n",
		intent + failed + `{"type":"answer"}` + "\n",
		intent + failed + full + full,
	} {
		s := workerSession(t, scratch(t))
		_, err := s.events(sandbox.Synthetic, strings.NewReader(wire), io.Discard)
		if err == nil || errors.Is(err, syscall.ENOSPC) {
			t.Errorf("accepted forged disk failure %q: %v", wire, err)
		}
	}
}
