package sandbox

import (
	"strings"
	"testing"
)

func TestExactEdit(t *testing.T) {
	const before = "π\r\n café\nend"
	got, err := ExactEdit(before, " café\n", "café two\n")
	if err != nil || got != "π\r\ncafé two\nend" {
		t.Fatalf("changed surrounding bytes: %q, %v", got, err)
	}
	if got, err := ExactEdit(before, "π", ""); err != nil || got != "\r\n café\nend" {
		t.Fatalf("deletion: %q, %v", got, err)
	}
	full := "!" + strings.Repeat("x", maxEdit-1)
	if got, err := ExactEdit(full, "!", "?"); err != nil || len(got) != maxEdit {
		t.Fatalf("limit: %d bytes, %v", len(got), err)
	}
	for _, tc := range []struct{ content, old, replacement, reason string }{
		{before, "", "x", "empty"},
		{before, "cafe\u0301", "x", "no exact match"},
		{before, "π\n", "x", "no exact match"},
		{"aaa", "aa", "x", "ambiguous"},
		{"ab ab", "ab", "x", "ambiguous"},
		{before, "π", "π", "unchanged"},
		{full + "x", "!", "", "file exceeds"},
		{full, "!", "π", "result exceeds"},
	} {
		got, err := ExactEdit(tc.content, tc.old, tc.replacement)
		if got != "" || err == nil || !strings.HasPrefix(err.Error(), tc.reason) || !strings.Contains(err.Error(), "read the file again") {
			t.Errorf("expected %q and fresh read, got %d bytes, %v", tc.reason, len(got), err)
		}
	}
}
