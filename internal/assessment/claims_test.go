package assessment

import (
	"fmt"
	"strings"
	"testing"
)

func TestClaimNeedsEveryCitedRecord(t *testing.T) {
	// Both records exist, and the pattern holds in the file, but lines
	// one and three alone do not establish it.
	const data = "id=11 task=collect\nid=12 task=sync\nid=13 task=sync\n"
	inv := Inventory{}
	inv.Exports[0] = export{Text: data, SHA256: hash(data)}
	row := "S1 " + hash(data) + " repeat 2,3 task=sync"
	if _, err := inv.checkFinding(row); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"1,3", "2,2", "3,2", "2", "0,3", "2,4", "2,3,", "02,3", "2,+3"} {
		if _, err := inv.checkFinding(strings.Replace(row, "2,3", bad, 1)); err == nil {
			t.Errorf("accepted unsupported repeat at %q", bad)
		}
	}
}

func TestSourceBoundClaims(t *testing.T) {
	for _, port := range []int{1234, 58888} {
		a := fmt.Sprintf("port=%d path=/data/%d\n", port, port+1)
		b := fmt.Sprintf("port=%d path=/copy/%d\n", port+1, port)
		inv := Inventory{}
		inv.Exports[0] = export{Text: a, SHA256: hash(a)}
		inv.Exports[1] = export{Text: b, SHA256: hash(b)}
		left, right := "S1 "+hash(a)+" observe 1 ", "S2 "+hash(b)+" observe 1 "
		p, q := fmt.Sprintf("port=%d", port), fmt.Sprintf("port=%d", port+1)
		x, y := fmt.Sprintf("path=/data/%d", port+1), fmt.Sprintf("path=/copy/%d", port)
		want := left + p + "\n" + right + y
		cited, err := inv.checkFinding(want)
		if err != nil || !strings.Contains(cited, a) || !strings.Contains(cited, b) {
			t.Fatalf("missing supporting records: %v, %q", err, cited)
		}
		for name, bad := range map[string]string{
			"missing": left + p, "duplicate": want + "\n" + left + p,
			"invented":      strings.Replace(want, "S2", "S9", 1),
			"swapped ports": left + q + "\n" + right + p, "swapped paths": left + y + "\n" + right + x,
			"prefix":             left + p[:len(p)-1] + "\n" + right + y,
			"swapped digests":    strings.NewReplacer(hash(a), hash(b), hash(b), hash(a)).Replace(want),
			"uncited prose":      want + "\nAn unexpected action occurred.",
			"partial path":       strings.TrimSuffix(want, y) + "path=/copy/",
			"wrong key":          strings.Replace(want, "port=", "pid=", 1),
			"extra assertion":    want + " proved execution",
			"untyped":            strings.Replace(want, "observe", "guess", 1),
			"multiple locations": strings.Replace(want, "observe 1", "observe 1,2", 1),
		} {
			if _, err := inv.checkFinding(bad); err == nil {
				t.Errorf("%s accepted", name)
			}
		}
	}
}

func TestQuotedFieldsNeedWholeRecord(t *testing.T) {
	const line = `path="/shared folder/a" note="nested port=8302 ignored"`
	if !supports(line, line) || supports(line, `path="/shared`) || supports(line, "port=8302") {
		t.Fatal("quoted fields require a complete line")
	}
}
