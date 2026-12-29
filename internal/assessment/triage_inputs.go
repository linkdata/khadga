package assessment

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/linkdata/khadga/internal/localfile"
)

// All committed outputs share one read-only directory mount. Verify the
// inventory before dispatch, including failed commands and guide reads.
func (r *triageRun) exportIndex(ctx context.Context) ([]byte, error) {
	if _, err := r.exports.Seek(0, 0); err != nil {
		return nil, err
	}
	names, err := r.exports.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	if len(names) != r.Triage.Executions {
		return nil, errors.New("unexpected or missing triage exports")
	}
	var index bytes.Buffer
	index.WriteString("file\tstatus\tbytes\n")
	for i := range r.Receipts {
		c := &r.Receipts[i]
		if c.Reused {
			continue
		}
		x := &c.Export
		if err := x.checkFile(ctx, r.exports); err != nil {
			return nil, err
		}
		status := "success"
		if x.Failure != "" {
			status = "failed/partial"
		} else if x.Guide {
			status = "guide"
		}
		fmt.Fprintf(&index, "%s.out\t%s\t%d\n", x.ID, status, x.Bytes)
	}
	return index.Bytes(), nil
}

// Avoid rehashing a large export on every command. This cache is local to
// one process. Resume, display and citation always verify the full digest.
func (x *triageExport) checkFile(ctx context.Context, exports *os.File) error {
	if !triageExportID.MatchString(x.ID) {
		return errors.New("invalid triage export ID")
	}
	f, err := localfile.OpenAt(exports, x.ID+".out", os.O_RDONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	st := info.Sys().(*syscall.Stat_t)
	if old := x.verified; old != nil && old.Dev == st.Dev && old.Ino == st.Ino && old.Ctim == st.Ctim &&
		st.Nlink == 1 && info.Mode().IsRegular() && info.Size() == int64(x.Bytes) {
		return ctx.Err()
	}
	if err := x.verifyBytes(ctx, f, nil); err != nil {
		return err
	}
	x.verified = st
	return nil
}

func (r *triageRun) captureRequest(ctx context.Context, c *triageReceipt) error {
	// A plain command may read or change /work. Only a requested view
	// can reuse the most recent matching successful export.
	if c.Request.Start > 1 || c.Request.Match != "" {
		for i := len(r.Receipts) - 1; i >= 0; i-- {
			old := r.Receipts[i]
			if old.Request.Command == c.Request.Command && old.Export.Failure == "" {
				c.Export, c.Reused = old.Export, true
				return nil
			}
		}
	}
	if err := r.syncReviews(false); err != nil {
		return err
	}
	cfg := r.worker
	cfg.Guides = c.Request.readsGuide()
	cfg.Exports, cfg.Reviews, cfg.Work = r.exports, r.reviews, r.work
	index, err := r.exportIndex(ctx)
	if err != nil {
		return err
	}
	cfg.ExportIndex = index
	raw, err := json.Marshal(c.Request.triageCommand)
	if err != nil {
		return err
	}
	cfg.Args = []string{"triage-worker"}
	cfg.Stdin = bytes.NewReader(raw)
	id := fmt.Sprintf("turn-%03d", r.Triage.Executions+1)
	c.Export, err = captureTriage(ctx, cfg, r.dir, id, time.Duration(c.Request.Timeout)*time.Second, r.execute)
	c.Export.Guide = cfg.Guides
	if err != nil {
		return err
	}
	r.Triage.Executions++
	return nil
}
