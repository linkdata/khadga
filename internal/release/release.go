// Package release shares the supervisor's review and publication rules.
package release

import (
	"errors"
	"os"
	"syscall"

	"github.com/linkdata/khadga/internal/localfile"
)

const (
	Draft       = "draft"
	FirstReview = "first_review"
	Fix         = "fix"
	FinalReview = "final_review"
	Marker      = "REPORT_DONE"
)

var ErrReviewLimit = errors.New("independent review limit reached")

// Persist the returned stage before launching the reviewer.
func ReserveReview(stage string) (string, error) {
	switch stage {
	case Draft:
		return FirstReview, nil
	case Fix:
		return FinalReview, nil
	default:
		return "", ErrReviewLimit
	}
}

func CheckReviewed(recorded, current string) error {
	if recorded == "" || recorded != current {
		return errors.New("fresh independent review required")
	}
	return nil
}

func RemoveMarker(dir *os.File) error {
	err := syscall.Unlinkat(int(dir.Fd()), Marker)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return dir.Sync()
}

// Publish only after rechecking the files and committing the private decision.
func Publish(dir *os.File, line string) error {
	if data, err := localfile.Read(dir, Marker, int64(len(line))); err == nil && string(data) == line {
		return nil
	}
	return localfile.Replace(dir, Marker, []byte(line))
}
