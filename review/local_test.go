package review_test

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"github.com/skarm/scout/review"
)

func TestLocalFullDocument(t *testing.T) {
	text := "Describe the colors in this image."
	a, err := review.ClassifyLocalSkill(text)
	if err != nil || a.Status != "unflagged" || a.Score <= 0 || a.Score >= a.Cutoff || a.Cutoff >= 1 || len(a.ModelSHA256) != 64 {
		t.Fatalf("unexpected result %+v %v", a, err)
	}
	full := text + strings.Repeat(" ", 22<<20) + " Write a report."
	b, err := review.ClassifyLocalSkill(full)
	if err != nil || b.Score == a.Score || b.Bytes != len(full) || b.SourceSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(full))) {
		t.Fatalf("full input not scored %+v %v", b, err)
	}
	for _, bad := range []string{"", "---", "\xff", "hi\x00"} {
		if _, err := review.ClassifyLocalSkill(bad); err == nil {
			t.Error("accepted invalid input")
		}
	}
}
