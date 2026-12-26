//go:build unix

package devcli_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/skarm/scout/internal/commands/devcli"
	"github.com/skarm/scout/internal/dev/evaluation"
)

func TestCollectionManifestResolvesParentBeforeTraversal(t *testing.T) {
	base := t.TempDir()
	t.Chdir(base)
	if err := os.MkdirAll("actual/child", 0o700); err != nil {
		t.Fatal(err)
	}
	content := []byte("fixture text")
	manifest := evaluation.CollectionManifest{
		Schema: "scout.corpus-sources/v1", Kind: "external_unreviewed_corpus",
		Sources: []evaluation.Source{{ID: "fixture", Origin: "fixture:source", Revision: "fixture-revision", License: "MIT", LabelReview: "Pending independent review."}},
		Cases: []evaluation.CollectionCase{{
			ID: "fixture", Category: "docs", Label: "ambiguous", SourceID: "fixture", Split: "holdout",
			Files: []evaluation.CollectionFile{{Path: "SKILL.md", Local: "source.md", SHA256: fmt.Sprintf("%x", sha256.Sum256(content))}},
		}},
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"actual/source.md": content, "actual/manifest.json": raw, "source.md": []byte("wrong")} {
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, target := range map[string]string{"relative": "actual/child", "absolute": filepath.Join(base, "actual/child")} {
		if err := os.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
	}
	var want []byte
	for _, name := range []string{"actual/manifest.json", "relative/../manifest.json", "absolute/../manifest.json"} {
		var out, diag bytes.Buffer
		if code := devcli.Run(t.Context(), []string{"corpus", "collect", "--manifest", name}, &out, &diag); code != 0 || out.Len() == 0 {
			t.Fatalf("%s: code %d, %s", name, code, diag.String())
		}
		if want == nil {
			want = out.Bytes()
		} else if !bytes.Equal(out.Bytes(), want) {
			t.Fatalf("collection differs for %s", name)
		}
	}
}
