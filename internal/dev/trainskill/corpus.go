package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/parquet-go/parquet-go"
	"golang.org/x/text/cases"
)

// Verify the input revisions before parsing. Only fixed filenames from the
// local training directory are read. The benchmark contributes no labels.
func verifyInputs() error {
	for name, want := range map[string]string{
		"train.jsonl":             "9a216aedde1f6e89c61efaef18550ea58e854272310d5bad23dc2b94145ebb5b",
		"validation.jsonl":        "63a787680a75bd44560fd5c49a9b597bd191bfba55c8a0f3af46d2a81f03da67",
		"train.parquet":           "fc6ed1619af0c53c36d60361132422bc45984d3875337d6f465d5f4daa628cac",
		"validation.parquet":      "e21a7ee7e2e6a12a424c8c8490aae3d9c18aab3d67765e2e997813d1c148d213",
		"primary.parquet":         "1d6382017f259bde0b699d402318f3c03f16b2e8ed2363a346b77a5465f06a06",
		"source_disjoint.parquet": "9fae37c53b6ad47070d118e9bc4cdafd82c416a68b7e74847b4e0dd9d66bd276",
	} {
		f, err := os.DirFS(".").Open(name)
		if err != nil {
			return err
		}

		h := sha256.New()

		_, err = io.Copy(h, f)
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}

		if hex.EncodeToString(h.Sum(nil)) != want {
			return fmt.Errorf("unexpected SHA-256 for %s", name)
		}
	}

	return nil
}

var frontMatter = regexp.MustCompile(`(?s)^---\s*\n.*?\n---[ \t]*\r?\n`)

// A normalized text hash catches exact repeats. Sample five-word shingles by
// their own hashes so inserting words does not shift the sampling positions.
func fingerprint(text string) ([32]byte, map[uint32]bool) {
	body := strings.TrimSpace(text)
	if loc := frontMatter.FindStringIndex(body); loc != nil {
		body = body[loc[1]:]
	}

	words := strings.FieldsFunc(cases.Fold().String(body), func(r rune) bool {
		return r != '_' && !unicode.IsLetter(r) && !unicode.IsNumber(r)
	})
	normalized := []byte(strings.Join(words, " "))
	sketch := make(map[uint32]bool)

	start, end := 0, -1
	for i, word := range words {
		end += len(word) + 1

		if i < 4 {
			continue
		}

		if h := crc32.ChecksumIEEE(normalized[start:end]); h%32 == 0 {
			sketch[h] = true
		}

		start += len(words[i-4]) + 1
	}

	return sha256.Sum256(normalized), sketch
}

type exclusions struct {
	keys     map[[32]byte]bool
	sizes    []int
	postings map[uint32][]int
}

func (e *exclusions) add(key [32]byte, sketch map[uint32]bool) {
	if e.keys == nil {
		e.keys = make(map[[32]byte]bool)
		e.postings = make(map[uint32][]int)
	}

	e.keys[key] = true
	for h := range sketch {
		e.postings[h] = append(e.postings[h], len(e.sizes))
	}

	e.sizes = append(e.sizes, len(sketch))
}

func (e *exclusions) contains(key [32]byte, sketch map[uint32]bool) bool {
	if e.keys[key] {
		return true
	}

	hits := make(map[int]int)

	for h := range sketch {
		for _, i := range e.postings[h] {
			hits[i]++
			if n := hits[i]; n >= 5 && 5*n >= 4*min(e.sizes[i], len(sketch)) {
				return true
			}
		}
	}

	return false
}

func holdout() (*exclusions, error) {
	type split struct {
		ID    string `parquet:"benchmark_id"`
		Split string `parquet:"split"`
	}

	type document struct {
		ID     string `parquet:"benchmark_id"`
		Text   string `parquet:"skill_text"`
		Public string `parquet:"public_skill_text"`
	}

	rows, err := parquet.ReadFile[split]("source_disjoint.parquet")
	if err != nil {
		return nil, err
	}

	ids := make(map[string]bool)

	for _, r := range rows {
		if r.Split == "test" {
			ids[r.ID] = true
		}
	}

	docs, err := parquet.ReadFile[document]("primary.parquet")
	if err != nil {
		return nil, err
	}

	held := new(exclusions)

	for _, d := range docs {
		if !ids[d.ID] {
			continue
		}

		text := cmp.Or(d.Text, d.Public)
		if text == "" {
			return nil, errors.New("missing held-out document")
		}

		held.add(fingerprint(text))
		delete(ids, d.ID)
	}

	if len(ids) != 0 || len(held.sizes) == 0 {
		return nil, errors.New("incomplete exclusion set")
	}

	return held, nil
}

func readSkills(f io.Reader) ([]record, error) {
	var rows []record

	dec := json.NewDecoder(f)

	for {
		var row struct {
			Text    string `json:"skill_md_content"`
			Verdict string `json:"clawscan_verdict"`
		}

		err := dec.Decode(&row)
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			return nil, err
		}

		switch row.Verdict {
		case "clean":
			rows = append(rows, record{row.Text, 0, 0})
		case "malicious":
			rows = append(rows, record{row.Text, 0, 1})
		}
	}

	return rows, nil
}

func records(split string) ([]record, error) {
	f, err := os.DirFS(".").Open(split + ".jsonl")
	if err != nil {
		return nil, err
	}

	rows, err := readSkills(f)
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, err
	}

	type prompt struct {
		Text  string `parquet:"text"`
		Label int64  `parquet:"label"`
	}

	prompts, err := parquet.ReadFile[prompt](split + ".parquet")
	if err != nil {
		return nil, err
	}

	slices.SortFunc(prompts, func(a, b prompt) int {
		return cmp.Or(strings.Compare(a.Text, b.Text), cmp.Compare(a.Label, b.Label))
	})

	for _, p := range prompts {
		if p.Label != 0 && p.Label != 1 {
			return nil, errors.New("invalid label")
		}

		rows = append(rows, record{p.Text, 1, int(p.Label)})
	}

	return rows, nil
}

// Preserve input order for deterministic gradient reductions. Conflicting
// duplicates invalidate the first occurrence as well. Validation takes priority.
func filter(rows []record, held, validation *exclusions, training bool) []record {
	seen := make(map[[32]byte]int)

	kept := rows[:0]
	for _, r := range rows {
		if strings.TrimSpace(r.Text) == "" {
			continue
		}

		key, sketch := fingerprint(r.Text)
		if i, ok := seen[key]; ok {
			if kept[i].Label != r.Label {
				kept[i].Label = -1
			}

			continue
		}

		if held.contains(key, sketch) || training && validation.contains(key, sketch) {
			continue
		}

		if !training {
			validation.add(key, sketch)
		}

		seen[key] = len(kept)
		kept = append(kept, r)
	}

	clear(rows[len(kept):])

	return slices.DeleteFunc(kept, func(r record) bool { return r.Label < 0 })
}

func corpus() ([]record, []record, error) {
	if err := verifyInputs(); err != nil {
		return nil, nil, err
	}

	held, err := holdout()
	if err != nil {
		return nil, nil, err
	}

	val, err := records("validation")
	if err != nil {
		return nil, nil, err
	}

	validation := new(exclusions)
	val = filter(val, held, validation, false)

	train, err := records("train")
	if err != nil {
		return nil, nil, err
	}

	return filter(train, held, validation, true), val, nil
}
