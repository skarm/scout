// Command trainskill fits a local, fixed-size model from prepared external data.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"os"

	"github.com/skarm/scout/internal/skillmodel"
)

type record struct {
	Text  string
	Group int
	Label int
}

func read(name string, visit func(record)) {
	f, err := os.DirFS(".").Open(name)
	if err != nil {
		log.Fatal(err)
	}

	err = decode(f, visit)
	closeErr := f.Close()

	if err != nil {
		log.Fatal(err)
	}

	if closeErr != nil {
		log.Fatal(closeErr)
	}
}

func decode(f io.Reader, visit func(record)) error {
	dec := json.NewDecoder(f)

	for {
		var r record

		err := dec.Decode(&r)
		if errors.Is(err, io.EOF) {
			return nil
		}

		if err != nil || r.Text == "" || r.Group < 0 || r.Group > 1 || r.Label < 0 || r.Label > 1 {
			return errors.New("invalid training record")
		}

		visit(r)
	}
}

type example struct {
	x         []skillmodel.Term
	y, weight float64
}

func features(m *skillmodel.Model) []example {
	var freq [skillmodel.Dimensions]int

	var size [2][2]int

	var total int

	read("train.ndjson", func(r record) {
		total++

		size[r.Group][r.Label]++
		for i := range skillmodel.Counts(r.Text) {
			freq[i]++
		}
	})

	for _, counts := range size {
		if counts[0] == 0 || counts[1] == 0 {
			log.Fatal("missing training class")
		}
	}

	for i, n := range freq {
		if n >= 3 {
			m.IDF[i] = float32(1 + math.Log(float64(1+total)/float64(1+n)))
		}
	}

	examples := make([]example, 0, total)

	read("train.ndjson", func(r record) {
		x := m.Vector(skillmodel.Counts(r.Text))
		examples = append(examples, example{x, float64(r.Label), 0.25 / float64(size[r.Group][r.Label])})
	})

	return examples
}

// The last coordinate is an unregularized intercept. The unit-norm inputs
// plus intercept give a logistic gradient Lipschitz bound of 0.5 + lambda.
func gradient(g, w []float64, data []example) {
	const bias = skillmodel.Dimensions

	clear(g)

	for _, row := range data {
		z := w[bias]
		for _, t := range row.x {
			z += w[t.Index] * t.Value
		}

		residual := (1/(1+math.Exp(-z)) - row.y) * row.weight

		g[bias] += residual
		for _, t := range row.x {
			g[t.Index] += residual * t.Value
		}
	}

	for i := range bias {
		g[i] += 0.0003 * w[i]
	}
}

func fit(m *skillmodel.Model, data []example) {
	const n = skillmodel.Dimensions + 1

	w, prev, g := make([]float64, n), make([]float64, n), make([]float64, n)
	for k := range 120 {
		gradient(g, w, data)

		momentum := float64(k) / float64(k+3)

		for i := range w {
			next := w[i] - 1.9*g[i]
			w[i] = next + momentum*(next-prev[i])
			prev[i] = next
		}
	}

	for i := range m.Weight {
		m.Weight[i] = float32(prev[i])
	}

	m.Bias = prev[skillmodel.Dimensions]
}

func calibrate(m *skillmodel.Model) {
	type observation struct {
		score        float64
		group, label int
	}

	var scores []observation

	var sizes, unresolved [2][2]int

	m.Cutoff = 0.5

	read("validation.ndjson", func(r record) {
		score, err := m.Predict(r.Text)
		if err != nil {
			unresolved[r.Group][r.Label]++

			return
		}

		if r.Label == 0 {
			m.Cutoff = math.Max(m.Cutoff, score)
		}

		sizes[r.Group][r.Label]++
		scores = append(scores, observation{score, r.Group, r.Label})
	})

	var screen, strict [2][2]int

	for _, s := range scores {
		if s.score >= 0.5 {
			screen[s.group][s.label]++
		}

		if s.score > m.Cutoff {
			strict[s.group][s.label]++
		}
	}

	for _, counts := range sizes {
		if counts[0] == 0 || counts[1] == 0 {
			log.Fatal("missing validation class")
		}
	}

	fmt.Printf("validation [negative positive] %v unresolved %v screen %v strict %v cutoff %.17g\n", sizes, unresolved, screen, strict, m.Cutoff)
}

func main() {
	m := new(skillmodel.Model)
	fit(m, features(m))
	calibrate(m)

	var out bytes.Buffer
	if err := binary.Write(&out, binary.LittleEndian, m); err != nil {
		log.Fatal(err)
	}

	if err := os.WriteFile("model.bin", out.Bytes(), 0o600); err != nil {
		log.Fatal(err)
	}
}
