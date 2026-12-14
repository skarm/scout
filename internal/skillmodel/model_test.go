package skillmodel_test

import (
	"maps"
	"math"
	"testing"

	"github.com/skarm/scout/internal/skillmodel"
)

func TestFeatureTransform(t *testing.T) {
	a := skillmodel.Counts("ЛЕС tree лес")
	if len(a) != 4 || !maps.Equal(a, skillmodel.Counts("лес, TREE! лес")) || maps.Equal(a, skillmodel.Counts("tree лес лес")) {
		t.Fatal("word and pair counts")
	}
	m := new(skillmodel.Model)
	if len(m.Vector(a)) != 0 {
		t.Fatal("included absent features")
	}
	for i := range a {
		m.IDF[i] = 1
		m.Weight[i] = 1
	}
	v := m.Vector(a)
	var sum float64
	for i, f := range v {
		if i > 0 && v[i-1].Index >= f.Index {
			t.Fatal("nondeterministic ordering")
		}
		sum += f.Value * f.Value
	}
	if math.Abs(sum-1) > 1e-12 || m.Score(v) <= 0.5 {
		t.Fatal("normalization or logistic score")
	}
}

func TestPredictRejectsUnscorableRecords(t *testing.T) {
	m := new(skillmodel.Model)
	for i := range skillmodel.Counts("sample") {
		m.IDF[i] = 1
	}
	for _, text := range []string{"---", "sample\x00", "sample\xff"} {
		if _, err := m.Predict(text); err == nil {
			t.Errorf("scored invalid document %q", text)
		}
	}
	if score, err := m.Predict("sample"); err != nil || score != 0.5 {
		t.Fatalf("neutral score %v, %v", score, err)
	}
}
