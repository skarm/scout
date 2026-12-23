package textmatch

// Grams is a read-only index of three-byte windows in folded text. Hash
// collisions can cause an extra search but cannot discard a matching literal.
type Grams struct{ bits [1024]uint64 }

func gram(s string) (uint32, uint64) {
	v := uint32(s[0])<<16 | uint32(s[1])<<8 | uint32(s[2])
	hash := (v * 2654435761) >> 16

	return hash >> 6, 1 << (hash & 63)
}

// IndexGrams builds a shared immutable filter. Small inputs use a nil index
// to avoid spending more space on the index than on the input.
func IndexGrams(folded string) *Grams {
	if len(folded) < 8192 {
		return nil
	}

	index := new(Grams)

	for i := 0; i+3 <= len(folded); i++ {
		n, bit := gram(folded[i:])
		index.bits[n] |= bit
	}

	return index
}

func (index *Grams) possible(s string) bool {
	if index == nil {
		return true
	}

	for i := 0; i+3 <= len(s); i++ {
		n, bit := gram(s[i:])
		if index.bits[n]&bit == 0 {
			return false
		}
	}

	return true
}
