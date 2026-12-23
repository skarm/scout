package textmatch

import (
	"math/bits"
	"strings"
)

// Grams divides folded text into at most 64 blocks. Each hashed trigram
// records the blocks where it starts. Collisions only widen the search.
type Grams struct {
	blocks []uint64
	width  int
}

// IndexGrams builds a shared immutable filter. Small inputs use a nil index
// to avoid spending more space on the index than on the input.
func IndexGrams(folded string) *Grams {
	if len(folded) < 8192 {
		return nil
	}

	size := 1024
	if len(folded) >= 32768 {
		size = 4096
	}

	index := &Grams{width: (len(folded) + 63) / 64, blocks: make([]uint64, size)}
	for start := 0; start+3 <= len(folded); start += index.width {
		mask := uint64(1) << (start / index.width)

		end := min(start+index.width, len(folded)-2)
		for i := start; i < end; i++ {
			index.blocks[index.bucket(folded[i:])] |= mask
		}
	}

	return index
}

func (index *Grams) bucket(s string) int {
	v := uint32(s[0])<<16 | uint32(s[1])<<8 | uint32(s[2])
	hash := (v * 2654435761) >> 20

	return int(hash) & (len(index.blocks) - 1)
}

// A trigram at offset i can start in either of two adjacent blocks
// depending on the position of the literal within its block.
func (index *Grams) candidates(s string) uint64 {
	if index == nil || index.width == 0 || len(s) < 3 {
		return ^uint64(0)
	}

	mask := index.blocks[index.bucket(s)]
	for i := 1; mask != 0 && i+3 <= len(s); i++ {
		blocks := index.blocks[index.bucket(s[i:])] >> (i / index.width)
		mask &= blocks | blocks>>1
	}

	return mask
}

// Find the first occurrence in candidate runs, allowing a literal to
// extend beyond the final byte of a run.
func (index *Grams) find(text, s string, start int, mask uint64) int {
	if mask == ^uint64(0) {
		offset := strings.Index(text[start:], s)
		if offset < 0 {
			return -1
		}

		return start + offset
	}

	for mask != 0 {
		block := bits.TrailingZeros64(mask)
		next := block + bits.TrailingZeros64(^(mask >> block))
		lo := max(start, block*index.width)

		hi := min(len(text), next*index.width+len(s)-1)
		if lo < hi {
			if at := strings.Index(text[lo:hi], s); at >= 0 {
				return at + lo
			}
		}

		mask &= ^uint64(0) << next
	}

	return -1
}
