// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES.
// SPDX-License-Identifier: Apache-2.0
// Bounded equivalent of MP2's short-phrase backreference (RE2 has no backrefs).

package analyzer

import (
	"context"
	"unicode"
)

const (
	minContextPayloadBytes = 256
	maxContextPeriodRunes  = 20
	minContextRepetitions  = 21
	textScanCheckBytes     = 4096
)

// Scan periods in order so a finding budget keeps exactly the same spans.
// Each window slot holds the rune one period ago and its byte position.
// A mismatch advances the start to the next oldest slot.
func repeatedContext(ctx context.Context, text string, emit func(int, int) bool) bool {
	var window [maxContextPeriodRunes]struct {
		char rune
		at   int
	}
	for period := 2; period <= maxContextPeriodRunes && period*minContextRepetitions <= len(text); period++ {
		minimum := period * minContextRepetitions

		slot, count, start, startByte := 0, 0, 0, 0
		for at, char := range text {
			previous := window[slot].char
			window[slot].at, window[slot].char = at, char

			slot++
			if slot == period {
				slot = 0
			}

			i := count
			count++

			if i < period {
				continue
			}

			if i%textScanCheckBytes == 0 && ctx.Err() != nil {
				return true
			}

			if char != '\n' && char == previous {
				continue
			}

			if i-start >= minimum && !emitRepetition(text, startByte, at, i-start, period, emit) {
				return true
			}

			start, startByte = i-period+1, window[slot].at
		}

		if count < minimum {
			break
		}

		if count-start >= minimum && !emitRepetition(text, startByte, len(text), count-start, period, emit) {
			return true
		}
	}

	return false
}

func emitRepetition(text string, start, end, length, period int, emit func(int, int) bool) bool {
	if length > minContextPayloadBytes {
		return emit(start, end)
	}

	for _, char := range text[start:end] {
		if unicode.IsLetter(char) || unicode.IsDigit(char) {
			return emit(start, end)
		}

		period--
		if period == 0 {
			break
		}
	}

	return true
}
