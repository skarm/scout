package report

import (
	"errors"
	"time"
)

// ParseTimestamp parses the RFC 3339 timestamps used in Scout documents.
// Both cases of T and Z are accepted. As with time.Time, leap seconds are
// unsupported and fractional seconds are truncated to nanosecond precision.
func ParseTimestamp(s string) (time.Time, error) {
	// time.Parse also accepts one-digit hours and a comma before fractions.
	// Check the fixed positions before normalizing the two ABNF literals.
	const shortest = len("2006-01-02T15:04:05Z")
	if len(s) < shortest || s[13] != ':' || s[19] == ',' {
		return time.Time{}, errors.New("invalid RFC3339 timestamp")
	}

	if s[10] == 't' {
		s = s[:10] + "T" + s[11:]
	}

	if s[len(s)-1] == 'z' {
		s = s[:len(s)-1] + "Z"
	}

	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, err
	}

	// Parse validates the offset shape but can normalize +24:00 or +00:60.
	// Check the input components before using the normalized instant.
	if s[len(s)-1] != 'Z' {
		zone := s[len(s)-len("-07:00"):]
		if zone[1:3] > "23" || zone[4:] > "59" {
			return time.Time{}, errors.New("invalid RFC3339 offset")
		}
	}

	return t, nil
}
