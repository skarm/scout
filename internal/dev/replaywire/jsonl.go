package replaywire

import (
	"bufio"
	"errors"
	"io"
)

// NewJSONLScanner reads decoded captures and replay evidence. Line endings
// count toward the stream budget but not the record payload limit.
func NewJSONLScanner(input io.Reader) *bufio.Scanner {
	const (
		maxRecordBytes = 64 << 20
		maxInputBytes  = 1 << 30
	)

	return newJSONLScanner(input, maxRecordBytes, maxInputBytes)
}

func newJSONLScanner(input io.Reader, recordBytes int, inputBytes int64) *bufio.Scanner {
	const initialBufferBytes = 64 << 10

	maxBuffer := recordBytes + len("\r\n")
	lines := bufio.NewScanner(io.LimitReader(input, inputBytes+1))
	lines.Buffer(make([]byte, min(initialBufferBytes, maxBuffer)), maxBuffer)

	var consumed int64

	lines.Split(func(data []byte, eof bool) (int, []byte, error) {
		advance, token, err := bufio.ScanLines(data, eof)

		consumed += int64(advance)
		if consumed > inputBytes {
			return 0, nil, errors.New("replay input byte budget exceeded")
		}

		if len(token) > recordBytes {
			return 0, nil, errors.New("replay record byte budget exceeded")
		}

		return advance, token, err
	})

	return lines
}
