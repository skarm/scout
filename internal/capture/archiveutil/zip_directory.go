package archiveutil

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"slices"
)

var ErrZIPEntryLimit = errors.New("ZIP inventory exceeds entry budget")

const (
	zipEndHeaderBytes     = 22
	zipMaxCommentBytes    = 65535
	zipEndSignature       = 0x06054b50
	zip64EndSignature     = 0x06064b50
	zip64LocatorSignature = 0x07064b50
	zip64EndHeaderBytes   = 56
	zip64LocatorBytes     = 20
	zip64CountSentinel    = 0xffff
	zip64SizeSentinel     = 0xffffffff
)

type zipDirectoryHeader struct {
	count, offset, end int
	// base is the offset origin used by this writer. Python zipapps produced
	// by prepending the shebang to an existing ZIP retain relative offsets.
	base, preamble int
	wide           bool
}

type zipDirectoryCoordinate struct {
	diskCount, count, size, offset uint64
}

func readZIPDirectoryHeader(data []byte, preamble, maxEntries int) (zipDirectoryHeader, error) {
	end := findZIPEnd(data)
	if end < 0 {
		return zipDirectoryHeader{}, errors.New("invalid or ambiguous ZIP end record")
	}

	header, ok := readZIPDirectoryAt(data, end)
	if preamble != 0 {
		relative, relativeOK := readZIPDirectoryAt(data[preamble:], end-preamble)
		if relativeOK {
			if ok {
				return zipDirectoryHeader{}, errors.New("ambiguous ZIP offset origin")
			}

			header, ok = relative, true
			header.base = preamble
		}
	}

	if !ok {
		return zipDirectoryHeader{}, errors.New("invalid, split or unsupported ZIP central directory")
	}

	header.preamble = preamble - header.base

	if header.count > maxEntries {
		return zipDirectoryHeader{}, ErrZIPEntryLimit
	}

	if header.offset < header.preamble || header.count == 0 && header.offset != 0 {
		return zipDirectoryHeader{}, errors.New("invalid ZIP preamble or empty inventory")
	}

	return header, nil
}

func readZIPDirectoryAt(data []byte, end int) (zipDirectoryHeader, bool) {
	if end < 0 {
		return zipDirectoryHeader{}, false
	}

	e := data[end : end+zipEndHeaderBytes]
	disk := binary.LittleEndian.Uint16(e[4:6])
	directoryDisk := binary.LittleEndian.Uint16(e[6:8])

	if (disk != 0 && disk != zip64CountSentinel) || (directoryDisk != 0 && directoryDisk != zip64CountSentinel) {
		return zipDirectoryHeader{}, false
	}

	classic := zipDirectoryCoordinate{
		diskCount: uint64(binary.LittleEndian.Uint16(e[8:10])),
		count:     uint64(binary.LittleEndian.Uint16(e[10:12])),
		size:      uint64(binary.LittleEndian.Uint32(e[12:16])),
		offset:    uint64(binary.LittleEndian.Uint32(e[16:20])),
	}

	if disk == 0 && directoryDisk == 0 && classic.count != zip64CountSentinel && classic.diskCount != zip64CountSentinel &&
		classic.size != zip64SizeSentinel && classic.offset != zip64SizeSentinel {
		if h, ok := classic.header(end, false); ok {
			return h, true
		}
	}

	wide, wideEnd, ok := readZIP64Directory(data, end)
	if !ok || !classic.compatible(wide) {
		return zipDirectoryHeader{}, false
	}

	return wide.header(wideEnd, true)
}

func readZIP64Directory(data []byte, end int) (zipDirectoryCoordinate, int, bool) {
	locator := end - zip64LocatorBytes
	if locator < zip64EndHeaderBytes {
		return zipDirectoryCoordinate{}, 0, false
	}

	loc := data[locator:end]
	if binary.LittleEndian.Uint32(loc[:4]) != zip64LocatorSignature ||
		binary.LittleEndian.Uint32(loc[4:8]) != 0 || binary.LittleEndian.Uint32(loc[16:20]) != 1 {
		return zipDirectoryCoordinate{}, 0, false
	}

	start, ok := zipIndexWithin(binary.LittleEndian.Uint64(loc[8:16]), locator-zip64EndHeaderBytes)
	if !ok {
		return zipDirectoryCoordinate{}, 0, false
	}

	record := data[start:locator]
	// The optional extensible data sector is included in the declared length.
	length, ok := zipIndexWithin(binary.LittleEndian.Uint64(record[4:12]), len(record)-12)
	if !ok || length != len(record)-12 || binary.LittleEndian.Uint32(record[:4]) != zip64EndSignature ||
		binary.LittleEndian.Uint64(record[16:24]) != 0 {
		return zipDirectoryCoordinate{}, 0, false
	}

	return zipDirectoryCoordinate{
		diskCount: binary.LittleEndian.Uint64(record[24:32]),
		count:     binary.LittleEndian.Uint64(record[32:40]),
		size:      binary.LittleEndian.Uint64(record[40:48]),
		offset:    binary.LittleEndian.Uint64(record[48:56]),
	}, start, true
}

func zipIndexWithin(value uint64, limit int) (int, bool) {
	if value > math.MaxInt {
		return 0, false
	}

	i := int(value)

	return i, i <= limit
}

func (d zipDirectoryCoordinate) compatible(wide zipDirectoryCoordinate) bool {
	return (d.diskCount == zip64CountSentinel || d.diskCount == wide.diskCount) &&
		(d.count == zip64CountSentinel || d.count == wide.count) &&
		(d.size == zip64SizeSentinel || d.size == wide.size) &&
		(d.offset == zip64SizeSentinel || d.offset == wide.offset)
}

func (d zipDirectoryCoordinate) header(end int, wide bool) (zipDirectoryHeader, bool) {
	offset, ok := zipIndexWithin(d.offset, end)
	if !ok {
		return zipDirectoryHeader{}, false
	}

	size, ok := zipIndexWithin(d.size, end-offset)
	if !ok || size != end-offset || d.diskCount != d.count {
		return zipDirectoryHeader{}, false
	}

	// Each entry needs a fixed header, independent of the caller's budget.
	count, ok := zipIndexWithin(d.count, size/zipDirectoryHeaderBytes)

	return zipDirectoryHeader{count: count, end: end, offset: offset, wide: wide}, ok
}

func findZIPEnd(data []byte) int {
	// Require the same last signature the standard reader will see, then
	// require its comment to end exactly at EOF.
	for i := len(data) - zipEndHeaderBytes; i >= max(0, len(data)-zipEndHeaderBytes-zipMaxCommentBytes); i-- {
		if binary.LittleEndian.Uint32(data[i:i+4]) != zipEndSignature {
			continue
		}

		if int(binary.LittleEndian.Uint16(data[i+20:i+22])) == len(data)-i-zipEndHeaderBytes {
			return i
		}

		return -1
	}

	return -1
}

func (h *zipDirectoryHeader) validateRecords(ctx context.Context, data []byte, visit func() error) error {
	records := zipRecords{
		data:    data[h.base:],
		offset:  h.offset,
		end:     h.end,
		cursor:  h.offset,
		extents: make([]zipExtent, 0, h.count),
	}
	for range h.count {
		if visit != nil {
			if err := visit(); err != nil {
				return err
			}
		}

		if err := ctx.Err(); err != nil {
			return err
		}

		if err := records.readRecord(); err != nil {
			return err
		}
	}

	if records.cursor != h.end {
		return errors.New("ZIP entry count does not match central directory")
	}

	h.wide = h.wide || records.wide

	return validateZIPLayout(records.extents, h.preamble)
}

func validateZIPLayout(extents []zipExtent, preamble int) error {
	slices.SortFunc(extents, func(a, b zipExtent) int { return a.start - b.start })

	for i := 1; i < len(extents); i++ {
		if extents[i].start < extents[i-1].end {
			return errors.New("overlapping ZIP members")
		}
	}

	if len(extents) > 0 && extents[0].start != preamble {
		return errors.New("unsupported ZIP preamble")
	}

	return nil
}
