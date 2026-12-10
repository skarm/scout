package archiveutil

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
)

const (
	zipDirectoryHeaderBytes = 46
	zipLocalHeaderBytes     = 30
	zipDirectorySignature   = 0x02014b50
	zipLocalSignature       = 0x04034b50
	zipDescriptorSignature  = 0x08074b50
	zip64ExtraID            = 1
)

type zipExtent struct{ start, end int }

type zipRecords struct {
	data                []byte
	offset, end, cursor int
	extents             []zipExtent
	wide                bool
}

type zipSizes struct{ compressed, uncompressed uint64 }

type zipDescriptorLayout uint8

const (
	descriptor32 zipDescriptorLayout = iota
	descriptor64
	descriptorEither
)

func readZIPSizes(fields []byte) zipSizes {
	return zipSizes{
		compressed:   uint64(binary.LittleEndian.Uint32(fields[:4])),
		uncompressed: uint64(binary.LittleEndian.Uint32(fields[4:8])),
	}
}

func (s zipSizes) wide() bool {
	return s.compressed == zip64SizeSentinel || s.uncompressed == zip64SizeSentinel
}

func (r *zipRecords) readRecord() error {
	if r.end-r.cursor < zipDirectoryHeaderBytes {
		return io.ErrUnexpectedEOF
	}

	record := r.data[r.cursor:][:zipDirectoryHeaderBytes]
	if binary.LittleEndian.Uint32(record[:4]) != zipDirectorySignature {
		return errors.New("invalid ZIP central record")
	}

	disk := binary.LittleEndian.Uint16(record[34:36])
	if disk != 0 && disk != zip64CountSentinel {
		return errors.New("split ZIP member is unsupported")
	}

	start := r.cursor + zipDirectoryHeaderBytes
	nameLength := int(binary.LittleEndian.Uint16(record[28:30]))
	extraLength := int(binary.LittleEndian.Uint16(record[30:32]))
	commentLength := int(binary.LittleEndian.Uint16(record[32:34]))

	if nameLength+extraLength+commentLength > r.end-start {
		return io.ErrUnexpectedEOF
	}

	name := r.data[start : start+nameLength]
	extra := r.data[start+nameLength : start+nameLength+extraLength]
	sizes := readZIPSizes(record[20:28])
	offset := uint64(binary.LittleEndian.Uint32(record[42:46]))
	wideSizes := sizes.wide()

	wide, err := resolveZIP64Fields(extra, disk == zip64CountSentinel, &sizes.uncompressed, &sizes.compressed, &offset)
	if err != nil {
		return err
	}

	at, ok := zipIndexWithin(offset, r.offset-zipLocalHeaderBytes)
	if !ok {
		return errors.New("invalid ZIP local offset")
	}

	layout := descriptor32
	if wideSizes {
		layout = descriptor64
	} else if wide {
		layout = descriptorEither
	}

	end, localWide, err := r.validateLocal(at, name, record, sizes, layout)
	if err != nil {
		return err
	}

	r.wide = r.wide || wide || localWide
	r.extents = append(r.extents, zipExtent{start: at, end: end})
	r.cursor = start + nameLength + extraLength + commentLength

	return nil
}

func (r *zipRecords) validateLocal(at int, name, record []byte, sizes zipSizes, layout zipDescriptorLayout) (int, bool, error) {
	local := r.data[at:][:zipLocalHeaderBytes]
	if binary.LittleEndian.Uint32(local[:4]) != zipLocalSignature {
		return 0, false, errors.New("invalid ZIP local header")
	}

	nameStart := at + zipLocalHeaderBytes
	nameLength := int(binary.LittleEndian.Uint16(local[26:28]))
	extraLength := int(binary.LittleEndian.Uint16(local[28:30]))

	if nameLength+extraLength > r.offset-nameStart {
		return 0, false, errors.New("ZIP local header overlaps central directory")
	}

	extraStart := nameStart + nameLength
	payloadStart := extraStart + extraLength

	if !bytes.Equal(r.data[nameStart:extraStart], name) {
		return 0, false, errors.New("ZIP local and central names disagree")
	}

	if !bytes.Equal(local[6:10], record[8:12]) {
		return 0, false, errors.New("ZIP local and central flags/method disagree")
	}

	payloadSize, ok := zipIndexWithin(sizes.compressed, r.offset-payloadStart)
	if !ok {
		return 0, false, errors.New("ZIP member overlaps central directory")
	}

	localSizes := readZIPSizes(local[18:26])

	localWide, err := resolveZIP64Fields(r.data[extraStart:payloadStart], false, &localSizes.uncompressed, &localSizes.compressed)
	if err != nil {
		return 0, false, err
	}

	crc := binary.LittleEndian.Uint32(record[16:20])
	localCRC := binary.LittleEndian.Uint32(local[14:18])
	payloadEnd := payloadStart + payloadSize

	if binary.LittleEndian.Uint16(local[6:8])&zipDescriptorFlag == 0 {
		if localCRC != crc || localSizes != sizes {
			return 0, false, errors.New("ZIP local and central CRC/size disagree")
		}

		return payloadEnd, localWide, nil
	}

	if localCRC != 0 && localCRC != crc ||
		localSizes.compressed != 0 && localSizes.compressed != sizes.compressed ||
		localSizes.uncompressed != 0 && localSizes.uncompressed != sizes.uncompressed {
		return 0, false, errors.New("ZIP descriptor-mode local field disagrees")
	}

	if localWide {
		layout = descriptor64
	}

	length, err := zipDescriptorLength(r.data[payloadEnd:r.offset], crc, sizes, layout)

	return payloadEnd + length, localWide, err
}

// resolveZIP64Fields consumes only fields whose classic values are sentinels,
// in the order specified by ZIP. The same field may never override itself.
func resolveZIP64Fields(extra []byte, disk bool, fields ...*uint64) (bool, error) {
	required := 0
	if disk {
		required = 4
	}

	for _, field := range fields {
		if *field == zip64SizeSentinel {
			required += 8
		}
	}

	if required == 0 {
		return false, nil
	}

	values, err := findZIP64Extra(extra)
	if err != nil {
		return false, err
	}

	if len(values) < required {
		return false, errors.New("missing or incomplete ZIP64 extra field")
	}

	for _, field := range fields {
		if *field == zip64SizeSentinel {
			*field = binary.LittleEndian.Uint64(values[:8])
			values = values[8:]
		}
	}

	if disk && binary.LittleEndian.Uint32(values[:4]) != 0 {
		return false, errors.New("split ZIP64 member is unsupported")
	}

	return true, nil
}

func findZIP64Extra(extra []byte) ([]byte, error) {
	var values []byte

	for len(extra) > 0 {
		if len(extra) < 4 {
			return nil, io.ErrUnexpectedEOF
		}

		id := binary.LittleEndian.Uint16(extra[:2])
		size := int(binary.LittleEndian.Uint16(extra[2:4]))

		if size > len(extra)-4 {
			return nil, io.ErrUnexpectedEOF
		}

		if id == zip64ExtraID {
			if values != nil {
				return nil, errors.New("duplicate ZIP64 extra field")
			}

			values = extra[4 : 4+size]
		}

		extra = extra[4+size:]
	}

	return values, nil
}

func zipDescriptorLength(data []byte, crc uint32, sizes zipSizes, layout zipDescriptorLayout) (int, error) {
	const (
		descriptor32Bytes = 12
		descriptor64Bytes = 20
	)

	if len(data) < descriptor32Bytes {
		return 0, io.ErrUnexpectedEOF
	}

	prefix := 0
	if binary.LittleEndian.Uint32(data[:4]) == zipDescriptorSignature {
		prefix = 4
		data = data[prefix:]
	}

	// An offset-only ZIP64 extra permits either width. Prefer the larger
	// extent when both match (for example, two zero sizes).
	if layout != descriptor32 && len(data) >= descriptor64Bytes && matchesZIPDescriptor(data, crc, sizes, true) {
		return prefix + descriptor64Bytes, nil
	}

	if layout != descriptor64 && len(data) >= descriptor32Bytes && matchesZIPDescriptor(data, crc, sizes, false) {
		return prefix + descriptor32Bytes, nil
	}

	return 0, errors.New("ZIP descriptor disagrees with directory")
}

func matchesZIPDescriptor(data []byte, crc uint32, sizes zipSizes, wide bool) bool {
	if binary.LittleEndian.Uint32(data[:4]) != crc {
		return false
	}

	if wide {
		return binary.LittleEndian.Uint64(data[4:12]) == sizes.compressed &&
			binary.LittleEndian.Uint64(data[12:20]) == sizes.uncompressed
	}

	return readZIPSizes(data[4:12]) == sizes
}
