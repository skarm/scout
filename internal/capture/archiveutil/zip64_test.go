package archiveutil_test

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"
	"math"
	"testing"

	"github.com/skarm/scout/internal/capture/archiveutil"
)

const zip64TestBody = "ordinary archive member"

type zip64Fixture struct {
	data                         []byte
	extra, central, end, locator int
}

type zip64FixtureOptions struct {
	name       string
	descriptor int
	footer     bool
	sentinels  bool
	offsetOnly bool
}

func TestZIP64Members(t *testing.T) {
	for _, tc := range []zip64FixtureOptions{
		{name: "local and central extras only"},
		{name: "required ZIP64 end", footer: true, sentinels: true},
		{name: "optional ZIP64 end", footer: true},
		{name: "signed 64-bit descriptor", descriptor: 24, footer: true},
		{name: "unsigned 64-bit descriptor", descriptor: 20, footer: true},
		{name: "offset-only ZIP64 and signed wide descriptor", descriptor: 24, offsetOnly: true},
		{name: "offset-only ZIP64 and signed narrow descriptor", descriptor: 16, offsetOnly: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := makeZIP64(t, tc)
			z, err := archiveutil.OpenZIPWithBudget(t.Context(), fixture.data, 1, 1024, 32, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !z.ZIP64 || len(z.File) != 1 || z.File[0].Name != "member.txt" {
				t.Fatalf("unexpected ZIP64 inventory: %+v", z)
			}
			member, err := z.File[0].Open()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = member.Close() }()
			body, err := io.ReadAll(member)
			if err != nil || string(body) != zip64TestBody {
				t.Fatalf("member read: %s (%v)", body, err)
			}
		})
	}
}

func TestZIP64RejectsInconsistentAndUnboundedRecords(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(zip64Fixture)
	}{
		{"missing member extra", func(f zip64Fixture) { f.data[f.extra] = 2 }},
		{"overflowing member extent", func(f zip64Fixture) { binary.LittleEndian.PutUint64(f.data[f.extra+12:], math.MaxUint64) }},
		{"split member", func(f zip64Fixture) { f.data[f.central+34] = 1 }},
		{"descriptor CRC", func(f zip64Fixture) { f.data[f.central-20] ^= 1 }},
		{"split locator", func(f zip64Fixture) { f.data[f.locator+16] = 2 }},
		{"overflowing locator", func(f zip64Fixture) { binary.LittleEndian.PutUint64(f.data[f.locator+8:], math.MaxUint64) }},
		{"inconsistent ZIP64 end length", func(f zip64Fixture) { f.data[f.end+4]++ }},
		{"inconsistent entry count", func(f zip64Fixture) { f.data[f.end+32]++ }},
		{"inconsistent classic checkpoint", func(f zip64Fixture) { f.data[f.locator+20+12]++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := makeZIP64(t, zip64FixtureOptions{descriptor: 24, footer: true})
			tc.edit(f)
			if err := open(f.data); err == nil {
				t.Fatal("inconsistent ZIP64 archive accepted")
			}
		})
	}

	f := makeZIP64(t, zip64FixtureOptions{footer: true})
	visited := 0
	_, err := archiveutil.OpenZIPWithBudget(t.Context(), f.data, 0, 1024, 32, func() error {
		visited++
		return nil
	})
	if err == nil || visited != 0 {
		t.Fatalf("entry budget was applied after reading the directory: %v, %d", err, visited)
	}

	f = makeZIP64(t, zip64FixtureOptions{footer: true, sentinels: true})
	f.data[f.extra+28] = 1
	if err := open(f.data); err == nil {
		t.Fatal("nonzero ZIP64 member disk accepted")
	}
}

// Use small real payloads with widened envelope fields to avoid large test allocations.
func makeZIP64(t *testing.T, opts zip64FixtureOptions) zip64Fixture {
	t.Helper()

	const name = "member.txt"
	size := uint64(len(zip64TestBody))
	crc := crc32.ChecksumIEEE([]byte(zip64TestBody))

	var original bytes.Buffer
	w := zip.NewWriter(&original)
	raw, err := w.CreateRaw(&zip.FileHeader{Name: name, CRC32: crc, UncompressedSize64: size, CompressedSize64: size})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(raw, zip64TestBody); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	src := original.Bytes()
	centralAt := 30 + len(name) + len(zip64TestBody)
	data := append([]byte(nil), src[:30+len(name)]...)
	if !opts.offsetOnly {
		binary.LittleEndian.PutUint32(data[18:], math.MaxUint32)
		binary.LittleEndian.PutUint32(data[22:], math.MaxUint32)
		binary.LittleEndian.PutUint16(data[28:], 20)
		data = appendZIP64TestExtra(data, size, size)
	}
	data = append(data, zip64TestBody...)
	if opts.descriptor != 0 {
		data[6] |= 8
		if opts.descriptor == 24 || opts.descriptor == 16 {
			data = binary.LittleEndian.AppendUint32(data, 0x08074b50)
		}
		data = binary.LittleEndian.AppendUint32(data, crc)
		if opts.descriptor >= 20 {
			data = binary.LittleEndian.AppendUint64(data, size)
			data = binary.LittleEndian.AppendUint64(data, size)
		} else {
			data = binary.LittleEndian.AppendUint32(data, uint32(len(zip64TestBody)))
			data = binary.LittleEndian.AppendUint32(data, uint32(len(zip64TestBody)))
		}
	}

	central := append([]byte(nil), src[centralAt:len(src)-22]...)
	binary.LittleEndian.PutUint32(central[42:], math.MaxUint32)
	if !opts.offsetOnly {
		binary.LittleEndian.PutUint32(central[20:], math.MaxUint32)
		binary.LittleEndian.PutUint32(central[24:], math.MaxUint32)
	}
	if opts.descriptor != 0 {
		central[8] |= 8
	}

	f := zip64Fixture{central: len(data), extra: len(data) + len(central)}
	extraStart := len(central)
	if opts.offsetOnly {
		binary.LittleEndian.PutUint16(central[30:], 12)
		central = appendZIP64TestExtra(central, 0)
	} else {
		binary.LittleEndian.PutUint16(central[30:], 28)
		central = appendZIP64TestExtra(central, size, size, 0)
	}

	if opts.sentinels {
		binary.LittleEndian.PutUint16(central[30:], 32)
		binary.LittleEndian.PutUint16(central[34:], math.MaxUint16)
		binary.LittleEndian.PutUint16(central[extraStart+2:], 28)
		central = binary.LittleEndian.AppendUint32(central, 0)
	}

	data = append(data, central...)
	f.end = len(data)

	if opts.footer {
		// Record, including a short optional extensible data sector, then locator.
		data = binary.LittleEndian.AppendUint32(data, 0x06064b50)
		data = binary.LittleEndian.AppendUint64(data, 46)
		data = binary.LittleEndian.AppendUint16(data, 45)
		data = binary.LittleEndian.AppendUint16(data, 45)
		data = binary.LittleEndian.AppendUint64(data, 0)
		for _, field := range []uint64{1, 1, uint64(len(central)), uint64(f.central)} {
			data = binary.LittleEndian.AppendUint64(data, field)
		}
		data = append(data, 0, 0)
		f.locator = len(data)
		data = binary.LittleEndian.AppendUint32(data, 0x07064b50)
		data = binary.LittleEndian.AppendUint32(data, 0)
		data = binary.LittleEndian.AppendUint64(data, uint64(f.end))
		data = binary.LittleEndian.AppendUint32(data, 1)
	}

	classic := append([]byte(nil), src[len(src)-22:]...)
	binary.LittleEndian.PutUint32(classic[12:], uint32(len(central)))
	binary.LittleEndian.PutUint32(classic[16:], uint32(f.central))
	if opts.sentinels {
		for i := 4; i < 20; i++ {
			classic[i] = 0xff
		}
	}

	data = append(data, classic...)
	f.data = data
	return f
}

func appendZIP64TestExtra(data []byte, fields ...uint64) []byte {
	data = binary.LittleEndian.AppendUint16(data, 1)
	data = binary.LittleEndian.AppendUint16(data, uint16(8*len(fields)))
	for _, field := range fields {
		data = binary.LittleEndian.AppendUint64(data, field)
	}
	return data
}
