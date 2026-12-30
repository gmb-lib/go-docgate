package docgate

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"runtime"
	"testing"

	asice "github.com/gmb-lib/go-asice"
)

// filled is an entry that is a run of zero bytes.
type filled struct {
	name string
	size int64
}

// bulkContainer is a signed-looking container whose documents are runs of zero
// bytes of the given sizes: a few hundred KB packed, whatever they unpack to.
func bulkContainer(t *testing.T, sizes ...int64) []byte {
	t.Helper()
	entries := make([]filled, 0, len(sizes))
	for i, size := range sizes {
		entries = append(entries, filled{fmt.Sprintf("doc%d.bin", i), size})
	}
	return containerWith(t, entries...)
}

// containerWith is a signed-looking container that holds the mimetype, the
// given entries and one signature file. The content is written piece by piece,
// so it is never held whole. An entry named "dir~" is renamed to the folder
// entry "dir/" afterwards: the ZIP writer gives a folder no data.
func containerWith(t *testing.T, entries ...filled) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	mimetype := []byte(asice.MimeType)
	w, err := zw.CreateRaw(&zip.FileHeader{
		Name: "mimetype", Method: zip.Store, CRC32: crc32.ChecksumIEEE(mimetype),
		CompressedSize64: uint64(len(mimetype)), UncompressedSize64: uint64(len(mimetype)),
	})
	if err != nil {
		t.Fatalf("create mimetype: %v", err)
	}
	if _, err := w.Write(mimetype); err != nil {
		t.Fatalf("write mimetype: %v", err)
	}
	piece := make([]byte, 1<<20)
	for _, e := range entries {
		w, err := zw.Create(e.name)
		if err != nil {
			t.Fatalf("create %q: %v", e.name, err)
		}
		for left := e.size; left > 0; left -= int64(len(piece)) {
			if _, err := w.Write(piece[:min(left, int64(len(piece)))]); err != nil {
				t.Fatalf("write %q: %v", e.name, err)
			}
		}
	}
	w, err = zw.Create("META-INF/signatures0.xml")
	if err != nil {
		t.Fatalf("create signature: %v", err)
	}
	if _, err := w.Write(minXAdES("doc0.bin", nil)); err != nil {
		t.Fatalf("write signature: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return bytes.ReplaceAll(buf.Bytes(), []byte("dir~"), []byte("dir/"))
}

// unpackedTotal is what every entry of the archive unpacks to, in all.
func unpackedTotal(t *testing.T, data []byte) int64 {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("read zip: %v", err)
	}
	var total int64
	for _, f := range zr.File {
		total += int64(f.UncompressedSize64)
	}
	return total
}

// lyingContainer holds one packed document of real bytes whose headers, the one
// in front of it and the one in the directory alike, say it unpacks to stated.
func lyingContainer(t *testing.T, content []byte, stated uint64) []byte {
	t.Helper()
	var packed bytes.Buffer
	fw, err := flate.NewWriter(&packed, flate.BestCompression)
	if err != nil {
		t.Fatalf("flate: %v", err)
	}
	if _, err := fw.Write(content); err != nil {
		t.Fatalf("pack: %v", err)
	}
	if err := fw.Close(); err != nil {
		t.Fatalf("pack: %v", err)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(fh *zip.FileHeader, data []byte) {
		w, err := zw.CreateRaw(fh)
		if err != nil {
			t.Fatalf("create %q: %v", fh.Name, err)
		}
		if _, err := io.Copy(w, bytes.NewReader(data)); err != nil {
			t.Fatalf("write %q: %v", fh.Name, err)
		}
	}
	mimetype := []byte(asice.MimeType)
	add(&zip.FileHeader{
		Name: "mimetype", Method: zip.Store, CRC32: crc32.ChecksumIEEE(mimetype),
		CompressedSize64: uint64(len(mimetype)), UncompressedSize64: uint64(len(mimetype)),
	}, mimetype)
	add(&zip.FileHeader{
		Name: "doc0.bin", Method: zip.Deflate, CRC32: crc32.ChecksumIEEE(content),
		CompressedSize64: uint64(packed.Len()), UncompressedSize64: stated,
	}, packed.Bytes())
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

var bothModes = []struct {
	name string
	mode Mode
}{{"verify", ModeVerify}, {"signing", ModeSigning}}

// The size limit on the documents rests on this: the size the container library
// reports for a document is what it unpacks to, not what the archive says.
func TestDocumentSizesAreMeasured(t *testing.T) {
	content := make([]byte, 1<<20)

	_, _, objects, err := asice.Inspect(lyingContainer(t, content, uint64(len(content))))
	if err != nil || len(objects) != 1 || objects[0].Size != int64(len(content)) {
		t.Fatalf("honest headers: objects=%+v err=%v", objects, err)
	}
	for _, stated := range []uint64{0, 10, uint64(len(content)) - 1, uint64(len(content)) + 1, math.MaxUint32 - 1} {
		data := lyingContainer(t, content, stated)
		if _, _, objects, err := asice.Inspect(data); !errors.Is(err, asice.ErrInvalidContainer) {
			t.Fatalf("stated %d: want refusal, got objects=%+v err=%v", stated, objects, err)
		}
		for _, m := range bothModes {
			if _, err := Check(m.mode, "lie.asice", data); !errors.Is(err, ErrMalformed) {
				t.Fatalf("%s, stated %d: want ErrMalformed, got %v", m.name, stated, err)
			}
		}
	}
}

// An entry counts whatever it is, not only what is listed as a document.
func TestUnpackedSizeCountsEveryEntry(t *testing.T) {
	const limit = 1 << 20
	lim := WithContainerLimits(asice.Limits{MaxTotalBytes: limit})
	for _, name := range []string{
		"META-INF/blob.bin", "META-INF/signature.p7s", "META-INF/ASiCManifest.xml",
		"META-INF/timestamp.tst", "dir~",
	} {
		data := containerWith(t, filled{"doc0.bin", 1}, filled{name, limit})
		for _, c := range []struct {
			mode Mode
			file string
		}{{ModeVerify, "c.asice"}, {ModeSigning, "c.asice"}, {ModeSigning, "c.zip"}} {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			res, err := Check(c.mode, c.file, data, lim)
			runtime.ReadMemStats(&after)
			if !errors.Is(err, ErrTooLarge) || res != (Result{}) {
				t.Fatalf("%q, mode %d, %s: want ErrTooLarge, got res=%+v err=%v", name, c.mode, c.file, res, err)
			}
			if used := after.TotalAlloc - before.TotalAlloc; used > limit/2+1<<19 {
				t.Fatalf("%q: refusing allocated %d bytes, the entry must not be held", name, used)
			}
		}
	}
}

// The limit is on the sum of documents, signature files, the mimetype and all
// other entries: just at it is taken, one byte over is not.
func TestUnpackedSizeDefaultLimit(t *testing.T) {
	const limit = 128 << 20
	spread := func(last int64) []byte {
		return containerWith(t,
			filled{"doc0.bin", limit / 4},
			filled{"doc1.bin", limit / 4},
			filled{"META-INF/blob.bin", limit / 4},
			filled{"dir~", last})
	}
	// What the fixture holds beside the last entry's content.
	rest := unpackedTotal(t, spread(0))
	atLimit := spread(limit - rest)
	over := spread(limit - rest + 1)
	if got := unpackedTotal(t, atLimit); got != limit {
		t.Fatalf("fixture unpacks to %d", got)
	}
	for _, data := range [][]byte{atLimit, over} {
		if len(data) > 1<<20 {
			t.Fatalf("fixture is %d bytes packed", len(data))
		}
	}
	for _, m := range bothModes {
		res, err := Check(m.mode, "c.asice", atLimit)
		if err != nil || res.Kind != KindASiCE || !res.HasSignatures {
			t.Fatalf("%s, unpacks to just the limit: res=%+v err=%v", m.name, res, err)
		}

		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		res, err = Check(m.mode, "c.asice", over)
		runtime.ReadMemStats(&after)
		if !errors.Is(err, ErrTooLarge) {
			t.Fatalf("%s, one byte over: want ErrTooLarge, got res=%+v err=%v", m.name, res, err)
		}
		if res != (Result{}) {
			t.Fatalf("%s: a refusal answered %+v", m.name, res)
		}
		if used := after.TotalAlloc - before.TotalAlloc; used > 8<<20 {
			t.Fatalf("%s: refusing allocated %d bytes, the entries must not be held", m.name, used)
		}
	}
	// Signing looks into a container whatever its name.
	if _, err := Check(ModeSigning, "c.zip", over); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a container named .zip: want ErrTooLarge, got %v", err)
	}
}

func TestUnpackedSizeFollowsContainerLimits(t *testing.T) {
	const def = 128 << 20
	small := bulkContainer(t, 600<<10, 600<<10)
	large := bulkContainer(t, def)
	smallTotal, largeTotal := unpackedTotal(t, small), unpackedTotal(t, large)
	cases := []struct {
		name  string
		data  []byte
		total int64
		want  error
	}{
		{"lowered, over", small, smallTotal - 1, ErrTooLarge},
		{"lowered, just", small, smallTotal, nil},
		{"raised, just", large, largeTotal, nil},
		{"raised, over it", large, largeTotal - 1, ErrTooLarge},
		{"as high as it goes", small, math.MaxInt64, nil},
		{"not set keeps the default", large, 0, ErrTooLarge},
	}
	for _, tc := range cases {
		for _, m := range bothModes {
			_, err := Check(m.mode, "c.asice", tc.data,
				WithContainerLimits(asice.Limits{MaxTotalBytes: tc.total}))
			if !errors.Is(err, tc.want) {
				t.Fatalf("%s, %s: want %v, got %v", tc.name, m.name, tc.want, err)
			}
		}
	}
}

// The helper is what the sizes are counted with: sizes that would overflow a
// running sum are still over the limit.
func TestUnpackedSizeNeverOverflows(t *testing.T) {
	limit := []asice.Option{asice.WithLimits(asice.Limits{MaxTotalBytes: math.MaxInt64})}
	entry := func(size uint64) *zip.File {
		return &zip.File{FileHeader: zip.FileHeader{UncompressedSize64: size}}
	}
	// A running sum of these two comes round to 1.
	err := checkUnpackedSize([]*zip.File{entry(2), entry(math.MaxUint64)}, limit)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
	if err := checkUnpackedSize([]*zip.File{entry(math.MaxInt64)}, limit); err != nil {
		t.Fatalf("just at the limit: %v", err)
	}
}

// manyEntries is a container, or a plain ZIP, with n entries in all.
func manyEntries(t *testing.T, n int, container bool) []byte {
	t.Helper()
	var entries []zipEntry
	if container {
		entries = append(entries, zipEntry{name: "mimetype", content: []byte(asice.MimeType), method: zip.Store})
	}
	for len(entries) < n {
		entries = append(entries, zipEntry{name: fmt.Sprintf("doc%d.txt", len(entries)), method: zip.Deflate})
	}
	return buildZip(t, entries)
}

func TestTooManyEntriesIsTooLarge(t *testing.T) {
	over := manyEntries(t, asice.DefaultLimits.MaxEntries+1, true)
	for _, m := range bothModes {
		for _, name := range []string{"c.asice", "c.edoc", "c.sce", "C.SCE"} {
			_, err := Check(m.mode, name, over)
			if !errors.Is(err, ErrTooLarge) || errors.Is(err, ErrMalformed) {
				t.Fatalf("%s %s: want ErrTooLarge alone, got %v", m.name, name, err)
			}
			if !errors.Is(err, asice.ErrTooManyEntries) {
				t.Fatalf("%s %s: the library's error is lost: %v", m.name, name, err)
			}
		}
	}
	at := manyEntries(t, asice.DefaultLimits.MaxEntries, true)
	if _, err := Check(ModeSigning, "c.asice", at); err != nil {
		t.Fatalf("a container with just as many entries as the limit: %v", err)
	}
}

func TestSigning_PlainZipWithManyEntriesPasses(t *testing.T) {
	over := manyEntries(t, asice.DefaultLimits.MaxEntries+1, false)
	res, err := Check(ModeSigning, "archive.zip", over)
	if err != nil || res.Kind != KindZip || res.HasSignatures {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}
