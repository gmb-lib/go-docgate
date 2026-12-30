package docgate

import (
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"runtime"
	"testing"
)

// signedByBytes checks in both modes that a file beginning as a PDF with rest
// behind it is, or is not, taken as signed.
func signedByBytes(t *testing.T, rest string, want bool) {
	t.Helper()
	data := []byte("%PDF-1.7\n" + rest)
	res, err := Check(ModeVerify, "a.pdf", data)
	if want && (err != nil || !res.HasSignatures) {
		t.Fatalf("%q, verify: want signed, got res=%+v err=%v", rest, res, err)
	}
	if !want && (!errors.Is(err, ErrNoSignature) || res != (Result{})) {
		t.Fatalf("%q, verify: want ErrNoSignature, got res=%+v err=%v", rest, res, err)
	}
	res, err = Check(ModeSigning, "a.pdf", data)
	if err != nil || res.Kind != KindPDF || res.HasSignatures != want {
		t.Fatalf("%q, signing: want signed=%v, got res=%+v err=%v", rest, want, res, err)
	}
}

// A /ByteRange with four integers is a signature, however it is laid out and
// whatever else the dictionary says or leaves out.
func TestPDFByteRangeIsASignature(t *testing.T) {
	for _, rest := range []string{
		"<< /Type /Sig /ByteRange [0 1024 2048 512] >>",
		"<< /Type /DocTimeStamp /ByteRange [0 1024 2048 512] >>",
		"<< /ByteRange [0 1024 2048 512] >>",
		"/ByteRange[0 1 2 3]",
		"/ByteRange\r\n[\r\n0\t1\f2\x003\r\n]",
		"/ByteRange  [ 0   840 960 240        ]",
		"/ByteRange % the range\n [ % first\r 0 1 % second\n 2 3 % last\n ]",
		"/ByteRange [+0 +1 +2 +3]",
		// Beyond the file's end: cut short or altered, the validator says so.
		"/ByteRange [0 999999999 1999999999 99999999999999999999]",
		"/ByteRange [0 0 0 0]",
		// More than two ranges are allowed too.
		"/ByteRange [0 1 2 3 4 5]",
		"/ByteRange[0 1 2 3 4 5 6 7]",
		// What stands before does not hide it.
		"(see /ByteRange %) /ByteRange [0 1 2 3]",
		"/ByteRange /ByteRange [0 1 2 3]",
		"% /ByteRange\n/ByteRange [0 1 2 3]",
	} {
		signedByBytes(t, rest, true)
	}
}

func TestPDFWithoutPairsOfIntegersIsNotSigned(t *testing.T) {
	for _, rest := range []string{
		"broken",
		"<< /Type /Sig >>",
		"<< /Type /Sig /ByteRange >>",
		"/ByteRange",
		"/ByteRange [",
		"/ByteRange [0 1 2 3",
		"/ByteRange []",
		"/ByteRange [0 1 2]",
		"/ByteRange [0 1 2 3 4]",
		"/ByteRange [0 1 2 3 4 5",
		"/ByteRange [0 1 2 3 4 x]",
		"/ByteRange [0 1]",
		"/ByteRange [0 /********** /********** /**********]",
		"/ByteRange [0 ********** ********** **********]",
		"/ByteRange [0 -1 2 3]",
		"/ByteRange [0 1.5 2 3]",
		"/ByteRange [0 1 2 3x]",
		"/ByteRange [0 1 2+3]",
		"/ByteRange [0 1 2 R]",
		"/ByteRange 7 0 R",
		"/ByteRange (0 1 2 3)",
		"/ByteRangeX [0 1 2 3]",
		"/ByteRange0 [0 1 2 3]",
		"/ByteRang [0 1 2 3]",
		"/ByteRange % [0 1 2 3]",
		"/Type /Sig /Contents <00> (/ByteRange)",
	} {
		signedByBytes(t, rest, false)
	}
}

// A file of the default size cap is read once, however many near misses it
// holds.
func BenchmarkHasByteRange(b *testing.B) {
	fill := func(head, miss string) []byte {
		return append([]byte(head), bytes.Repeat([]byte(miss), int(DefaultMaxBytes)/len(miss))...)
	}
	for _, c := range []struct {
		name string
		data []byte
	}{
		{"bare keys", fill("", "/ByteRange")},
		{"three integers", fill("", "/ByteRange [0 1 2]")},
		{"keys in comments", fill("", "/ByteRange %")},
		{"comment lines", fill("", "/ByteRange %\n%")},
		{"almost the key", fill("", "/ByteRang")},
		{"slashes", fill("", "/")},
		{"one long gap", fill("/ByteRange", " ")},
		{"one long comment of lines", fill("/ByteRange", "%\n")},
		{"one long integer", fill("/ByteRange [", "1")},
	} {
		b.Run(c.name, func(b *testing.B) {
			b.SetBytes(int64(len(c.data)))
			for b.Loop() {
				if hasByteRange(c.data) {
					b.Fatal("found")
				}
			}
		})
	}
}

// bombPDF is a PDF whose cross-reference stream is a few hundred KB that
// unpacks to mib MiB.
func bombPDF(t *testing.T, mib int) []byte {
	t.Helper()
	var packed bytes.Buffer
	zw, err := zlib.NewWriterLevel(&packed, zlib.BestCompression)
	if err != nil {
		t.Fatalf("zlib: %v", err)
	}
	piece := make([]byte, 1<<20)
	for range mib {
		if _, err := zw.Write(piece); err != nil {
			t.Fatalf("pack: %v", err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("pack: %v", err)
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n" +
		"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n")
	at := b.Len()
	fmt.Fprintf(&b, "3 0 obj\n<< /Type /XRef /Size %d /W [1 2 1] /Root 1 0 R /Filter /FlateDecode /Length %d >>\nstream\n",
		mib<<20/4, packed.Len())
	b.Write(packed.Bytes())
	fmt.Fprintf(&b, "\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n", at)
	return b.Bytes()
}

// Nothing in a PDF is unpacked, so a check costs no memory to speak of.
func TestPDFPackedStreamIsNotUnpacked(t *testing.T) {
	data := bombPDF(t, 64)
	for _, m := range bothModes {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		res, err := Check(m.mode, "a.pdf", data)
		runtime.ReadMemStats(&after)
		if res.HasSignatures || (m.mode == ModeVerify) != errors.Is(err, ErrNoSignature) {
			t.Fatalf("%s: res=%+v err=%v", m.name, res, err)
		}
		if used := after.TotalAlloc - before.TotalAlloc; used > 64<<10 {
			t.Fatalf("%s: a file of %d KB allocated %d bytes", m.name, len(data)>>10, used)
		}
	}
}
