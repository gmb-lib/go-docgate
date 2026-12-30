package docgate

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
)

// withObject is the minimal unsigned PDF with one more object written after its
// end: bytes for the scan to see, in a file that still parses.
func withObject(t *testing.T, body string) []byte {
	t.Helper()
	return append(minimalPDF(t), []byte("9 0 obj\n"+body+"\nendobj\n%%EOF\n")...)
}

// A longer name that begins with Sig is another name, not a signature.
func TestPDFScan_LongerNameIsNotASignature(t *testing.T) {
	for _, body := range []string{
		"<< /Type /SigRef /ByteRange [0 1 2 3] >>",
		"<< /Type/SigRef /ByteRange [0 1 2 3] >>",
		"<< /Type /SigFieldLock /ByteRange [0 1 2 3] >>",
		"<< /Type/SigFieldLock/ByteRange [0 1 2 3] >>",
		"<< /Type /Signature /ByteRange [0 1 2 3] >>",
		"<< /Type /Sig#52ef /ByteRange [0 1 2 3] >>",
		"<< /Type /Sig_ /ByteRange [0 1 2 3] >>",
	} {
		data := withObject(t, body)
		if _, err := Check(ModeVerify, "a.pdf", data); !errors.Is(err, ErrNoSignature) {
			t.Fatalf("%q: want ErrNoSignature, got %v", body, err)
		}
		res, err := Check(ModeSigning, "a.pdf", data)
		if err != nil || res.HasSignatures {
			t.Fatalf("%q: res=%+v err=%v", body, res, err)
		}
	}
}

// A name ends at white space, at a delimiter or where the file ends.
func TestPDFScan_SignatureNameEnds(t *testing.T) {
	ends := []string{"\x00", "\t", "\n", "\f", "\r", " ", "(", ")", "<", ">", "[", "]", "{", "}", "/", "%"}
	for _, prefix := range []string{"/Type /Sig", "/Type/Sig"} {
		for _, end := range ends {
			data := []byte("%PDF-1.7\n/ByteRange [0 1 2 3] " + prefix + end)
			if !scanForSigDict(data) {
				t.Fatalf("%q followed by %q not found", prefix, end)
			}
		}
		if !scanForSigDict([]byte("%PDF-1.7 /ByteRange " + prefix)) {
			t.Fatalf("%q at the end of the file not found", prefix)
		}
		// A longer name in front of the signature does not hide it.
		if !scanForSigDict([]byte("%PDF-1.7 /ByteRange /Type /SigRef " + prefix + "Ref " + prefix + ">>")) {
			t.Fatalf("%q after longer names not found", prefix)
		}
		if scanForSigDict([]byte("%PDF-1.7 " + prefix + " >>")) {
			t.Fatalf("%q without /ByteRange counted", prefix)
		}
	}
}

// The scan reads a file of the default size cap once, however many near misses
// it holds.
func BenchmarkScanForSigDict(b *testing.B) {
	for _, miss := range []string{"/Type /SigRef ", "/Type", "/Type \r\n ", "/Type/SigX", "/Typ", " "} {
		data := bytes.Repeat([]byte(miss), int(DefaultMaxBytes)/len(miss))
		data = append(data, "/ByteRange"...)
		b.Run(fmt.Sprintf("%q", miss), func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				if scanForSigDict(data) {
					b.Fatal("found")
				}
			}
		})
	}
	// One run of white space as long as the file.
	data := append([]byte("/ByteRange /Type"), bytes.Repeat([]byte(" "), int(DefaultMaxBytes))...)
	b.Run("one long gap", func(b *testing.B) {
		b.SetBytes(int64(len(data)))
		for b.Loop() {
			if scanForSigDict(data) {
				b.Fatal("found")
			}
		}
	})
}

// What each mode says of a PDF that does not parse.
func TestPDFThatDoesNotParse(t *testing.T) {
	marked := []byte("%PDF-1.7 broken << /Type /Sig /ByteRange [0 1 2 3] >>")
	bare := []byte("%PDF-1.7 broken")

	res, err := Check(ModeVerify, "a.pdf", marked)
	if err != nil || !res.HasSignatures {
		t.Fatalf("verify, with the mark of a signature: res=%+v err=%v", res, err)
	}
	if _, err := Check(ModeVerify, "a.pdf", bare); !errors.Is(err, ErrMalformed) {
		t.Fatalf("verify, without it: want ErrMalformed, got %v", err)
	}
	for _, data := range [][]byte{marked, bare} {
		if _, err := Check(ModeSigning, "a.pdf", data); err != nil {
			t.Fatalf("signing: %v", err)
		}
	}
}
