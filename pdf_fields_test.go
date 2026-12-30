package docgate

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
)

// onePagePDF writes a whole, valid one-page PDF: the catalog (object 1), the
// page tree (2), the page (3) and further objects from 4 on, with a correct
// cross-reference table.
func onePagePDF(catalog, annots string, more ...string) []byte {
	objs := append([]string{
		catalog,
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792]" + annots + " >>",
	}, more...)
	var b bytes.Buffer
	b.WriteString("%PDF-1.7\n")
	offsets := make([]int, 0, len(objs))
	for i, o := range objs {
		offsets = append(offsets, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xrefAt := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, off := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xrefAt)
	return b.Bytes()
}

// sigField is a signature field with its widget; extra holds what differs.
func sigField(name, extra string) string {
	return "<< /FT /Sig /T (" + name + ") /Type /Annot /Subtype /Widget /Rect [10 10 200 60] /F 4 /P 3 0 R" + extra + " >>"
}

const fieldLock = " /Lock << /Type /SigFieldLock /Action /All >>"

// A form with a place to sign is not a signed file.
func TestPDFEmptySignatureFieldIsNotSigned(t *testing.T) {
	for _, flags := range []string{"", " /SigFlags 0", " /SigFlags 1", " /SigFlags 2", " /SigFlags 3"} {
		catalog := "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R]" + flags + " >> >>"
		for name, data := range map[string][]byte{
			"empty":                  onePagePDF(catalog, " /Annots [4 0 R]", sigField("s", "")),
			"with a lock":            onePagePDF(catalog, " /Annots [4 0 R]", sigField("s", fieldLock)),
			"lock and /ByteRange":    onePagePDF(catalog, " /Annots [4 0 R]", sigField("s", fieldLock), "(/ByteRange)"),
			"not among the page's":   onePagePDF(catalog, "", sigField("s", "")),
			"two of them, both bare": onePagePDF("<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R 5 0 R]"+flags+" >> >>", " /Annots [4 0 R 5 0 R]", sigField("a", ""), sigField("b", fieldLock)),
		} {
			res, err := Check(ModeVerify, "a.pdf", data)
			if !errors.Is(err, ErrNoSignature) || res != (Result{}) {
				t.Fatalf("%s%s: want ErrNoSignature, got res=%+v err=%v", name, flags, res, err)
			}
			res, err = Check(ModeSigning, "a.pdf", data)
			if err != nil || res.Kind != KindPDF || res.HasSignatures {
				t.Fatalf("%s%s, signing: res=%+v err=%v", name, flags, res, err)
			}
		}
	}
}

// The signature dictionaries here leave out the optional /Type, so the byte
// scan cannot see them: it is the field that says the file is signed.
func TestPDFSignedFieldIsSigned(t *testing.T) {
	const value = "<< /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached /ByteRange [0 1024 2048 512] /Contents <3082000a0500> >>"
	for _, flags := range []string{"", " /SigFlags 3"} {
		for name, data := range map[string][]byte{
			"one signed": onePagePDF("<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R]"+flags+" >> >>",
				" /Annots [4 0 R]", sigField("s", " /V 5 0 R"), value),
			"empty then signed": onePagePDF("<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R 5 0 R]"+flags+" >> >>",
				" /Annots [4 0 R 5 0 R]", sigField("a", ""), sigField("b", " /V 6 0 R"), value),
			"signed then empty": onePagePDF("<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R 5 0 R]"+flags+" >> >>",
				" /Annots [4 0 R 5 0 R]", sigField("a", " /V 6 0 R"), sigField("b", ""), value),
		} {
			if scanForSigDict(data) {
				t.Fatalf("%s: the scan sees it, the test proves nothing", name)
			}
			for _, m := range bothModes {
				res, err := Check(m.mode, "a.pdf", data)
				if err != nil || !res.HasSignatures {
					t.Fatalf("%s%s, %s: res=%+v err=%v", name, flags, m.name, res, err)
				}
			}
		}
	}
}

// The two names of a signature dictionary's type may stand any run of white
// space apart, also in a file the PDF library cannot read.
func TestPDFScan_WhiteSpaceBetweenTypeAndSig(t *testing.T) {
	for _, gap := range []string{"", " ", "  ", "\n", "\r\n", "\t", "\f", "\x00", " \r\n\t "} {
		data := []byte("%PDF-1.7 broken << /Type" + gap + "/Sig /ByteRange [0 1 2 3] >>")
		res, err := Check(ModeVerify, "a.pdf", data)
		if err != nil || !res.HasSignatures {
			t.Fatalf("gap %q: res=%+v err=%v", gap, res, err)
		}
		if scanForSigDict([]byte("%PDF-1.7 /ByteRange /Type" + gap + "/SigRef >>")) {
			t.Fatalf("gap %q: /SigRef counted", gap)
		}
	}
	for _, other := range []string{"/TypeX /Sig", "/Type x /Sig", "/Type /X /Sig", "/Type (/Sig)", "/Type", "/Type  ", "/Sig /Type"} {
		if scanForSigDict([]byte("%PDF-1.7 /ByteRange " + other)) {
			t.Fatalf("%q counted", other)
		}
	}
}
