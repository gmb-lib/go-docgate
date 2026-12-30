package docgate

import (
	"bytes"
	"context"
	"strings"

	"github.com/pdfcpu/pdfcpu/pkg/api"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
)

// pdfConfig keeps the PDF library on its built-in defaults. Without an explicit
// configuration it creates a config directory under the user's home on first
// use; in a hardened, rootless, read-only container there is no writable home,
// so that step fails and every PDF parse errors. The stateless configuration
// never touches the filesystem. Each parse clones it, so sharing it is safe.
var pdfConfig = model.NewStatelessConfiguration()

// pdfMagic is the PDF header at offset 0. The PDF specification tolerates
// content before the header, but accepting that would admit polyglot files
// (e.g. HTML prepended to a valid PDF tail), so the gate requires it first.
var pdfMagic = []byte("%PDF-")

// isPDF reports whether data begins with the PDF header at offset 0.
func isPDF(data []byte) bool {
	return bytes.HasPrefix(data, pdfMagic)
}

// pdfSignatures reports whether a PDF structurally carries a signature, and
// surfaces the parser's error instead of swallowing it (a parse failure is
// otherwise indistinguishable from a clean "unsigned" verdict).
//
// Two independent detectors, either positive counts:
//   - a signature field that holds a signature, as the PDF library reads it
//     (a field still to be signed does not count);
//   - a byte scan for a signature dictionary — a /Type /Sig entry together
//     with a /ByteRange — which survives files the library cannot fully parse.
//
// No cryptographic verification happens here; presence only.
func pdfSignatures(data []byte) (has bool, parseErr error) {
	signed, err := hasSignedField(data)
	if signed || scanForSigDict(data) {
		return true, nil
	}
	return false, err
}

// hasSignedField parses the PDF and reports whether any of its signature fields
// holds a signature. The form's SigFlags are not asked: a blank form with a
// place to sign may set them.
func hasSignedField(data []byte) (bool, error) {
	conf := pdfConfig.Clone()
	conf.Cmd = model.LISTINFO
	conf.ValidationMode = model.ValidationRelaxed
	// The gate takes no context, so the parse runs to completion.
	doc, err := api.ReadAndValidate(context.Background(), bytes.NewReader(data), conf)
	if err != nil {
		return false, err
	}
	for _, revision := range doc.Signatures {
		for _, signature := range revision {
			if signature.Signed {
				return true, nil
			}
		}
	}
	return false, nil
}

// whiteSpace are the bytes PDF takes as white space.
const whiteSpace = "\x00\t\n\f\r "

// nameEnds are the bytes that end a PDF name: white space and the delimiters.
const nameEnds = whiteSpace + "()<>[]{}/%"

// scanForSigDict looks for the byte shape of a PDF signature dictionary.
func scanForSigDict(data []byte) bool {
	return hasSigType(data) && bytes.Contains(data, []byte("/ByteRange"))
}

// hasSigType reports whether data holds /Type followed by the name /Sig, with
// any run of white space or none between them. The name must end there, so that
// /SigRef or /SigFieldLock do not count. It passes over data once: no run of
// white space holds another /Type.
func hasSigType(data []byte) bool {
	key, value := []byte("/Type"), []byte("/Sig")
	for {
		i := bytes.Index(data, key)
		if i < 0 {
			return false
		}
		data = data[i+len(key):]
		at := 0
		for at < len(data) && strings.IndexByte(whiteSpace, data[at]) >= 0 {
			at++
		}
		if rest, ok := bytes.CutPrefix(data[at:], value); ok &&
			(len(rest) == 0 || strings.IndexByte(nameEnds, rest[0]) >= 0) {
			return true
		}
	}
}
