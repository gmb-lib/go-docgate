package docgate

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"

	asice "github.com/gmb-lib/go-asice"
)

// Container extensions accepted as ASiC-E (the .edoc and .sce national
// variants are ASiC-E containers under a local name).
var asiceExts = map[string]bool{".asice": true, ".edoc": true, ".sce": true}

// Check gates one uploaded file. It returns the detected Result when the file
// is admitted, or an error wrapping one of the package sentinels
// (ErrUnsupportedType, ErrMalformed, ErrNoSignature, ErrTooLarge) when it must
// be rejected. The wrapped chain preserves any underlying parser error — log
// it; a silent detector failure is indistinguishable from a clean verdict.
//
// In every mode the filename is checked first (hygiene is format-independent)
// and the size caps apply. Beyond that:
//
//   - ModeVerify: the extension must be .pdf / .asice / .edoc / .sce; the
//     bytes must be of that type (an extension contradicting the bytes is
//     malformed, not re-routed) and must carry at least one signature. A
//     container must parse. A PDF is signed when a signature field of it holds
//     a signature, or when the bytes of a signature dictionary are found in
//     it; one that has neither and does not parse is malformed.
//   - ModeSigning: any format is admitted. A PDF is admitted whether or not it
//     parses. A container must parse; a plain ZIP that is not a container
//     passes opaque, as does everything else.
//
// In both modes a container that unpacks to more in all than the container
// limits' MaxTotalBytes, every entry counted, is ErrTooLarge.
func Check(mode Mode, filename string, data []byte, opts ...Option) (Result, error) {
	o := resolveOptions(opts)

	if err := checkFilename(filename); err != nil {
		return Result{}, err
	}
	if err := o.checkSize(int64(len(data))); err != nil {
		return Result{}, err
	}

	switch mode {
	case ModeVerify:
		return checkVerify(filename, data, &o)
	case ModeSigning:
		return checkSigning(filename, data, &o)
	default:
		return Result{}, fmt.Errorf("docgate: unknown mode %d", mode)
	}
}

// checkVerify applies the signed-document admission rule.
func checkVerify(filename string, data []byte, o *options) (Result, error) {
	switch e := ext(filename); {
	case e == ".pdf":
		if !isPDF(data) {
			return Result{}, fmt.Errorf("%w: %q does not contain PDF content", ErrMalformed, filename)
		}
		has, parseErr := pdfSignatures(data)
		if has {
			return Result{Kind: KindPDF, HasSignatures: true}, nil
		}
		if parseErr != nil {
			return Result{}, fmt.Errorf("%w: PDF does not parse and no signature was found: %w", ErrMalformed, parseErr)
		}
		return Result{}, fmt.Errorf("%w: the PDF carries no signature", ErrNoSignature)

	case asiceExts[e]:
		res, err := checkContainer(data, o)
		if err != nil {
			return Result{}, err
		}
		if !res.HasSignatures {
			return Result{}, fmt.Errorf("%w: the container carries no signature", ErrNoSignature)
		}
		return res, nil

	default:
		return Result{}, fmt.Errorf("%w: %q (accepted: .pdf, .asice, .edoc, .sce)", ErrUnsupportedType, filename)
	}
}

// checkSigning admits any format. A container is checked, a PDF is only looked
// at for a signature, and an extension that claims either must be honest.
func checkSigning(filename string, data []byte, o *options) (Result, error) {
	e := ext(filename)

	// An extension that claims a checked type must be honest about it.
	if e == ".pdf" && !isPDF(data) {
		return Result{}, fmt.Errorf("%w: %q does not contain PDF content", ErrMalformed, filename)
	}
	if asiceExts[e] {
		if err := asice.Sniff(data, o.containerLimits...); err != nil {
			return Result{}, fmt.Errorf("%q: %w", filename, wrapContainerErr(err))
		}
	}

	switch {
	case isPDF(data):
		// Signing admits any format: a document about to be signed does not
		// have to be perfectly parseable by our detector — the signing service
		// is the authority on signability. A parse error only means the
		// signature probe was inconclusive (best-effort HasSignatures), never
		// a rejection; the offset-0 magic already excluded non-PDF content.
		has, _ := pdfSignatures(data)
		return Result{Kind: KindPDF, HasSignatures: has}, nil

	case asice.IsZip(data):
		if asice.Sniff(data, o.containerLimits...) == nil {
			return checkContainer(data, o)
		}
		// A plain ZIP is a legitimate opaque upload — nothing downstream
		// unzips it (the shape probe above is itself bounded). That includes
		// one with more entries than the container limit: it is not looked
		// into, and neither its entry count nor what it unpacks to is held
		// against it.
		return Result{Kind: KindZip}, nil

	default:
		return Result{Kind: KindOther}, nil
	}
}

// checkContainer runs the full strict container checks: outer shape, bounded
// inspection, signature presence.
func checkContainer(data []byte, o *options) (Result, error) {
	if err := asice.Sniff(data, o.containerLimits...); err != nil {
		return Result{}, wrapContainerErr(err)
	}
	_, signatures, _, err := asice.Inspect(data, o.containerLimits...)
	if err != nil {
		return Result{}, wrapContainerErr(err)
	}
	// Inspect has unpacked every entry and refused any whose size is not the
	// one the archive's directory states, so the directory can be counted.
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return Result{}, wrapContainerErr(err)
	}
	if err := checkUnpackedSize(archive.File, o.containerLimits); err != nil {
		return Result{}, err
	}
	return Result{Kind: KindASiCE, HasSignatures: len(signatures) > 0}, nil
}

// checkUnpackedSize refuses an archive whose entries, whatever they are, unpack
// to more in all than the container limits' total. The container library holds
// that total only against what it keeps in memory.
func checkUnpackedSize(entries []*zip.File, opts []asice.Option) error {
	limits := asice.DefaultLimits
	for _, set := range opts {
		set(&limits)
	}
	// Counted down from the limit: a running sum could overflow.
	left := uint64(limits.MaxTotalBytes)
	for _, f := range entries {
		if f.UncompressedSize64 > left {
			return fmt.Errorf("%w: the container unpacks to more than %d bytes in all", ErrTooLarge, limits.MaxTotalBytes)
		}
		left -= f.UncompressedSize64
	}
	return nil
}

// wrapContainerErr maps container-library errors onto the gate's sentinels,
// preserving the original chain.
func wrapContainerErr(err error) error {
	if errors.Is(err, asice.ErrTooLarge) || errors.Is(err, asice.ErrTooManyEntries) {
		return fmt.Errorf("%w: %w", ErrTooLarge, err)
	}
	return fmt.Errorf("%w: %w", ErrMalformed, err)
}
