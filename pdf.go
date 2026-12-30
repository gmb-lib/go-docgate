package docgate

import "bytes"

// pdfMagic is the PDF header at offset 0. The PDF specification tolerates
// content before the header, but accepting that would admit polyglot files
// (e.g. HTML prepended to a valid PDF tail), so the gate requires it first.
var pdfMagic = []byte("%PDF-")

// isPDF reports whether data begins with the PDF header at offset 0.
func isPDF(data []byte) bool {
	return bytes.HasPrefix(data, pdfMagic)
}

// byteRangeKey is the entry of a signature dictionary that says which bytes of
// the file the signature covers.
var byteRangeKey = []byte("/ByteRange")

// hasByteRange reports whether data holds the byte range of a signature:
// /ByteRange followed by an array of pairs of non-negative integers, an offset
// and a length each, two pairs or more.
//
// The PDF is not parsed and nothing in it is unpacked, so the cost is that of
// reading the bytes once, whatever the file claims to hold. That loses no
// signature: a byte range signature covers the file except its own /Contents,
// given as offsets into the file, so the signature dictionary stands there as
// plain bytes, with direct values, and never inside a packed object stream
// (ISO 32000, 12.8.1). This covers signatures and document timestamps, with or
// without the optional /Type, wherever the field that holds them stands.
//
// The numbers are not held against the file: a signed file that was cut short
// or altered still counts as signed, for a validator to say what is wrong with
// it. A placeholder without numbers does not count. A name written with #xx
// escapes is not read: signing programs do not write one. No cryptographic
// verification happens here; presence only.
func hasByteRange(data []byte) bool {
	at := bytes.Index(data, byteRangeKey)
	for at >= 0 {
		data = data[at+len(byteRangeKey):]
		// An array is read no further than the next key, so that no byte is
		// read for two keys, however many there are.
		at = bytes.Index(data, byteRangeKey)
		segment := data
		if at >= 0 {
			segment = data[:at]
		}
		if startsWithRange(segment) {
			return true
		}
	}
	return false
}

// startsWithRange reports whether b begins, after any white space and comments,
// with an array of two or more pairs of non-negative integers. White space, a
// comment or the array's end must end each of them.
func startsWithRange(b []byte) bool {
	b = skipBlank(b)
	if len(b) == 0 || b[0] != '[' {
		return false
	}
	b = b[1:]
	for count := 0; ; count++ {
		b = skipBlank(b)
		if len(b) > 0 && b[0] == ']' {
			return count >= 4 && count%2 == 0
		}
		if len(b) > 0 && b[0] == '+' {
			b = b[1:]
		}
		digits := 0
		for digits < len(b) && b[digits] >= '0' && b[digits] <= '9' {
			digits++
		}
		if digits == 0 || digits == len(b) {
			return false
		}
		b = b[digits:]
		if !isWhiteSpace(b[0]) && b[0] != '%' && b[0] != ']' {
			return false
		}
	}
}

// skipBlank drops the white space and comments b begins with. A comment runs
// from % to the end of its line.
func skipBlank(b []byte) []byte {
	for len(b) > 0 {
		switch {
		case isWhiteSpace(b[0]):
			b = b[1:]
		case b[0] == '%':
			for len(b) > 0 && b[0] != '\r' && b[0] != '\n' {
				b = b[1:]
			}
		default:
			return b
		}
	}
	return b
}

// isWhiteSpace reports whether PDF takes c as white space.
func isWhiteSpace(c byte) bool {
	switch c {
	case 0, '\t', '\n', '\f', '\r', ' ':
		return true
	}
	return false
}
