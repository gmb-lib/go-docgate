# docgate

The **document gate**: a cheap, deterministic admission check for untrusted
document uploads, run **before** anything expensive or external touches the
bytes — storage, rendering, or a remote validation / signing service. It
answers one question, *"should this file go further?"*, with a **typed reason**
when the answer is no, so callers return clear, actionable errors instead of
opaque upstream failures.

```
go get github.com/gmb-lib/go-docgate
```

See [`CHANGELOG.md`](./CHANGELOG.md) for what each release changed, and what it means for code that
already uses this library, before you bump.

All decisions are structural: magic bytes, archive shape, signature
**presence**. The gate performs **no cryptographic verification** (that belongs
to a validator such as EU DSS) and never executes or renders content. Bytes are
checked in memory; enforce your transport-level body limit and pass the
fully-read upload.

## Two modes

| | `ModeVerify` | `ModeSigning` |
|---|---|---|
| For | "validate / preserve this **signed** document" endpoints | "**sign** this file" endpoints |
| Admits | only a signed PDF or a signed, well-formed ASiC-E | **any** format |
| Extensions | allow-list: `.pdf` `.asice` `.edoc` `.sce` — anything else is `ErrUnsupportedType` | no allow-list, but an extension that *claims* a checked type must be honest about it |
| Signature required | yes (`ErrNoSignature` otherwise) | no — the file may be getting its first signature; presence is still reported |
| PDF content | magic at offset 0 (rejects prefixed/polyglot files); **not parsed**: passes when it holds a signature's byte range, and is `ErrNoSignature` when it does not | magic at offset 0 for a name ending `.pdf`; **not parsed**, every PDF passes (the signing service says what it can sign) |
| ZIP content | must be a strict ASiC-E (mimetype first entry, stored, exact media type) | strict ASiC-E → full container checks; a **plain ZIP passes opaque** (`KindZip`) |
| Other content | rejected | passes opaque (`KindOther`) |

In **every** mode: filename hygiene (path separators, control characters,
bidirectional-override spoofing, length, UTF-8 validity → `ErrMalformed`) and
size caps (per file, plus an optional shared multi-file `Budget` →
`ErrTooLarge`).

## Container limits

A container (`.asice`, `.edoc`, `.sce`, or in signing mode any file that is one) is held to the limits of
[`go-asice`](https://github.com/gmb-lib/go-asice), in both modes; passing one is `ErrTooLarge`:

- **What the container unpacks to, in all**: 128 MiB (`MaxTotalBytes`). Every entry counts: documents,
  signature files, anything else under `META-INF/`, folder entries. The sizes are checked by unpacking: an
  archive that states other sizes than it holds is `ErrMalformed`. Whatever the limit is set to, at most
  1 GiB of an archive is unpacked.
- **Entries**: 512 (`MaxEntries`).
- What is read into memory (manifest, signature files) is capped per entry (`MaxEntryBytes`, 64 MiB) and in
  all by the same `MaxTotalBytes`, so **raising it raises the memory one check may take**. Everything else
  is unpacked only to be measured, not held.

A ZIP that is **not looked into** has none of these limits: signing mode admits a plain ZIP as it is,
whatever it unpacks to and however many entries it has. The same holds for an archive with more entries
than the limit whose name is not `.asice` / `.edoc` / `.sce`, even if it is shaped as a container: it
passes as `KindZip`. A caller that unpacks such a file must limit that itself.

## Usage

```go
res, err := docgate.Check(docgate.ModeVerify, upload.Filename, data)
switch {
case errors.Is(err, docgate.ErrUnsupportedType): // 422: "not a supported signed-document type"
case errors.Is(err, docgate.ErrNoSignature):     // 422: "this document carries no signature"
case errors.Is(err, docgate.ErrTooLarge):        // 413
case errors.Is(err, docgate.ErrMalformed):
    // 422 — log err: the chain preserves the underlying parser error, so a
    // detector failure is observable instead of reading as a clean verdict.
default:
    _ = res.Kind          // pdf | asice | zip | other
    _ = res.HasSignatures // structural presence (never a crypto verdict)
}
```

Multi-file requests share a byte budget:

```go
b := docgate.NewBudget(64 << 20)
for _, f := range files {
    if _, err := docgate.Check(docgate.ModeSigning, f.Name, f.Data,
        docgate.WithBudget(b)); err != nil { … }
}
```

Options: `WithMaxBytes` (per-file cap; default 25 MB — the common per-file
limit of qualified signing services), `WithBudget`, `WithContainerLimits`
(see [Container limits](#container-limits)). A typical service
maps these to environment configuration and puts the whole gate behind an
on/off flag, so a deployment fronted by an already-gated edge can disable it.

## Detection notes

- **A PDF signature** is found by its byte range: `/ByteRange`, then (after any
  white space or comments) `[`, two or more pairs of non-negative integers and `]`. A byte
  range signature covers the file by offsets into it, so its dictionary always
  stands there as plain bytes (ISO 32000, 12.8.1), for signatures and document
  timestamps alike, with or without `/Type`. The PDF is not parsed and nothing
  in it is unpacked: a check reads the bytes once and costs no memory to speak
  of. The numbers are not held against the file, so a signed file that was cut
  short or altered still reaches the validator. A field still to be signed, or
  a placeholder without numbers, does not count. The gate reads bytes, so an
  unsigned file that holds such an array as text counts too. A name written
  with `#xx` escapes is not read; signing programs do not write one. A damaged
  or made-up PDF is not told apart from a sound one: that is the validator's
  or the signing service's to say.
- **ASiC-E** shape and signature presence come from
  [`go-asice`](https://github.com/gmb-lib/go-asice) (`Sniff` + `Inspect`);
  see [Container limits](#container-limits).
- `.edoc` / `.sce` are accepted as national ASiC-E variants.

## Scope / non-goals

- No cryptographic validation, no trust decisions — presence and shape only.
- No content scanning (anti-virus is a separate, deployment-specific concern).
- No transport handling — the caller owns HTTP limits and multipart parsing.

## Contributing

Bug reports and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) names the gate a
change has to pass, what a change to this library needs, and the sign-off every commit carries.

Suspected vulnerabilities go through the private route in [SECURITY.md](SECURITY.md) — never a
public issue.

## License

MIT — see [LICENSE](./LICENSE).
