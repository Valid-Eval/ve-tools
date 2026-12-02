# s3-unscannable-inspect

Static, in-memory structural inspector for S3 objects that GuardDuty Malware Protection could not scan.

## What it is for

GuardDuty Malware Protection for S3 tags each scanned object `GuardDutyMalwareScanStatus` with one of
`NO_THREATS_FOUND`, `THREATS_FOUND`, `UNSUPPORTED`, `ACCESS_DENIED` or `FAILED`. For an object tagged
`UNSUPPORTED`, GuardDuty could not scan it and gives no reason. This tool lets an operator find such objects
and run a **static, in-memory structural check of a PDF** without opening it in a viewer and without writing it
to disk. The check reports:

- the encryption dictionary (`/Encrypt`) and the standard security handler line;
- active-content markers: JavaScript, OpenAction, AA, Launch, EmbeddedFile, XFA, RichMedia, ObjStm;
- the same markers counted **inside** Flate streams, which are inflated in memory (this finds JavaScript hidden
  in object streams);
- embedded attachments, identified by magic bytes (declared subtype, decoded size, first 8 bytes, detected type,
  attachment file extensions only), recursing into nested PDFs;
- trailer / `startxref` / `%%EOF` / header presence;
- per-stream diagnostics for streams that will not decode (filter, declared length, first two bytes, zlib error).

Example of what it found (generalized, no identifiers): an applicant-uploaded PDF was `UNSUPPORTED`. The check
showed it contained an embedded PDF whose streams were encrypted and whose trailer was missing, so no reader
could render it. The outer PDF had no active content.

## When to use it / when not to

Use it for support and security triage of a support ticket about an upload that was refused, and for historical
`UNSUPPORTED` objects.

Do not use it as routine tooling, as a malware scanner, or as a gate in a pipeline. Do not use its output as
evidence that a file is safe.

Related policy (2026-12): files that cannot pass scanning are refused at upload, and users can file a support
ticket. This tool is for working those tickets and the historical backlog, not for the upload path.

## Safety model

What "static" guarantees:

- Object bytes are streamed into memory only, never written to disk, never passed to a viewer, renderer, or
  external PDF library. Bytes are dropped when the object's analysis finishes.
- Nothing is executed. The analysis module (`s3_unscannable_inspect/analysis.py`) has no AWS or file I/O and
  imports only `re`, `zlib` and `dataclasses`.
- Work is bounded: downloads are capped (`--max-bytes`, enforced on the bytes actually read, not only on the
  reported size), each stream's inflation is capped (`--max-inflate-bytes`), total inflation per object is capped
  (`--max-total-inflate-bytes`), nested-PDF recursion is capped (`--max-depth`), and regex lookback windows and
  the number of streams examined are fixed. When a cap is hit the output says so (`analysis_limits_hit`).

What it does not guarantee:

- It is byte-level pattern matching, not a PDF parser. Obfuscated names (`#`-escapes such as `/J#53`), markers
  in streams that use a filter chain, and anything it cannot locate are missed.
- Only Flate is decoded. Other filters (LZW, ASCII85, DCT, and so on) are reported in the stream diagnostics but
  not decoded, so markers inside them are not counted. Encrypted streams cannot be inflated and show up as
  undecodable.
- Embedded non-PDF attachments (zip, Office, executables) are identified by magic bytes only, not unpacked.
- It is a structural check, not a malware verdict. Zero markers is not "safe"; markers present are not "malicious".
- Output contains object keys (client filenames, possibly personal data) and metadata. Run it in an operator
  terminal. Do not paste its output into a shared log, a ticket, or an AI session transcript. `--redact-keys`
  replaces the key with a salted hash (random salt per run, so hashes do not match across runs).

## Prerequisites

- Python 3.8+ and `boto3` (`pip install boto3`). The tests need only the standard library.
- An AWS profile with credentials for the account that owns the bucket (for example an SSO profile that you have
  logged into: `aws sso login --profile <profile>`).
- Read-only S3 permissions on the bucket: `s3:ListBucketVersions`, `s3:GetObjectTagging`, `s3:GetObject`,
  `s3:GetObjectVersion` and `s3:GetObjectVersionTagging` (versioned reads), plus `kms:Decrypt` on the bucket's
  key if it uses SSE-KMS (used via S3). Without `--static-check` no object bytes are read, but `HeadObject`
  still needs `s3:GetObject`.
- `sts:GetCallerIdentity` (always allowed) is used to verify the account.

## Usage

Run from this directory (the CLI is a package, not a script):

```bash
cd s3-unscannable-inspect

# List UNSUPPORTED current versions (first 1000) with tags and basic metadata. No object bytes are read.
python3 -m s3_unscannable_inspect --bucket <bucket> --profile <profile> --region <region> \
    --expected-account <12-digit-account-id>

# Same, plus the static check on each, with keys redacted.
python3 -m s3_unscannable_inspect --bucket <bucket> --profile <profile> --region <region> \
    --expected-account <account-id> --static-check --redact-keys --limit 5000

# One object (a specific version if given), for a support ticket.
python3 -m s3_unscannable_inspect --bucket <bucket> --profile <profile> --region <region> \
    --expected-account <account-id> --key '<object key>' --version-id <version-id> --static-check

# Other tag values.
python3 -m s3_unscannable_inspect ... --status FAILED
```

Options: `--bucket`, `--expected-account` (both required), `--profile`, `--region`, `--key`, `--version-id`
(requires `--key`), `--limit` (scan mode, default 1000 current versions examined; not combinable with `--key`),
`--static-check`, `--status` (default `UNSUPPORTED`), `--max-bytes` (default 200 MB), `--max-inflate-bytes`
(default 50 MB), `--max-total-inflate-bytes` (default 256 MB), `--max-depth` (default 3), `--redact-keys`.

Exit codes: `0` ok, `1` AWS/other runtime error, `2` usage error, `3` account mismatch (nothing was read),
`4` an object was too large (skipped; in scan mode the run continues and exits 4 at the end).

## How to read the output

Each selected object prints a JSON record (stdout) after a line of `=`; a one-line summary goes to stderr.

- `key`, `version_id`, `tags`, `head_object` (size, content type, last modified, encryption).
- `analysis.flags`: a sorted summary. `encrypted`, `no_pdf_header`, `no_trailer_or_startxref`,
  `active_content:<marker>`, `undecodable_streams`, `analysis_limits_hit`, `embedded_file:<type>`. Flags from a
  nested PDF are repeated with a `nested_` prefix.
- `analysis.static_check`: marker counts over the raw bytes, `eof_markers`, `startxref_markers`,
  `trailer_keywords`, `indirect_objects`, and `encrypt_ref` / `standard_security_handler` text when present.
- `analysis.deep_check`: stream counts (`streams`, `streams_inflated`, `streams_not_inflatable`,
  `streams_truncated_at_cap`), `markers_inside_streams`, `embedded_files` (each with `nested` analysis when it is
  a PDF), `attachment_extensions`, and `stream_diagnostics` for streams that did not decode. In a diagnostic,
  `first2_hex` of `78xx` is a zlib header; anything else under `/FlateDecode` means the data is not zlib, which
  is what you see for encrypted streams.
- `static_check_skipped`: the object exceeded `--max-bytes` and was not read.

Typical reading: `encrypted` plus `undecodable_streams` plus `no_trailer_or_startxref` points to a damaged or
password-protected PDF that no reader can open, which explains an `UNSUPPORTED` tag. `active_content:*` flags
are reasons for a closer, isolated look by a human, not a conclusion.

## Tests

```bash
cd s3-unscannable-inspect
python3 -m unittest discover -s tests -v
```

The tests build synthetic PDFs in memory (embedded zip, JavaScript in an object stream, nested PDF with
JavaScript, non-zlib stream, `/Encrypt`) and drive the CLI against a fake session. They make no AWS calls and
need no credentials.
