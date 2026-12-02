"""Pure, byte-level PDF structural analysis. No AWS, no file I/O, no PDF parser.

Everything here works on a ``bytes`` object already in memory and returns plain
dicts. Nothing is rendered, executed, or written anywhere. Results are
heuristics over raw bytes, not a malware verdict.
"""
import re
import zlib
from dataclasses import dataclass

# Marker name -> byte pattern. Counted in the raw file and inside inflated streams.
MARKERS = {
    "encrypt_dictionary (/Encrypt)": rb"/Encrypt\b",
    "javascript (/JS or /JavaScript)": rb"/J(?:S|avaScript)\b",
    "open_action (/OpenAction)": rb"/OpenAction\b",
    "additional_actions (/AA)": rb"/AA\b",
    "launch_action (/Launch)": rb"/Launch\b",
    "embedded_file (/EmbeddedFile)": rb"/EmbeddedFile\b",
    "xfa_forms (/XFA)": rb"/XFA\b",
    "rich_media (/RichMedia)": rb"/RichMedia\b",
    "object_streams (/ObjStm)": rb"/ObjStm\b",
}
_MARKER_RES = {name: re.compile(pat) for name, pat in MARKERS.items()}

# Markers that mean "active content" (ObjStm and Encrypt are structural, reported separately).
ACTIVE_MARKERS = (
    "javascript (/JS or /JavaScript)",
    "open_action (/OpenAction)",
    "additional_actions (/AA)",
    "launch_action (/Launch)",
    "embedded_file (/EmbeddedFile)",
    "xfa_forms (/XFA)",
    "rich_media (/RichMedia)",
)

MAGIC = [
    (b"PK\x03\x04", "zip (or Office OOXML / jar / apk)"),
    (b"%PDF", "pdf"),
    (b"\xd0\xcf\x11\xe0", "OLE2 (legacy Office doc/xls/msg)"),
    (b"MZ", "Windows executable (PE)"),
    (b"\x7fELF", "ELF executable"),
    (b"\x89PNG", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"Rar!", "rar"),
    (b"7z\xbc\xaf", "7z"),
    (b"\x1f\x8b", "gzip"),
    (b"{\\rtf", "rtf"),
    (b"<?xml", "xml"),
    (b"\xca\xfe\xba\xbe", "Mach-O universal / Java class"),
    (b"\xcf\xfa\xed\xfe", "Mach-O"),
]


@dataclass(frozen=True)
class Limits:
    """Bounds that keep a hostile input from exhausting memory or CPU."""

    max_inflate_bytes: int = 50 * 1024 * 1024  # per stream
    max_total_inflate_bytes: int = 256 * 1024 * 1024  # across the whole analysis, nested PDFs included
    max_depth: int = 3  # nested-PDF recursion
    max_streams: int = 20000  # streams examined per document
    dict_window: int = 2000  # bytes searched for a stream's dictionary
    detail_window: int = 400  # bytes searched after /Encrypt etc.


class _Budget:
    def __init__(self, total):
        self.remaining = total


def detect_type(data):
    return next((label for sig, label in MAGIC if data.startswith(sig)), "unknown")


def _count(data):
    return {name: len(rx.findall(data)) for name, rx in _MARKER_RES.items()}


def _inflate(raw, cap):
    """Inflate zlib (or raw deflate) data, producing at most ``cap`` bytes.

    Returns (data_or_None, truncated, error_or_None).
    """
    err = None
    for wbits in (15, -15):
        d = zlib.decompressobj(wbits)
        try:
            out = d.decompress(raw, cap)
        except zlib.error as e:
            err = str(e)[:80]
            continue
        truncated = bool(d.unconsumed_tail)
        return out, truncated, None
    return None, False, err


def _stream_end(body, start, d):
    """End offset of a stream's data. Prefer a direct /Length that is confirmed by an
    'endstream' right after it (compressed data can itself contain the bytes 'endstream');
    otherwise fall back to the first 'endstream' keyword."""
    ln = re.search(rb"/Length\s+(\d+)(?!\s+\d+\s+R)", d)
    if ln:
        end = start + int(ln.group(1))
        if end <= len(body) and body[end:end + 12].lstrip(b"\r\n ").startswith(b"endstream"):
            return end
    return body.find(b"endstream", start)


def static_check(body, limits=Limits()):
    """Whole-file byte-level markers."""
    out = {
        "bytes": len(body),
        "header": body[:8].decode("latin-1", "replace"),
        "eof_markers": body.count(b"%%EOF"),
        "startxref_markers": body.count(b"startxref"),
        "trailer_keywords": len(re.findall(rb"\btrailer\b", body)),
        "indirect_objects": len(re.findall(rb"\d+\s+\d+\s+obj\b", body)),
    }
    for name, rx in _MARKER_RES.items():
        out[name] = len(rx.findall(body))
    w = limits.detail_window
    m = re.search(rb"/Encrypt\s*(\d+\s+\d+\s+R|<<.{0,%d}?>>)" % w, body, re.S)
    if m:
        out["encrypt_ref"] = m.group(1)[:200].decode("latin-1", "replace")
    m = re.search(rb"/Filter\s*/Standard.{0,%d}" % min(w, 200), body, re.S)
    if m:
        out["standard_security_handler"] = m.group(0)[:200].decode("latin-1", "replace")
    return out


def deep_check(body, limits=Limits(), depth=0, _budget=None):
    """Inflate each stream in memory, count markers inside, describe embedded files."""
    budget = _budget or _Budget(limits.max_total_inflate_bytes)
    out = {
        "streams": 0,
        "streams_inflated": 0,
        "streams_not_inflatable": 0,
        "streams_truncated_at_cap": 0,
        "streams_skipped_budget": 0,
        "streams_over_limit": 0,
        "stream_diagnostics": [],
    }
    hits = {k: 0 for k in MARKERS}
    embedded = []
    stream_rx = re.compile(rb"<<(.{0,%d}?)>>\s*stream\r?\n" % limits.dict_window, re.S)
    for m in stream_rx.finditer(body):
        d = m.group(1)
        start = m.end()
        end = _stream_end(body, start, d)
        if end < 0:
            continue
        if out["streams"] >= limits.max_streams:
            out["streams_over_limit"] += 1
            continue
        raw = body[start:end]
        out["streams"] += 1
        flate = b"/FlateDecode" in d
        filt = re.search(rb"/Filter\s*(\[[^\]]*\]|/[A-Za-z0-9]+)", d)
        data = None
        zerr = None
        if flate:
            cap = min(limits.max_inflate_bytes, budget.remaining)
            if cap <= 0:
                out["streams_skipped_budget"] += 1
                continue
            data, trunc, zerr = _inflate(raw, cap)
            if data is not None:
                budget.remaining -= len(data)
                if trunc:
                    out["streams_truncated_at_cap"] += 1
        elif filt is None:
            data = raw
        if data is None:
            out["streams_not_inflatable"] += 1
            ln = re.search(rb"/Length\s+(\d+)(\s+\d+\s+R)?", d)
            out["stream_diagnostics"].append({
                "filter": filt.group(1).decode("latin-1") if filt else None,
                "declared_length": ln.group(0).decode("latin-1") if ln else None,
                "stream_bytes": len(raw),
                "first2_hex": raw[:2].hex(),  # 78xx = zlib header
                "has_decodeparms": b"/DecodeParms" in d,
                "zlib_error": zerr,
            })
            continue
        out["streams_inflated"] += 1
        for name, rx in _MARKER_RES.items():
            hits[name] += len(rx.findall(data))
        if re.search(rb"/Type\s*/EmbeddedFile\b", d):
            st = re.search(rb"/Subtype\s*/([^\s/<>\[\]()]+)", d)
            kind = detect_type(data)
            item = {
                "declared_subtype": st.group(1).decode("latin-1") if st else None,
                "decoded_bytes": len(data),
                "magic_hex": data[:8].hex(),
                "detected_type": kind,
            }
            if kind == "pdf":
                if depth < limits.max_depth:
                    item["nested"] = analyze_pdf(data, limits, depth + 1, budget)
                else:
                    item["nested_skipped"] = "max recursion depth reached"
            embedded.append(item)
    out["markers_inside_streams"] = hits
    out["embedded_files"] = embedded
    exts = re.findall(rb"/(?:UF|F)\s*\((?:[^()\\]|\\.){0,300}?\.([A-Za-z0-9]{1,6})\)", body)
    out["attachment_extensions"] = sorted({e.decode("latin-1").lower() for e in exts})
    return out


def analyze_pdf(body, limits=Limits(), depth=0, _budget=None):
    """Full static analysis of one PDF held in memory."""
    st = static_check(body, limits)
    dc = deep_check(body, limits, depth, _budget)
    flags = []
    if st["encrypt_dictionary (/Encrypt)"]:
        flags.append("encrypted")
    if not st["header"].startswith("%PDF"):
        flags.append("no_pdf_header")
    if not st["trailer_keywords"] and not st["startxref_markers"]:
        flags.append("no_trailer_or_startxref")
    for name in ACTIVE_MARKERS:
        if st[name] or dc["markers_inside_streams"][name]:
            flags.append("active_content:" + name.split(" ")[0])
    if dc["streams_not_inflatable"]:
        flags.append("undecodable_streams")
    if dc["streams_truncated_at_cap"] or dc["streams_skipped_budget"] or dc["streams_over_limit"]:
        flags.append("analysis_limits_hit")
    for e in dc["embedded_files"]:
        if e["detected_type"] != "pdf":
            flags.append("embedded_file:" + e["detected_type"])
        elif "nested" in e:
            flags.extend("nested_" + f for f in e["nested"]["flags"])
    return {"static_check": st, "deep_check": dc, "flags": sorted(set(flags))}
