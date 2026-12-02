"""Operator CLI: find GuardDuty-tagged S3 objects and run the static PDF check on them.

Output includes object keys (client filenames, possibly personal data) unless
--redact-keys is used. Run it in an operator terminal only.
"""
import argparse
import hashlib
import json
import os
import sys

from .analysis import Limits, analyze_pdf

TAG = "GuardDutyMalwareScanStatus"
EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_ACCOUNT, EXIT_TOO_LARGE = 0, 1, 2, 3, 4
MB = 1024 * 1024
HEAD_FIELDS = ("ContentLength", "ContentType", "LastModified", "ServerSideEncryption", "VersionId")


class TooLarge(Exception):
    pass


def build_parser():
    ap = argparse.ArgumentParser(
        prog="s3_unscannable_inspect",
        description="Static, in-memory structural check of S3 PDFs that GuardDuty tagged as unscannable.",
    )
    ap.add_argument("--bucket", required=True)
    ap.add_argument("--expected-account", required=True, help="refuse to run if STS reports a different account")
    ap.add_argument("--profile", help="AWS profile name (e.g. an SSO profile)")
    ap.add_argument("--region")
    ap.add_argument("--key", help="single-object mode: inspect this key (skips the listing)")
    ap.add_argument("--version-id", help="with --key: the version to inspect")
    ap.add_argument("--limit", type=int, help="scan mode: number of current versions to examine (default 1000)")
    ap.add_argument("--status", default="UNSUPPORTED",
                    help="%s value to select (default UNSUPPORTED), e.g. FAILED, ACCESS_DENIED" % TAG)
    ap.add_argument("--static-check", action="store_true",
                    help="download each selected object INTO MEMORY and run the structural check")
    ap.add_argument("--max-bytes", type=int, default=200 * MB,
                    help="refuse to download objects larger than this (default 200 MB)")
    ap.add_argument("--max-inflate-bytes", type=int, default=50 * MB,
                    help="cap on one decompressed stream (default 50 MB)")
    ap.add_argument("--max-total-inflate-bytes", type=int, default=256 * MB,
                    help="cap on all decompression for one object (default 256 MB)")
    ap.add_argument("--max-depth", type=int, default=3, help="nested-PDF recursion depth (default 3)")
    ap.add_argument("--redact-keys", action="store_true",
                    help="print a salted hash instead of the object key (salt is random per run)")
    return ap


def validate(ap, a):
    if a.version_id and not a.key:
        ap.error("--version-id requires --key")
    if a.key and a.limit is not None:
        ap.error("--key and --limit are mutually exclusive")
    for name in ("limit", "max_bytes", "max_inflate_bytes", "max_total_inflate_bytes"):
        v = getattr(a, name)
        if v is not None and v <= 0:
            ap.error("--%s must be positive" % name.replace("_", "-"))
    if a.max_depth < 0:
        ap.error("--max-depth must be >= 0")
    if a.limit is None:
        a.limit = 1000


def key_label(key, redact, salt):
    if not redact:
        return key
    return "sha256:" + hashlib.sha256(salt + key.encode("utf-8")).hexdigest()[:16]


def read_bounded(body, max_bytes):
    """Read a streaming body into memory, aborting once it exceeds max_bytes."""
    chunks, total = [], 0
    for chunk in iter(lambda: body.read(1024 * 1024), b""):
        total += len(chunk)
        if total > max_bytes:
            raise TooLarge(total)
        chunks.append(chunk)
    return b"".join(chunks)


def emit(obj):
    print(json.dumps(obj, indent=2, default=str))


def inspect_one(s3, a, key, version_id, tags, salt, limits):
    """Print the record for one object. Returns False if skipped for size."""
    vkw = {"VersionId": version_id} if version_id else {}
    head = s3.head_object(Bucket=a.bucket, Key=key, **vkw)
    record = {
        "key": key_label(key, a.redact_keys, salt),
        "version_id": version_id,
        "tags": {t["Key"]: t["Value"] for t in tags},
        "head_object": {k: head[k] for k in HEAD_FIELDS if k in head},
    }
    ok = True
    if a.static_check:
        size = head.get("ContentLength", 0)
        if size > a.max_bytes:
            record["static_check_skipped"] = "object is %d bytes, over --max-bytes %d" % (size, a.max_bytes)
            ok = False
        else:
            try:
                body = read_bounded(s3.get_object(Bucket=a.bucket, Key=key, **vkw)["Body"], a.max_bytes)
            except TooLarge:
                record["static_check_skipped"] = "download exceeded --max-bytes %d" % a.max_bytes
                ok = False
            else:
                record["analysis"] = analyze_pdf(body, limits)
                del body
    print("=" * 80)
    emit(record)
    return ok


def run(a, session=None):
    limits = Limits(max_inflate_bytes=a.max_inflate_bytes,
                    max_total_inflate_bytes=a.max_total_inflate_bytes, max_depth=a.max_depth)
    salt = os.urandom(16)
    if session is None:
        import boto3  # imported here so the analysis module and --help never need it
        session = boto3.Session(profile_name=a.profile, region_name=a.region)
    acct = session.client("sts").get_caller_identity()["Account"]
    if acct != a.expected_account:
        print("refusing to run: credentials are for account %s, expected %s" % (acct, a.expected_account),
              file=sys.stderr)
        return EXIT_ACCOUNT
    s3 = session.client("s3")
    skipped = 0

    if a.key:
        vkw = {"VersionId": a.version_id} if a.version_id else {}
        tags = s3.get_object_tagging(Bucket=a.bucket, Key=a.key, **vkw)["TagSet"]
        if not inspect_one(s3, a, a.key, a.version_id, tags, salt, limits):
            skipped += 1
        return EXIT_TOO_LARGE if skipped else EXIT_OK

    examined = matched = 0
    kw = {"Bucket": a.bucket}
    done = False
    while not done:
        page = s3.list_object_versions(**kw)
        for v in page.get("Versions", []):
            if not v.get("IsLatest"):
                continue
            if examined >= a.limit:
                done = True
                break
            examined += 1
            tags = s3.get_object_tagging(Bucket=a.bucket, Key=v["Key"], VersionId=v["VersionId"])["TagSet"]
            if not any(t["Key"] == TAG and t["Value"] == a.status for t in tags):
                continue
            matched += 1
            if not inspect_one(s3, a, v["Key"], v["VersionId"], tags, salt, limits):
                skipped += 1
        if done or not page.get("IsTruncated"):
            break
        kw["KeyMarker"], kw["VersionIdMarker"] = page["NextKeyMarker"], page["NextVersionIdMarker"]
    print("examined %d current versions, %d tagged %s=%s, %d skipped as too large"
          % (examined, matched, TAG, a.status, skipped), file=sys.stderr)
    return EXIT_TOO_LARGE if skipped else EXIT_OK


def main(argv=None, session=None):
    ap = build_parser()
    a = ap.parse_args(argv)  # argparse exits 2 on usage errors
    validate(ap, a)
    try:
        return run(a, session)
    except Exception as e:  # AWS / network errors: report the class and message, no traceback
        print("error: %s: %s" % (type(e).__name__, e), file=sys.stderr)
        return EXIT_ERROR
