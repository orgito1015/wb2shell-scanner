#!/usr/bin/env python3
"""
wp2shell exposure scanner v2 (CVE-2026-63030 / CVE-2026-60137), non-destructive.

Detects whether a WordPress site is running a core version affected by the
"wp2shell" RCE chain (unauthenticated REST batch-route confusion, CVE-2026-63030,
chained with the author__not_in SQL injection, CVE-2026-60137). Sends no exploit
payload: it only fingerprints the running version and confirms whether the
`/batch/v1` REST route responds in a way consistent with it being reachable.

Usage:
  wp2shell.py https://target
  wp2shell.py host1 host2 host3
  wp2shell.py -f hosts.txt -j -t 20
  wp2shell.py -f hosts.txt --csv -o results.csv
"""
import argparse
import concurrent.futures as cf
import csv
import io
import json
import re
import ssl
import sys
import time
from urllib import error, request

VERSION = "2.0"
DEFAULT_UA = f"wp2shell-check/{VERSION} (+non-destructive scan)"

# Affected ranges per WordPress.org / Cloudflare / Searchlight Cyber advisories
# (all confirmed 2026-07-17):
#   CVE-2026-60137 (SQLi):        WordPress >= 6.8.0, < 6.8.6 / < 6.9.5 / < 7.0.2
#   CVE-2026-63030 (route confusion -> unauth RCE when chained): WordPress >= 6.9.0
RCE_RANGES = [((6, 9, 0), (6, 9, 5)), ((7, 0, 0), (7, 0, 2))]
SQLI_ONLY_RANGE = ((6, 8, 0), (6, 8, 6))

GENERATOR_RE = re.compile(r'name="generator"\s+content="WordPress\s+([0-9.]+(?:-\w+\d*)?)"', re.I)
READMEHTML_RE = re.compile(r"Version\s+([0-9.]+(?:-\w+\d*)?)", re.I)

ROUTE_CONFIRM_MARKERS = ("rest_missing_callback_param", "rest_invalid_param")


class HostError(Exception):
    pass


def build_opener(insecure: bool):
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return request.build_opener(request.HTTPSHandler(context=ctx))
    return request.build_opener()


def http(opener, url, method="GET", data=None, ua=DEFAULT_UA, timeout=15, retries=1, delay=0.0):
    headers = {"User-Agent": ua}
    if data is not None:
        headers["Content-Type"] = "application/json"
    last_exc = None
    for attempt in range(retries + 1):
        try:
            req = request.Request(url, method=method, data=data, headers=headers)
            with opener.open(req, timeout=timeout) as r:
                body = r.read(200_000).decode("utf-8", "replace")
                return r.status, dict(r.headers), body
        except error.HTTPError as e:
            body = e.read(200_000).decode("utf-8", "replace") if e.fp else ""
            return e.code, dict(e.headers or {}), body
        except Exception as exc:  # noqa: BLE001 - network layer, want to retry broadly
            last_exc = exc
            if attempt < retries:
                time.sleep(delay if delay else 0.5 * (attempt + 1))
                continue
    raise HostError(str(last_exc))


def parse_version(ver_str):
    """Return (major, minor, patch, pre, prenum) or None."""
    if not ver_str:
        return None
    m = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?(?:-(alpha|beta|rc)(\d*))?", ver_str)
    if not m:
        return None
    major, minor, patch, pre, prenum = m.groups()
    return (
        int(major),
        int(minor),
        int(patch) if patch else 0,
        pre,
        int(prenum) if prenum else 0,
    )


def affected(ver_str):
    """Return (severity, cves) or (None, []) if not known-affected."""
    parsed = parse_version(ver_str)
    if not parsed:
        return None, []
    major, minor, patch, pre, prenum = parsed
    t = (major, minor, patch)

    # 7.1 pre-release branch: beta1 vulnerable, beta2+ fixed (best-effort; final
    # 7.1.0 release is assumed to ship post-fix since it follows beta2).
    if major == 7 and minor == 1:
        if pre in ("alpha", "beta") and (pre == "alpha" or prenum <= 1):
            return "RCE", ["CVE-2026-63030", "CVE-2026-60137"]
        return None, []

    for lo, hi in RCE_RANGES:
        if lo <= t < hi:
            return "RCE", ["CVE-2026-63030", "CVE-2026-60137"]

    lo, hi = SQLI_ONLY_RANGE
    if lo <= t < hi:
        return "SQLi", ["CVE-2026-60137"]

    return None, []


def detect_version(opener, base, ua, timeout, retries, delay):
    """Try several sources, return (version, source) for the first hit."""
    sources = [
        ("homepage", base + "/", GENERATOR_RE),
        ("feed", base + "/feed/", GENERATOR_RE),
        ("readme.html", base + "/readme.html", READMEHTML_RE),
    ]
    for name, url, pattern in sources:
        try:
            status, _, body = http(opener, url, ua=ua, timeout=timeout, retries=retries, delay=delay)
        except HostError:
            continue
        if status and 200 <= status < 400 and body:
            m = pattern.search(body)
            if m:
                return m.group(1), name
    return None, None


def check_batch_route(opener, base, ua, timeout, retries, delay):
    """
    Non-destructive probe: POST an empty JSON body to the REST batch endpoint
    and look for WordPress's own validation-error strings, which only appear
    if the route exists and started processing the request. No sub-requests
    are included, so no batched action is ever executed.
    """
    forms = [base + "/?rest_route=/batch/v1", base + "/wp-json/batch/v1"]
    hits = []
    for url in forms:
        try:
            status, _, body = http(
                opener, url, method="POST", data=b"{}", ua=ua, timeout=timeout, retries=retries, delay=delay
            )
        except HostError:
            hits.append({"url": url, "status": None, "confirmed": False})
            continue
        confirmed = bool(body) and any(marker in body for marker in ROUTE_CONFIRM_MARKERS)
        hits.append({"url": url, "status": status, "confirmed": confirmed})
    reachable = any(h["confirmed"] for h in hits)
    blocked = all(h["status"] in (403, 404, 406, 451) for h in hits if h["status"] is not None) and not reachable
    return reachable, blocked, hits


def check_rest_root(opener, base, ua, timeout, retries, delay):
    """Check whether the REST API is reachable at all (used for mitigation signal)."""
    try:
        status, _, body = http(opener, base + "/wp-json/", ua=ua, timeout=timeout, retries=retries, delay=delay)
    except HostError:
        return False
    return bool(status) and 200 <= status < 300 and bool(body) and '"name"' in body


def classify(version, sev, reachable, rest_root_ok, batch_blocked):
    """Return (verdict, confidence)."""
    if sev and reachable:
        return f"VULNERABLE ({sev})", "confirmed"
    if sev and rest_root_ok and batch_blocked:
        return f"version-affected ({sev}), batch route blocked", "likely-mitigated"
    if sev and not rest_root_ok:
        return f"version-affected ({sev}), REST API unreachable", "likely-mitigated"
    if sev:
        return f"version-affected ({sev}), route unconfirmed", "possible"
    if version:
        return "not affected", "confirmed"
    return "wordpress not detected", "unknown"


def check_host(host, opts):
    base = (host if "://" in host else "https://" + host).rstrip("/")
    opener = build_opener(opts.insecure)
    t0 = time.time()
    try:
        version, source = detect_version(opener, base, opts.user_agent, opts.timeout, opts.retries, opts.delay)
    except HostError as e:
        return {"host": host, "verdict": "unreachable", "confidence": "n/a", "error": str(e)}

    sev, cves = affected(version)
    reachable, batch_blocked, route_hits = check_batch_route(
        opener, base, opts.user_agent, opts.timeout, opts.retries, opts.delay
    )
    rest_root_ok = check_rest_root(opener, base, opts.user_agent, opts.timeout, opts.retries, opts.delay)
    verdict, confidence = classify(version, sev, reachable, rest_root_ok, batch_blocked)

    return {
        "host": host,
        "version": version,
        "version_source": source,
        "cves": cves,
        "batch_route_confirmed": reachable,
        "rest_api_reachable": rest_root_ok,
        "verdict": verdict,
        "confidence": confidence,
        "elapsed_s": round(time.time() - t0, 2),
    }


COLORS = {
    "confirmed_vuln": "\033[1;31m",   # bold red
    "likely": "\033[0;33m",           # yellow
    "possible": "\033[0;33m",
    "ok": "\033[0;32m",               # green
    "unknown": "\033[0;90m",          # grey
    "reset": "\033[0m",
}


def color_for(verdict):
    if verdict.startswith("VULNERABLE"):
        return COLORS["confirmed_vuln"]
    if "mitigated" in verdict or "unconfirmed" in verdict:
        return COLORS["likely"]
    if verdict == "not affected":
        return COLORS["ok"]
    return COLORS["unknown"]


def print_table(results, use_color):
    for r in results:
        if "error" in r:
            line = f"{r['host']:<35} unreachable ({r['error']})"
            print(line)
            continue
        ver = f"  [{r['version']}]" if r.get("version") else ""
        cve = f"  {'/'.join(r['cves'])}" if r.get("cves") else ""
        line = f"{r['host']:<35} {r['verdict']}{ver}{cve}  ({r['confidence']})"
        if use_color and sys.stdout.isatty():
            c = color_for(r["verdict"])
            line = f"{c}{line}{COLORS['reset']}"
        print(line)


def print_summary(results):
    counts = {}
    for r in results:
        key = "unreachable" if "error" in r else r["verdict"]
        counts[key] = counts.get(key, 0) + 1
    print("\n--- summary ---", file=sys.stderr)
    for k, v in sorted(counts.items(), key=lambda kv: -kv[1]):
        print(f"{v:>4}  {k}", file=sys.stderr)


def write_csv(results, fh):
    fieldnames = [
        "host", "version", "version_source", "cves", "batch_route_confirmed",
        "rest_api_reachable", "verdict", "confidence", "elapsed_s", "error",
    ]
    w = csv.DictWriter(fh, fieldnames=fieldnames, extrasaction="ignore")
    w.writeheader()
    for r in results:
        row = dict(r)
        row["cves"] = "/".join(row.get("cves", []) or [])
        w.writerow(row)


def main():
    ap = argparse.ArgumentParser(description="wp2shell exposure scanner (non-destructive)")
    ap.add_argument("hosts", nargs="*")
    ap.add_argument("-f", "--file", help="file with one host per line (# comments allowed)")
    ap.add_argument("-j", "--json", action="store_true", help="output JSON")
    ap.add_argument("--csv", action="store_true", help="output CSV")
    ap.add_argument("-o", "--output", help="write output to file instead of stdout")
    ap.add_argument("-t", "--threads", type=int, default=10)
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--retries", type=int, default=1, help="retries per HTTP request on network error")
    ap.add_argument("--delay", type=float, default=0.0, help="fixed delay between retries, seconds")
    ap.add_argument("--insecure", action="store_true", help="skip TLS certificate verification")
    ap.add_argument("--user-agent", default=DEFAULT_UA)
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("-q", "--quiet", action="store_true", help="suppress summary on stderr")
    args = ap.parse_args()

    targets = list(args.hosts)
    if args.file:
        with open(args.file) as fh:
            targets += [line.strip() for line in fh if line.strip() and not line.startswith("#")]
    # de-dupe while preserving order
    seen = set()
    targets = [t for t in targets if not (t in seen or seen.add(t))]
    if not targets:
        ap.error("provide one or more hosts, or -f hosts.txt")

    with cf.ThreadPoolExecutor(max_workers=args.threads) as ex:
        results = list(ex.map(lambda h: check_host(h, args), targets))

    out = io.StringIO() if args.output else sys.stdout
    if args.json:
        print(json.dumps(results, indent=2), file=out)
    elif args.csv:
        write_csv(results, out)
    else:
        # print_table always writes to real stdout for color/tty detection;
        # if writing to a file, fall back to plain text.
        if args.output:
            for r in results:
                ver = f"  [{r['version']}]" if r.get("version") else ""
                cve = f"  {'/'.join(r['cves'])}" if r.get("cves") else ""
                err = f" ({r['error']})" if "error" in r else ""
                print(f"{r['host']:<35} {r.get('verdict','unreachable')}{err}{ver}{cve}", file=out)
        else:
            print_table(results, use_color=not args.no_color)

    if args.output:
        with open(args.output, "w", newline="" if args.csv else "\n") as f:
            f.write(out.getvalue())

    if not args.quiet:
        print_summary(results)

    any_confirmed = any(r.get("verdict", "").startswith("VULNERABLE") for r in results)
    sys.exit(2 if any_confirmed else 0)


if __name__ == "__main__":
    main()
