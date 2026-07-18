# wp2shell-scanner v2

Non-destructive exposure scanner for the **wp2shell** WordPress core vulnerability
chain (CVE-2026-63030, REST batch-route confusion → unauthenticated RCE, combined
with CVE-2026-60137, the `author__not_in` SQL injection). Disclosed 2026-07-17;
fixed in WordPress 7.0.2, 6.9.5, and 6.8.6.

It never sends an exploit payload. It only fingerprints the running core version
and confirms whether the `/batch/v1` REST route responds the way it would if
reachable — the same technique used by the official public checker.

## What's new vs. a basic version/route check

- **Multiple version-detection sources** (homepage generator tag, `/feed/`,
  `/readme.html`) instead of relying on a single tag that many hardened sites
  strip.
- **7.1 pre-release awareness** — flags `7.1-beta1`/alpha builds (vulnerable)
  vs. `7.1-beta2`+ (fixed), since the fix landed mid-beta.
- **Mitigation detection** — if a site is on an affected version but the batch
  route is blocked (403/404) while the rest of the REST API still works, it's
  reported as `likely-mitigated` rather than lumped in with unpatched sites.
  If the whole REST API is down, same treatment.
- **Confidence levels**: `confirmed`, `likely-mitigated`, `possible`, `unknown`
  — so you can triage instead of getting a flat vulnerable/not-vulnerable.
- **CVE tagging** per result (the SQLi-only band on 6.8.x vs. the full RCE
  chain on 6.9.x/7.0.x).
- **Retries with backoff**, configurable timeout/delay, `--insecure` for
  internal hosts with self-signed certs.
- **Three output formats**: colorized table (default), `--json`, `--csv`.
- **`-o/--output`** to write results to a file.
- **Per-run summary** on stderr (counts by verdict) so large batches are easy
  to scan.
- **CI-friendly exit code**: `0` clean, `2` if any host comes back
  `confirmed` vulnerable — wire it into a pipeline gate.
- De-duplicates targets, keeps going if one host errors instead of aborting
  the whole batch.

## Usage

```
python3 wp2shell.py https://target
python3 wp2shell.py host1 host2 host3
python3 wp2shell.py -f hosts.txt -t 20
python3 wp2shell.py -f hosts.txt --json -o results.json
python3 wp2shell.py -f hosts.txt --csv -o results.csv
```

Options:

| Flag | Meaning |
|---|---|
| `-f/--file` | hosts file, one per line, `#` comments allowed |
| `-j/--json` | JSON output |
| `--csv` | CSV output |
| `-o/--output` | write to file instead of stdout |
| `-t/--threads` | concurrency (default 10) |
| `--timeout` | per-request timeout, seconds (default 15) |
| `--retries` | retries per request on network error (default 1) |
| `--delay` | fixed delay between retries |
| `--insecure` | skip TLS verification |
| `--user-agent` | override the default identifying UA string |
| `--no-color` | disable ANSI colors in table output |
| `-q/--quiet` | suppress the stderr summary |

Standard library only — no dependencies to install.

## Nuclei template

`wp2shell-exposure.yaml` mirrors the same logic (version + non-destructive
route probe) plus the mitigation signal, for use with:

```
nuclei -t wp2shell-exposure.yaml -u https://target
```

## Scope and limits

This is a **detector, not an exploit tool** — by design it can't tell you
definitively that a site is exploitable, only that it's running an affected
version and that the vulnerable route responds. Treat `possible`/
`likely-mitigated` results as needing manual follow-up, and always confirm
against the changelog of the target's actual WordPress version before acting.
For remediation: update to 7.0.2 / 6.9.5 / 6.8.6, or temporarily block
`/wp-json/batch/v1` and `?rest_route=/batch/v1` at the WAF if you can't patch
immediately.
