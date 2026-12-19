# Sentinel

A **defensive vulnerability scanner** for web applications and hosts **your organization owns**. Sentinel maps the OWASP Top 10 and common hardening gaps, produces findings with evidence and remediation, and keeps a full audit trail.

> ⚠️ **Authorized use only.** Sentinel is **deny-by-default**: it will not send a single request to any target that has not been registered *and verified* as owned by the operator. Do not add assets you do not own or lack written authorization to test. Scanning systems without permission is illegal in most jurisdictions.

## Why the scope guard matters

The difference between a security tool and an attack tool is **authorization**. Sentinel enforces that in code:

- Assets must be listed in config **and** pass ownership verification (DNS TXT, well-known file, or recorded manual attestation).
- Every outbound request — including every redirect hop — is cleared by the `ScopeGuard` before it is sent.
- Every allowed and blocked request is written to an append-only JSONL audit log.
- Destructive checks never run against `production` and are off unless explicitly enabled.

## Architecture

```
Control plane:  Asset Registry → Scope Guard → Orchestrator
Scan engine:    Discovery (crawler, fingerprint) → Checks (passive + active)
Reporting:      Findings → CVSS → JSON/HTML report + audit log
```

| Module | Path |
|--------|------|
| Scope guard (safety core) | `sentinel/core/scope_guard.py` |
| Asset registry + ownership | `sentinel/core/asset_registry.py` |
| Scope-enforced HTTP client | `sentinel/engine/http_client.py` |
| Orchestrator | `sentinel/core/orchestrator.py` |
| Crawler / fingerprint | `sentinel/engine/discovery/` |
| Passive checks | `sentinel/engine/checks/passive/` |
| Active checks | `sentinel/engine/checks/active/` |
| Reporting | `sentinel/reporting/` |
| CLI | `sentinel/cli.py` |

## Check coverage — all implemented

**Passive:** security headers · cookie flags · TLS/certificate hygiene · known-vulnerable component versions (offline CVE map, pluggable).
**Active (detection-only, non-destructive):** SQL injection (error / boolean / time) · reflected XSS · CSRF posture · SSRF (out-of-band via a local collaborator) · authentication & session handling (HTTP login, session fixation, cookie flags).

Verified end-to-end against a deliberately-vulnerable demo app
([`examples/vulnerable_app.py`](examples/vulnerable_app.py)) by
[`examples/e2e_scan.py`](examples/e2e_scan.py) — all eight classes are
detected over real sockets.

### Try it locally

```bash
python examples/e2e_scan.py    # starts the demo app + scans it + asserts findings
```

## Install

```bash
cd sentinel
python -m venv .venv && . .venv/Scripts/activate   # Windows: .venv\Scripts\activate
pip install -e .
# (optional) pip install dnspython   # for DNS-TXT ownership verification
```

## Use

```bash
cp config.example.yaml config.yaml   # then edit: add YOUR assets + proof
sentinel verify --config config.yaml # confirm ownership
sentinel scan   --config config.yaml --dry-run   # show scope, send nothing
sentinel scan   --config config.yaml             # run; writes ./reports/
sentinel checks                                  # list available checks
```

## Safety defaults

- `allow_destructive: false`, and destructive checks are blocked on `production` regardless.
- Per-host rate limiting keeps scans gentle.
- The scanner follows redirects manually and re-checks scope on every hop.

## License

MIT. You are responsible for using Sentinel only against systems you are authorized to test.
