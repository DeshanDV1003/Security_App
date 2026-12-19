# Scanning your own systems with Sentinel

This guide walks through scanning real assets your organization owns, and
how to get results you can trust.

---

## 0. A straight word on "100% accuracy"

No vulnerability scanner — not Sentinel, not Burp, not Nessus — is 100%
accurate. Any tool that claims it is lying. Two kinds of error are
unavoidable in automated scanning:

- **False positives** — it flags something that isn't actually exploitable.
- **False negatives** — it misses a real flaw (logic bugs, auth/authorization
  flaws, chained exploits, anything needing human reasoning).

What you *can* do is make the results **trustworthy**: configure the scan
correctly, run it where it can see everything, and **validate every finding**
before you act. That's what the rest of this guide is for. Treat Sentinel's
output as a **prioritized to-do list for a human**, not a verdict.

---

## 1. Only scan what you own

Sentinel is deny-by-default. An asset is scanned only if it is listed in
config **and** passes ownership verification. This is deliberate — it keeps
you on the right side of the law.

Pick a verification method per asset:

| Method | How | When |
|--------|-----|------|
| `dns-txt` | Publish a TXT record containing the token | You control DNS |
| `file` | Serve `/.well-known/sentinel-verify.txt` with the token | You control the web root |
| `manual` | Record a signed authorization (RoE/ticket) in the config note | Internal assets with paperwork |

```yaml
assets:
  - name: "corp-app"
    hosts: ["app.example.com", "*.app.example.com"]
    cidrs: ["10.20.0.0/24"]
    ownership:
      method: dns-txt
      token: "sentinel-verify=YOUR-TOKEN"
    environment: production
```

For `dns-txt`: `pip install dnspython`, then `sentinel verify --config config.yaml`.

---

## 2. Configure the scan

```bash
cp config.example.yaml config.yaml
```

Key settings:

- `scan.scheme: https` — always, for real systems.
- `scan.rate_limit_rps` — keep **low** (2–5) for production so you don't
  degrade service. Higher is fine for staging/lab.
- `scan.allow_destructive: false` — leave off for production. SSRF and other
  behavioral checks that coax the server into action are blocked on
  `environment: production` regardless.
- `checks.*` — enable the classes you want.
- `auth.*` — to test authenticated pages, provide credentials you control
  (prefer `username_env`/`password_env` over inline secrets):

```bash
export SENTINEL_USER="scanner@example.com"
export SENTINEL_PASS="a-dedicated-test-account-password"
```

> Use a **dedicated low-privilege test account**, never a real user's or an
> admin's credentials.

---

## 3. Run it

```bash
sentinel verify --config config.yaml          # confirm ownership first
sentinel scan   --config config.yaml --dry-run # shows scope, sends nothing
sentinel scan   --config config.yaml           # the real scan
```

Outputs land in `reporting.output_dir`:
- `sentinel-<timestamp>.json` — machine-readable findings (source of truth)
- `sentinel-<timestamp>.html` — human summary
- `audit.jsonl` — every request sent and blocked (your proof of scope)

---

## 4. How to get results you can trust (the accuracy playbook)

Accuracy comes from **coverage + validation**, not from the tool alone.

**A. Maximize coverage (reduce false negatives)**
1. **Authenticate.** Most of an app lives behind login. Configure `auth` so
   the crawler reaches it — unauthenticated scans miss the majority of surface.
2. **Scan staging, not just prod.** Enable `allow_destructive: true` only on
   `staging`/`lab` so the behavioral checks (SSRF, time-based SQLi) run fully.
3. **Seed the crawler.** If your app is a SPA or has unlinked endpoints, add
   those URLs so discovery finds their parameters. (Extend the crawler with a
   starting-URL list, or point it at your API's OpenAPI/Swagger paths.)
4. **Feed a real CVE source.** Replace the built-in demo CVE map with an
   OSV/NVD mirror (`DependencyCVECheck(vuln_db=load_vuln_db("osv.json"))`) so
   the dependency check reflects current advisories.

**B. Validate every finding (reduce false positives)**
Each finding carries **evidence** and a **CWE/CVSS**. Before you act:
- **SQLi / XSS / SSRF** — reproduce the evidence request by hand (the report
  shows the parameter and technique). A confirmed error string, a measured
  time delay, or a real collaborator callback is strong; a boolean-only signal
  deserves a manual look.
- **Headers / cookies / TLS** — these are near-zero false-positive; fix them.
- **CSRF / auth** — confirm the form is genuinely state-changing and the
  session model is what the finding assumes.

**C. Make it repeatable**
- Re-scan after each fix and diff the JSON reports to confirm closure.
- Run on a schedule (CI nightly against staging) so regressions surface early.
- Keep the `audit.jsonl` with each engagement as your record of authorized scope.

**D. Know the limits — pair with humans**
Sentinel finds the mechanical classes well. It does **not** find business-logic
flaws, broken access control between users, privilege escalation, or
multi-step exploit chains. For those, use the scan output to focus a manual
review or a professional pentest.

---

## 5. Checklist

- [ ] Assets listed and **verified** (`sentinel verify` is green)
- [ ] `scheme: https`, rate limit sane for the environment
- [ ] Auth configured with a dedicated test account
- [ ] `--dry-run` shows exactly the scope you intend
- [ ] Destructive checks only on staging/lab
- [ ] Real CVE source wired for the dependency check
- [ ] Findings validated by hand before filing tickets
- [ ] Re-scanned after fixes; reports archived with the audit log
