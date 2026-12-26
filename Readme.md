# http-security-audit

Audit the HTTP security headers of a site and score the response out of 100.
Python standard library only — no `pip install`, no dependencies.

## Usage

```bash
python auditor.py https://example.com
python auditor.py example.com          # bare domain gets https:// prepended
python auditor.py example.com --timeout 5
```

Exit codes: `0` audited (whatever the score), `2` the host never answered.

A `403` or `404` is not an error. The response still carries headers, so it is
fetched and audited normally — only a failure below HTTP (DNS, TCP, TLS,
timeout) aborts the run.

## Scoring

| Check | Max | Rule |
|-------|-----|------|
| Content-Security-Policy | 25 | present = 25 · contains `unsafe-inline` = 12.5 · absent = 0 |
| Strict-Transport-Security | 20 | https + header = 20 · https without header = 10 · http = 0 |
| Frame protection | 15 | `X-Frame-Options: DENY`/`SAMEORIGIN`, or CSP `frame-ancestors` |
| X-Content-Type-Options | 10 | must be exactly `nosniff` (case and surrounding spaces ignored) |
| Referrer-Policy | 10 | present = 10 · contains `unsafe-url` = 5 · absent = 0 |
| Permissions-Policy | 10 | present = 10 · absent = 0 |
| Cookie flags | 10 | `10 × flags_found / (3 × cookie_count)` |

Grade: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F below.

### Cookie flags in detail

Every `Set-Cookie` header is split on `;` and each attribute checked for
`Secure`, `HttpOnly` and `SameSite`. The score is flattened across all cookies:
three cookies give nine flag slots, seven of them present scores `10 × 7/9`.
A response with no cookies at all scores the full 10 — there is nothing to
expose.

### Permissions-Policy spelling

The real header is `Permissions-Policy` (plural). The audit accepts
`Permissions-Policy`, `Permission-Policy` and the deprecated `Feature-Policy`
so a server that ships either spelling gets credit.

## Output

```
  Target     https://example.com
  Status     200
  Scheme     HTTPS

  HEADER                      STATUS SCORE   SEVERITY        DETAIL
  ---------------------------------------------------------------------------------
  content-security-policy     FAIL   0.0/25.0 HIGH            Header absent, ...
                                                             fix: Content-Security-Policy: default-src 'self'
  ...
  SCORE  35.0 / 100     GRADE F     [#######.............]
```

Each finding carries `header`, `status` (`pass`/`warn`/`fail`), `severity`
(`high`/`medium`/`low`), `message`, `fix` (one line) plus `points` and `max`.

## Structure

`auditor.py` is split in two layers on purpose:

- `fetch(url)` → `Response` — the only function that touches the network.
  Returns status, lowercased headers, every `Set-Cookie`, and the final URL
  after redirects (which decides the scheme used by the HSTS rule).
- `audit(scheme, status, headers, cookies)` → `AuditResult` — pure scoring,
  no sockets, no I/O. This is what the tests call.

## Tests

```bash
python -m unittest test_auditor -v
```

27 tests, no network access required.

## Layout

```
http-security-audit/
├── auditor.py
├── test_auditor.py
├── Readme.md
└── .gitignore
```
