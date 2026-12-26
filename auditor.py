#!/usr/bin/env python3
"""HTTP security header auditor.

Usage:
    python auditor.py <url>

Two layers, kept apart:

    fetch(url)  -> Response   network only
    audit(...)  -> AuditResult pure scoring, never touches the socket

That split is what lets test_auditor.py run with no network at all.
"""

import argparse
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/125.0 Safari/537.36"
)

TIMEOUT = 10

# --------------------------------------------------------------------------
# scoring tables
# --------------------------------------------------------------------------

MAX_CSP = 25.0
MAX_HSTS = 20.0
MAX_FRAME = 15.0
MAX_XCTO = 10.0
MAX_REFERRER = 10.0
MAX_PERMISSIONS = 10.0
MAX_COOKIES = 10.0

MAX_TOTAL = (
    MAX_CSP + MAX_HSTS + MAX_FRAME + MAX_XCTO
    + MAX_REFERRER + MAX_PERMISSIONS + MAX_COOKIES
)

# severity shown when the check fails outright
FAIL_SEVERITY = {
    "content-security-policy": "high",
    "strict-transport-security": "high",
    "frame-protection": "high",
    "x-content-type-options": "medium",
    "referrer-policy": "low",
    "permission-policy": "low",
    "cookie-flags": "medium",
}


# --------------------------------------------------------------------------
# fetch layer
# --------------------------------------------------------------------------


class FetchError(Exception):
    """The site could not be reached at all (DNS, TCP, TLS, timeout)."""


@dataclass
class Response:
    status: int
    headers: dict = field(default_factory=dict)
    cookies: list = field(default_factory=list)
    final_url: str = ""
    scheme: str = "https"

    @property
    def header(self):
        """Return a getter that also reports presence: header('x') -> str|None."""
        return self.headers.get


def normalize_url(url):
    """Bare domain gets https://, nothing else is rewritten."""
    if "://" not in url:
        return "https://" + url
    return url


def fetch(url, timeout=TIMEOUT):
    """GET url and return a Response.

    A 403 or 404 is a valid answer: HTTPError carries its own status and
    headers, so it is converted into a normal Response and audited like
    anything else. Only a failure below HTTP (no DNS, no TCP, no TLS,
    timeout) raises FetchError.
    """
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Connection": "close",
        },
        method="GET",
    )

    try:
        raw = urllib.request.urlopen(request, timeout=timeout)
    except urllib.error.HTTPError as exc:
        # 4xx / 5xx still has headers worth auditing
        raw = exc
    except urllib.error.URLError as exc:
        raise FetchError(str(exc.reason)) from exc
    except socket.timeout as exc:
        raise FetchError("timed out after %ss" % timeout) from exc
    except (ValueError, OSError) as exc:
        raise FetchError(str(exc)) from exc

    try:
        status = raw.code if hasattr(raw, "code") else raw.status
        message = raw.headers
        final_url = raw.geturl() if hasattr(raw, "geturl") else url

        headers = {}
        for key, value in message.items():
            key = key.strip().lower()
            if key == "set-cookie":
                continue
            # duplicated headers arrive as separate items: keep them all
            headers[key] = (headers[key] + ", " + value) if key in headers else value

        cookies = list(message.get_all("set-cookie") or [])
        scheme = (urllib.parse.urlsplit(final_url).scheme or "https").lower()

        return Response(
            status=status,
            headers=headers,
            cookies=cookies,
            final_url=final_url,
            scheme=scheme,
        )
    finally:
        try:
            raw.close()
        except Exception:
            pass


# --------------------------------------------------------------------------
# audit layer (pure, no network)
# --------------------------------------------------------------------------


@dataclass
class Finding:
    header: str
    status: str          # pass | warn | fail
    severity: str        # high | medium | low
    message: str
    fix: str
    points: float
    max_points: float

    def as_dict(self):
        return {
            "header": self.header,
            "status": self.status,
            "severity": self.severity,
            "message": self.message,
            "fix": self.fix,
            "points": self.points,
            "max": self.max_points,
        }


@dataclass
class AuditResult:
    score: float
    grade: str
    findings: list
    max_score: float = MAX_TOTAL

    def as_dict(self):
        return {
            "score": self.score,
            "grade": self.grade,
            "max": self.max_score,
            "findings": [f.as_dict() for f in self.findings],
        }


def _severity(key, status):
    if status == "pass":
        return "low"
    if status == "warn":
        return "medium"
    return FAIL_SEVERITY.get(key, "medium")


def _grade(score):
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def _cookie_attributes(raw):
    """'name=v; Secure; HttpOnly; SameSite=Lax' -> set of lowercased attrs."""
    parts = [p.strip().lower() for p in raw.split(";")]
    return {p for p in parts[1:] if p}


def check_csp(headers):
    value = headers.get("content-security-policy")
    if not value:
        return Finding(
            "content-security-policy", "fail", _severity("content-security-policy", "fail"),
            "Header absent, no defense against injection or inline script.",
            "Content-Security-Policy: default-src 'self'",
            0.0, MAX_CSP,
        )
    if "unsafe-inline" in value.lower():
        return Finding(
            "content-security-policy", "warn", _severity("content-security-policy", "warn"),
            "Present but allows 'unsafe-inline', which defeats most of its value.",
            "Remove 'unsafe-inline'; use nonces or hashes for legitimate inline code.",
            MAX_CSP / 2, MAX_CSP,
        )
    return Finding(
        "content-security-policy", "pass", "low",
        "Present and free of 'unsafe-inline'.",
        "Keep it tight and monitor violation reports.",
        MAX_CSP, MAX_CSP,
    )


def check_hsts(scheme, headers):
    value = headers.get("strict-transport-security")
    if scheme != "https":
        return Finding(
            "strict-transport-security", "fail", _severity("strict-transport-security", "fail"),
            "Site served over plain HTTP; HSTS cannot protect a connection that never leaves HTTP.",
            "Serve over HTTPS and add Strict-Transport-Security: max-age=31536000; includeSubDomains",
            0.0, MAX_HSTS,
        )
    if not value:
        return Finding(
            "strict-transport-security", "warn", _severity("strict-transport-security", "warn"),
            "HTTPS in use but no HSTS header, so a downgrade attack stays possible.",
            "Strict-Transport-Security: max-age=31536000; includeSubDomains",
            MAX_HSTS / 2, MAX_HSTS,
        )
    return Finding(
        "strict-transport-security", "pass", "low",
        "HTTPS enforced and HSTS present.",
        "Keep max-age above six months and preload if the domain qualifies.",
        MAX_HSTS, MAX_HSTS,
    )


def check_frame(headers):
    xfo = (headers.get("x-frame-options") or "").strip().lower()
    csp = (headers.get("content-security-policy") or "").lower()
    has_ancestors = "frame-ancestors" in csp

    if xfo in ("deny", "sameorigin"):
        return Finding(
            "frame-protection", "pass", "low",
            "X-Frame-Options set to %s." % xfo.upper(),
            "Keep it; pair with CSP frame-ancestors for modern browsers.",
            MAX_FRAME, MAX_FRAME,
        )
    if has_ancestors:
        return Finding(
            "frame-protection", "pass", "low",
            "CSP frame-ancestors present, clickjacking blocked at the source.",
            "frame-ancestors 'self'",
            MAX_FRAME, MAX_FRAME,
        )
    if xfo:
        return Finding(
            "frame-protection", "fail", _severity("frame-protection", "fail"),
            "X-Frame-Options has an unrecognised value (%s)." % xfo,
            "X-Frame-Options: DENY",
            0.0, MAX_FRAME,
        )
    return Finding(
        "frame-protection", "fail", _severity("frame-protection", "fail"),
        "Neither X-Frame-Options nor CSP frame-ancestors present; the page can be framed.",
        "X-Frame-Options: DENY and CSP frame-ancestors 'self'",
        0.0, MAX_FRAME,
    )


def check_xcto(headers):
    value = headers.get("x-content-type-options")
    if value is None:
        return Finding(
            "x-content-type-options", "fail", _severity("x-content-type-options", "fail"),
            "Header absent; browsers may sniff a response into the wrong type.",
            "X-Content-Type-Options: nosniff",
            0.0, MAX_XCTO,
        )
    if value.strip().lower() != "nosniff":
        return Finding(
            "x-content-type-options", "warn", _severity("x-content-type-options", "warn"),
            "Value is %r, only the exact token nosniff has any effect." % value.strip(),
            "X-Content-Type-Options: nosniff",
            0.0, MAX_XCTO,
        )
    return Finding(
        "x-content-type-options", "pass", "low",
        "Set to nosniff.",
        "Keep it on every response, not just HTML.",
        MAX_XCTO, MAX_XCTO,
    )


def check_referrer(headers):
    value = headers.get("referrer-policy")
    if not value:
        return Finding(
            "referrer-policy", "fail", _severity("referrer-policy", "fail"),
            "Header absent; full URLs leak to third parties through the Referer header.",
            "Referrer-Policy: strict-origin-when-cross-origin",
            0.0, MAX_REFERRER,
        )
    if "unsafe-url" in value.lower():
        return Finding(
            "referrer-policy", "warn", _severity("referrer-policy", "warn"),
            "Contains unsafe-url, which sends the full URL cross-origin.",
            "Drop unsafe-url; use strict-origin-when-cross-origin.",
            MAX_REFERRER / 2, MAX_REFERRER,
        )
    return Finding(
        "referrer-policy", "pass", "low",
        "Present and safe (%s)." % value.strip(),
        "Keep it.",
        MAX_REFERRER, MAX_REFERRER,
    )


def check_permission_policy(headers):
    # the real header is Permissions-Policy (plural); the singular spelling
    # and the older Feature-Policy are accepted so a sloppy server still counts
    value = (
        headers.get("permissions-policy")
        or headers.get("permission-policy")
        or headers.get("feature-policy")
    )
    if not value:
        return Finding(
            "permission-policy", "fail", _severity("permission-policy", "fail"),
            "Header absent; powerful browser APIs stay reachable by embedded content.",
            "Permissions-Policy: geolocation=(), camera=(), microphone=()",
            0.0, MAX_PERMISSIONS,
        )
    return Finding(
        "permission-policy", "pass", "low",
        "Present, feature access can be restricted per origin.",
        "Keep it; list only the features the site actually needs.",
        MAX_PERMISSIONS, MAX_PERMISSIONS,
    )


def check_cookies(cookies):
    if not cookies:
        return Finding(
            "cookie-flags", "pass", "low",
            "No Set-Cookie header, nothing to expose.",
            "When cookies arrive, set Secure, HttpOnly and SameSite.",
            MAX_COOKIES, MAX_COOKIES,
        )

    wanted = ("secure", "httponly", "samesite")
    found = 0
    missing = []
    for raw in cookies:
        attrs = _cookie_attributes(raw)
        name = raw.split("=", 1)[0].strip() or "?"
        absent = [w for w in wanted if not any(a.startswith(w) for a in attrs)]
        found += len(wanted) - len(absent)
        if absent:
            missing.append("%s: %s" % (name, ", ".join(absent)))

    total_slots = len(wanted) * len(cookies)
    points = MAX_COOKIES * found / total_slots
    points = max(0.0, min(MAX_COOKIES, points))

    if found == total_slots:
        return Finding(
            "cookie-flags", "pass", "low",
            "All %d cookie(s) carry Secure, HttpOnly and SameSite." % len(cookies),
            "Keep it that way for every cookie.",
            points, MAX_COOKIES,
        )

    status = "fail" if found == 0 else "warn"
    return Finding(
        "cookie-flags", status, _severity("cookie-flags", status),
        "%d of %d cookie flag slots present; missing -> %s."
        % (found, total_slots, "; ".join(missing)),
        "Add Secure, HttpOnly and SameSite=Lax or Strict to every cookie.",
        points, MAX_COOKIES,
    )


def audit(scheme, status, headers, cookies=None):
    """Score a response. Pure function: no network, no I/O.

    scheme  'http' or 'https'
    status  HTTP status code (recorded, never used to abort)
    headers dict with lowercased keys
    cookies list of raw Set-Cookie strings
    """
    headers = {k.lower().strip(): v for k, v in (headers or {}).items()}
    cookies = list(cookies or [])

    findings = [
        check_csp(headers),
        check_hsts(scheme, headers),
        check_frame(headers),
        check_xcto(headers),
        check_referrer(headers),
        check_permission_policy(headers),
        check_cookies(cookies),
    ]

    score = round(sum(f.points for f in findings), 2)
    score = max(0.0, min(MAX_TOTAL, score))

    return AuditResult(score=score, grade=_grade(score), findings=findings)


# --------------------------------------------------------------------------
# report
# --------------------------------------------------------------------------


STATUS_LABEL = {"pass": "PASS", "warn": "WARN", "fail": "FAIL"}


def render(result, response=None):
    lines = []
    if response is not None:
        lines.append("")
        lines.append("  Target     %s" % response.final_url)
        lines.append("  Status     %s" % response.status)
        lines.append("  Scheme     %s" % response.scheme.upper())
        lines.append("")
    else:
        lines.append("")

    lines.append("  %-27s %-6s %-7s %-15s %s"
                 % ("HEADER", "STATUS", "SCORE", "SEVERITY", "DETAIL"))
    lines.append("  " + "-" * 96)

    for f in result.findings:
        lines.append("  %-27s %-6s %-7s %-15s %s" % (
            f.header,
            STATUS_LABEL.get(f.status, f.status.upper()),
            "%.1f/%.1f" % (f.points, f.max_points),
            f.severity.upper(),
            f.message,
        ))
        if f.status != "pass":
            lines.append("  %-27s %-6s %-7s %-15s fix: %s"
                         % ("", "", "", "", f.fix))

    lines.append("  " + "-" * 96)
    filled = int(round(result.score / 5))
    bar = "#" * filled + "." * (20 - filled)
    lines.append("  SCORE  %.1f / %.0f     GRADE %s     [%s]"
                 % (result.score, result.max_score, result.grade, bar))
    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="auditor.py",
        description="Audit HTTP security headers and score the response out of 100.",
    )
    parser.add_argument("url", help="target URL (bare domain gets https://)")
    parser.add_argument("--timeout", type=float, default=TIMEOUT,
                        help="request timeout in seconds (default %ss)" % TIMEOUT)
    args = parser.parse_args(argv)

    url = normalize_url(args.url)

    try:
        response = fetch(url, timeout=args.timeout)
    except FetchError as exc:
        print("  unreachable: %s" % exc, file=sys.stderr)
        print("  %s did not answer, nothing to audit." % url, file=sys.stderr)
        return 2

    result = audit(
        scheme=response.scheme,
        status=response.status,
        headers=response.headers,
        cookies=response.cookies,
    )

    print(render(result, response))
    return 0


if __name__ == "__main__":
    sys.exit(main())
