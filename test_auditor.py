#!/usr/bin/env python3
"""Unit tests for auditor.audit(). No network, ever.

    python -m unittest test_auditor -v
"""

import unittest

from auditor import MAX_TOTAL, audit

PERFECT = {
    "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "geolocation=(), camera=()",
}

PERFECT_COOKIES = [
    "session=abc; Secure; HttpOnly; SameSite=Lax",
]


class TestPerfectScore(unittest.TestCase):
    def test_everything_present_scores_100(self):
        result = audit("https", 200, PERFECT, PERFECT_COOKIES)
        self.assertEqual(result.score, 100.0)
        self.assertEqual(result.grade, "A")
        self.assertTrue(all(f.status == "pass" for f in result.findings))

    def test_seven_checks_emitted(self):
        result = audit("https", 200, PERFECT, PERFECT_COOKIES)
        self.assertEqual(len(result.findings), 7)
        self.assertEqual(sum(f.max_points for f in result.findings), MAX_TOTAL)


class TestEmptyResponse(unittest.TestCase):
    def test_no_headers_scores_zero(self):
        result = audit("http", 200, {}, [])
        # cookies with no Set-Cookie is a pass worth 10, everything else 0
        self.assertEqual(result.score, 10.0)
        failed = [f.header for f in result.findings if f.status == "fail"]
        self.assertIn("content-security-policy", failed)
        self.assertIn("strict-transport-security", failed)
        self.assertIn("frame-protection", failed)
        self.assertIn("x-content-type-options", failed)
        self.assertIn("referrer-policy", failed)
        self.assertIn("permission-policy", failed)
        self.assertEqual(result.grade, "F")

    def test_403_is_audited_not_aborted(self):
        result = audit("https", 403, PERFECT, PERFECT_COOKIES)
        self.assertEqual(result.score, 100.0)


class TestCsp(unittest.TestCase):
    def test_unsafe_inline_halves_the_points(self):
        headers = dict(PERFECT)
        headers["content-security-policy"] = "default-src 'self' 'unsafe-inline'"
        result = audit("https", 200, headers, PERFECT_COOKIES)
        csp = self._find(result, "content-security-policy")
        self.assertEqual(csp.points, 12.5)
        self.assertEqual(csp.status, "warn")
        self.assertEqual(result.score, 87.5)

    def test_absent_csp_is_zero(self):
        headers = dict(PERFECT)
        del headers["content-security-policy"]
        result = audit("https", 200, headers, PERFECT_COOKIES)
        self.assertEqual(self._find(result, "content-security-policy").points, 0.0)

    def _find(self, result, name):
        return next(f for f in result.findings if f.header == name)


class TestHsts(unittest.TestCase):
    def test_https_with_header_full_points(self):
        result = audit("https", 200, PERFECT, PERFECT_COOKIES)
        self.assertEqual(self._hsts(result).points, 20.0)

    def test_http_scheme_zero_even_with_header(self):
        result = audit("http", 200, PERFECT, PERFECT_COOKIES)
        hsts = self._hsts(result)
        self.assertEqual(hsts.points, 0.0)
        self.assertEqual(hsts.status, "fail")
        self.assertEqual(result.score, 80.0)

    def test_https_without_header_gets_half(self):
        headers = dict(PERFECT)
        del headers["strict-transport-security"]
        result = audit("https", 200, headers, PERFECT_COOKIES)
        hsts = self._hsts(result)
        self.assertEqual(hsts.points, 10.0)
        self.assertEqual(hsts.status, "warn")

    def _hsts(self, result):
        return next(f for f in result.findings
                    if f.header == "strict-transport-security")


class TestFrameProtection(unittest.TestCase):
    def test_csp_frame_ancestors_alone_passes(self):
        headers = dict(PERFECT)
        del headers["x-frame-options"]
        headers["content-security-policy"] = "default-src 'self'; frame-ancestors 'none'"
        result = audit("https", 200, headers, PERFECT_COOKIES)
        frame = next(f for f in result.findings if f.header == "frame-protection")
        self.assertEqual(frame.points, 15.0)
        self.assertEqual(frame.status, "pass")

    def test_sameorigin_accepted(self):
        headers = dict(PERFECT)
        headers["x-frame-options"] = "sameorigin"
        # strip frame-ancestors so only X-Frame-Options can earn the points
        headers["content-security-policy"] = "default-src 'self'"
        self.assertNotIn("frame-ancestors", headers["content-security-policy"])
        result = audit("https", 200, headers, PERFECT_COOKIES)
        self.assertEqual(self._frame(result).points, 15.0)
        self.assertEqual(self._frame(result).status, "pass")

    def test_unknown_value_fails(self):
        headers = dict(PERFECT)
        headers["x-frame-options"] = "ALLOW-FROM https://example.com"
        headers["content-security-policy"] = "default-src 'self'"
        result = audit("https", 200, headers, PERFECT_COOKIES)
        self.assertEqual(self._frame(result).points, 0.0)

    def _frame(self, result):
        return next(f for f in result.findings if f.header == "frame-protection")


class TestContentTypeOptions(unittest.TestCase):
    def test_exact_nosniff_passes(self):
        headers = dict(PERFECT)
        headers["x-content-type-options"] = "nosniff"
        result = audit("https", 200, headers, PERFECT_COOKIES)
        self.assertEqual(self._xcto(result).points, 10.0)

    def test_surrounding_whitespace_still_passes(self):
        headers = dict(PERFECT)
        headers["x-content-type-options"] = "  nosniff  "
        result = audit("https", 200, headers, PERFECT_COOKIES)
        self.assertEqual(self._xcto(result).points, 10.0)

    def test_nosniff_any_case_passes(self):
        headers = dict(PERFECT)
        headers["x-content-type-options"] = "NOSNIFF"
        result = audit("https", 200, headers, PERFECT_COOKIES)
        self.assertEqual(self._xcto(result).points, 10.0)

    def test_other_value_scores_zero(self):
        headers = dict(PERFECT)
        headers["x-content-type-options"] = "nosniff; report"
        result = audit("https", 200, headers, PERFECT_COOKIES)
        self.assertEqual(self._xcto(result).points, 0.0)

    def _xcto(self, result):
        return next(f for f in result.findings
                    if f.header == "x-content-type-options")


class TestReferrerPolicy(unittest.TestCase):
    def test_unsafe_url_halves_the_points(self):
        headers = dict(PERFECT)
        headers["referrer-policy"] = "no-referrer-when-downgrade, unsafe-url"
        result = audit("https", 200, headers, PERFECT_COOKIES)
        ref = self._ref(result)
        self.assertEqual(ref.points, 5.0)
        self.assertEqual(ref.status, "warn")

    def test_clean_policy_full_points(self):
        headers = dict(PERFECT)
        headers["referrer-policy"] = "no-referrer"
        result = audit("https", 200, headers, PERFECT_COOKIES)
        self.assertEqual(self._ref(result).points, 10.0)

    def _ref(self, result):
        return next(f for f in result.findings if f.header == "referrer-policy")


class TestCookieFlags(unittest.TestCase):
    def test_three_cookies_seven_flag_slots(self):
        # 3 cookies x 3 flags = 9 slots; 7 present -> 10 * 7/9
        cookies = [
            "a=1; Secure; HttpOnly; SameSite=Strict",   # 3
            "b=2; Secure; HttpOnly",                    # 2
            "c=3; Secure; SameSite=Lax",                # 2
        ]
        result = audit("https", 200, PERFECT, cookies)
        cookie = self._cookie(result)
        self.assertAlmostEqual(cookie.points, 10.0 * 7 / 9, places=4)
        self.assertEqual(cookie.status, "warn")

    def test_cookie_attributes_are_case_insensitive(self):
        cookies = ["x=1; secure; httponly; samesite=lax"]
        result = audit("https", 200, PERFECT, cookies)
        self.assertEqual(self._cookie(result).points, 10.0)

    def test_unflagged_cookie_fails(self):
        result = audit("https", 200, PERFECT, ["bare=1"])
        cookie = self._cookie(result)
        self.assertEqual(cookie.points, 0.0)
        self.assertEqual(cookie.status, "fail")

    def test_no_cookies_full_points(self):
        result = audit("https", 200, PERFECT, [])
        self.assertEqual(self._cookie(result).points, 10.0)

    def _cookie(self, result):
        return next(f for f in result.findings if f.header == "cookie-flags")


class TestPermissionPolicy(unittest.TestCase):
    def test_plural_spelling_counts(self):
        headers = dict(PERFECT)
        headers["permissions-policy"] = "geolocation=()"
        result = audit("https", 200, headers, PERFECT_COOKIES)
        self.assertEqual(self._perm(result).points, 10.0)

    def test_singular_spelling_also_counts(self):
        headers = dict(PERFECT)
        del headers["permissions-policy"]
        headers["permission-policy"] = "geolocation=()"
        result = audit("https", 200, headers, PERFECT_COOKIES)
        self.assertEqual(self._perm(result).points, 10.0)

    def test_feature_policy_fallback_counts(self):
        headers = dict(PERFECT)
        del headers["permissions-policy"]
        headers["feature-policy"] = "geolocation 'none'"
        result = audit("https", 200, headers, PERFECT_COOKIES)
        self.assertEqual(self._perm(result).points, 10.0)

    def _perm(self, result):
        return next(f for f in result.findings if f.header == "permission-policy")


class TestFindingSchema(unittest.TestCase):
    REQUIRED = ("header", "status", "severity", "message", "fix")

    def test_every_finding_has_required_keys(self):
        for result in (
            audit("https", 200, PERFECT, PERFECT_COOKIES),
            audit("http", 200, {}, []),
            audit("https", 404, {"content-security-policy": "'unsafe-inline'"}, ["x=1"]),
        ):
            for finding in result.findings:
                payload = finding.as_dict()
                for key in self.REQUIRED:
                    self.assertIn(key, payload)
                    self.assertTrue(str(payload[key]).strip(), key)
                self.assertIn(payload["status"], ("pass", "warn", "fail"))
                self.assertIn(payload["severity"], ("high", "medium", "low"))
                self.assertLessEqual(payload["points"], payload["max"])

    def test_score_stays_in_bounds(self):
        for result in (
            audit("https", 200, PERFECT, PERFECT_COOKIES),
            audit("http", 500, {}, []),
        ):
            self.assertGreaterEqual(result.score, 0.0)
            self.assertLessEqual(result.score, MAX_TOTAL)


if __name__ == "__main__":
    unittest.main(verbosity=2)
