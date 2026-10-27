"""Tests for evidence independence, trust provenance and safe learning."""

import unittest

from dnswatch.rules import evaluate


NOW = "2026-10-27T00:00:00+00:00"
A = "93.184.216.34"
B = "1.1.1.1"
C = "8.8.8.8"


def target(**changes):
    return {"domain": "example.com", "_now": NOW, "expected_title": "Example", **changes}


def dns(*ips, status="ok", resolver=None):
    return {"status": status, "ips": list(ips), "resolver": resolver}


def endpoint(ip=A, tls="pass", reason="", **content):
    return {"ip": ip, "tls": {"status": tls, "reason": reason}, "content": {
        "status": "pass", "title": "Example Domain", "text": "Trusted business content", "final_url": "https://example.com/", **content}}


def baseline(ip=A, **changes):
    return {"ip": ip, "source": "manual", "expires_at": "2026-11-27T00:00:00Z", "content": {}, **changes}


class RulesTests(unittest.TestCase):
    def assess(self, *, settings=None, monitored=None, references=None, endpoints=None, baselines=None):
        return evaluate(settings if settings is not None else target(),
                        monitored if monitored is not None else dns(A),
                        references if references is not None else [dns(A, resolver="r1"), dns(A, resolver="r2")],
                        endpoints if endpoints is not None else [endpoint()],
                        baselines if baselines is not None else [baseline()])

    def test_healthy_known_result(self):
        result = self.assess()
        self.assertEqual(result["severity"], "normal")
        self.assertEqual(result["candidate_ips"], [A])

    def test_new_cdn_ip_is_only_low_and_can_be_verified(self):
        result = self.assess(monitored=dns(B), references=[dns(A, B), dns(B, C)], endpoints=[endpoint(B)])
        self.assertEqual(result["severity"], "low")
        self.assertEqual(result["candidate_ips"], [B])

    def test_reference_differences_alone_never_high(self):
        result = self.assess(monitored=dns(B), endpoints=[endpoint(B)])
        self.assertEqual(result["severity"], "low")
        self.assertFalse(result["baseline_eligible"])

    def test_same_ip_identity_failure_and_corroborated_dns_difference_high(self):
        result = self.assess(monitored=dns(B), endpoints=[endpoint(B, tls="fail", reason="hostname_mismatch", status="unknown")])
        self.assertEqual(result["severity"], "high")
        self.assertEqual(result["signals"]["content"]["status"], "unknown")
        self.assertEqual(result["signals"]["content"]["failed_ips"], [])

    def test_no_reference_identity_failure_is_medium_not_high(self):
        result = self.assess(references=[], endpoints=[endpoint(tls="fail", reason="untrusted_certificate", status="unknown")])
        self.assertEqual(result["severity"], "medium")

    def test_expired_certificate_only_is_availability(self):
        result = self.assess(endpoints=[endpoint(tls="fail", reason="certificate_expired", status="unknown")])
        self.assertEqual(result["severity"], "fault")
        self.assertEqual(result["category"], "availability")
        self.assertEqual(result["signals"]["content"]["failed_ips"], [])

    def test_probe_reason_codes_work_without_english_reason_text(self):
        item = endpoint(tls="fail", reason="证书验证未通过", status="unknown")
        item["tls"]["reason_code"] = "certificate_expired"
        self.assertEqual(self.assess(endpoints=[item])["severity"], "fault")
        item["tls"]["reason_code"] = "certificate_untrusted"
        self.assertEqual(self.assess(endpoints=[item])["severity"], "medium")

    def test_unapproved_redirect_from_probe_is_security_evidence(self):
        result = self.assess(endpoints=[endpoint(status="fail", reason_code="unapproved_redirect", reason="跳转未被允许")])
        self.assertEqual(result["severity"], "medium")
        self.assertEqual(result["signals"]["content"]["status"], "fail")

    def test_unknown_redirect_destination_is_not_content_match(self):
        result = self.assess(endpoints=[endpoint(status="unknown", reason_code="allowed_redirect")])
        self.assertEqual(result["signals"]["content"]["status"], "unknown")
        self.assertEqual(result["candidate_ips"], [])
        self.assertEqual(result["severity"], "unknown")

    def test_failed_page_fetch_is_availability_not_content_mismatch(self):
        result = self.assess(endpoints=[endpoint(status="unknown", reason_code="fetch_error", reason="connection timeout")])
        self.assertEqual(result["signals"]["content"]["status"], "unknown")
        self.assertEqual(result["severity"], "fault")

    def test_expiry_cannot_hide_other_security_evidence(self):
        result = self.assess(monitored=dns(A, B), endpoints=[endpoint(tls="fail", reason="expired", status="unknown"), endpoint(B, title="Fake login")])
        self.assertEqual(result["severity"], "medium")

    def test_tls_pass_does_not_wash_out_content_mismatch(self):
        result = self.assess(endpoints=[endpoint(title="Account suspended - enter password")])
        self.assertEqual(result["signals"]["tls"]["status"], "pass")
        self.assertEqual(result["signals"]["content"]["status"], "fail")
        self.assertNotEqual(result["severity"], "normal")
        self.assertFalse(result["baseline_eligible"])

    def test_failed_reference_does_not_support_learning(self):
        result = self.assess(references=[dns(A, resolver="r1"), dns(status="timeout", resolver="r2")])
        self.assertEqual(result["signals"]["dns"]["reference_count"], 1)
        self.assertFalse(result["baseline_eligible"])

    def test_duplicate_resolver_cannot_create_quorum(self):
        result = self.assess(references=[dns(A, resolver="r1"), dns(A, resolver="r1")])
        self.assertFalse(result["baseline_eligible"])

    def test_expired_baseline_and_observed_history_do_not_establish_trust(self):
        for row in [baseline(expires_at=NOW), baseline(source="learned"), baseline(source="history"), baseline(source="observation")]:
            with self.subTest(row=row):
                result = self.assess(baselines=[row], references=[])
                self.assertEqual(result["severity"], "low")
                self.assertEqual(result["signals"]["dns"]["new_ips"], [A])
                self.assertFalse(result["baseline_eligible"])

    def test_without_injected_time_expiring_baseline_is_unknown(self):
        result = self.assess(settings={"domain": "example.com", "expected_title": "Example"}, references=[])
        self.assertEqual(result["signals"]["dns"]["new_ips"], [A])

    def test_no_page_rules_does_not_claim_content_verified(self):
        result = self.assess(settings=target(expected_title=""), baselines=[])
        self.assertEqual(result["signals"]["content"]["status"], "unknown")
        self.assertEqual(result["candidate_ips"], [A])

    def test_only_individually_verified_ips_are_candidates(self):
        result = self.assess(monitored=dns(A, B), references=[dns(A, B), dns(A, B)], endpoints=[endpoint(), endpoint(B, tls="fail", reason="hostname_mismatch", status="unknown")])
        self.assertEqual(result["candidate_ips"], [A])
        self.assertTrue(result["baseline_eligible"])

    def test_existing_baseline_never_skips_tls_check(self):
        result = self.assess(endpoints=[endpoint(tls="fail", reason="hostname_mismatch", status="unknown")])
        self.assertEqual(result["severity"], "medium")
        self.assertEqual(result["candidate_ips"], [])

    def test_content_baseline_similarity_accepts_publication_change(self):
        sample = {"title": "Example", "text": "Trusted business content and product catalogue version one"}
        result = self.assess(settings=target(expected_title=""), baselines=[baseline(content=sample)], endpoints=[endpoint(text="Trusted business content and product catalogue version two")])
        self.assertEqual(result["severity"], "normal")

    def test_publication_drift_alone_does_not_escalate_high(self):
        sample = {"text": "Company products, support and corporate offices"}
        result = self.assess(settings=target(expected_title=""), baselines=[baseline(content=sample)], endpoints=[endpoint(text="Completely redesigned home page")])
        self.assertEqual(result["severity"], "low")

    def test_explicit_features_precede_baseline_drift(self):
        result = self.assess(baselines=[baseline(content={"text": "Old release completely unrelated"})])
        self.assertEqual(result["severity"], "normal")

    def test_disallowed_redirect_remains_suspicious_with_valid_tls(self):
        result = self.assess(settings=target(allowed_redirect_hosts=["example.com"]), endpoints=[endpoint(final_url="https://other.example.net/login", redirect_hosts=["other.example.net"])])
        self.assertEqual(result["severity"], "medium")
        self.assertFalse(result["baseline_eligible"])

    def test_redirect_allowlist_does_not_skip_trusted_content_baseline(self):
        result = self.assess(
            settings=target(expected_title="", allowed_redirect_hosts=["example.com"]),
            baselines=[baseline(content={"title": "Example", "text": "Company products and corporate information"})],
            endpoints=[endpoint(title="Fake login", text="Enter your password to fix DNS")],
        )
        self.assertEqual(result["signals"]["content"]["status"], "fail")
        self.assertEqual(result["severity"], "low")
        self.assertFalse(result["baseline_eligible"])

    def test_redirect_allowlist_without_features_leaves_content_unknown(self):
        result = self.assess(settings=target(expected_title="", allowed_redirect_hosts=["example.com"]), baselines=[])
        self.assertEqual(result["signals"]["content"]["status"], "unknown")

    def test_redirect_allowlist_with_matching_baseline_passes(self):
        result = self.assess(
            settings=target(expected_title="", allowed_redirect_hosts=["example.com"]),
            baselines=[baseline(content={"text": "Trusted business content"})],
        )
        self.assertEqual(result["signals"]["content"]["status"], "pass")
        self.assertEqual(result["severity"], "normal")

    def test_new_external_resources_from_known_empty_features_are_weak_anomalies(self):
        for feature in ("form_hosts", "script_hosts"):
            with self.subTest(feature=feature):
                result = self.assess(
                    baselines=[baseline(content={"text": "Trusted business content", feature: []})],
                    endpoints=[endpoint(**{feature: ["outside.example.net"]})],
                )
                self.assertEqual(result["severity"], "low")
                self.assertEqual(result["signals"]["content"]["status"], "fail")
                self.assertFalse(result["baseline_eligible"])

    def test_same_origin_resources_do_not_trigger_structural_drift(self):
        for feature in ("form_hosts", "script_hosts"):
            for previous in ([], ["cdn.example.net"]):
                with self.subTest(feature=feature, previous=previous):
                    result = self.assess(
                        settings=target(expected_title=""),
                        baselines=[baseline(content={"text": "Trusted business content", feature: previous})],
                        endpoints=[endpoint(**{feature: [*previous, "example.com"]})],
                    )
                    self.assertEqual(result["severity"], "normal")
                    self.assertEqual(result["signals"]["content"]["status"], "pass")

    def test_unrecorded_structure_does_not_establish_absence(self):
        result = self.assess(
            baselines=[baseline(content={"text": "Trusted business content"})],
            endpoints=[endpoint(form_hosts=["outside.example.net"], script_hosts=["outside.example.net"])],
        )
        self.assertEqual(result["severity"], "normal")

    def test_known_external_resource_in_another_trusted_variant_is_accepted(self):
        result = self.assess(
            baselines=[baseline(content={"form_hosts": []}), baseline(B, content={"form_hosts": ["outside.example.net"]})],
            endpoints=[endpoint(form_hosts=["outside.example.net"])],
        )
        self.assertEqual(result["severity"], "normal")

    def test_external_resource_removal_is_weak_structural_drift(self):
        result = self.assess(
            settings=target(expected_title=""),
            baselines=[baseline(content={"text": "Trusted business content", "script_hosts": ["cdn.example.net"]})],
            endpoints=[endpoint(script_hosts=[])],
        )
        self.assertEqual(result["severity"], "low")
        self.assertEqual(result["signals"]["content"]["status"], "fail")

    def test_dns_timeout_is_fault_and_tls_not_invented(self):
        result = self.assess(monitored=dns(status="timeout"), endpoints=[])
        self.assertEqual(result["severity"], "fault")
        self.assertEqual(result["signals"]["tls"]["status"], "unknown")

    def test_missing_endpoint_remains_unknown(self):
        result = self.assess(endpoints=[])
        self.assertEqual(result["severity"], "unknown")
        self.assertFalse(result["baseline_eligible"])

    def test_private_result_blocked_from_candidates(self):
        ip = "127.0.0.1"
        result = self.assess(monitored=dns(ip), references=[dns(ip), dns(ip)], endpoints=[endpoint(ip)])
        self.assertEqual(result["severity"], "medium")
        self.assertEqual(result["candidate_ips"], [])

    def test_input_objects_are_not_mutated(self):
        import copy
        data = (target(), dns(A), [dns(A), dns(A)], [endpoint()], [baseline()])
        before = copy.deepcopy(data)
        evaluate(*data)
        self.assertEqual(data, before)


if __name__ == "__main__":
    unittest.main()
