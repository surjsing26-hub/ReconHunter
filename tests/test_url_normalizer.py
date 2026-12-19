import unittest

from reconhunter.parsers.patterns import scan_urls_for_findings
from reconhunter.parsers.url_normalizer import (
    canonicalize_url,
    classify_endpoint,
    deduplicate_urls,
    extract_parameter_inventory,
    is_js_url,
    is_static_noise,
    tag_parameter,
)


class TestUrlNormalizer(unittest.TestCase):
    def test_canonicalize_collapses_ids_and_param_values(self) -> None:
        urls = [
            "https://api.example.com:443/users/123/profile?tab=info&debug=1",
            "https://api.example.com/users/999/profile?debug=0&tab=logs",
            "https://api.example.com/items/550e8400-e29b-41d4-a716-446655440000",
            "https://api.example.com/items/123e4567-e89b-12d3-a456-426614174000",
            "https://api.example.com/orders/01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "https://api.example.com/orders/01BX5ZZKBKACTAV9WEVGEMMVRZ",
        ]
        deduped = deduplicate_urls(urls)
        self.assertEqual(len(deduped), 3)
        self.assertEqual(deduped[0].canonical_url, "https://api.example.com/items/{uuid}")
        self.assertEqual(deduped[1].canonical_url, "https://api.example.com/orders/{ulid}")
        self.assertEqual(deduped[2].canonical_url, "https://api.example.com/users/{id}/profile?debug=&tab=")

    def test_invalid_port_returns_none(self) -> None:
        self.assertIsNone(canonicalize_url("https://example.com:badport/api"))

    def test_static_noise_and_js_detection(self) -> None:
        self.assertTrue(is_static_noise("https://example.com/logo.png?v=1"))
        self.assertTrue(is_static_noise("https://example.com/hero.avif"))
        self.assertFalse(is_static_noise("https://example.com/app.js?v=1"))
        self.assertTrue(is_js_url("https://example.com/static/main.mjs?hash=abc"))
        self.assertFalse(is_js_url("https://example.com/api/users"))

    def test_endpoint_classification_and_fp_avoidance(self) -> None:
        classified = classify_endpoint("https://api.example.com/api/v1/admin/export?next=/home")
        self.assertIn("admin_ops", classified["buckets"])
        self.assertIn("file_webhook", classified["buckets"])
        self.assertGreaterEqual(int(classified["score"]), 4)

        # Substring false positives must not fire
        self.assertEqual(classify_endpoint("https://example.com/forgot-password")["buckets"], ["general"])
        self.assertEqual(classify_endpoint("https://example.com/developer-guide")["buckets"], ["general"])
        self.assertEqual(classify_endpoint("https://example.com/international-news")["buckets"], ["general"])
        self.assertEqual(classify_endpoint("https://example.com/important-notice")["buckets"], ["general"])

        exposed = classify_endpoint("https://example.com/.env")
        self.assertIn("sensitive_exposure", exposed["buckets"])

        canon = canonicalize_url("https://example.com/login?next=/dash&token=abc")
        assert canon is not None
        inv = extract_parameter_inventory([canon])
        by_name = {item["param"]: item for item in inv}
        self.assertIn("redirect", by_name["next"]["tags"])
        self.assertIn("auth_token", by_name["token"]["tags"])

        self.assertIn("id_object", tag_parameter("userId"))
        self.assertIn("id_object", tag_parameter("tenant_id"))
        self.assertEqual(tag_parameter("valid"), ["general"])
        self.assertEqual(tag_parameter("android"), ["general"])

    def test_scan_urls_for_findings(self) -> None:
        fake_gcp = "AIza" + "SyA9xK2mN4pQ7rT8vW1yZ3bC5dE6fG8hJ0k"
        urls = [
            "https://example.com/.env",
            f"https://example.com/maps?key={fake_gcp}",
            "https://example.com/about",
        ]
        findings = scan_urls_for_findings(urls)
        kinds = {f["kind"] for f in findings}
        self.assertIn("sensitive_url_path", kinds)
        self.assertIn("gcp_api_key", kinds)
        self.assertFalse(any("/about" in str(f["match"]) for f in findings))


if __name__ == "__main__":
    unittest.main()
