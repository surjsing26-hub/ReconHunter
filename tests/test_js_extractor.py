import base64
import json
import unittest

from reconhunter.parsers.js_extractor import analyze_js_content


def _make_jwt(header: dict[str, object], payload: dict[str, object]) -> str:
    def _b64(obj: dict[str, object]) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{_b64(header)}.{_b64(payload)}.SigNatUre1234567890"


class TestJsExtractor(unittest.TestCase):
    def test_extracts_endpoints_params_sourcemaps_and_hints(self) -> None:
        sample_js = """
        const mime = "application/json";
        const icon = "/assets/logo.svg";
        const usersApi = "/api/v1/users/export?format=csv&include_deleted=1";
        const adminUrl = "https://admin.example.com/internal/metrics?env=prod";
        const s3 = "https://my-bucket.s3.us-east-1.amazonaws.com/backups";
        const gql = "/api/graphql";
        const k = "AKIAIOSFODNN7EXAMPLE";
        //# sourceMappingURL=app.bundle.js.map
        """
        res = analyze_js_content(sample_js, "https://app.example.com/static/app.bundle.js")

        self.assertIn("/api/v1/users/export?format=csv&include_deleted=1", res.relative_endpoints)
        self.assertIn("/api/graphql", res.relative_endpoints)
        self.assertNotIn("/assets/logo.svg", res.relative_endpoints)
        self.assertNotIn("application/json", res.relative_endpoints)

        self.assertIn("https://admin.example.com/internal/metrics?env=prod", res.absolute_urls)
        self.assertEqual(res.param_names, ["env", "format", "include_deleted"])
        self.assertEqual(res.source_maps, ["https://app.example.com/static/app.bundle.js.map"])

        kinds = {f["kind"]: f for f in res.config_findings}
        self.assertIn("s3_bucket_url", kinds)
        self.assertIn("graphql_hint", kinds)
        self.assertIn("aws_access_key_pattern", kinds)
        # Ensure key preview is masked rather than dumped raw
        self.assertIn("...", kinds["aws_access_key_pattern"]["match"])
        self.assertEqual(kinds["aws_access_key_pattern"]["validation"], "example_placeholder")

    def test_high_value_patterns_and_false_positive_reduction(self) -> None:
        valid_jwt = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "123", "role": "admin"})
        fake_gh_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        fake_stripe_live = "sk_live_" + "99AbCdEfGhIjKlMnOpQrStUvWxYz1234"
        fake_stripe_pub = "pk_live_" + "99AbCdEfGhIjKlMnOpQrStUvWxYz1234"
        fake_gcp = "AIza" + "SyA9xK2mN4pQ7rT8vW1yZ3bC5dE6fG8hJ0k"

        sample_js = f"""
        const tpl = `/api/v1/users/${{userId}}/orders`;
        const rootGql = "/graphql";
        const tz = "America/New_York";
        const dt = "YYYY/MM/DD";
        const mod = "core-js/modules/es.array.map";
        const relMod = "./utils/formatDate";
        const svgNs = "http://www.w3.org/2000/svg";
        const publicDocs = "https://web.dev/articles/vitals";
        const internalApi = "https://vault.corp.internal/v1/secrets";
        const metaUrl = "http://169.254.169.254/latest/meta-data/";
        const docsPath = "/v3/api-docs";
        const envPath = "/.env.production";
        const jwt = "{valid_jwt}";
        const bogusJwt = "eyJub3RganNvbg.eyJub3RganNvbg.sig12345678";
        const gh = "{fake_gh_token}";
        const stripeSecret = "{fake_stripe_live}";
        const stripePub = "{fake_stripe_pub}";
        const gcp = "{fake_gcp}";
        const db = "postgres://svc_app:Tr0ub4dor99Secret@db.internal.example.com:5432/prod";
        const placeholderSecret = "your_api_key_placeholder_12345";
        const api_key = "getUserAccessTokenValue";
        const secret_key = "placeholder_secret_value_here";
        """
        res = analyze_js_content(sample_js, "https://app.example.com/static/main.js")

        # High-signal routes and template literals kept; noise filtered
        self.assertIn("/api/v1/users/${userId}/orders", res.relative_endpoints)
        self.assertIn("/graphql", res.relative_endpoints)
        self.assertNotIn("America/New_York", res.relative_endpoints)
        self.assertNotIn("YYYY/MM/DD", res.relative_endpoints)
        self.assertNotIn("core-js/modules/es.array.map", res.relative_endpoints)
        self.assertNotIn("./utils/formatDate", res.relative_endpoints)
        self.assertNotIn("http://www.w3.org/2000/svg", res.absolute_urls)

        by_kind = {f["kind"]: f for f in res.config_findings}
        self.assertIn("github_token", by_kind)
        self.assertIn("stripe_secret_key", by_kind)
        self.assertIn("gcp_api_key", by_kind)
        self.assertIn("jwt_token", by_kind)
        self.assertIn("db_connection_string", by_kind)
        self.assertIn("internal_domain_hint", by_kind)
        self.assertIn("cloud_metadata_url", by_kind)
        self.assertIn("api_docs_hint", by_kind)
        self.assertIn("sensitive_file_hint", by_kind)

        # Validated vs suppressed false positives
        self.assertEqual(by_kind["jwt_token"]["validation"], "validated")
        self.assertIn("...", by_kind["github_token"]["match"])
        self.assertIn("svc_app:***@", by_kind["db_connection_string"]["match"])
        self.assertNotIn("Tr0ub4dor99Secret", by_kind["db_connection_string"]["match"])
        self.assertNotIn("generic_secret_assignment", by_kind)
        self.assertFalse(any("web.dev" in f["match"] for f in res.config_findings))
        self.assertFalse(any("pk_live_" in f["match"] for f in res.config_findings))
        # Ensure bogus non-JSON JWT did not match
        jwt_matches = [f for f in res.config_findings if f["kind"] == "jwt_token"]
        self.assertEqual(len(jwt_matches), 1)


if __name__ == "__main__":
    unittest.main()
