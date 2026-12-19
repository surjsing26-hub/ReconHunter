import unittest

from reconhunter.scope import ScopeGuard, normalize_domain


class TestScopeGuard(unittest.TestCase):
    def test_wildcard_and_exclusions(self) -> None:
        guard = ScopeGuard(
            in_scope=["*.example.com"],
            out_of_scope=["blog.example.com", "regex:^staging-"],
        )
        self.assertTrue(guard.is_host_in_scope("example.com"))
        self.assertTrue(guard.is_host_in_scope("api.example.com"))
        self.assertFalse(guard.is_host_in_scope("blog.example.com"))
        self.assertFalse(guard.is_host_in_scope("dev.blog.example.com"))
        self.assertFalse(guard.is_host_in_scope("staging-api.example.com"))
        self.assertFalse(guard.is_host_in_scope("notexample.com"))

    def test_url_scope_and_scheme_validation(self) -> None:
        guard = ScopeGuard(in_scope=["example.com"], out_of_scope=["regex:/logout$"])
        self.assertTrue(guard.is_url_in_scope("https://app.example.com/api/v1/users"))
        self.assertFalse(guard.is_url_in_scope("https://app.example.com/logout"))
        self.assertFalse(guard.is_url_in_scope("javascript:alert(1)"))
        self.assertFalse(guard.is_url_in_scope("https://evil.com/example.com"))

    def test_normalize_domain(self) -> None:
        self.assertEqual(normalize_domain("HTTPS://API.Example.com:8443/path"), "api.example.com")
        self.assertEqual(normalize_domain("sub.example.com."), "sub.example.com")


if __name__ == "__main__":
    unittest.main()
