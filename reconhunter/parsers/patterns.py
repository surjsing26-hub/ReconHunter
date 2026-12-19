"""High-value regex finding rules, entropy checks, and false-positive validators."""

from __future__ import annotations

import base64
from collections import Counter
from dataclasses import dataclass
import json
import math
import re
from typing import Callable


SEVERITY_ORDER: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

CONFIDENCE_ORDER: dict[str, int] = {
    "high": 0,
    "medium": 1,
    "low": 2,
}

VALIDATION_ORDER: dict[str, int] = {
    "live_verified": 0,
    "validated": 1,
    "pattern_only": 2,
    "unverified": 3,
    "example_placeholder": 4,
}

_BASE64_NEIGHBORS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")

_PLACEHOLDER_SUBSTRINGS: tuple[str, ...] = (
    "example",
    "placeholder",
    "your_",
    "your-",
    "insert_",
    "replace_",
    "changeme",
    "dummy",
    "sample",
    "faketoken",
    "fake_key",
    "test_key",
    "test_secret",
    "not_a_secret",
    "not-a-secret",
    "redacted",
    "xxxx",
    "000000",
    "111111",
    "123456",
    "abcdef",
)

_PLACEHOLDER_PASSWORDS: frozenset[str] = frozenset(
    {
        "pass",
        "password",
        "passwd",
        "secret",
        "changeme",
        "change_me",
        "default",
        "admin",
        "root",
        "test",
        "example",
        "1234",
        "12345",
        "123456",
        "12345678",
        "qwerty",
        "letmein",
        "null",
        "none",
        "undefined",
        "xxx",
        "xxxx",
    }
)

_GENERIC_NON_SECRET_WORDS: frozenset[str] = frozenset(
    {
        "true",
        "false",
        "null",
        "none",
        "undefined",
        "development",
        "production",
        "staging",
        "localhost",
        "authorization",
        "authentication",
        "application/json",
    }
)

_STATIC_ASSET_EXT_RE = re.compile(
    r"\.(?:js|mjs|cjs|jsx|ts|tsx|css|scss|less|png|jpg|jpeg|gif|svg|ico|webp|woff2?|ttf|eot|map)(?:[?#]|$)",
    re.I,
)


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy (bits per character) for *value*."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def mask_snippet(value: str) -> str:
    """Mask sensitive tokens while keeping a short prefix/suffix for triage."""
    if len(value) <= 10:
        return "***"
    return f"{value[:6]}...{value[-4:]}"


def mask_url_credentials(url: str) -> str:
    """Mask embedded password/token in URLs or connection strings."""
    if "://" not in url or "@" not in url:
        return mask_snippet(url)
    scheme, rest = url.split("://", 1)
    userinfo, host_part = rest.split("@", 1)
    if ":" in userinfo:
        user, _ = userinfo.split(":", 1)
        return f"{scheme}://{user}:***@{host_part}"
    return f"{scheme}://***@{host_part}"


def mask_webhook_url(url: str) -> str:
    """Mask the trailing secret segment of a Slack/Discord webhook URL."""
    parts = url.rstrip("/").rsplit("/", 1)
    if len(parts) == 2 and len(parts[1]) > 8:
        return f"{parts[0]}/{mask_snippet(parts[1])}"
    return mask_snippet(url)


def _has_template_markers(value: str) -> bool:
    return "${" in value or "{{" in value or "}}" in value or "<" in value or ">" in value


def _is_isolated_token(text: str, start: int, end: int) -> bool:
    """Ensure token isn't embedded inside a larger base64 blob."""
    if start > 0 and text[start - 1] == "+":
        return False
    if end < len(text) and text[end] in ("+", "="):
        return False
    if start > 0 and text[start - 1] == "/" and end < len(text) and text[end] == "/":
        return False
    return True


def _looks_like_placeholder(value: str) -> bool:
    lower = value.lower()
    if _has_template_markers(value):
        return True
    if lower in _GENERIC_NON_SECRET_WORDS:
        return True
    if any(marker in lower for marker in _PLACEHOLDER_SUBSTRINGS):
        return True
    if len(set(value)) < min(6, max(3, len(value) // 3)):
        return True
    return False


def _validate_aws_key(value: str, text: str, match: re.Match[str]) -> tuple[bool, str, str, str]:
    if not _is_isolated_token(text, match.start(1), match.end(1)):
        return False, "pattern_only", "low", "info"
    if value == "AKIAIOSFODNN7EXAMPLE" or value.endswith("EXAMPLE"):
        return True, "example_placeholder", "low", "info"
    if len(set(value[4:])) < 6 or shannon_entropy(value[4:]) < 2.6:
        return False, "pattern_only", "low", "info"
    severity = "high" if value.startswith("AKIA") else "medium"
    return True, "validated", "high", severity


def _validate_aws_secret(value: str, text: str, match: re.Match[str]) -> tuple[bool, str, str, str]:
    if value == "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" or "EXAMPLE" in value:
        return True, "example_placeholder", "low", "info"
    if _looks_like_placeholder(value) or shannon_entropy(value) < 3.6:
        return False, "pattern_only", "low", "info"
    # Reject slash-separated file paths
    if value.count("/") >= 3 and "+" not in value and "=" not in value:
        return False, "pattern_only", "low", "info"
    return True, "validated", "high", "critical"


def _validate_gcp_api_key(value: str, text: str, match: re.Match[str]) -> tuple[bool, str, str, str]:
    if not _is_isolated_token(text, match.start(1), match.end(1)):
        return False, "pattern_only", "low", "info"
    if _looks_like_placeholder(value) or shannon_entropy(value[4:]) < 3.2:
        return False, "pattern_only", "low", "info"
    return True, "validated", "high", "medium"


def _validate_high_entropy_token(
    *,
    prefix_len: int = 0,
    min_entropy: float = 3.2,
    severity: str = "high",
) -> Callable[[str, str, re.Match[str]], tuple[bool, str, str, str]]:
    def _validator(value: str, text: str, match: re.Match[str]) -> tuple[bool, str, str, str]:
        group_idx = 1 if match.lastindex else 0
        if not _is_isolated_token(text, match.start(group_idx), match.end(group_idx)):
            return False, "pattern_only", "low", "info"
        body = value[prefix_len:] if prefix_len < len(value) else value
        if _looks_like_placeholder(body) or shannon_entropy(body) < min_entropy:
            return False, "pattern_only", "low", "info"
        return True, "validated", "high", severity

    return _validator


def _validate_stripe_key(value: str, text: str, match: re.Match[str]) -> tuple[bool, str, str, str]:
    if _looks_like_placeholder(value) or shannon_entropy(value[8:]) < 3.2:
        return False, "pattern_only", "low", "info"
    if "_live_" in value:
        return True, "validated", "high", "critical"
    return True, "validated", "medium", "low"


def _validate_jwt(value: str, text: str, match: re.Match[str]) -> tuple[bool, str, str, str]:
    parts = value.split(".")
    if len(parts) != 3:
        return False, "pattern_only", "low", "info"
    try:
        header_raw = base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4))
        payload_raw = base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
        header = json.loads(header_raw.decode("utf-8"))
        payload = json.loads(payload_raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return False, "pattern_only", "low", "info"
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return False, "pattern_only", "low", "info"
    if "alg" not in header and "typ" not in header:
        return False, "pattern_only", "low", "info"
    alg = str(header.get("alg", "")).lower()
    severity = "high" if alg == "none" else "medium"
    return True, "validated", "high", severity


def _validate_db_or_cred_url(value: str, text: str, match: re.Match[str]) -> tuple[bool, str, str, str]:
    if _has_template_markers(value) or "://" not in value or "@" not in value:
        return False, "pattern_only", "low", "info"
    _, rest = value.split("://", 1)
    userinfo, host_part = rest.split("@", 1)
    if ":" not in userinfo:
        return False, "pattern_only", "low", "info"
    user, password = userinfo.split(":", 1)
    if not user or not password:
        return False, "pattern_only", "low", "info"
    if password.lower() in _PLACEHOLDER_PASSWORDS or user.lower() in ("user", "username", "your_user"):
        return False, "pattern_only", "low", "info"
    if host_part.split("/", 1)[0].split(":", 1)[0].lower() in ("localhost", "127.0.0.1", "0.0.0.0"):
        return False, "pattern_only", "low", "info"
    return True, "validated", "high", "high"


def _validate_generic_secret(value: str, text: str, match: re.Match[str]) -> tuple[bool, str, str, str]:
    if _looks_like_placeholder(value):
        return False, "pattern_only", "low", "info"
    if value.startswith(("http://", "https://", "/", "./", "../")):
        return False, "pattern_only", "low", "info"
    if shannon_entropy(value) < 3.4:
        return False, "pattern_only", "low", "info"
    has_digit = any(ch.isdigit() for ch in value)
    has_upper = any(ch.isupper() for ch in value)
    has_lower = any(ch.islower() for ch in value)
    has_sym = any(ch in "+/=._-" for ch in value)
    # Reject plain identifier names (e.g. "getUserAccessTokenValue" or "user_access_token")
    if not has_digit and not (has_sym and (has_upper or len(value) >= 28)):
        return False, "pattern_only", "low", "info"
    if (has_upper + has_lower + has_digit) < 2:
        return False, "pattern_only", "low", "info"
    return True, "validated", "medium", "medium"


def _validate_url_hint(
    *,
    severity: str = "medium",
    confidence: str = "medium",
    reject_static_assets: bool = False,
) -> Callable[[str, str, re.Match[str]], tuple[bool, str, str, str]]:
    def _validator(value: str, text: str, match: re.Match[str]) -> tuple[bool, str, str, str]:
        cleaned = value.strip().rstrip(".,;)")
        if _has_template_markers(cleaned) or len(cleaned) < 4:
            return False, "pattern_only", "low", "info"
        if reject_static_assets and _STATIC_ASSET_EXT_RE.search(cleaned):
            return False, "pattern_only", "low", "info"
        return True, "pattern_only", confidence, severity

    return _validator


def _validate_azure_storage(value: str, text: str, match: re.Match[str]) -> tuple[bool, str, str, str]:
    cleaned = value.strip().rstrip(".,;)")
    if _has_template_markers(cleaned):
        return False, "pattern_only", "low", "info"
    lower = cleaned.lower()
    if "sig=" in lower and ("sv=" in lower or "se=" in lower):
        return True, "validated", "high", "high"
    return True, "pattern_only", "medium", "low"


def _validate_websocket_url(value: str, text: str, match: re.Match[str]) -> tuple[bool, str, str, str]:
    lower = value.lower()
    if any(dev in lower for dev in ("localhost", "127.0.0.1", "0.0.0.0", "sockjs-node", "webpack-hmr")):
        return False, "pattern_only", "low", "info"
    if _has_template_markers(value):
        return False, "pattern_only", "low", "info"
    return True, "pattern_only", "medium", "info"


@dataclass(frozen=True, slots=True)
class PatternRule:
    """Compiled high-value regex pattern with validation and masking metadata."""

    kind: str
    pattern: re.Pattern[str]
    severity: str
    description: str
    secret: bool = False
    capture_group: int = 0
    masker: Callable[[str], str] = mask_snippet
    validator: Callable[[str, str, re.Match[str]], tuple[bool, str, str, str]] | None = None
    url_applicable: bool = True


PATTERN_RULES: tuple[PatternRule, ...] = (
    PatternRule(
        kind="aws_access_key_pattern",
        pattern=re.compile(r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"),
        severity="high",
        description="AWS Access Key ID",
        secret=True,
        capture_group=1,
        validator=_validate_aws_key,
    ),
    PatternRule(
        kind="aws_secret_access_key",
        pattern=re.compile(
            r"""(?i)(?:aws_secret_access_key|aws_secret_key|secret_?access_?key)\s*[:=]\s*["'`]([A-Za-z0-9/+=]{40})["'`]"""
        ),
        severity="critical",
        description="AWS Secret Access Key",
        secret=True,
        capture_group=1,
        validator=_validate_aws_secret,
        url_applicable=False,
    ),
    PatternRule(
        kind="gcp_api_key",
        pattern=re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
        severity="medium",
        description="Google / GCP API Key",
        secret=True,
        capture_group=1,
        validator=_validate_gcp_api_key,
    ),
    PatternRule(
        kind="gcp_oauth_client_id",
        pattern=re.compile(r"\b([0-9]{10,13}-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com)\b"),
        severity="info",
        description="Google OAuth Client ID",
        secret=False,
        capture_group=1,
    ),
    PatternRule(
        kind="google_oauth_token",
        pattern=re.compile(r"\b(ya29\.[0-9A-Za-z\-_]{20,})\b"),
        severity="high",
        description="Google OAuth Access Token",
        secret=True,
        capture_group=1,
        validator=_validate_high_entropy_token(prefix_len=5, min_entropy=3.4, severity="high"),
    ),
    PatternRule(
        kind="github_token",
        pattern=re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,255})\b"),
        severity="critical",
        description="GitHub Personal Access / OAuth Token",
        secret=True,
        capture_group=1,
        validator=_validate_high_entropy_token(prefix_len=4, min_entropy=3.5, severity="critical"),
    ),
    PatternRule(
        kind="gitlab_pat",
        pattern=re.compile(r"\b(glpat-[0-9A-Za-z\-_]{20,})\b"),
        severity="critical",
        description="GitLab Personal Access Token",
        secret=True,
        capture_group=1,
        validator=_validate_high_entropy_token(prefix_len=6, min_entropy=3.2, severity="critical"),
    ),
    PatternRule(
        kind="slack_token",
        pattern=re.compile(r"\b(xox(?:b|p|a|r|s)-[0-9]{10,13}-[0-9]{10,13}(?:-[A-Za-z0-9]{24,32})?)\b"),
        severity="high",
        description="Slack API / Bot Token",
        secret=True,
        capture_group=1,
        validator=_validate_high_entropy_token(prefix_len=5, min_entropy=2.8, severity="high"),
    ),
    PatternRule(
        kind="slack_webhook",
        pattern=re.compile(r"(https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,})"),
        severity="high",
        description="Slack Incoming Webhook URL",
        secret=True,
        capture_group=1,
        masker=mask_webhook_url,
    ),
    PatternRule(
        kind="discord_webhook",
        pattern=re.compile(r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_-]{60,})"),
        severity="high",
        description="Discord Webhook URL",
        secret=True,
        capture_group=1,
        masker=mask_webhook_url,
    ),
    PatternRule(
        kind="stripe_secret_key",
        pattern=re.compile(r"\b((?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{24,99})\b"),
        severity="critical",
        description="Stripe Secret or Restricted API Key",
        secret=True,
        capture_group=1,
        validator=_validate_stripe_key,
    ),
    PatternRule(
        kind="sendgrid_api_key",
        pattern=re.compile(r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b"),
        severity="critical",
        description="SendGrid API Key",
        secret=True,
        capture_group=1,
        validator=_validate_high_entropy_token(prefix_len=3, min_entropy=3.5, severity="critical"),
    ),
    PatternRule(
        kind="twilio_api_key",
        pattern=re.compile(r"(?i)twilio[^;\n]{0,80}\b(SK[0-9a-fA-F]{32})\b"),
        severity="high",
        description="Twilio API Key Secret",
        secret=True,
        capture_group=1,
        validator=_validate_high_entropy_token(prefix_len=2, min_entropy=3.0, severity="high"),
        url_applicable=False,
    ),
    PatternRule(
        kind="mailgun_api_key",
        pattern=re.compile(r"(?i)mailgun[^;\n]{0,80}\b(key-[0-9a-zA-Z]{32})\b"),
        severity="high",
        description="Mailgun API Key",
        secret=True,
        capture_group=1,
        validator=_validate_high_entropy_token(prefix_len=4, min_entropy=3.0, severity="high"),
        url_applicable=False,
    ),
    PatternRule(
        kind="shopify_token",
        pattern=re.compile(r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b"),
        severity="high",
        description="Shopify Access / Shared Secret Token",
        secret=True,
        capture_group=1,
        validator=_validate_high_entropy_token(prefix_len=6, min_entropy=3.0, severity="high"),
    ),
    PatternRule(
        kind="npm_token",
        pattern=re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"),
        severity="high",
        description="npm Registry Access Token",
        secret=True,
        capture_group=1,
        validator=_validate_high_entropy_token(prefix_len=4, min_entropy=3.4, severity="high"),
    ),
    PatternRule(
        kind="pypi_token",
        pattern=re.compile(r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{50,})\b"),
        severity="high",
        description="PyPI API Token",
        secret=True,
        capture_group=1,
        validator=_validate_high_entropy_token(prefix_len=5, min_entropy=3.5, severity="high"),
    ),
    PatternRule(
        kind="openai_api_key",
        pattern=re.compile(r"\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,})\b"),
        severity="critical",
        description="OpenAI API Key",
        secret=True,
        capture_group=1,
        validator=_validate_high_entropy_token(prefix_len=8, min_entropy=3.5, severity="critical"),
    ),
    PatternRule(
        kind="anthropic_api_key",
        pattern=re.compile(r"\b(sk-ant-api03-[A-Za-z0-9_-]{20,})\b"),
        severity="critical",
        description="Anthropic API Key",
        secret=True,
        capture_group=1,
        validator=_validate_high_entropy_token(prefix_len=13, min_entropy=3.5, severity="critical"),
    ),
    PatternRule(
        kind="huggingface_token",
        pattern=re.compile(r"\b(hf_[A-Za-z0-9]{34})\b"),
        severity="high",
        description="Hugging Face Access Token",
        secret=True,
        capture_group=1,
        validator=_validate_high_entropy_token(prefix_len=3, min_entropy=3.4, severity="high"),
    ),
    PatternRule(
        kind="square_token",
        pattern=re.compile(r"\b(sq0(?:atp|csp)-[0-9A-Za-z\-_]{22,43})\b"),
        severity="high",
        description="Square Access / OAuth Token",
        secret=True,
        capture_group=1,
        validator=_validate_high_entropy_token(prefix_len=7, min_entropy=3.2, severity="high"),
    ),
    PatternRule(
        kind="private_key_block",
        pattern=re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----)"),
        severity="critical",
        description="PEM Private Key Header",
        secret=False,
        capture_group=1,
        url_applicable=False,
    ),
    PatternRule(
        kind="jwt_token",
        pattern=re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"),
        severity="medium",
        description="Decoded-Validated JSON Web Token (JWT)",
        secret=True,
        capture_group=1,
        validator=_validate_jwt,
    ),
    PatternRule(
        kind="db_connection_string",
        pattern=re.compile(
            r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver)://[A-Za-z0-9._~-]{1,64}:[^\s\"'<>/@`]{1,128}@[A-Za-z0-9.-]{1,253}(?::\d{1,5})?(?:/[^\s\"'`<>]{0,200})?)"
        ),
        severity="high",
        description="Database Connection String with Credentials",
        secret=True,
        capture_group=1,
        masker=mask_url_credentials,
        validator=_validate_db_or_cred_url,
        url_applicable=False,
    ),
    PatternRule(
        kind="url_embedded_credentials",
        pattern=re.compile(
            r"(https?://[A-Za-z0-9._~-]{1,64}:[^\s\"'<>/@`]{3,128}@[A-Za-z0-9.-]{1,253}(?::\d{1,5})?(?:/[^\s\"'`<>]{0,200})?)"
        ),
        severity="high",
        description="HTTP(S) URL with Embedded Credentials",
        secret=True,
        capture_group=1,
        masker=mask_url_credentials,
        validator=_validate_db_or_cred_url,
    ),
    PatternRule(
        kind="generic_secret_assignment",
        pattern=re.compile(
            r"""(?i)["'`]?(?:api_?key|api_?secret|secret_?key|access_?token|auth_?token|client_?secret|private_?key|signing_?secret|webhook_?secret|encryption_?key|jwt_?secret|db_?password|database_?password)["'`]?\s*[:=]\s*["'`]([A-Za-z0-9+/=._-]{16,128})["'`]"""
        ),
        severity="medium",
        description="High-Entropy Hardcoded Credential Assignment",
        secret=True,
        capture_group=1,
        validator=_validate_generic_secret,
        url_applicable=False,
    ),
    PatternRule(
        kind="s3_bucket_url",
        pattern=re.compile(
            r"(?:https?://[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com[^\s\"'`<>\\]*|https?://s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com/[a-z0-9][a-z0-9.-]{1,61}[a-z0-9][^\s\"'`<>\\]*|\bs3://[a-z0-9][a-z0-9.-]{1,61}[a-z0-9](?:/[^\s\"'`<>\\]*)?)",
            re.I,
        ),
        severity="medium",
        description="Amazon S3 Bucket Reference",
        validator=_validate_url_hint(severity="medium", confidence="high"),
    ),
    PatternRule(
        kind="gcs_bucket_url",
        pattern=re.compile(
            r"(?:https?://storage\.(?:googleapis\.com|cloud\.google\.com)/[a-z0-9][a-z0-9._-]{1,61}[a-z0-9][^\s\"'`<>\\]*|\bgs://[a-z0-9][a-z0-9._-]{1,61}[a-z0-9](?:/[^\s\"'`<>\\]*)?)",
            re.I,
        ),
        severity="medium",
        description="Google Cloud Storage Bucket Reference",
        validator=_validate_url_hint(severity="medium", confidence="high"),
    ),
    PatternRule(
        kind="azure_storage_url",
        pattern=re.compile(
            r"https?://[a-z0-9]{3,24}\.(?:blob|file|queue|table)\.core\.windows\.net(?:/[^\s\"'`<>\\]*)?",
            re.I,
        ),
        severity="low",
        description="Azure Storage / SAS Endpoint",
        validator=_validate_azure_storage,
    ),
    PatternRule(
        kind="firebase_url",
        pattern=re.compile(
            r"https?://[a-z0-9-]+\.(?:firebaseio\.com|firebasestorage\.googleapis\.com|firebaseapp\.com)[^\s\"'`<>\\]*",
            re.I,
        ),
        severity="medium",
        description="Firebase Database / Storage Endpoint",
        validator=_validate_url_hint(severity="medium", confidence="high"),
    ),
    PatternRule(
        kind="cloud_metadata_url",
        pattern=re.compile(
            r"https?://(?:169\.254\.169\.254|metadata\.google\.internal)(?::\d+)?(?:/[^\s\"'`<>\\]*)?",
            re.I,
        ),
        severity="high",
        description="Cloud Instance Metadata Endpoint Reference",
        validator=_validate_url_hint(severity="high", confidence="high"),
    ),
    PatternRule(
        kind="internal_domain_hint",
        pattern=re.compile(
            r"https?://(?:(?:[a-z0-9-]+\.)+(?:internal|local|corp|lan|intranet|home\.arpa|localdomain)|(?:[a-z0-9-]+\.)*(?:internal|staging|stage|uat|preprod|intranet)\.[a-z0-9.-]+\.[a-z]{2,}|(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}))(?::\d+)?(?:/[^\s\"'`<>\\]*)?",
            re.I,
        ),
        severity="low",
        description="Internal / Staging / Private Network Host Hint",
        validator=_validate_url_hint(severity="low", confidence="medium"),
    ),
    PatternRule(
        kind="graphql_hint",
        pattern=re.compile(
            r"""["'`]((?:https?://[^\s"'`<>\\]+)?/[^"'`\s?#]*(?:graphql|graphiql|gql-playground|altair)[^"'`\s]*)["'`]""",
            re.I,
        ),
        severity="low",
        description="GraphQL / GraphiQL Endpoint Hint",
        capture_group=1,
        validator=_validate_url_hint(severity="low", confidence="medium", reject_static_assets=True),
        url_applicable=False,
    ),
    PatternRule(
        kind="api_docs_hint",
        pattern=re.compile(
            r"""["'`]((?:https?://[^\s"'`<>\\]+)?/[^"'`\s?#]*(?:swagger(?:-ui)?|openapi\.(?:json|ya?ml)|api-docs|v[23]/api-docs|redoc)[^"'`\s]*)["'`]""",
            re.I,
        ),
        severity="medium",
        description="Swagger / OpenAPI Documentation Hint",
        capture_group=1,
        validator=_validate_url_hint(severity="medium", confidence="medium", reject_static_assets=True),
        url_applicable=False,
    ),
    PatternRule(
        kind="sensitive_file_hint",
        pattern=re.compile(
            r"""["'`]((?:https?://[^\s"'`<>\\]+)?/(?:[^"'`\s?#]*/)?(?:\.env(?:\.[a-z0-9_-]+)?|\.git/(?:config|HEAD)|\.svn/entries|\.DS_Store|wp-config\.php|phpinfo\.php|server-status|heapdump|threaddump|actuator/(?:env|heapdump|mappings|beans|configprops|trace|httptrace)))["'`]""",
            re.I,
        ),
        severity="medium",
        description="Sensitive Config / Debug / VCS File Reference",
        capture_group=1,
        validator=_validate_url_hint(severity="medium", confidence="medium"),
        url_applicable=False,
    ),
    PatternRule(
        kind="websocket_url",
        pattern=re.compile(r"""["'`](wss?://[^\s"'`<>\\]{4,200})["'`]""", re.I),
        severity="info",
        description="WebSocket Endpoint",
        capture_group=1,
        validator=_validate_websocket_url,
        url_applicable=False,
    ),
)

_URL_SENSITIVE_PATH_RE = re.compile(
    r"/(?:\.env(?:\.[a-z0-9_-]+)?|\.git/(?:config|HEAD)|\.svn/entries|\.DS_Store|wp-config\.php(?:\.bak|\.old)?|phpinfo\.php|server-status|heapdump|threaddump|actuator/(?:env|heapdump|mappings|beans|configprops|trace|httptrace)|(?:swagger|openapi)\.(?:json|ya?ml)|api-docs)(?:[?#]|$)",
    re.I,
)


def finding_sort_key(finding: dict[str, object]) -> tuple[int, int, int, str, str]:
    """Sort key putting highest-severity, highest-confidence, validated findings first."""
    return (
        SEVERITY_ORDER.get(str(finding.get("severity") or "info"), 4),
        CONFIDENCE_ORDER.get(str(finding.get("confidence") or "low"), 2),
        VALIDATION_ORDER.get(str(finding.get("validation") or "unverified"), 3),
        str(finding.get("kind") or ""),
        str(finding.get("match") or ""),
    )


def scan_text_for_findings(text: str, source_url: str, *, for_url_list: bool = False) -> list[dict[str, object]]:
    """Run all pattern rules + validators on *text* and return deduplicated findings."""
    findings: list[dict[str, object]] = []
    seen: set[tuple[str, str]] = set()

    for rule in PATTERN_RULES:
        if for_url_list and not rule.url_applicable:
            continue
        for match in rule.pattern.finditer(text):
            raw_val = match.group(rule.capture_group) if rule.capture_group and match.lastindex else match.group(0)
            raw_val = raw_val.strip()
            if not raw_val:
                continue

            validation = "validated" if rule.secret else "pattern_only"
            confidence = "high" if rule.secret else "medium"
            severity = rule.severity

            if rule.validator is not None:
                keep, validation, confidence, severity = rule.validator(raw_val, text, match)
                if not keep:
                    continue

            preview = rule.masker(raw_val) if rule.secret else raw_val.rstrip(".,;)")[:160]
            sig = (rule.kind, preview)
            if sig in seen:
                continue
            seen.add(sig)

            findings.append(
                {
                    "kind": rule.kind,
                    "match": preview,
                    "source_url": source_url,
                    "severity": severity,
                    "confidence": confidence,
                    "validation": validation,
                    "description": rule.description,
                }
            )

    findings.sort(key=finding_sort_key)
    return findings


def scan_urls_for_findings(urls: list[str]) -> list[dict[str, object]]:
    """Scan historical/crawled URLs for leaked secrets, sensitive paths, and cloud hints."""
    findings: list[dict[str, object]] = []
    seen: set[tuple[str, str]] = set()

    for url in urls:
        for item in scan_text_for_findings(url, url, for_url_list=True):
            sig = (str(item["kind"]), str(item["match"]))
            if sig in seen:
                continue
            seen.add(sig)
            findings.append(item)

        if _URL_SENSITIVE_PATH_RE.search(url):
            sig = ("sensitive_url_path", url[:160])
            if sig not in seen:
                seen.add(sig)
                findings.append(
                    {
                        "kind": "sensitive_url_path",
                        "match": url[:160],
                        "source_url": url,
                        "severity": "medium",
                        "confidence": "medium",
                        "validation": "pattern_only",
                        "description": "Historical/Crawled Sensitive File or Exposure Endpoint",
                    }
                )

    findings.sort(key=finding_sort_key)
    return findings
