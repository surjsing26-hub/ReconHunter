"""URL canonicalization, noise filtering, parameter extraction, and endpoint ranking."""

from __future__ import annotations

from dataclasses import dataclass
import re
from urllib.parse import parse_qs, urlparse, urlunparse


STATIC_NOISE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".ico",
        ".webp",
        ".avif",
        ".bmp",
        ".cur",
        ".tif",
        ".tiff",
        ".jfif",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".css",
        ".scss",
        ".less",
        ".mp3",
        ".mp4",
        ".wav",
        ".ogg",
        ".webm",
        ".avi",
        ".mov",
        ".flv",
        ".m4a",
        ".m4v",
        ".mkv",
        ".aac",
        ".wasm",
        ".pdf",
    }
)

JS_EXTENSIONS: tuple[str, ...] = (".js", ".mjs")

_UUID_SEG_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_ULID_SEG_RE = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$")
_HEX_ID_RE = re.compile(r"^[0-9a-f]{24,64}$", re.I)
_JWT_SEG_RE = re.compile(r"^eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$")
_NUMERIC_RE = re.compile(r"^\d+$")
_TOKEN_SPLIT_RE = re.compile(r"[a-z0-9]+")
_CAMEL_ID_RE = re.compile(r"^[a-z][a-zA-Z0-9]*Id$")

ENDPOINT_BUCKET_TOKENS: dict[str, frozenset[str]] = {
    "sensitive_exposure": frozenset(
        {
            "phpinfo",
            "heapdump",
            "threaddump",
            "actuator",
            "configprops",
            "beans",
            "secrets",
            "passwd",
            "htpasswd",
        }
    ),
    "api_docs": frozenset({"swagger", "openapi", "graphql", "graphiql", "playground", "wsdl", "wadl", "redoc"}),
    "auth": frozenset(
        {
            "login",
            "signin",
            "signup",
            "register",
            "oauth",
            "oauth2",
            "sso",
            "saml",
            "oidc",
            "token",
            "reset",
            "invite",
            "session",
            "auth",
            "authorize",
            "jwks",
        }
    ),
    "admin_ops": frozenset(
        {
            "admin",
            "administrator",
            "admins",
            "dashboard",
            "internal",
            "manage",
            "console",
            "metrics",
            "actuator",
            "debug",
            "health",
            "healthz",
            "readyz",
            "status",
            "staging",
            "stage",
            "uat",
            "preprod",
            "dev",
        }
    ),
    "file_webhook": frozenset(
        {
            "upload",
            "download",
            "export",
            "import",
            "webhook",
            "webhooks",
            "callback",
            "proxy",
            "fetch",
            "attachment",
        }
    ),
}

_ENDPOINT_COMPOUND_PATHS: dict[str, tuple[str, ...]] = {
    "sensitive_exposure": (
        "/.env",
        "/.git",
        "/.svn",
        "/.ds_store",
        "/wp-config",
        "/server-status",
        "/actuator/",
        ".js.map",
        ".sql",
        ".bak",
    ),
    "api_docs": ("/api-docs", "/v2/api-docs", "/v3/api-docs", "/swagger-ui"),
    "admin_ops": ("/wp-admin", "/_debug", "/_internal"),
    "auth": ("/wp-login", "/.well-known/openid-configuration", "/.well-known/jwks.json"),
    "api": ("/api/", "/v1/", "/v2/", "/v3/", "/v4/", "/rest/", "/rpc/", "/grpc/", "/trpc/"),
}

_BUCKET_WEIGHTS: dict[str, int] = {
    "sensitive_exposure": 4,
    "admin_ops": 3,
    "auth": 2,
    "api_docs": 2,
    "file_webhook": 2,
    "api": 1,
}

PARAM_TAGS: dict[str, tuple[str, ...]] = {
    "redirect": (
        "next",
        "url",
        "redirect",
        "redirect_uri",
        "redirect_url",
        "return",
        "return_to",
        "return_url",
        "redir",
        "callback",
        "dest",
        "destination",
        "continue",
        "continue_url",
        "goto",
        "target",
        "forward",
        "relaystate",
        "success_url",
        "cancel_url",
        "logout_url",
    ),
    "ssrf_url": (
        "url",
        "uri",
        "webhook",
        "callback",
        "endpoint",
        "proxy",
        "fetch",
        "feed",
        "host",
        "domain",
        "remote",
        "link",
        "avatar",
        "icon",
    ),
    "file_ref": (
        "file",
        "path",
        "filepath",
        "doc",
        "document",
        "template",
        "include",
        "folder",
        "filename",
        "dir",
        "directory",
        "src",
        "source",
        "attachment",
        "download",
        "upload",
        "report",
        "view",
    ),
    "auth_token": (
        "token",
        "key",
        "api_key",
        "apikey",
        "auth",
        "jwt",
        "session",
        "code",
        "state",
        "access_token",
        "refresh_token",
        "id_token",
        "bearer",
        "secret",
        "client_secret",
        "csrf",
        "xsrf",
        "nonce",
        "sig",
        "signature",
        "otp",
        "password",
        "passwd",
    ),
    "id_object": (
        "id",
        "user_id",
        "account_id",
        "org_id",
        "project_id",
        "tenant_id",
        "customer_id",
        "order_id",
        "workspace_id",
        "member_id",
        "item_id",
        "doc_id",
        "invoice_id",
        "uid",
        "uuid",
        "guid",
    ),
    "cmd_exec": ("cmd", "exec", "command", "shell", "run", "eval", "sql", "where"),
    "search_query": ("q", "query", "search", "filter", "sort", "order"),
}


@dataclass(slots=True)
class CanonicalUrl:
    """Normalized URL and deduplication signature."""

    raw_url: str
    canonical_url: str
    signature: str
    param_keys: tuple[str, ...]


def is_static_noise(url: str) -> bool:
    """Return True if *url* points to an uninteresting static asset (images, fonts, CSS)."""
    path = urlparse(url).path.lower()
    return any(path.endswith(ext) for ext in STATIC_NOISE_EXTENSIONS)


def is_js_url(url: str) -> bool:
    """Return True if *url* path ends with a JavaScript extension."""
    path = urlparse(url).path.lower()
    return path.endswith(JS_EXTENSIONS)


def _normalize_segment(seg: str) -> str:
    if _NUMERIC_RE.match(seg):
        return "{id}"
    if _UUID_SEG_RE.match(seg):
        return "{uuid}"
    if _ULID_SEG_RE.match(seg):
        return "{ulid}"
    if _HEX_ID_RE.match(seg):
        return "{hex}"
    if _JWT_SEG_RE.match(seg):
        return "{jwt}"
    return seg


def canonicalize_url(url: str) -> CanonicalUrl | None:
    """Normalize a URL and produce a canonical signature collapsing IDs and param values."""
    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return None

    host = parsed.hostname.lower()
    try:
        port = parsed.port
    except ValueError:
        return None

    netloc = host
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"

    raw_segments = [s for s in parsed.path.split("/") if s]
    norm_segments = [_normalize_segment(s) for s in raw_segments]
    norm_path = "/" + "/".join(norm_segments) if norm_segments else "/"

    query_dict = parse_qs(parsed.query, keep_blank_values=True)
    param_keys = tuple(sorted(k.strip() for k in query_dict.keys() if k.strip()))
    canonical_query = "&".join(f"{k}=" for k in param_keys)

    canonical_url = urlunparse((scheme, netloc, norm_path, "", canonical_query, ""))
    signature = f"{scheme}://{netloc}{norm_path}?{','.join(param_keys)}"
    return CanonicalUrl(
        raw_url=url.strip(),
        canonical_url=canonical_url,
        signature=signature,
        param_keys=param_keys,
    )


def deduplicate_urls(urls: list[str]) -> list[CanonicalUrl]:
    """Keep one representative URL per canonical path + parameter-key signature."""
    seen: set[str] = set()
    results: list[CanonicalUrl] = []
    for raw in sorted(urls):
        item = canonicalize_url(raw)
        if not item or item.signature in seen:
            continue
        seen.add(item.signature)
        results.append(item)
    return results


def classify_endpoint(url: str) -> dict[str, object]:
    """Categorize a URL into high-signal recon buckets using segment/token-aware matching."""
    parsed = urlparse(url)
    host_lower = (parsed.hostname or "").lower()
    path_lower = parsed.path.lower()
    query_keys = " ".join(parse_qs(parsed.query, keep_blank_values=True).keys()).lower()

    # Tokenize host labels, path segments, and query parameter names (avoids substring FPs like "sso" in "password")
    tokens = set(_TOKEN_SPLIT_RE.findall(f"{host_lower} {path_lower} {query_keys}"))

    buckets: list[str] = []
    for bucket in ("sensitive_exposure", "api_docs", "auth", "admin_ops", "file_webhook", "api"):
        matched = False
        token_set = ENDPOINT_BUCKET_TOKENS.get(bucket)
        if token_set and (tokens & token_set):
            matched = True
        if not matched:
            compound_patterns = _ENDPOINT_COMPOUND_PATHS.get(bucket, ())
            if any(pat in path_lower for pat in compound_patterns):
                matched = True
        if not matched and bucket == "api" and host_lower.startswith(("api.", "api-")):
            matched = True
        if matched:
            buckets.append(bucket)

    has_params = bool(parsed.query)
    score = sum(_BUCKET_WEIGHTS.get(b, 1) for b in buckets) + (1 if has_params else 0)
    return {
        "url": url,
        "buckets": buckets or ["general"],
        "has_params": has_params,
        "score": score,
    }


def tag_parameter(name: str) -> list[str]:
    """Assign functional category tags to a parameter key."""
    raw = name.strip()
    lower = raw.lower()
    tags = [tag for tag, keys in PARAM_TAGS.items() if lower in keys]
    if "id_object" not in tags and (lower.endswith("_id") or _CAMEL_ID_RE.match(raw)):
        tags.append("id_object")
    return tags or ["general"]


def extract_parameter_inventory(canonical_urls: list[CanonicalUrl]) -> list[dict[str, object]]:
    """Aggregate unique parameter keys with tags and example URLs."""
    by_param: dict[str, set[str]] = {}
    for entry in canonical_urls:
        for key in entry.param_keys:
            by_param.setdefault(key, set()).add(entry.raw_url)

    inventory: list[dict[str, object]] = []
    for key in sorted(by_param.keys()):
        samples = sorted(by_param[key])
        inventory.append(
            {
                "param": key,
                "tags": tag_parameter(key),
                "count": len(samples),
                "sample_url": samples[0],
            }
        )
    return inventory
