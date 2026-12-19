"""Static JavaScript extraction for endpoints, parameters, source maps, and validated findings."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any
from urllib.parse import parse_qs, urljoin, urlparse

from reconhunter.parsers.patterns import mask_snippet, scan_text_for_findings


# Matches quoted relative routes like "/api/v1/users", "/auth/login", `/api/v1/users/${id}/orders`
_REL_ENDPOINT_RE = re.compile(
    r"""["'`]((?:/|\.\./|\./)?[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.:${}-]+)+(?:\?[a-zA-Z0-9_=&%.${}-]+)?)["'`]"""
)

# Matches high-signal single-segment root routes like "/graphql", "/openapi.json", "/admin"
_SINGLE_SEG_ROUTE_RE = re.compile(
    r"""["'`](/[a-zA-Z0-9_.-]{2,80}(?:\?[a-zA-Z0-9_=&%.${}-]+)?)["'`]"""
)

# Matches quoted absolute HTTP(S) URLs
_ABS_URL_RE = re.compile(r"""["'`](https?://[^\s"'`<>\\]{4,300})["'`]""")

# Matches sourceMappingURL comments
_SOURCE_MAP_RE = re.compile(r"//#\s*sourceMappingURL=([^\s]+)|//@\s*sourceMappingURL=([^\s]+)")

_NOISE_PREFIXES: tuple[str, ...] = (
    "application/",
    "text/",
    "image/",
    "font/",
    "audio/",
    "video/",
    "multipart/",
    "model/",
    "message/",
    "chemical/",
    "x-shader/",
)

_NOISE_EXTS: tuple[str, ...] = (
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
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".eot",
    ".css",
    ".scss",
    ".sass",
    ".less",
    ".styl",
    ".map",
    ".mp3",
    ".mp4",
    ".wav",
    ".ogg",
    ".webm",
    ".flv",
    ".m4a",
    ".wasm",
    ".jsx",
    ".tsx",
    ".ts",
    ".vue",
    ".svelte",
)

_MODULE_PREFIXES: frozenset[str] = frozenset(
    {
        "react",
        "react-dom",
        "react-router",
        "lodash",
        "lodash-es",
        "babel",
        "webpack",
        "core-js",
        "rxjs",
        "tslib",
        "axios",
        "moment",
        "dayjs",
        "date-fns",
        "antd",
        "mui",
        "chakra-ui",
        "tailwindcss",
        "postcss",
        "esbuild",
        "vite",
        "rollup",
        "parcel",
        "sentry",
        "redux",
        "zustand",
        "zod",
        "yup",
        "formik",
        "node_modules",
        "src",
        "components",
        "utils",
        "helpers",
        "hooks",
        "locales",
        "i18n",
        "translations",
        "styles",
        "themes",
        "icons",
        "images",
        "fonts",
        "assets",
        "vendor",
        "dist",
        "build",
        "chunks",
        "polyfills",
    }
)

_TIMEZONE_PREFIXES: frozenset[str] = frozenset(
    {
        "africa",
        "america",
        "antarctica",
        "arctic",
        "asia",
        "atlantic",
        "australia",
        "brazil",
        "canada",
        "chile",
        "etc",
        "europe",
        "indian",
        "mexico",
        "pacific",
        "us",
    }
)

_NOISE_ABS_DOMAINS: frozenset[str] = frozenset(
    {
        "www.w3.org",
        "w3.org",
        "schemas.openxmlformats.org",
        "schemas.microsoft.com",
        "purl.org",
        "ns.adobe.com",
        "schema.org",
        "opensource.org",
        "creativecommons.org",
        "reactjs.org",
        "vuejs.org",
        "angular.io",
        "webpack.js.org",
        "babeljs.io",
        "developer.mozilla.org",
    }
)

_HIGH_SIGNAL_SINGLE_EXTS: tuple[str, ...] = (
    ".json",
    ".xml",
    ".yaml",
    ".yml",
    ".graphql",
    ".gql",
    ".wsdl",
    ".wadl",
    ".php",
    ".asp",
    ".aspx",
    ".jsp",
    ".do",
    ".action",
    ".cgi",
    ".env",
    ".sql",
    ".bak",
    ".txt",
)

_HIGH_SIGNAL_SINGLE_KEYWORDS: frozenset[str] = frozenset(
    {
        "api",
        "graphql",
        "graphiql",
        "swagger",
        "openapi",
        "api-docs",
        "admin",
        "login",
        "signin",
        "signup",
        "logout",
        "auth",
        "oauth",
        "sso",
        "saml",
        "oidc",
        "token",
        "callback",
        "webhook",
        "upload",
        "download",
        "export",
        "import",
        "metrics",
        "actuator",
        "debug",
        "health",
        "healthz",
        "status",
        "config",
        "settings",
        "users",
        "user",
        "account",
        "profile",
        "search",
        "proxy",
        "fetch",
        ".env",
    }
)

_RELATIVE_API_HINTS: tuple[str, ...] = (
    "api",
    "graphql",
    "v1",
    "v2",
    "v3",
    "auth",
    "admin",
    "upload",
    "download",
    "export",
    "webhook",
    "token",
    "oauth",
)

_DATE_FORMAT_RE = re.compile(
    r"^(?:y{2,4}|m{1,2}|d{1,2}|h{1,2}|s{1,2})(?:/(?:y{2,4}|m{1,2}|d{1,2}|h{1,2}|s{1,2}))+$",
    re.I,
)
_NUMERIC_RATIO_RE = re.compile(r"^[\d.]+(?:/[\d.]+)+$")
_PARAM_KEY_RE = re.compile(r"^[a-zA-Z0-9_.\[\]-]{1,64}$")


@dataclass(slots=True)
class JsAnalysisResult:
    """Extracted artifacts from a single unique JavaScript bundle."""

    relative_endpoints: list[str]
    absolute_urls: list[str]
    param_names: list[str]
    source_maps: list[str]
    config_findings: list[dict[str, Any]]


def _is_noisy_relative_path(path: str) -> bool:
    if not path or len(path) > 200 or any(ch.isspace() for ch in path):
        return True
    if "${" in path and "}" not in path:
        return True
    if ".." in path.strip("./"):
        return True

    is_dot_relative = path.startswith(("./", "../"))
    lower = path.lower().lstrip("./")
    if not lower:
        return True
    if any(lower.startswith(prefix) for prefix in _NOISE_PREFIXES):
        return True

    path_only = lower.split("?", 1)[0]
    if any(path_only.endswith(ext) for ext in _NOISE_EXTS):
        return True
    if _DATE_FORMAT_RE.match(path_only) or _NUMERIC_RATIO_RE.match(path_only):
        return True

    segments = [seg for seg in path_only.split("/") if seg]
    if len(segments) >= 2 and all(len(seg) == 1 for seg in segments):
        return True

    # Filter IANA timezone strings (e.g., "America/New_York", "Europe/London")
    if not path.startswith("/") and not is_dot_relative and "?" not in path and "." not in path_only:
        if len(segments) in (2, 3) and segments[0] in _TIMEZONE_PREFIXES:
            return True

    # Filter JS/node module imports like "react/jsx-runtime" or "core-js/modules/es.array.map"
    if not path.startswith("/") and "/" in path_only and "?" not in path:
        first = segments[0] if segments else ""
        if first in _MODULE_PREFIXES:
            return True

    # Filter relative ES module imports like "./utils/format" or "../components/Button"
    if is_dot_relative and "?" not in path:
        has_api_hint = any(hint in path_only for hint in _RELATIVE_API_HINTS)
        has_endpoint_ext = path_only.endswith(_HIGH_SIGNAL_SINGLE_EXTS)
        if not has_api_hint and not has_endpoint_ext:
            return True

    return False


def _is_high_signal_single_route(path: str) -> bool:
    if _is_noisy_relative_path(path):
        return False
    path_only = path.lower().split("?", 1)[0]
    if path_only.endswith(_HIGH_SIGNAL_SINGLE_EXTS):
        return True
    slug = path_only.lstrip("/")
    return slug in _HIGH_SIGNAL_SINGLE_KEYWORDS


def _is_noisy_absolute_url(url: str) -> bool:
    if "${" in url or "{{" in url:
        return True
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return True
    host = parsed.hostname.lower()
    if host in _NOISE_ABS_DOMAINS:
        return True
    if "opensource.org/licenses" in url.lower() or "creativecommons.org/licenses" in url.lower():
        return True
    return False


def _collect_param_names(query_str: str, param_names: set[str]) -> None:
    for key in parse_qs(query_str, keep_blank_values=True).keys():
        cleaned = key.strip()
        if cleaned and _PARAM_KEY_RE.match(cleaned):
            param_names.add(cleaned)


def _mask_snippet(value: str) -> str:
    return mask_snippet(value)


def analyze_js_content(content: str, base_url: str) -> JsAnalysisResult:
    """Extract endpoints, URLs, query parameters, source maps, and validated findings from JS."""
    rel_endpoints: set[str] = set()
    abs_urls: set[str] = set()
    param_names: set[str] = set()
    source_maps: set[str] = set()
    has_inline_sourcemap = False

    for match in _REL_ENDPOINT_RE.finditer(content):
        candidate = match.group(1).strip()
        if _is_noisy_relative_path(candidate):
            continue
        rel_endpoints.add(candidate)
        if "?" in candidate:
            _collect_param_names(candidate.split("?", 1)[1], param_names)

    for match in _SINGLE_SEG_ROUTE_RE.finditer(content):
        candidate = match.group(1).strip()
        if not _is_high_signal_single_route(candidate):
            continue
        rel_endpoints.add(candidate)
        if "?" in candidate:
            _collect_param_names(candidate.split("?", 1)[1], param_names)

    for match in _ABS_URL_RE.finditer(content):
        raw_url = match.group(1).strip().rstrip(".,;)")
        if _is_noisy_absolute_url(raw_url):
            continue
        abs_urls.add(raw_url)
        parsed = urlparse(raw_url)
        if parsed.query:
            _collect_param_names(parsed.query, param_names)

    for match in _SOURCE_MAP_RE.finditer(content):
        ref = (match.group(1) or match.group(2) or "").strip()
        if not ref:
            continue
        if ref.startswith("data:application/json"):
            has_inline_sourcemap = True
        elif not ref.startswith("data:"):
            source_maps.add(urljoin(base_url, ref))

    findings = scan_text_for_findings(content, base_url, for_url_list=False)
    if has_inline_sourcemap:
        findings.append(
            {
                "kind": "inline_source_map",
                "match": "data:application/json (embedded source map)",
                "source_url": base_url,
                "severity": "medium",
                "confidence": "high",
                "validation": "validated",
                "description": "Embedded Inline JavaScript Source Map",
            }
        )

    return JsAnalysisResult(
        relative_endpoints=sorted(rel_endpoints),
        absolute_urls=sorted(abs_urls),
        param_names=sorted(param_names),
        source_maps=sorted(source_maps),
        config_findings=findings,
    )
