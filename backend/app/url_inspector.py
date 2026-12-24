"""
Deep URL Authenticity & Harmfulness Inspector for TruthShield AI.

Combines:
  - Exact brand domain checks & subdomain spoofing detection
  - Levenshtein edit-distance & homoglyph typosquatting detection
  - Punycode / IDN homograph, raw IP, userinfo (@), and port inspection
  - High-risk TLD, URL shortener, dangerous file extension, and keyword analysis
  - Optional SSRF-protected live DNS + TLS certificate inspection (never fetches page body)
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import unquote, urlparse

from .schemas import RiskSignal, UrlCheckResult

URL_REGEX = re.compile(r"(https?://[^\s<>\"'\)\]]+|www\.[^\s<>\"'\)\]]+)", re.IGNORECASE)

SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click",
    ".zip", ".mov", ".ru", ".info", ".rest", ".loan", ".buzz",
    ".surf", ".monster", ".icu", ".cyou", ".sbs", ".cam", ".cfd",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy",
    "shorturl.at", "goo.gl", "ow.ly", "buff.ly", "tiny.cc", "rebrand.ly",
}

DANGEROUS_EXTENSIONS = (
    ".exe", ".apk", ".scr", ".bat", ".cmd", ".msi", ".ps1",
    ".vbs", ".hta", ".jar", ".dmg", ".iso", ".dll", ".pif",
)

SUSPICIOUS_URL_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "confirm", "suspend",
    "password", "credential", "billing", "unlock", "redeem", "giftcard",
    "claim", "webmail", "reset", "update-password", "wp-admin", "kyc",
    "otp", "pin", "cvv", "bank-alert", "overdue", "invoice_update",
]

# Official canonical brand domains (exact match or legitimate subdomain only)
TRUSTED_DOMAINS: dict[str, str] = {
    "google.com": "Google",
    "microsoft.com": "Microsoft",
    "apple.com": "Apple",
    "amazon.com": "Amazon",
    "amazon.in": "Amazon India",
    "paypal.com": "PayPal",
    "netflix.com": "Netflix",
    "facebook.com": "Facebook",
    "instagram.com": "Instagram",
    "whatsapp.com": "WhatsApp",
    "linkedin.com": "LinkedIn",
    "github.com": "GitHub",
    "dropbox.com": "Dropbox",
    "youtube.com": "YouTube",
    "wikipedia.org": "Wikipedia",
    "reuters.com": "Reuters",
    "apnews.com": "AP News",
    "bbc.com": "BBC",
    "bbc.co.uk": "BBC",
    "nature.com": "Nature",
    "who.int": "WHO",
    "arxiv.org": "arXiv",
    "python.org": "Python",
    "scikit-learn.org": "scikit-learn",
    "fastapi.tiangolo.com": "FastAPI",
    "nextjs.org": "Next.js",
    "postgresql.org": "PostgreSQL",
    "developer.mozilla.org": "MDN",
    "onlinesbi.sbi": "SBI",
    "hdfcbank.com": "HDFC Bank",
    "icicibank.com": "ICICI Bank",
    "chase.com": "Chase",
    "wellsfargo.com": "Wells Fargo",
}

# Brand core tokens used for lookalike/typosquatting & subdomain-spoof detection
PROTECTED_BRANDS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com",),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk"),
    "google": ("google.com", "google.co.in", "google.co.uk"),
    "microsoft": ("microsoft.com", "live.com", "outlook.com", "office.com"),
    "apple": ("apple.com", "icloud.com"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com",),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com",),
    "linkedin": ("linkedin.com",),
    "github": ("github.com",),
    "dropbox": ("dropbox.com",),
    "onlinesbi": ("onlinesbi.sbi",),
    "hdfcbank": ("hdfcbank.com",),
    "icicibank": ("icicibank.com",),
    "chase": ("chase.com",),
    "wellsfargo": ("wellsfargo.com",),
}

HOMOGLYPH_MAP = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
    "$": "s",
    "@": "a",
})

TWO_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "co.in", "net.in", "org.in", "gov.in", "ac.in",
    "com.au", "net.au", "org.au", "co.jp", "co.nz",
}


def normalize_url(raw_url: str) -> str:
    cleaned = raw_url.strip()
    if not cleaned.lower().startswith(("http://", "https://")):
        return f"http://{cleaned}"
    return cleaned


def _extract_registrable_domain(host: str) -> str:
    labels = [p for p in host.lower().strip(".").split(".") if p]
    if len(labels) <= 2:
        return ".".join(labels)
    tail2 = ".".join(labels[-2:])
    if tail2 in TWO_PART_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return tail2


def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_private_or_reserved_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
            or not ip_obj.is_global
        )
    except ValueError:
        return True


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _matches_trusted_domain(host: str) -> tuple[bool, str | None]:
    host = host.lower().strip(".")
    for trusted, brand in TRUSTED_DOMAINS.items():
        if host == trusted or host.endswith(f".{trusted}"):
            return True, brand
    return False, None


def _detect_brand_impersonation(host: str, registrable: str) -> tuple[str | None, str | None]:
    """
    Detect:
      - Exact homoglyph substitution (e.g. paypa1 -> paypal)
      - Near typosquatting (edit distance 1 or 2 on brand name)
      - Subdomain / hyphen brand spoofing (e.g. paypal-verify.xyz or login.paypal.evil.tk)
    """
    if _matches_trusted_domain(host)[0]:
        return None, None

    reg_label = registrable.split(".")[0].lower()
    reg_skeleton = reg_label.translate(HOMOGLYPH_MAP)
    host_lower = host.lower()
    host_skeleton = host_lower.translate(HOMOGLYPH_MAP)

    for brand, official_domains in PROTECTED_BRANDS.items():
        if any(registrable == d or registrable.endswith(f".{d}") for d in official_domains):
            continue

        # 1) Brand appears inside registrable domain or subdomains (spoofing)
        if brand in host_lower or brand in host_skeleton:
            # Guard short brand substring false matches on normal words if very short
            if len(brand) >= 5 or f"{brand}-" in host_lower or f"-{brand}" in host_lower or f".{brand}." in f".{host_lower}.":
                return (
                    brand.title(),
                    f"Domain contains '{brand}' (or lookalike characters) but is NOT an official {brand.title()} domain ({', '.join(official_domains)}).",
                )

        # 2) Edit distance on registrable label (e.g. netflx, microsft, gogle, payapl)
        if len(brand) >= 5 and len(reg_label) >= 4:
            dist = min(_levenshtein(reg_label, brand), _levenshtein(reg_skeleton, brand))
            if dist in (1, 2):
                return (
                    brand.title(),
                    f"Domain label '{reg_label}' closely mimics '{brand}' (edit distance {dist}) — strong typosquatting / phishing signal.",
                )

    return None, None


def _safe_live_check(host: str, port: int, scheme: str) -> dict[str, object]:
    """
    SSRF-protected DNS + TLS certificate check.
    Never connects to private/loopback/reserved IPs and never downloads HTTP content.
    """
    result: dict[str, object] = {
        "dns_resolved": False,
        "resolved_ip": None,
        "tls_valid": None,
        "tls_issuer": None,
        "tls_expires": None,
        "live_check_note": None,
    }
    if not host:
        result["live_check_note"] = "Missing hostname."
        return result

    if _is_ip_address(host) and _is_private_or_reserved_ip(host):
        result["resolved_ip"] = host
        result["live_check_note"] = "Live probe skipped: private/local/reserved IP address."
        return result

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        ips = list(dict.fromkeys(str(info[4][0]) for info in infos))
    except socket.gaierror:
        result["live_check_note"] = "Domain did not resolve via DNS (may be offline, inactive, or nonexistent)."
        return result
    except Exception as exc:
        result["live_check_note"] = f"DNS lookup unavailable: {exc}"
        return result

    if not ips:
        result["live_check_note"] = "DNS returned no IP addresses."
        return result

    # SSRF guard: reject if ANY resolved IP is non-public
    if any(_is_private_or_reserved_ip(ip) for ip in ips):
        result["resolved_ip"] = ips[0]
        result["live_check_note"] = "Live probe blocked: hostname resolved to a private/internal IP address."
        return result

    result["dns_resolved"] = True
    result["resolved_ip"] = ips[0]

    # Perform TLS certificate inspection on HTTPS (or port 443)
    if scheme == "https" or port == 443:
        tls_port = port if scheme == "https" else 443
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((ips[0], tls_port), timeout=3.5) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
            result["tls_valid"] = True
            issuer_parts = dict(x[0] for x in cert.get("issuer", ())) if cert else {}
            result["tls_issuer"] = issuer_parts.get("organizationName") or issuer_parts.get("commonName")
            not_after = cert.get("notAfter") if cert else None
            if not_after:
                dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                result["tls_expires"] = dt.date().isoformat()
            result["live_check_note"] = "DNS resolved and valid TLS certificate verified."
        except ssl.SSLCertVerificationError as exc:
            result["tls_valid"] = False
            result["live_check_note"] = f"TLS certificate verification FAILED: {exc.verify_message}"
        except Exception as exc:
            result["tls_valid"] = False
            result["live_check_note"] = f"Could not verify TLS certificate ({type(exc).__name__})."
    else:
        result["live_check_note"] = "DNS resolved; target uses unencrypted HTTP (no TLS)."

    return result


def inspect_url_deep(
    raw_url: str,
    *,
    live_check: bool = False,
) -> tuple[UrlCheckResult, float, list[RiskSignal], str]:
    """
    Perform deep structural + optional SSRF-safe live inspection on a single URL.

    Returns:
      - UrlCheckResult
      - heuristic_risk_score (0.0 .. 1.0)
      - list[RiskSignal]
      - authenticity_hint ("real" | "suspicious" | "fake")
    """
    normalized = normalize_url(raw_url)
    parsed = urlparse(normalized)
    scheme = (parsed.scheme or "http").lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    registrable = _extract_registrable_domain(host) if host and not _is_ip_address(host) else host
    decoded_path_query = unquote(f"{parsed.path}?{parsed.query}").lower()

    findings: list[str] = []
    signals: list[RiskSignal] = []
    score = 0.0
    is_fake_strong = False

    is_trusted, trusted_brand = _matches_trusted_domain(host)
    if is_trusted:
        findings.append(f"Exact domain match for known reputable service: {trusted_brand} ({registrable}).")
        signals.append(
            RiskSignal(
                code="url_trusted_domain",
                category="safety",
                severity="positive",
                title=f"Verified reputable domain ({trusted_brand})",
                evidence=registrable,
            )
        )

    # 1) Userinfo '@' redirect trick
    if "@" in (parsed.netloc or ""):
        findings.append("Contains '@' inside authority — classic trick hiding the true destination host.")
        score += 0.45
        is_fake_strong = True
        signals.append(
            RiskSignal(
                code="url_userinfo_trick",
                category="url",
                severity="high",
                title="Hidden redirect using '@' in URL",
                evidence=parsed.netloc,
            )
        )

    # 2) Punycode / IDN homograph
    if "xn--" in host:
        findings.append("Uses Punycode (xn--) internationalized domain, which can disguise lookalike Unicode letters.")
        score += 0.35
        is_fake_strong = True
        signals.append(
            RiskSignal(
                code="url_punycode",
                category="url",
                severity="high",
                title="Punycode homograph risk (xn--)",
                evidence=host,
            )
        )

    # 3) Raw IP address host
    if host and _is_ip_address(host):
        if _is_private_or_reserved_ip(host):
            findings.append("Points to a raw private/internal IP address instead of a public domain.")
        else:
            findings.append("Uses a raw IP address instead of a registered domain name.")
        score += 0.48
        is_fake_strong = True
        signals.append(
            RiskSignal(
                code="url_raw_ip",
                category="url",
                severity="high",
                title="Raw IP address URL",
                evidence=host,
            )
        )

    # 4) Non-standard port
    if parsed.port and parsed.port not in (80, 443):
        findings.append(f"Uses non-standard web port :{parsed.port}.")
        score += 0.18
        signals.append(
            RiskSignal(
                code="url_nonstandard_port",
                category="url",
                severity="medium",
                title=f"Non-standard port (:{parsed.port})",
                evidence=f"{host}:{parsed.port}",
            )
        )

    # 5) Brand impersonation / typosquatting
    impersonated_brand, imp_reason = _detect_brand_impersonation(host, registrable)
    if impersonated_brand and imp_reason:
        findings.append(imp_reason)
        score += 0.50
        is_fake_strong = True
        signals.append(
            RiskSignal(
                code="url_lookalike",
                category="url",
                severity="high",
                title=f"Possible {impersonated_brand} impersonation / fake domain",
                evidence=host,
            )
        )

    # 6) High-risk TLD
    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            findings.append(f"Uses high-risk or frequently abused domain extension '{tld}'.")
            score += 0.30
            signals.append(
                RiskSignal(
                    code="url_risky_tld",
                    category="url",
                    severity="high",
                    title=f"High-risk domain extension ({tld})",
                    evidence=host,
                )
            )
            break

    # 7) URL shortener
    if host in URL_SHORTENERS:
        findings.append(f"Uses URL shortener '{host}' — the real destination is hidden until opened.")
        score += 0.25
        signals.append(
            RiskSignal(
                code="url_shortener",
                category="url",
                severity="medium",
                title="Hidden destination (URL shortener)",
                evidence=host,
            )
        )

    # 8) Unencrypted HTTP
    if scheme == "http":
        findings.append("Uses unencrypted HTTP instead of HTTPS.")
        score += 0.20 if not is_trusted else 0.10
        signals.append(
            RiskSignal(
                code="url_http",
                category="url",
                severity="medium",
                title="Unencrypted HTTP connection",
                evidence=raw_url,
            )
        )

    # 9) Dangerous executable / archive download
    path_lower = (parsed.path or "").lower()
    matched_ext = next((ext for ext in DANGEROUS_EXTENSIONS if path_lower.endswith(ext)), None)
    if matched_ext:
        findings.append(f"Links directly to potentially dangerous downloadable file type '{matched_ext}'.")
        score += 0.40
        signals.append(
            RiskSignal(
                code="url_dangerous_file",
                category="url",
                severity="high",
                title=f"Executable/risky file download ({matched_ext})",
                evidence=parsed.path,
            )
        )

    # 10) Deeply nested subdomains / excessive hyphens
    if host and not _is_ip_address(host):
        if host.count(".") >= 3:
            findings.append("Contains deeply nested subdomains, commonly used to disguise the real host.")
            score += 0.18
            signals.append(
                RiskSignal(
                    code="url_subdomains",
                    category="url",
                    severity="medium",
                    title="Deeply nested subdomains",
                    evidence=host,
                )
            )
        if registrable.count("-") >= 2 or host.count("-") >= 3:
            findings.append("Contains excessive hyphens in the domain name (common in disposable phishing sites).")
            score += 0.16
            signals.append(
                RiskSignal(
                    code="url_hyphens",
                    category="url",
                    severity="medium",
                    title="Excessive hyphens in domain",
                    evidence=host,
                )
            )

    # 11) Sensitive path/query keywords
    matched_kw = [kw for kw in SUSPICIOUS_URL_KEYWORDS if kw in decoded_path_query]
    if matched_kw and not (is_trusted and len(matched_kw) == 1 and matched_kw[0] in ("login", "signin", "sign-in")):
        findings.append(f"Contains sensitive action keywords inside URL path/query: {', '.join(matched_kw[:4])}.")
        score += min(0.32, 0.10 * len(matched_kw))
        signals.append(
            RiskSignal(
                code="url_keywords",
                category="url",
                severity="medium" if len(matched_kw) == 1 else "high",
                title="Sensitive action keywords inside URL",
                evidence=", ".join(matched_kw[:4]),
            )
        )

    # 12) Encoding obfuscation & URL length
    if raw_url.count("%") >= 3:
        findings.append("Contains heavy percent-encoding obfuscation.")
        score += 0.14
    if len(raw_url) > 110:
        findings.append("Unusually long URL string.")
        score += 0.08

    # 13) Optional SSRF-safe live DNS + TLS check
    live_info: dict[str, object] = {}
    if live_check:
        live_info = _safe_live_check(host, port, scheme)
        note = live_info.get("live_check_note")
        if note:
            findings.append(str(note))
        if live_info.get("tls_valid") is False:
            score += 0.25
            signals.append(
                RiskSignal(
                    code="url_tls_invalid",
                    category="url",
                    severity="high",
                    title="SSL/TLS certificate verification failed",
                    evidence=str(note or host),
                )
            )
        elif live_info.get("tls_valid") is True and is_trusted:
            score = max(0.0, score - 0.08)

    # Reputable domain trust adjustment (only if no strong impersonation/malware trick)
    if is_trusted and not is_fake_strong and not matched_ext:
        score = max(0.0, score - 0.18)

    score = round(min(1.0, score), 4)

    if is_fake_strong or score >= 0.55:
        risk_level = "high"
        authenticity_hint = "fake" if is_fake_strong else "suspicious"
    elif score >= 0.22:
        risk_level = "medium"
        authenticity_hint = "suspicious"
    else:
        risk_level = "low"
        authenticity_hint = "real" if is_trusted else "real"
        if not findings:
            findings.append("No obvious structural URL anomalies detected.")

    result = UrlCheckResult(
        url=raw_url,
        normalized_url=normalized,
        domain=host or "unknown",
        registrable_domain=registrable or "unknown",
        scheme=scheme,
        port=port,
        risk_level=risk_level,  # type: ignore[arg-type]
        authenticity=authenticity_hint,  # type: ignore[arg-type]
        is_trusted_domain=is_trusted,
        impersonated_brand=impersonated_brand,
        is_shortener=host in URL_SHORTENERS,
        dns_resolved=live_info.get("dns_resolved") if live_check else None,  # type: ignore[arg-type]
        resolved_ip=live_info.get("resolved_ip") if live_check else None,  # type: ignore[arg-type]
        tls_valid=live_info.get("tls_valid") if live_check else None,  # type: ignore[arg-type]
        tls_issuer=live_info.get("tls_issuer") if live_check else None,  # type: ignore[arg-type]
        tls_expires=live_info.get("tls_expires") if live_check else None,  # type: ignore[arg-type]
        findings=findings,
    )
    return result, score, signals, authenticity_hint
