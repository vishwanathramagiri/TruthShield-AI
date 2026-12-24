"""
TruthShield AI Agent orchestrator.

Combines:
  1. Automatic content-type detection (news / email / url)
  2. Trained TF-IDF + Logistic Regression classification & token attribution
  3. Deep URL authenticity & harmfulness inspection (brand lookalikes, Punycode,
     raw IPs, '@' tricks, dangerous downloads, optional SSRF-safe DNS/TLS check)
  4. Content red-flag heuristics (urgency, credential phishing, sensationalism, lures)
  5. Clear fake/real + harmful/safe verdict & direct intimation alert message
"""

from __future__ import annotations

import re

from .ml_service import MLService
from .schemas import (
    AuthenticityVerdict,
    HarmfulnessVerdict,
    PredictResponse,
    RiskSignal,
    UrlCheckResult,
)
from .url_inspector import URL_REGEX, inspect_url_deep

URGENCY_PATTERNS = [
    r"\burgent\b",
    r"\bimmediate(ly)?\b",
    r"\bfinal notice\b",
    r"\bwithin (12|24|48) hours\b",
    r"\bexpires? today\b",
    r"\baccount will be (suspended|locked|deleted)\b",
    r"\baction required\b",
    r"\bmust share now\b",
]

CREDENTIAL_PATTERNS = [
    r"\bpassword\b",
    r"\bpasscode\b",
    r"\bssn\b",
    r"\bsocial security\b",
    r"\bcredit card\b",
    r"\batm pin\b",
    r"\bone-time (verification )?code\b",
    r"\blogin credentials\b",
    r"\bdirect deposit\b",
    r"\bbank account\b",
    r"\bwire transfer\b",
    r"\bcard on file\b",
    r"\botp\b",
    r"\bcvv\b",
    r"\bkyc\b",
]

SENSATIONAL_PATTERNS = [
    r"\bshocking\b",
    r"\bbombshell\b",
    r"\bexposed!*\b",
    r"\bthey don'?t want you to know\b",
    r"\bmainstream (media|outlets) refuse\b",
    r"\bshare this (with|before)\b",
    r"\b100% proven\b",
    r"\bmiracle\b",
    r"\bbanned video\b",
    r"\bcensors delete\b",
    r"\banonymous insiders\b",
    r"\bcures all\b",
    r"\bforward to \d+\b",
]

LURE_PATTERNS = [
    r"\bgift cards?\b",
    r"\bclaim your prize\b",
    r"\breward voucher\b",
    r"\bunclaimed\b",
    r"\bfree crypto\b",
    r"\bcustoms (fee|charge)\b",
    r"\byou have won\b",
    r"\bbefore they vanish\b",
    r"\bcongratulations!? you won\b",
    r"\blottery winner\b",
]

TRUST_PATTERNS = [
    r"\bpeer-reviewed\b",
    r"\bquarterly report\b",
    r"\bofficial (site|portal|notice|website)\b",
    r"\bno action is (needed|required)\b",
    r"\bpublic review\b",
    r"\bregulatory disclosure\b",
]


def detect_content_type(text: str) -> str:
    stripped = text.strip()
    # Clean single URL or domain-like string
    if URL_REGEX.fullmatch(stripped) or (
        stripped.lower().startswith(("http://", "https://")) and " " not in stripped
    ):
        return "url"
    if (
        " " not in stripped
        and "." in stripped
        and len(stripped) <= 253
        and re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(/.*)?$", stripped)
    ):
        return "url"

    lower = stripped.lower()
    email_markers = [
        "subject:", "dear ", "hi team", "hello,", "best regards",
        "unsubscribe", "invoice #", "from:", "sent:", "reply-to:",
    ]
    if any(m in lower for m in email_markers):
        return "email"

    return "news"


def _scan_text_patterns(
    text: str,
    patterns: list[str],
    code: str,
    category: str,
    severity: str,
    title: str,
    weight_per_match: float,
    max_weight: float,
) -> tuple[float, RiskSignal | None]:
    matches: list[str] = []
    for pat in patterns:
        found = re.search(pat, text, re.IGNORECASE)
        if found:
            matches.append(found.group(0))
    if not matches:
        return 0.0, None
    score = min(max_weight, weight_per_match * len(matches))
    return score, RiskSignal(
        code=code,
        category=category,  # type: ignore[arg-type]
        severity=severity,  # type: ignore[arg-type]
        title=title,
        evidence=", ".join(matches[:3]),
    )


def _build_recommendations(content_type: str, risk_level: str, url_checks: list[UrlCheckResult]) -> list[str]:
    if risk_level == "low":
        recs = [
            "No strong deception or harm indicators found. Still double-check unexpected financial or account requests independently.",
        ]
        if url_checks:
            recs.append("Before signing in on any website, confirm the exact domain name in your browser address bar.")
        return recs

    if content_type == "url":
        return [
            "Do NOT open this link or enter passwords, OTPs, banking, or card details.",
            "Type the official organization's website address manually into your browser instead.",
            "If someone sent you this link, verify with them via a separate trusted channel and report the link as phishing.",
        ]
    if content_type == "email":
        return [
            "Avoid clicking embedded links or downloading attachments from this message.",
            "Check the sender's full email address (not just the display name) for subtle misspellings.",
            "Contact the company or IT team using a verified phone number or official portal.",
            "Report this message to your email provider or security team as suspected phishing.",
        ]
    return [
        "Cross-check the headline and core claims against at least two independent, reputable news sources.",
        "Look for named primary sources, dates, peer-reviewed studies, or official public records.",
        "Do not forward or share alarming claims urging immediate action before verifying.",
    ]


def _build_intimation(
    content_type: str,
    input_source: str,
    authenticity: AuthenticityVerdict,
    harmfulness: HarmfulnessVerdict,
    risk_score: int,
    url_checks: list[UrlCheckResult],
) -> str:
    source_prefix = {
        "screenshot": "Screenshot Analysis Alert: ",
        "url": "URL Safety Alert: ",
    }.get(input_source, "")

    if content_type == "url" and url_checks:
        primary = url_checks[0]
        if harmfulness == "harmful":
            brand_note = (
                f" It appears to impersonate {primary.impersonated_brand}."
                if primary.impersonated_brand
                else ""
            )
            return (
                f"{source_prefix}FAKE / HARMFUL URL DETECTED (Risk {risk_score}/100). "
                f"Do NOT open '{primary.domain}' or enter personal details.{brand_note}"
            )
        if harmfulness == "caution":
            return (
                f"{source_prefix}SUSPICIOUS URL — CAUTION ADVISED (Risk {risk_score}/100). "
                f"'{primary.domain}' could not be confirmed safe; verify before opening."
            )
        verified_note = " (verified reputable domain)" if primary.is_trusted_domain else ""
        return (
            f"{source_prefix}REAL / NOT HARMFUL URL{verified_note} (Risk {risk_score}/100). "
            f"No malicious or phishing indicators were detected for '{primary.domain}'."
        )

    target_name = "screenshot content" if input_source == "screenshot" else content_type
    if authenticity == "fake" or harmfulness == "harmful":
        return (
            f"{source_prefix}POTENTIALLY FAKE / HARMFUL {target_name.upper()} (Risk {risk_score}/100). "
            f"Strong misleading, scam, or phishing indicators detected — do NOT trust or click links inside it."
        )
    if authenticity == "suspicious" or harmfulness == "caution":
        return (
            f"{source_prefix}NEEDS VERIFICATION (Risk {risk_score}/100). "
            f"This {target_name} shows mixed cues — cross-check with official sources before acting."
        )
    return (
        f"{source_prefix}LIKELY REAL & NOT HARMFUL (Risk {risk_score}/100). "
        f"No strong misinformation or phishing threat was found in this {target_name}."
    )


class TruthShieldAgent:
    """Orchestrates ML classification, deep URL checking, heuristic verification, and explanation."""

    def __init__(self, service: MLService) -> None:
        self.ml_service = service

    def analyze(
        self,
        text: str,
        requested_type: str = "auto",
        *,
        input_source: str = "text",
        live_url_check: bool = False,
        extra_urls: list[str] | None = None,
    ) -> PredictResponse:
        cleaned = re.sub(r"\s+", " ", text).strip()
        content_type = detect_content_type(cleaned) if requested_type == "auto" else requested_type

        reasoning_steps: list[str] = [
            f"Normalized {input_source} input ({len(cleaned)} characters) and classified content type as '{content_type}'."
        ]

        # Step 1: ML prediction + exact TF-IDF × LR token attribution
        ml_label, ml_prob, token_contribs = self.ml_service.predict(cleaned, top_k_tokens=10)
        reasoning_steps.append(
            f"TF-IDF + Logistic Regression estimated a {ml_prob * 100:.1f}% probability of fake/suspicious content."
        )

        # Step 2: Deep URL inspection (including URLs rescued from OCR spacing artifacts)
        extracted_urls = list(dict.fromkeys(URL_REGEX.findall(cleaned)))
        if extra_urls:
            for u in extra_urls:
                if u not in extracted_urls:
                    extracted_urls.append(u)
        if content_type == "url" and cleaned not in extracted_urls:
            extracted_urls.insert(0, cleaned)

        url_checks: list[UrlCheckResult] = []
        signals: list[RiskSignal] = []
        heuristic_raw = 0.0
        any_url_fake = False
        any_url_trusted_clean = False

        for u in extracted_urls[:6]:
            check, u_score, u_signals, u_auth = inspect_url_deep(u, live_check=live_url_check)
            url_checks.append(check)
            signals.extend(u_signals)
            heuristic_raw = max(heuristic_raw, u_score)
            if u_auth == "fake":
                any_url_fake = True
            if check.is_trusted_domain and check.risk_level == "low":
                any_url_trusted_clean = True

        if url_checks:
            high_urls = sum(1 for c in url_checks if c.risk_level == "high")
            live_note = " (with SSRF-safe DNS/TLS check)" if live_url_check else ""
            reasoning_steps.append(
                f"Inspected {len(url_checks)} URL(s){live_note}; flagged {high_urls} as high risk."
            )

        # Step 3: Content heuristic rules (skip news sensationalism on pure URL inputs)
        if content_type != "url":
            for patterns, code, cat, sev, title, w, mx in [
                (URGENCY_PATTERNS, "urgency_pressure", "urgency", "medium", "Urgency / time-pressure language", 0.14, 0.28),
                (CREDENTIAL_PATTERNS, "credential_request", "credential", "high", "Requests sensitive credentials or payment info", 0.24, 0.42),
                (SENSATIONAL_PATTERNS, "sensational_framing", "sensational", "medium", "Sensational / viral-sharing framing", 0.16, 0.30),
                (LURE_PATTERNS, "financial_lure", "lure", "high", "Financial lure or unsolicited reward claim", 0.20, 0.36),
            ]:
                s_val, sig = _scan_text_patterns(cleaned, patterns, code, cat, sev, title, w, mx)
                if sig is not None:
                    heuristic_raw += s_val
                    signals.append(sig)

            trust_bonus, trust_sig = _scan_text_patterns(
                cleaned,
                TRUST_PATTERNS,
                "trust_cue",
                "safety",
                "positive",
                "Contains neutral / verifiable source indicators",
                0.08,
                0.14,
            )
            if trust_sig is not None:
                signals.append(trust_sig)
                heuristic_raw = max(0.0, heuristic_raw - trust_bonus)

        heuristic_score = round(min(1.0, heuristic_raw), 4)
        neg_count = sum(1 for s in signals if s.severity != "positive")
        if neg_count:
            reasoning_steps.append(
                f"Detected {neg_count} red-flag signal(s) (heuristic risk score: {heuristic_score * 100:.0f}/100)."
            )
        else:
            reasoning_steps.append("No phishing, impersonation, or sensationalism red-flag rules triggered.")

        # Step 4: Blend ML probability with deterministic safety checks
        if content_type == "url":
            # Deep URL checks carry higher weight for pure URL inspection
            combined = 0.45 * ml_prob + 0.55 * heuristic_score
            if any_url_trusted_clean and heuristic_score < 0.15:
                combined = min(combined, 0.22)
        else:
            combined = 0.72 * ml_prob + 0.28 * heuristic_score

        if any_url_fake or heuristic_score >= 0.68:
            combined = max(combined, 0.78)

        combined = max(0.0, min(1.0, combined))
        risk_score = int(round(combined * 100))

        authenticity: AuthenticityVerdict
        harmfulness: HarmfulnessVerdict
        if risk_score >= 65 or any_url_fake:
            risk_level = "high"
            authenticity = "fake"
            harmfulness = "harmful"
            verdict = "Fake / High Risk" if content_type != "url" else "Fake & Harmful URL"
            predicted_label = 1
        elif risk_score >= 40:
            risk_level = "medium"
            authenticity = "suspicious"
            harmfulness = "caution"
            verdict = "Needs Verification"
            predicted_label = 1 if combined >= 0.5 else ml_label
        else:
            risk_level = "low"
            authenticity = "real"
            harmfulness = "safe"
            verdict = "Likely Real & Safe"
            predicted_label = 0

        is_harmful = harmfulness == "harmful"

        agreement = 1.0 - abs(ml_prob - heuristic_score) * 0.25
        raw_conf = max(combined, 1.0 - combined)
        confidence = round(max(0.51, min(0.99, raw_conf * agreement)), 4)

        intimation = _build_intimation(
            content_type=content_type,
            input_source=input_source,
            authenticity=authenticity,
            harmfulness=harmfulness,
            risk_score=risk_score,
            url_checks=url_checks,
        )
        summary = _build_summary(content_type, risk_level, risk_score, ml_prob, signals)
        recommendations = _build_recommendations(content_type, risk_level, url_checks)
        reasoning_steps.append(
            f"Final assessment: {verdict} (authenticity={authenticity}, harmfulness={harmfulness}, risk={risk_score}/100)."
        )

        dedup_signals: list[RiskSignal] = []
        seen_codes: set[str] = set()
        for sig in signals:
            if sig.code not in seen_codes:
                seen_codes.add(sig.code)
                dedup_signals.append(sig)

        return PredictResponse(
            content_type=content_type,
            input_source=input_source,
            predicted_label=predicted_label,
            verdict=verdict,
            authenticity_verdict=authenticity,
            harmfulness_verdict=harmfulness,
            is_harmful=is_harmful,
            intimation_message=intimation,
            risk_level=risk_level,  # type: ignore[arg-type]
            risk_score=risk_score,
            confidence=confidence,
            ml_probability=round(ml_prob, 4),
            heuristic_score=heuristic_score,
            summary=summary,
            token_contributions=token_contribs,
            signals=dedup_signals,
            url_checks=url_checks,
            reasoning_steps=reasoning_steps,
            recommendations=recommendations,
            model_version=self.ml_service.model_version,
        )


def _build_summary(
    content_type: str,
    risk_level: str,
    risk_score: int,
    ml_prob: float,
    signals: list[RiskSignal],
) -> str:
    label_map = {"news": "article / claim", "email": "email message", "url": "URL"}
    target = label_map.get(content_type, "content")
    neg_signals = [s for s in signals if s.severity != "positive"]

    if risk_level == "high":
        detail = (
            f"and triggered {len(neg_signals)} risk signal(s)"
            if neg_signals
            else "based on learned linguistic patterns"
        )
        return (
            f"This {target} appears fake or harmful (risk score {risk_score}/100, "
            f"ML score {ml_prob * 100:.1f}%) {detail}."
        )
    if risk_level == "medium":
        return (
            f"This {target} shows mixed or borderline cues (risk score {risk_score}/100). "
            f"Verify from an independent source before trusting or opening."
        )
    return (
        f"This {target} appears likely real and not harmful "
        f"(risk score {risk_score}/100, ML suspicion probability {ml_prob * 100:.1f}%)."
    )
