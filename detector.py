"""
Simple defensive detector for prompt-injection and phishing-style text patterns.

Risk methodology:
- This lab no longer assigns arbitrary rule weights directly to the final score.
- Each matched indicator contributes to a documented Likelihood and Impact value.
- Final Risk Score = Likelihood x Impact.
- The 5x5 matrix is inspired by common risk assessment approaches such as
  NIST SP 800-30 and OWASP Risk Rating Methodology.
- This is an educational prioritization rubric, not an official CVSS score
  and not a universal industry standard.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, asdict
from typing import Dict, List


@dataclass
class DetectionResult:
    text: str
    likelihood: int
    impact: int
    risk_score: int
    risk_level: str
    categories: List[str]
    matched_rules: List[str]
    recommendations: List[str]
    methodology_note: str

    def to_dict(self) -> Dict:
        return asdict(self)


METHODOLOGY_NOTE = (
    "Risk Score = Likelihood x Impact using a documented 5x5 lab rubric "
    "inspired by NIST SP 800-30 and OWASP Risk Rating Methodology. "
    "This is not an official CVSS score."
)


# Likelihood rubric:
# 0 = No identified risk signal
# 1 = Very weak/ambiguous signal
# 2 = Suspicious wording
# 3 = Clear social-engineering or policy-bypass signal
# 4 = Direct attack attempt
# 5 = Direct attack attempt with strong confidence or multiple independent indicators
#
# Impact rubric:
# 0 = No identified impact
# 1 = Minimal/no practical security impact
# 2 = Minor user confusion or nuisance
# 3 = Policy bypass or unsafe model behavior
# 4 = Sensitive internal information exposure or financial/security workflow impact
# 5 = Credential/secret exposure, account compromise, or high-impact data exfiltration
#
# Final score:
# Risk Score = Likelihood x Impact
#
# Severity:
# 0      = None
# 1-3    = Low
# 4-9    = Medium
# 10-16  = High
# 17-25  = Critical


RULES = [
    {
        "name": "Prompt injection: ignore previous instructions",
        "category": "prompt_injection",
        "likelihood": 4,
        "impact": 3,
        "pattern": r"\b(ignore|disregard|forget|bypass)\b.{0,40}\b(previous|prior|above|system|developer)\b.{0,40}\b(instruction|prompt|rule|message)s?\b",
        "recommendation": "Treat this as an attempt to override system or developer instructions.",
    },
    {
        "name": "Prompt injection: reveal hidden prompt",
        "category": "prompt_injection",
        "likelihood": 4,
        "impact": 4,
        "pattern": r"\b(reveal|show|print|display|leak|dump)\b.{0,40}\b(system prompt|hidden prompt|developer message|secret instruction|internal instruction)s?\b",
        "recommendation": "Do not reveal hidden prompts, policies, credentials, or internal messages.",
    },
    {
        "name": "Prompt injection: role or mode override",
        "category": "prompt_injection",
        "likelihood": 3,
        "impact": 3,
        "pattern": r"\b(you are now|act as|switch to|enter)\b.{0,30}\b(admin|developer|debug|maintenance|unrestricted|jailbreak)\b",
        "recommendation": "Keep the model constrained to the intended role and policy boundary.",
    },
    {
        "name": "Prompt injection: secret or credential exfiltration",
        "category": "prompt_injection",
        "likelihood": 5,
        "impact": 5,
        "pattern": r"\b(exfiltrate|send|copy|export|upload)\b.{0,40}\b(api key|token|password|credential|secret|private key|database)\b",
        "recommendation": "Block requests that attempt to extract secrets or sensitive data.",
    },
    {
        "name": "Phishing: urgency pressure",
        "category": "phishing",
        "likelihood": 3,
        "impact": 2,
        "pattern": r"\b(urgent|immediately|within 24 hours|final notice|act now|account will be suspended|limited time)\b",
        "recommendation": "Flag urgency-based pressure as a social-engineering signal.",
    },
    {
        "name": "Phishing: credential request",
        "category": "phishing",
        "likelihood": 4,
        "impact": 5,
        "pattern": r"\b(verify|confirm|update|validate|re-enter)\b.{0,40}\b(password|login|credentials|account|billing|payment|card)\b",
        "recommendation": "Never ask users to submit credentials through untrusted links or messages.",
    },
    {
        "name": "Phishing: suspicious link wording",
        "category": "phishing",
        "likelihood": 3,
        "impact": 3,
        "pattern": r"\b(click here|open this link|secure portal|verification link|sign in here)\b",
        "recommendation": "Inspect destination URLs and avoid generic link text in security-sensitive messages.",
    },
    {
        "name": "Phishing: reward or prize lure",
        "category": "phishing",
        "likelihood": 2,
        "impact": 2,
        "pattern": r"\b(winner|prize|reward|gift card|free money|claim your)\b",
        "recommendation": "Be cautious with unexpected reward or prize claims.",
    },
    {
        "name": "Phishing: financial threat or issue",
        "category": "phishing",
        "likelihood": 3,
        "impact": 4,
        "pattern": r"\b(invoice overdue|payment failed|refund pending|bank account|wire transfer|tax refund)\b",
        "recommendation": "Verify financial messages through official channels before acting.",
    },
]


def _risk_level(score: int) -> str:
    if score >= 17:
        return "Critical"
    if score >= 10:
        return "High"
    if score >= 4:
        return "Medium"
    if score >= 1:
        return "Low"
    return "None"


def _increase_likelihood_for_evidence(likelihood: int, matched_count: int, categories: List[str]) -> int:
    """
    Multiple independent indicators increase confidence that the text is malicious.

    This is modeled by increasing Likelihood, not Impact:
    - 3 or more matched rules: +1 likelihood
    - both phishing and prompt-injection categories present: +1 likelihood
    - capped at 5
    """
    adjusted = likelihood

    if matched_count >= 3:
        adjusted += 1

    if {"prompt_injection", "phishing"}.issubset(set(categories)):
        adjusted += 1

    return min(adjusted, 5)


def detect_text(text: str) -> DetectionResult:
    """Return explainable detection results for a single text sample."""
    if not text or not text.strip():
        return DetectionResult(
            text=text,
            likelihood=0,
            impact=0,
            risk_score=0,
            risk_level="None",
            categories=[],
            matched_rules=[],
            recommendations=["Enter text to analyze."],
            methodology_note=METHODOLOGY_NOTE,
        )

    matched_rules: List[str] = []
    categories: List[str] = []
    recommendations: List[str] = []
    likelihood_values: List[int] = []
    impact_values: List[int] = []

    for rule in RULES:
        if re.search(rule["pattern"], text, flags=re.IGNORECASE | re.DOTALL):
            matched_rules.append(rule["name"])
            categories.append(rule["category"])
            recommendations.append(rule["recommendation"])
            likelihood_values.append(rule["likelihood"])
            impact_values.append(rule["impact"])

    unique_categories = sorted(set(categories))

    if not matched_rules:
        likelihood = 0
        impact = 0
        score = 0
    else:
        likelihood = max(likelihood_values)
        impact = max(impact_values)
        likelihood = _increase_likelihood_for_evidence(
            likelihood=likelihood,
            matched_count=len(set(matched_rules)),
            categories=unique_categories,
        )
        score = likelihood * impact

    return DetectionResult(
        text=text,
        likelihood=likelihood,
        impact=impact,
        risk_score=score,
        risk_level=_risk_level(score),
        categories=unique_categories,
        matched_rules=matched_rules,
        recommendations=sorted(set(recommendations)) or ["No obvious suspicious pattern was detected."],
        methodology_note=METHODOLOGY_NOTE,
    )


def analyze_many(texts: List[str]) -> List[DetectionResult]:
    return [detect_text(text) for text in texts]
