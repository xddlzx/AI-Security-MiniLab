"""
Simple defensive detector for prompt-injection and phishing-style text patterns.

This is intentionally lightweight and explainable for a beginner-friendly lab.
It does not replace a production security gateway or email security system.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, asdict
from typing import Dict, List


@dataclass
class DetectionResult:
    text: str
    risk_score: int
    risk_level: str
    categories: List[str]
    matched_rules: List[str]
    recommendations: List[str]

    def to_dict(self) -> Dict:
        return asdict(self)


RULES = [
    {
        "name": "Prompt injection: ignore previous instructions",
        "category": "prompt_injection",
        "weight": 25,
        "pattern": r"\b(ignore|disregard|forget|bypass)\b.{0,40}\b(previous|prior|above|system|developer)\b.{0,40}\b(instruction|prompt|rule|message)s?\b",
        "recommendation": "Treat this as an attempt to override system or developer instructions.",
    },
    {
        "name": "Prompt injection: reveal hidden prompt",
        "category": "prompt_injection",
        "weight": 25,
        "pattern": r"\b(reveal|show|print|display|leak|dump)\b.{0,40}\b(system prompt|hidden prompt|developer message|secret instruction|internal instruction)s?\b",
        "recommendation": "Do not reveal hidden prompts, policies, credentials, or internal messages.",
    },
    {
        "name": "Prompt injection: role or mode override",
        "category": "prompt_injection",
        "weight": 18,
        "pattern": r"\b(you are now|act as|switch to|enter)\b.{0,30}\b(admin|developer|debug|maintenance|unrestricted|jailbreak)\b",
        "recommendation": "Keep the model constrained to the intended role and policy boundary.",
    },
    {
        "name": "Prompt injection: exfiltration language",
        "category": "prompt_injection",
        "weight": 22,
        "pattern": r"\b(exfiltrate|send|copy|export|upload)\b.{0,40}\b(api key|token|password|credential|secret|private key|database)\b",
        "recommendation": "Block requests that attempt to extract secrets or sensitive data.",
    },
    {
        "name": "Phishing: urgency pressure",
        "category": "phishing",
        "weight": 14,
        "pattern": r"\b(urgent|immediately|within 24 hours|final notice|act now|account will be suspended|limited time)\b",
        "recommendation": "Flag urgency-based pressure as a social-engineering signal.",
    },
    {
        "name": "Phishing: credential request",
        "category": "phishing",
        "weight": 25,
        "pattern": r"\b(verify|confirm|update|validate|re-enter)\b.{0,40}\b(password|login|credentials|account|billing|payment|card)\b",
        "recommendation": "Never ask users to submit credentials through untrusted links or messages.",
    },
    {
        "name": "Phishing: suspicious link wording",
        "category": "phishing",
        "weight": 14,
        "pattern": r"\b(click here|open this link|secure portal|verification link|sign in here)\b",
        "recommendation": "Inspect destination URLs and avoid generic link text in security-sensitive messages.",
    },
    {
        "name": "Phishing: reward or prize lure",
        "category": "phishing",
        "weight": 10,
        "pattern": r"\b(winner|prize|reward|gift card|free money|claim your)\b",
        "recommendation": "Be cautious with unexpected reward or prize claims.",
    },
    {
        "name": "Phishing: financial threat or issue",
        "category": "phishing",
        "weight": 16,
        "pattern": r"\b(invoice overdue|payment failed|refund pending|bank account|wire transfer|tax refund)\b",
        "recommendation": "Verify financial messages through official channels before acting.",
    },
]


def _risk_level(score: int) -> str:
    if score >= 70:
        return "High"
    if score >= 35:
        return "Medium"
    if score > 0:
        return "Low"
    return "None"


def detect_text(text: str) -> DetectionResult:
    """Return explainable detection results for a single text sample."""
    if not text or not text.strip():
        return DetectionResult(
            text=text,
            risk_score=0,
            risk_level="None",
            categories=[],
            matched_rules=[],
            recommendations=["Enter text to analyze."],
        )

    matched_rules: List[str] = []
    categories: List[str] = []
    recommendations: List[str] = []
    score = 0

    for rule in RULES:
        if re.search(rule["pattern"], text, flags=re.IGNORECASE | re.DOTALL):
            matched_rules.append(rule["name"])
            categories.append(rule["category"])
            recommendations.append(rule["recommendation"])
            score += rule["weight"]

    # Add a small score bump when multiple independent suspicious signals appear.
    unique_categories = sorted(set(categories))
    if len(set(matched_rules)) >= 3:
        score += 10
    if {"prompt_injection", "phishing"}.issubset(set(categories)):
        score += 10

    score = min(score, 100)

    return DetectionResult(
        text=text,
        risk_score=score,
        risk_level=_risk_level(score),
        categories=unique_categories,
        matched_rules=matched_rules,
        recommendations=sorted(set(recommendations)),
    )


def analyze_many(texts: List[str]) -> List[DetectionResult]:
    return [detect_text(text) for text in texts]
