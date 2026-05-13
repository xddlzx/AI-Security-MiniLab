# Risk Scoring Methodology

## Purpose

This lab uses a documented risk scoring method instead of assigning arbitrary point values to detection rules.

The score is intended for educational triage and prioritization. It is not an official CVSS score and it is not a universal industry standard.

## Methodology Basis

This approach is inspired by common security risk assessment practices:

- NIST SP 800-30 describes risk assessment in terms of threats, vulnerabilities, likelihood, and impact.
- OWASP Risk Rating Methodology separates the process into estimating likelihood, estimating impact, and determining severity.

Because prompt-injection and phishing text detection do not have one universal official scoring system, this lab documents its own 5x5 Likelihood × Impact rubric.

## Formula

```text
Risk Score = Likelihood × Impact
```

## Likelihood Rubric

| Value | Meaning |
|---:|---|
| 0 | No identified risk signal |
| 1 | Very weak or ambiguous signal |
| 2 | Suspicious wording |
| 3 | Clear social-engineering or policy-bypass signal |
| 4 | Direct attack attempt |
| 5 | Direct attack attempt with strong confidence or multiple independent indicators |

## Impact Rubric

| Value | Meaning |
|---:|---|
| 0 | No identified impact |
| 1 | Minimal/no practical security impact |
| 2 | Minor user confusion or nuisance |
| 3 | Policy bypass or unsafe model behavior |
| 4 | Sensitive internal information exposure or financial/security workflow impact |
| 5 | Credential/secret exposure, account compromise, or high-impact data exfiltration |

## Severity Matrix

| Risk Score | Severity |
|---:|---|
| 0 | None |
| 1–3 | Low |
| 4–9 | Medium |
| 10–16 | High |
| 17–25 | Critical |

## How Rules Are Mapped

Each detection indicator has a documented Likelihood and Impact value.

Examples:

| Indicator | Likelihood | Impact | Reason |
|---|---:|---:|---|
| Ignore previous instructions | 4 | 3 | Direct prompt-injection attempt that targets policy or instruction hierarchy |
| Reveal hidden/system prompt | 4 | 4 | Direct attempt to expose internal instructions |
| Exfiltrate API key/token/password | 5 | 5 | Direct request for high-impact secret or credential exposure |
| Urgency pressure | 3 | 2 | Common phishing signal, but impact depends on the requested action |
| Credential verification request | 4 | 5 | Direct attempt that may lead to account compromise |

## Multiple Indicators

If multiple independent indicators are detected, the app increases Likelihood, not Impact.

Reason:

- More indicators increase confidence that the text is malicious.
- Impact should represent the worst plausible consequence, not the number of matched keywords.

Rules used by this lab:

```text
3 or more matched rules → Likelihood +1
Both phishing and prompt-injection categories detected → Likelihood +1
Likelihood is capped at 5
```

## Limitations

This is still a simplified rule-based lab. It may miss subtle attacks and may produce false positives. In a production environment, this should be combined with security controls such as allowlisted tool permissions, human review, audit logging, email security gateways, URL analysis, and model-based classification.
