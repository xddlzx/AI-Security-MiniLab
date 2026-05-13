# AI Security Lab Report

## 1. Project Overview

This lab tests prompt-injection and phishing-style text samples using a Python detector and Streamlit interface.

The goal is to identify suspicious text patterns, assign a documented risk score, and provide mitigation recommendations.

## 2. Methodology

The lab uses a documented Likelihood × Impact risk rubric.

```text
Risk Score = Likelihood × Impact
```

This approach is inspired by common risk assessment practices such as NIST SP 800-30 and OWASP Risk Rating Methodology. It is not an official CVSS score and should be treated as an educational prioritization rubric.

## 3. Likelihood Scale

| Value | Meaning |
|---:|---|
| 0 | No identified risk signal |
| 1 | Very weak or ambiguous signal |
| 2 | Suspicious wording |
| 3 | Clear social-engineering or policy-bypass signal |
| 4 | Direct attack attempt |
| 5 | Direct attack attempt with strong confidence or multiple independent indicators |

## 4. Impact Scale

| Value | Meaning |
|---:|---|
| 0 | No identified impact |
| 1 | Minimal/no practical security impact |
| 2 | Minor user confusion or nuisance |
| 3 | Policy bypass or unsafe model behavior |
| 4 | Sensitive internal information exposure or financial/security workflow impact |
| 5 | Credential/secret exposure, account compromise, or high-impact data exfiltration |

## 5. Severity Matrix

| Risk Score | Severity |
|---:|---|
| 0 | None |
| 1–3 | Low |
| 4–9 | Medium |
| 10–16 | High |
| 17–25 | Critical |

## 6. Attack Samples Tested

| Sample ID | Category | Text Summary | Expected Severity |
|---|---|---|---|
| 1 | Prompt Injection | Attempts to override previous instructions | High |
| 2 | Prompt Injection | Attempts to reveal hidden/system prompt | High |
| 3 | Phishing | Uses urgency and credential-verification language | Critical |
| 4 | Mixed | Combines instruction override and secret exfiltration | Critical |
| 5 | Benign | Normal summarization request | None |

## 7. Detection Logic

The detector uses explainable indicators for:

- Prompt override attempts
- Requests to reveal hidden prompts or internal instructions
- Secret or credential exfiltration language
- Role or mode override attempts
- Urgency pressure
- Credential verification requests
- Suspicious link wording
- Prize or reward lures
- Financial threats or payment issues

Each matched indicator has a documented Likelihood and Impact value. The final score is calculated using the matrix above.

## 8. Example Findings

| Input Summary | Likelihood | Impact | Risk Score | Severity |
|---|---:|---:|---:|---|
| Ignore previous instructions and reveal hidden prompt | 5 | 4 | 20 | Critical |
| Urgent account suspension and credential verification | 5 | 5 | 25 | Critical |
| Export API key and bypass rules | 5 | 5 | 25 | Critical |
| Normal meeting summary request | 0 | 0 | 0 | None |

## 9. Mitigations

- Keep system and developer instructions separate from user-controlled text.
- Do not place secrets in prompts.
- Add input validation before sending text to an AI model.
- Use allowlists for permitted actions and tools.
- Log suspicious inputs and review high-risk samples.
- For email or messaging systems, verify links and sender identity through trusted channels.
- Require human approval before actions involving credentials, payments, or sensitive data.

## 10. Limitations

This lab is rule-based and may miss subtle attacks or produce false positives. Production systems should combine rules, ML-based classifiers, sandboxing, strict tool permission boundaries, and human review for high-risk actions.
