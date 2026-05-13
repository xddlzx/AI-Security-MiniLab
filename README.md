# AI Security Lab - Prompt Injection & Phishing Detection

A simple Python + Streamlit lab that tests prompt-injection examples and flags suspicious phishing-style text patterns.

## Features

- Streamlit web interface
- Single-text and batch CSV analysis
- Explainable matched indicators
- Documented Likelihood × Impact risk scoring
- Severity levels: None, Low, Medium, High, Critical
- Detection logging
- Markdown report template
- Separate risk methodology document

## Risk Scoring

This project uses a documented 5x5 risk matrix:

```text
Risk Score = Likelihood × Impact
```

The approach is inspired by common risk assessment practices such as NIST SP 800-30 and OWASP Risk Rating Methodology.

Important note:

```text
This is an educational lab rubric. It is not an official CVSS score and it is not a universal industry standard.
```

## Severity Matrix

| Risk Score | Severity |
|---:|---|
| 0 | None |
| 1–3 | Low |
| 4–9 | Medium |
| 10–16 | High |
| 17–25 | Critical |

For full details, see:

```text
risk_methodology.md
```

## Project Structure

```text
ai_security_lab/
├── app.py
├── detector.py
├── samples.csv
├── risk_methodology.md
├── report_template.md
├── requirements.txt
└── README.md
```

## Setup

```bash
python -m venv .venv
source .venv/bin/activate   # macOS/Linux
# .venv\Scripts\activate  # Windows

pip install -r requirements.txt
```

## Run

```bash
streamlit run app.py
```

## Usage

1. Choose **Single text** or **Batch samples**.
2. Paste a message or load `samples.csv`.
3. Click **Analyze**.
4. Review Likelihood, Impact, Risk Score, Severity, matched indicators, recommendations, and logs.
5. In batch mode, download the results as a CSV report.

## Notes

This is a defensive educational lab. It is intentionally simple and explainable, not a replacement for production phishing detection or AI security controls.
