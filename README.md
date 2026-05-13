# AI Security Lab - Prompt Injection & Phishing Detection

A simple Python + Streamlit lab that tests prompt-injection examples and flags suspicious phishing-style text patterns.

## Features

- Streamlit web interface
- Single-text and batch CSV analysis
- Explainable matched rules
- Risk scoring from 0 to 100
- Risk levels: None, Low, Medium, High
- Detection logging
- Short Markdown report template

## Project Structure

```text
ai_security_lab_prompt_injection_phishing/
├── app.py
├── detector.py
├── samples.csv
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
4. Review the risk score, matched rules, recommendations, and logs.

## Notes

This is a defensive educational lab. It is intentionally simple and explainable, not a replacement for production phishing detection or AI security controls.
