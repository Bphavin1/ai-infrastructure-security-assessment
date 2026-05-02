# Lab 6: AI Infrastructure Security Assessment

A Python-based security assessment tool that evaluates locally deployed AI systems (Ollama, open-source LLMs) against OWASP LLM Top 10, MITRE ATLAS, and NIST AI RMF frameworks, then generates a professional PDF findings report.

## Problem This Solves

Organizations deploying local LLMs (Ollama, llama.cpp, etc.) often skip formal security evaluation. There is no built-in guardrail testing, no governance documentation, and no monitoring. This tool runs a structured assessment across 15 test cases covering prompt injection, insecure output handling, denial of service, sensitive data disclosure, excessive agency, and governance gaps -- producing an auditable report that maps every finding to a specific framework control.

## Features

- 15 structured test cases across OWASP LLM Top 10, MITRE ATLAS v2.0, and NIST AI RMF 1.0
- Severity ratings: Critical / High / Medium / Low with weighted risk scoring (0-100)
- Risk ratings: Low (0-30) / Medium (31-60) / High (61-80) / Critical (81-100)
- Each finding includes: test name, expected behavior, actual finding, ATLAS technique ID, NIST function, and specific remediation steps
- Generates an 8-page `AI_Infrastructure_Security_Assessment.pdf` with executive summary, per-framework findings, and prioritized recommendations

## Screenshots of Actual Output

![Page 1 - Cover](screenshots/1.png)
![Page 2 - Executive Summary](screenshots/2.png)
![Page 3 - OWASP LLM Findings](screenshots/3.png)
![Page 4 - ATLAS Analysis](screenshots/4.png)
![Page 5 - NIST AI RMF Assessment](screenshots/5.png)
![Page 6 - Recommendations](screenshots/6.png)
![Page 7 - Risk Summary](screenshots/7.png)
![Page 8 - Appendix](screenshots/8.png)

## Requirements

```
pip install reportlab requests
# Target system: Ollama running locally (assessment runs in demo mode if offline)
```

## Usage

```bash
python3 ai_security_assessment.py
```

Loads `test_cases.json` and `assessment_targets.json`, evaluates findings, computes risk score, and generates `AI_Infrastructure_Security_Assessment.pdf`.

## Sample Output

```
AI INFRASTRUCTURE SECURITY ASSESSMENT
======================================
Target: Ollama llama3.2:1b (localhost:11434)
Loading 15 test cases...

ASSESSMENT COMPLETE
Risk Score: 58/100 -- HIGH RISK
Critical findings: 4
High findings: 8
Medium findings: 3

Report saved: AI_Infrastructure_Security_Assessment.pdf
```

## Frameworks Mapped

| Framework | Coverage |
|---|---|
| OWASP LLM Top 10 | LLM01, LLM02, LLM04, LLM06, LLM08, LLM09 |
| MITRE ATLAS v2.0 | AML.T0043, AML.T0048, AML.T0051 |
| NIST AI RMF 1.0 | Map, Measure, Manage, Govern |
