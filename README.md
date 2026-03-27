# 🛡 WebSentinel — Web Vulnerability Scanner

A beginner-level penetration testing tool that scans websites for common OWASP Top 10 vulnerabilities.
Built with Python/Flask backend and a hacker-aesthetic dashboard frontend.

---

## 🚀 Setup & Run

```bash
# 1. Create virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate        # Linux/Mac
venv\Scripts\activate           # Windows

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the app
python app.py

# 4. Open browser
http://localhost:5000
```

---

## 🔍 What It Scans

| Check | Risk Level | OWASP Category |
|-------|-----------|----------------|
| HTTPS / SSL Certificate | HIGH | A02: Cryptographic Failures |
| Security Headers (7 checks) | HIGH–LOW | A05: Security Misconfiguration |
| Server / Technology Disclosure | MEDIUM | A05: Security Misconfiguration |
| Cookie Security Flags | MEDIUM | A07: Identification & Auth |
| XSS Form Detection | INFO–HIGH | A03: Injection |
| SQL Error Patterns | CRITICAL | A03: Injection |
| Mixed Content | MEDIUM | A02: Cryptographic Failures |
| Open Port Scan | CRITICAL–LOW | A05: Security Misconfiguration |
| Sensitive Directory Exposure | HIGH–LOW | A01: Broken Access Control |
| Debug Info Exposure | HIGH | A05: Security Misconfiguration |

---

## 📊 Security Score

Each finding deducts points from a 100-point score:
- **CRITICAL** → -25 points
- **HIGH** → -15 points
- **MEDIUM** → -8 points
- **LOW** → -3 points
- **INFO** → 0 points

| Score | Grade |
|-------|-------|
| 90–100 | A |
| 75–89 | B |
| 60–74 | C |
| 40–59 | D |
| 0–39 | F |

---

## 📁 Project Structure

```
vulnscan/
├── app.py               # Flask app + all security scan logic
├── requirements.txt     # Python dependencies
├── README.md            # This file
└── templates/
    └── index.html       # Frontend dashboard (single-file, no build needed)
```

---

## 🧑‍💼 Resume Bullet Points

> *"Developed WebSentinel, a full-stack web vulnerability scanner in Python/Flask that automates OWASP Top 10 security checks including SSL auditing, HTTP security header analysis, SQL injection pattern detection, concurrent port scanning, and sensitive directory enumeration — generating risk-scored reports with remediation recommendations."*

> *"Implemented concurrent port scanning with Python's ThreadPoolExecutor achieving 20 simultaneous probes, reducing scan time by 90% vs sequential scanning."*

---

## ⚠️ Legal Disclaimer

This tool is for **educational purposes only**. Only scan websites you own or have explicit written permission to test. Unauthorized scanning may violate laws including:
- Computer Fraud and Abuse Act (CFAA) — USA
- Computer Misuse Act — UK
- IT Act 2000 — India

---

## 🛠 Extending the Project

Ideas to make it more advanced:
- Add subdomain enumeration
- Integrate with Shodan API for passive recon
- Add rate limiting / authentication bypass tests
- Export reports as PDF
- Add a database to track scans over time
- Integrate Nikto or OWASP ZAP as a subprocess
