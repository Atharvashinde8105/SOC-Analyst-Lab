# 🛡️ SOC AI Triage Platform

An AI-assisted Security Operations Center (SOC) investigation platform that automates alert enrichment, risk scoring, IOC extraction, MITRE ATT&CK mapping, threat intelligence enrichment, detection engineering, and incident investigation workflows.

The platform combines deterministic security analysis with AI-assisted investigation to help analysts quickly understand suspicious activity while keeping investigation and containment decisions under human review.

## 🌐 Live Demo

🚀 **Try the deployed application:**

https://soc-analyst-lab-d3yvburiljtgjwfqznjapp.streamlit.app

> The public deployment uses cloud-hosted AI services. Investigation results are AI-assisted and should be validated by a security analyst.

---

## 📸 Platform Preview

### SOC AI Triage Dashboard

![SOC AI Triage Platform](screenshots/landing-page.png)

### Investigation Summary

![Investigation Summary](screenshots/investigation-summary.png)

### Attack Flow Analysis

![Attack Flow](screenshots/attack-flow.png)

---

## 🔍 What the Platform Does

The SOC AI Triage Platform processes security alerts through an automated investigation pipeline.

Key capabilities include:

- Security alert normalization
- Alert enrichment
- Automated risk scoring
- IOC extraction
- IOC relationship analysis
- Verified MITRE ATT&CK mapping
- Threat intelligence enrichment
- AI-assisted SOC investigation
- Investigation timeline generation
- Response playbook recommendations
- Detection engineering support
- Case management
- Incident report generation
- Visual attack-flow analysis

The system recommends investigation and containment actions but does **not automatically execute response actions**.

---

## 🏗️ Architecture

```text
                     Security Alert (JSON)
                              │
                              ▼
                    ┌──────────────────┐
                    │ Alert Normalizer │
                    └────────┬─────────┘
                             │
                             ▼
                    ┌──────────────────┐
                    │ Alert Enrichment │
                    └────────┬─────────┘
                             │
              ┌──────────────┼──────────────┐
              ▼              ▼              ▼
        Risk Scoring    IOC Extraction   MITRE Mapping
              │              │              │
              └──────────────┼──────────────┘
                             ▼
                  IOC Relationship Engine
                             │
                             ▼
                  Threat Intelligence
                             │
                             ▼
                    Timeline Builder
                             │
                             ▼
                Response Recommendations
                             │
                             ▼
                  AI Investigation Engine
                             │
                             ▼
                  SOC Investigation Report
                             │
              ┌──────────────┼──────────────┐
              ▼              ▼              ▼
        Case Management  Attack Flow   PDF / JSON Reports
```

---

## 🤖 AI-Assisted Investigation

The platform supports AI-assisted investigation for analyzing security evidence and generating SOC investigation summaries.

The AI layer is designed with guardrails to reduce unsupported conclusions.

It is instructed to:

- Use supplied investigation evidence
- Avoid inventing IOCs or security artifacts
- Use verified MITRE ATT&CK mappings
- Separate observed evidence from hypotheses
- Identify when evidence is insufficient
- Recommend investigation actions for analyst review

The local development environment can use **Ollama**, while the deployed application can use **OpenAI API models**.

---

## 🧠 MITRE ATT&CK Mapping

Security activity is mapped to MITRE ATT&CK techniques using deterministic rules rather than allowing the AI model to freely generate technique IDs.

Example techniques detected in the PowerShell investigation include:

- **T1059.001 — PowerShell**
- **T1027 — Obfuscated/Compressed Files and Information**
- **T1105 — Ingress Tool Transfer**

This approach keeps ATT&CK mappings tied to observable evidence.

---

## 🔗 IOC Relationship Analysis

The platform extracts indicators and builds relationships between security artifacts.

Example attack chain:

```text
WINWORD.EXE
     │
     │ spawned
     ▼
powershell.exe
     │
     │ connected to
     ▼
http://192.0.2.10:8080/update.ps1
     │
     │ hosted on
     ▼
192.0.2.10
```

This relationship data is also displayed through an interactive visual attack graph.

---

## 🚨 Sample Investigations

The repository contains sample security alerts covering scenarios such as:

- Suspicious encoded PowerShell execution
- Brute-force login activity
- Phishing activity
- Microsoft Defender-style alerts
- CrowdStrike-style alerts

These samples allow the investigation pipeline to be tested without requiring access to a production SIEM or EDR environment.

---

## 🛠️ Technology Stack

**Language**
- Python

**Application**
- Streamlit
- Pandas

**AI**
- OpenAI API
- Ollama
- Qwen

**Security Analysis**
- MITRE ATT&CK
- IOC extraction
- Threat intelligence enrichment
- Risk scoring
- Detection engineering
- Incident response workflows

**Reporting & Visualization**
- ReportLab
- Graphviz
- Streamlit dashboards

---

## 📁 Project Structure

```text
soc-ai-triage/
│
├── ai/                 # AI investigation and SOC Copilot
├── alerts/             # Sample security alerts
├── detections/         # Detection engineering
├── enrichment/         # Alert enrichment
├── ioc/                # IOC extraction and relationships
├── mitre/              # MITRE ATT&CK mapping
├── normalizers/        # Alert normalization
├── reporting/          # Incident PDF generation
├── response/           # Response playbooks
├── threat_intel/       # Threat intelligence enrichment
├── timeline/           # Investigation timeline
├── ui/                 # Streamlit UI components
├── screenshots/        # Project screenshots
│
├── app.py              # Streamlit application
├── pipeline.py         # Main investigation pipeline
├── case_manager.py     # Case management
├── requirements.txt
├── .env.example
└── README.md
```

---

## ⚙️ Local Installation

Clone the repository:

```bash
git clone https://github.com/Atharvashinde8105/SOC-Analyst-Lab.git
cd SOC-Analyst-Lab
```

Create a Python virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Create your environment file:

```bash
cp .env.example .env
```

Add the required API keys to `.env`.

Example:

```text
OPENAI_API_KEY=your_openai_api_key_here
VIRUSTOTAL_API_KEY=your_virustotal_api_key_here
```

> Never commit your real `.env` file or API keys to GitHub.

---

## ▶️ Run the Application

Start the Streamlit application:

```bash
streamlit run app.py
```

Then open the local Streamlit URL shown in the terminal.

For local Ollama-based AI analysis, ensure Ollama is running and the required model is installed.

---

## 🔐 Security Design

The platform intentionally separates deterministic security analysis from AI-assisted reasoning.

Security-sensitive artifacts such as IOC extraction, risk scoring, and MITRE ATT&CK mappings are produced by application logic before being supplied to the AI investigation layer.

This helps reduce hallucinated security indicators and keeps investigation conclusions grounded in observable alert evidence.

---

## ⚠️ Disclaimer

This project is designed for cybersecurity education, portfolio demonstration, and SOC workflow experimentation.

AI-generated investigation results should be treated as analyst-assistance material and validated before making security or containment decisions.

---

## 👤 Author

**Atharva Shinde**

M.S. Cybersecurity  
Stevens Institute of Technology

Cybersecurity | SOC Operations | Threat Detection | Incident Response | Security Automation