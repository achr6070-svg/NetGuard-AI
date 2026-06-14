# 🛡️ NetGuard AI SOC

An AI-powered Security Operations Center (SOC) dashboard that automates log analysis, threat intelligence enrichment, and incident triage using a multi-step AI reasoning pipeline.

Built for **Microsoft Agents League Contest @ AI Skills Fest 2026** — Reasoning Agents Challenge.

---

## ✨ Features

- 🤖 **AI Log Analysis** — submit raw security logs and get automated threat classification, MITRE ATT&CK mapping, risk scoring, and remediation guidance
- 🔍 **IOC & IP Reputation Scanner** — check IPs, domains, URLs, and hashes against VirusTotal and AbuseIPDB
- 🧬 **CVE Intelligence Lookup** — retrieve vulnerability details for known CVEs
- 📊 **Threat Hunting Dashboard** — search and visualize indicators of compromise and alerts
- 🌍 **Multi-language UI** — English, French, Arabic (with RTL support)
- 📄 **PDF Reports & Snort Rule Export** — generate analyst-ready reports and detection rules

---

## 🧠 How It Works (Multi-Step Reasoning)

When a log is submitted, the AI agent runs a chained reasoning process:

1. **Parse & normalize** the raw log entry
2. **Classify** the event type and severity
3. **Map** the behavior to MITRE ATT&CK techniques
4. **Enrich** with IOC reputation data (VirusTotal / AbuseIPDB)
5. **Synthesize** a final risk score and actionable recommendation

This mirrors how a human SOC analyst works through an incident, end to end.

---

## 🛠️ Tech Stack

| Component | Technology |
|---|---|
| UI / Dashboard | Streamlit |
| AI Reasoning Engine | OpenAI-compatible API (Groq Llama 3.3 70B by default; portable to enterprise models) |
| Data Processing | Pandas |
| Visualization | Plotly |
| Reports | FPDF |
| Threat Intel | VirusTotal API, AbuseIPDB API |
| Development | GitHub Copilot |

---

## 🚀 Getting Started

### Prerequisites
- Python 3.9+
- API keys: AI provider (e.g. Groq), VirusTotal, AbuseIPDB (optional, for IOC enrichment)

### Installation

```bash
git clone https://github.com/<your-username>/netguard-ai-soc.git
cd netguard-ai-soc
pip install -r requirements.txt
```

### Configuration

Create a `.streamlit/secrets.toml` file (or set environment variables) with:

```toml
OPENAI_API_KEY = "your-api-key"
OPENAI_API_BASE = "https://api.groq.com/openai/v1"
OPENAI_MODEL = "llama-3.3-70b-versatile"
VIRUSTOTAL_API_KEY = "your-vt-key"
ABUSEIPDB_API_KEY = "your-abuseipdb-key"
```

> 💡 The AI endpoint is fully configurable — `OPENAI_API_BASE` and `OPENAI_MODEL` can be pointed at any OpenAI-compatible endpoint, including enterprise-hosted models via Microsoft Foundry, without changing application logic.

### Run the App

```bash
streamlit run app_upgraded_fixed.py
```

---

## 📁 Project Structure

```
netguard-ai-soc/
├── app_upgraded_fixed.py    # Main Streamlit application
├── requirements.txt        # Python dependencies
├── .streamlit/
│   └── secrets.toml        # API keys (not committed)
└── README.md
```

---

## 🏆 Built For

**Microsoft Agents League Contest @ AI Skills Fest 2026** — Reasoning Agents Challenge
Developed with the assistance of **GitHub Copilot**.

---

## 📜 License

This project is original work created for the contest submission.
