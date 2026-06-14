import os
import json
import random
import datetime
from pathlib import Path
from io import BytesIO
import re
from typing import Dict, List, Optional, Any
import csv
from io import StringIO
from functools import lru_cache
from datetime import timedelta

import streamlit as st
import pandas as pd
import plotly.express as px
import requests
from openai import OpenAI
from fpdf import FPDF

try:
    import arabic_reshaper
    from bidi.algorithm import get_display
except ImportError:
    arabic_reshaper = None
    get_display = None
    st.warning("Pour l'affichage arabe, installez: pip install arabic-reshaper python-bidi")

# ============================================================
# SECURE CONFIGURATION
# ============================================================

def get_secure_config(key: str, default: str = "") -> str:
    try:
        if key in st.secrets:
            return st.secrets[key]
    except:
        pass
    return os.getenv(key, default)

OPENAI_API_KEY = get_secure_config("OPENAI_API_KEY", "")
OPENAI_API_BASE = get_secure_config("OPENAI_API_BASE", "https://api.groq.com/openai/v1")
OPENAI_MODEL = get_secure_config("OPENAI_MODEL", "llama-3.3-70b-versatile")
VT_API_KEY = get_secure_config("VIRUSTOTAL_API_KEY", "")
ABUSEIPDB_API_KEY = get_secure_config("ABUSEIPDB_API_KEY", "")

client = None

def _create_openai_client():
    if not OPENAI_API_KEY:
        return None
    kwargs = {"api_key": OPENAI_API_KEY}
    if OPENAI_API_BASE:
        kwargs["base_url"] = OPENAI_API_BASE
    try:
        return OpenAI(**kwargs)
    except Exception as exc:
        st.session_state.openai_error = f"OpenAI client initialization failed: {exc}"
        return None

client = _create_openai_client()

def get_ui_text(lang: str) -> dict:
    """Get UI text based on selected language"""
    lang_code = {"English": "en", "Français": "fr", "Arabic 🇸🇦": "ar"}.get(lang, "en")
    return UI_TRANSLATIONS.get(lang_code, UI_TRANSLATIONS["en"])
def translate_risk_justification(justification: str, lang_code: str) -> str:
    """Translate risk justification to current language"""
    translations = {
        "en": {
            "Trusted/Well-known IP address": "Trusted/Well-known IP address",
            "Private IP address (internal network)": "Private IP address (internal network)",
            "No threat intelligence indicators found": "No threat intelligence indicators found",
            "High malicious detections": "High malicious detections",
            "Known malicious detections": "Known malicious detections",
            "Suspicious activity flagged": "Suspicious activity flagged",
            "High abuse confidence score": "High abuse confidence score",
            "Medium abuse confidence score": "Medium abuse confidence score",
            "Multiple abuse reports": "Multiple abuse reports",
            "Hosting/Data Center IP (higher potential for abuse)": "Hosting/Data Center IP (higher potential for abuse)",
            "Hosted by reputable provider": "Hosted by reputable provider"
        },
        "fr": {
            "Trusted/Well-known IP address": "Adresse IP de confiance/bien connue",
            "Private IP address (internal network)": "Adresse IP privée (réseau interne)",
            "No threat intelligence indicators found": "Aucun indicateur de menace trouvé",
            "High malicious detections": "Détections malveillantes élevées",
            "Known malicious detections": "Détections malveillantes connues",
            "Suspicious activity flagged": "Activité suspecte signalée",
            "High abuse confidence score": "Score de confiance d'abus élevé",
            "Medium abuse confidence score": "Score de confiance d'abus moyen",
            "Multiple abuse reports": "Rapports d'abus multiples",
            "Hosting/Data Center IP (higher potential for abuse)": "IP d'hébergement/Data Center (risque d'abus plus élevé)",
            "Hosted by reputable provider": "Hébergé par un fournisseur réputé"
        },
        "ar": {
            "Trusted/Well-known IP address": "عنوان IP موثوق/معروف",
            "Private IP address (internal network)": "عنوان IP خاص (شبكة داخلية)",
            "No threat intelligence indicators found": "لم يتم العثور على مؤشرات تهديد",
            "High malicious detections": "اكتشافات ضارة عالية",
            "Known malicious detections": "اكتشافات ضارة معروفة",
            "Suspicious activity flagged": "نشاط مشبوه تم الإبلاغ عنه",
            "High abuse confidence score": "درجة ثقة إساءة عالية",
            "Medium abuse confidence score": "درجة ثقة إساءة متوسطة",
            "Multiple abuse reports": "تقارير إساءة متعددة",
            "Hosting/Data Center IP (higher potential for abuse)": "IP استضافة/مركز بيانات (احتمالية أعلى للإساءة)",
            "Hosted by reputable provider": "مستضاف بواسطة مزود حسن السمعة"
        }
    }
    
    parts = justification.split("; ")
    translated_parts = []
    for part in parts:
        translated = translations.get(lang_code, translations["en"]).get(part, part)
        translated_parts.append(translated)
    
    return "; ".join(translated_parts)

def translate_risk(risk: str, lang_code: str) -> str:
    """Translate risk level to current language"""
    translations = {
        "en": {"HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "CRITICAL": "CRITICAL"},
        "fr": {"HIGH": "ÉLEVÉ", "MEDIUM": "MOYEN", "LOW": "FAIBLE", "CRITICAL": "CRITIQUE"},
        "ar": {"HIGH": "عالي", "MEDIUM": "متوسط", "LOW": "منخفض", "CRITICAL": "حرج"},
    }
    return translations.get(lang_code, translations["en"]).get(risk.upper(), risk)

st.set_page_config(
    page_title="NetGuard AI SOC",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# ============================================================
# CSS STYLES - CYBERPUNK THEME (ORIGINAL)
# ============================================================

st.markdown("""
<style>
    :root {
        --primary: #00FF41;
        --secondary: #00CC33;
        --success: #00FF41;
        --warning: #FFB700;
        --critical: #FF3333;
        --bg: #0D0D0D;
        --card: rgba(0, 20, 0, 0.95);
        --card-border: rgba(0, 255, 65, 0.2);
        --text-primary: #00FF41;
        --text-secondary: #00CC33;
    }
    body {
        background: #0A0A0A;
        color: #00FF41;
        font-family: 'Courier New', monospace;
    }
    .stApp {
        background: #0A0A0A;
    }
    .banner {
        background: linear-gradient(135deg, #001a00, #003300, #001a00);
        border: 1px solid #00FF41;
        border-radius: 16px;
        padding: 28px;
        color: #00FF41;
        margin-bottom: 24px;
        box-shadow: 0 0 30px rgba(0, 255, 65, 0.3);
    }
    .banner h1, .banner h2, .banner p {
        margin: 0;
        color: #00FF41;
        text-shadow: 0 0 10px rgba(0, 255, 65, 0.5);
    }
    .glass-card {
        background: rgba(0, 15, 0, 0.95);
        border: 1px solid rgba(0, 255, 65, 0.25);
        border-radius: 16px;
        padding: 22px;
        box-shadow: 0 0 20px rgba(0, 255, 65, 0.1);
        margin-bottom: 18px;
    }
    .risk-card {
        border-radius: 12px;
        padding: 16px;
        color: white;
        font-weight: 700;
        margin-bottom: 12px;
        font-family: 'Courier New', monospace;
        letter-spacing: 1px;
    }
    .risk-high {
        background: linear-gradient(135deg, #4a0000, #800000);
        border: 1px solid #FF3333;
        box-shadow: 0 0 15px rgba(255, 51, 51, 0.4);
    }
    .risk-medium {
        background: linear-gradient(135deg, #3a2800, #5a3e00);
        border: 1px solid #FFB700;
        box-shadow: 0 0 15px rgba(255, 183, 0, 0.4);
    }
    .risk-low {
        background: linear-gradient(135deg, #001a00, #003300);
        border: 1px solid #00FF41;
        box-shadow: 0 0 15px rgba(0, 255, 65, 0.4);
    }
    .snort-block {
        background: #000800;
        border-radius: 12px;
        padding: 18px;
        color: #00FF41;
        font-family: 'Courier New', monospace;
        line-height: 1.6;
        border: 1px solid rgba(0, 255, 65, 0.4);
        margin-bottom: 16px;
        box-shadow: inset 0 0 20px rgba(0, 255, 65, 0.05);
    }
    .recommendation-box {
        background: rgba(0, 20, 0, 0.8);
        border-radius: 12px;
        padding: 18px;
        border: 1px solid rgba(0, 255, 65, 0.3);
        color: #00FF41;
    }
    .footer-note {
        color: #00CC33;
        font-size: 0.9rem;
        margin-top: 24px;
        text-align: center;
        font-family: 'Courier New', monospace;
    }
    div.stButton > button {
        background: linear-gradient(135deg, #001a00, #003300);
        color: #00FF41;
        border: 1px solid #00FF41;
        border-radius: 8px;
        font-weight: 600;
        width: 100%;
        font-family: 'Courier New', monospace;
        letter-spacing: 1px;
        box-shadow: 0 0 10px rgba(0, 255, 65, 0.2);
        transition: all 0.3s ease;
    }
    div.stButton > button:hover {
        background: linear-gradient(135deg, #003300, #005500);
        box-shadow: 0 0 20px rgba(0, 255, 65, 0.5);
        color: #ffffff;
    }
    .stSelectbox > div > div {
        background: #001a00;
        border: 1px solid #00FF41;
        color: #00FF41;
    }
    .stTextArea > div > div > textarea {
        background: #000800;
        border: 1px solid rgba(0, 255, 65, 0.3);
        color: #00FF41;
        font-family: 'Courier New', monospace;
    }
    .stTextInput > div > div > input {
        background: #000800;
        border: 1px solid rgba(0, 255, 65, 0.3);
        color: #00FF41;
        font-family: 'Courier New', monospace;
    }
    .stMetric {
        background: rgba(0, 15, 0, 0.8);
        border: 1px solid rgba(0, 255, 65, 0.2);
        border-radius: 10px;
        padding: 10px;
    }
    h1, h2, h3, h4 {
        color: #00FF41 !important;
    }
    p, div, span {
        color: #00CC33;
    }
    .stTabs [data-baseweb="tab"] {
        color: #00CC33;
        font-family: 'Courier New', monospace;
    }
    .stTabs [aria-selected="true"] {
        color: #00FF41 !important;
        border-bottom: 2px solid #00FF41;
    }
    [data-testid="stMetricValue"] {
        color: #00FF41 !important;
        font-family: 'Courier New', monospace;
    }
    [data-testid="stMetricLabel"] {
        color: #00CC33 !important;
    }
    /* Fix RTL bug: only target p/span text nodes, NOT the button/summary itself */
    [data-testid="stExpander"] summary p,
    [data-testid="stExpander"] summary span:not([data-testid]),
    [data-baseweb="accordion"] button > span > p,
    [data-baseweb="accordion"] button > span > span {
        direction: ltr !important;
        unicode-bidi: plaintext !important;
    }
    [data-testid="stWidgetLabel"] p,
    [data-testid="stWidgetLabel"] span {
        direction: ltr !important;
        unicode-bidi: plaintext !important;
    }
    /* Custom collapsible card style (used in Known Attacks, TI History, Threat Hunting) */
    details.atk-card {
        background: rgba(0,15,0,0.95);
        border: 1px solid rgba(0,255,65,0.25);
        border-radius: 10px;
        margin-bottom: 10px;
        overflow: hidden;
    }
    details.atk-card summary {
        padding: 12px 16px;
        cursor: pointer;
        font-family: "Courier New", monospace;
        font-size: 0.95rem;
        color: #00FF41;
        list-style: none;
        display: flex;
        justify-content: space-between;
        align-items: center;
        direction: ltr !important;
    }
    details.atk-card summary::-webkit-details-marker { display: none; }
    details.atk-card summary::after {
        content: "▶";
        font-size: 0.75rem;
        color: #00CC33;
        transition: transform 0.2s;
        margin-left: 8px;
    }
    details.atk-card[open] summary::after { content: "▼"; }
    details.atk-card .atk-body {
        padding: 14px 18px;
        border-top: 1px solid rgba(0,255,65,0.15);
        color: #00CC33;
        font-family: "Courier New", monospace;
        font-size: 0.88rem;
        line-height: 1.8;
    }
    details.atk-card .atk-body b { color: #00FF41; }
    details.atk-card .snort-inline {
        background: #000800;
        border: 1px solid rgba(0,255,65,0.3);
        border-radius: 6px;
        padding: 10px 14px;
        margin-top: 6px;
        font-size: 0.82rem;
        word-break: break-all;
        color: #00FF41;
    }
    .risk-badge-HIGH, .risk-badge-CRITICAL {
        background: rgba(255,51,51,0.15);
        border: 1px solid #FF3333;
        color: #FF3333;
        padding: 2px 8px;
        border-radius: 4px;
        font-size: 0.8rem;
        font-weight: bold;
    }
    .risk-badge-MEDIUM {
        background: rgba(255,183,0,0.15);
        border: 1px solid #FFB700;
        color: #FFB700;
        padding: 2px 8px;
        border-radius: 4px;
        font-size: 0.8rem;
        font-weight: bold;
    }
    .risk-badge-LOW {
        background: rgba(0,255,65,0.1);
        border: 1px solid #00FF41;
        color: #00FF41;
        padding: 2px 8px;
        border-radius: 4px;
        font-size: 0.8rem;
        font-weight: bold;
    }
</style>
""", unsafe_allow_html=True)


# ============================================================
# UI LABELS - ENGLISH ONLY
# ============================================================

UI_LABELS = {
    "analysis_failed": "Analysis failed. Please check your log format.",
    "scan_error": "Scan error:",
    "bookmarked_success": "📌 Bookmarked successfully!",
    "simulating": "Simulating",
    "no_vt_data": "No VirusTotal data",
    "please_enter_ip": "Please enter an IP address",
    "ip_not_found": "IP not found",    
    "app_title": "NetGuard AI SOC",
    "app_subtitle": "AI-Powered Security Operations Center",
    "analysis_language": "Analysis Language",
    "analyze_log": "Analyze Log",
    "log_placeholder": "Paste your network log here...",
    "risk_score": "Risk Score",
    "threat_score": "Threat Score",
    "confidence_score": "Confidence Score",
    "mitre_mapping": "MITRE ATT&CK Mapping",
    "attack_type": "Attack Type",
    "explanation": "Explanation",
    "solution": "Solution",
    "snort_rule": "Snort Rule",
    "recommendations": "Recommendations",
    "download_pdf": "Download PDF Report",
    "total_analyses": "Total Analyses",
    "high_risk": "High Risk",
    "medium_risk": "Medium Risk",
    "low_risk": "Low Risk",
    "chatbot": "AI SOC Copilot",
    "known_attacks": "Known Attacks",
    "ip_scanner": "IP Scanner",
    "dashboard": "Dashboard",
    "soc_center": "SOC Center",
    "search_attack": "Search Attack",
    "ip_address": "IP Address",
    "scan_ip": "Scan IP",
    "simulate_attack": "Simulate Attack",
    "select_attack": "Select Attack",
    "risk_level": "Risk Level"
}

# ============================================================
# UI TRANSLATIONS - COMPLETE
# ============================================================

UI_TRANSLATIONS = {
    "en": {       
        "analysis_failed": "Analysis failed. Please check your log format.",
        "scan_error": "Scan error:",
        "bookmarked_success": "📌 Bookmarked successfully!",
        "simulating": "Simulating",
        "no_abuse_data": "No AbuseIPDB data available for this IP",
        "no_vt_data": "No VirusTotal data",
        "please_enter_ip": "Please enter an IP address",
        "ip_not_found": "IP not found",
        "please_enter_log": "Please enter a network log to analyze.",
        "immediate_containment": "Immediate Containment - Isolate affected systems",
        "threat_hunting": "Threat Hunting - Search for IOCs across the network",
        "ids_update": "IDS Update - Apply new Snort rules",
        "post_incident": "Post-Incident Review - Document and improve security controls",
        "unknown": "Unknown",
        "private_network": "Private Network",
        "malicious": "Malicious",
        "suspicious": "Suspicious",
        "app_title": "NetGuard AI SOC",
        "app_subtitle": "AI-Powered Security Operations Center",
        "tab_analyze": "🔍 Analyze Log",
        "tab_chatbot": "🤖 Chatbot",
        "tab_attacks": "🗂️ Known Attacks",
        "tab_ip": "🌐 IP Scanner",
        "tab_dashboard": "📊 Dashboard",
        "tab_soc": "🧠 SOC Center",
        "tab_bookmarks": "📌 Bookmarks",
        "tab_threat": "🌍 Threat Feed",
        "security_analysis": "Security Log Analysis",
        "paste_log": "Paste your network log below for AI-powered security analysis.",
        "analyze": "Analyze Log",
        "risk_score": "Risk Score",
        "threat_score": "Threat Score",
        "confidence_score": "Confidence Score",
        "mitre_mapping": "MITRE ATT&CK Mapping",
        "attack_type": "Attack Type",
        "explanation": "Explanation",
        "solution": "Solution",
        "snort_rule": "Snort Rule",
        "recommendations": "Recommendations",
        "ioc": "Indicators of Compromise",
        "export_options": "Export Options",
        "pdf_report": "PDF Report",
        "json_export": "JSON Export",
        "csv_export": "CSV Export",
        "bookmark": "Bookmark Last Result",
        "analysis_complete": "Analysis complete!",
        "no_analyses": "No analyses yet. Run your first log analysis.",
        "no_incidents": "No incidents analyzed yet.",
        "chatbot_title": "AI SOC Copilot",
        "chatbot_desc": "Ask questions about security threats, MITRE ATT&CK, or remediation strategies.",
        "ask_question": "Ask a security question...",
        "send": "Send",
        "clear": "Clear",
        "known_attacks": "Known Attacks Database",
        "search_attack": "Search Attack",
        "risk_level": "Risk Level",
        "ip_scanner": "IP Scanner",
        "ip_address": "IP Address",
        "scan_ip": "Scan IP",
        "location": "Location",
        "country": "Country",
        "city": "City",
        "threat_assessment": "Threat Assessment",
        "status": "Status",
        "isp": "ISP",
        "dashboard": "SOC Dashboard",
        "risk_distribution": "Risk Distribution",
        "risk_by_attack": "Risk Score by Attack",
        "mitre_stats": "MITRE ATT&CK Statistics",
        "incident_history": "Incident History",
        "total_analyses": "Total Analyses",
        "high_risk": "High Risk",
        "medium_risk": "Medium Risk",
        "low_risk": "Low Risk",
        "no_investigations": "No investigations yet. Scan IP addresses.",
        "no_threat_intel_history": "No threat intelligence history yet. Scan IP addresses to build history.",
        "soc_center": "SOC Investigation Center",
        "latest_incident": "Latest Incident",
        "incident_timeline": "Incident Timeline",
        "kill_chain": "MITRE ATT&CK Kill Chain",
        "recommended_response": "Recommended Response",
        "simulate_attack": "Simulate Attack",
        "select_attack": "Select Attack",
        "bookmarks": "Bookmarked Incidents",
        "total_bookmarks": "Total bookmarks",
        "remove": "Remove",
        "clear_all": "Clear All Bookmarks",
        "no_bookmarks": "No bookmarks yet.",
        "threat_feed": "Threat Intelligence Feed",
        "threat_feed_desc": "Live threat intelligence from global sources",
        "active_threats": "Active Threats",
        "ransomware_campaigns": "Ransomware Campaigns",
        "critical_cves": "Critical CVEs",
        "malicious_ips": "Malicious IPs",
        "attacks_detected": "attacks detected",
        "footer": "NetGuard AI SOC — AI-Powered Security Operations Center",
        "ti_history": "Threat Intelligence History",
        "verdict": "Verdict",
        "threat_map": "Global Threat Map",
        "ti_results": "Threat Intelligence Results",
        "virustotal": "VirusTotal",
        "abuseipdb": "AbuseIPDB",
        "malicious_detections": "Malicious Detections",
        "suspicious_detections": "Suspicious Detections",
        "abuse_score": "Abuse Confidence Score",
        "reports_count": "Reports Count",
        "no_snort_rule": "Aucune règle Snort générée - Format de log invalide",
        "usage_type": "Usage Type",
        "ioc_scanner_label": "IOC (IP, Domain, URL, or File Hash)",
        "ioc_scanner_placeholder": "8.8.8.8, example.com, https://example.com, or a hash",
        "scan_ioc": "Scan IOC",
        "please_enter_ioc": "Please enter an IP, domain, URL, or hash to scan.",
        "validation_error": "Validation Error",
        "invalid_ip_error": "Invalid IP address format. Please enter a valid IPv4 or IPv6 address (e.g. 8.8.8.8).",
        "invalid_domain_error": "Invalid domain format. Please enter a valid domain name (e.g. example.com).",
        "invalid_url_error": "Invalid URL format. Please enter a valid URL starting with http:// or https://.",
        "invalid_hash_error": "Invalid hash format. Please enter a valid MD5 (32), SHA1 (40), or SHA256 (64) hexadecimal hash.",
        "invalid_gibberish_error": "The input does not appear to be a valid IP address, domain, URL, or hash. Please check your input and try again.",
        "detected_ioc_type": "Detected IOC Type",
        "ioc_type_ip": "IP Address",
        "ioc_type_domain": "Domain",
        "ioc_type_url": "URL",
        "ioc_type_hash": "File Hash",
        "domain_reputation": "Domain Reputation",
        "url_reputation": "URL Reputation",
        "hash_reputation": "File Hash Reputation",
        "suspicious_activity": "Suspicious Activity",
        "categorization": "Categorization",
        "votes_malicious": "Malicious Votes",
        "votes_harmless": "Harmless Votes",
        "file_type": "File Type",
        "file_names": "Known File Names",
        "last_analysis_stats": "Last Analysis Stats",
        "total_incidents": "Total Incidents",
        "total_threats": "Total Threats",
        "critical_risk": "Critical Risk",
        "avg_risk_score": "Avg Risk Score",
        "avg_threat_score": "Avg Threat Score",
        "avg_confidence": "Avg Confidence",
        "attack_distribution": "Attack Type Distribution",
        "attack_timeline": "Attack Timeline",
        "threat_score_trend": "Threat Score Trend",
        "top_source_ips": "Top Source IPs (Attackers)",
        "top_target_ips": "Top Target IPs (Victims)",
        "geo_analytics": "Geolocation Analytics",
        "top_countries": "Top Countries",
        "top_cities": "Top Cities",
        "top_isps": "Top ISPs",
        "detections": "Detections",
        "timeline_hourly": "Hourly",
        "timeline_daily": "Daily",
        "timeline_weekly": "Weekly",
        "timeline_monthly": "Monthly",
        "filter_by": "Filter Dashboard",
        "filter_date_from": "From Date",
        "filter_date_to": "To Date",
        "filter_attack": "Attack Type",
        "filter_risk": "Risk Level",
        "filter_mitre": "MITRE ID",
        "filter_src_ip": "Source IP",
        "filter_dst_ip": "Target IP",
        "all_values": "All",
        "apply_filters": "Apply Filters",
        "reset_filters": "Reset",
        "incident_table": "Incident Data Table",
        "single_incident_note": "Percentages are based on a single incident.",
        "no_dashboard_data": "No dashboard data available.",
        "export_chart_png": "Export Charts as PNG",
        "count": "Count",
        "percentage": "Percentage",
        "risk_score_col": "Risk Score",
        "threat_score_col": "Threat Score",
        "confidence_col": "Confidence Score",
        "date_col": "Date",
        "mitre_id_col": "MITRE ID",
        "attack_type_col": "Attack Type",
        "tab_cve": "🦠 CVE Intelligence",
        "tab_hunting": "🔎 Threat Hunting",
        "cve_info_title": "CVE Threat Intelligence",
        "cve_search_placeholder": "Enter a CVE ID (e.g. CVE-2024-4577)",
        "cve_lookup": "Lookup CVE",
        "cve_description": "Description",
        "cve_cvss_score": "CVSS Score",
        "cve_severity": "Severity",
        "cve_published": "Published Date",
        "cve_modified": "Last Modified Date",
        "cve_attack_vector": "Attack Vector",
        "cve_affected_products": "Affected Products",
        "cve_references": "Reference Links",
        "cve_not_found": "No information found for this CVE ID.",
        "cve_invalid": "Invalid CVE ID format. Example: CVE-2024-4577",
        "cve_detected_in_log": "CVE References Detected in Log",
        "exec_summary_title": "📋 Executive Summary",
        "exec_overview": "Incident Overview",
        "exec_assessment": "Threat Assessment",
        "exec_risk_summary": "Risk Level Summary",
        "exec_findings": "Key Findings",
        "exec_actions": "Recommended Actions",
        "latest_alerts": "🚨 Latest Alerts",
        "latest_alerts_desc": "Real-time feed of recently detected security events",
        "no_alerts": "No alerts yet. Analyze a log to populate the feed.",
        "alert_time": "Time",
        "alert_type": "Attack Type",
        "alert_severity": "Severity",
        "alert_risk_score": "Risk Score",
        "threat_hunting_title": "🔎 Threat Hunting Search",
        "threat_hunting_desc": "Search across incidents, threat intelligence, and IOC data",
        "search_placeholder": "Search by IP, Domain, URL, Hash, CVE ID, MITRE ID, Attack Type, or Risk Level",
        "search_button": "Search",
        "search_results": "Search Results",
        "no_search_results": "No matching results found.",
        "search_type_incident": "Incident",
        "search_type_ti": "Threat Intelligence",
        "search_type_ioc": "IOC Reputation",
        "ioc_stats_title": "📊 Advanced IOC Statistics",
        "total_iocs": "Total IOCs Extracted",
        "total_malicious_iocs": "Total Malicious IOCs",
        "total_suspicious_iocs": "Total Suspicious IOCs",
        "total_safe_iocs": "Total Safe IOCs",
        "ioc_breakdown_ips": "IP Addresses",
        "ioc_breakdown_domains": "Domains",
        "ioc_breakdown_urls": "URLs",
        "ioc_breakdown_hashes": "File Hashes",
        "reputation": "Reputation",
        "threat_level": "Threat Level",
        "detection_count": "Detection Count",
        "final_verdict": "Final Verdict",
        "export_charts": "Export Dashboard Charts",
        "export_png": "Export as PNG",
        "export_pdf": "Export as PDF",
        "export_unavailable": "Chart image export requires the 'kaleido' package. Exporting underlying data instead.",
        "chart_risk_distribution": "Risk Distribution",
        "chart_attack_distribution": "Attack Distribution",
        "chart_mitre_stats": "MITRE Statistics",
        "chart_threat_trends": "Threat Trends"
    },
    "fr": {
        "invalid_log": "Format de log invalide ou non reconnu",
        "unknown_attack": "Type d'attaque inconnu",
        "unrecognized_activity": "Activité non reconnue",
        "geolocation": "Géolocalisation des adresses IP investiguées",
        "no_geolocation_data": "Aucune donnée de géolocalisation disponible pour les IP investiguées. Scannez quelques IP pour remplir la carte.",
        "previous_investigations": "Investigations précédentes avec scores de risque et renseignement sur les menaces",
        "total_investigations": "Total des investigations",
        "no_investigations": "Aucune investigation pour le moment. Scannez des adresses IP.",
        "no_threat_intel_history": "Aucun historique de renseignement sur les menaces pour le moment. Scannez des adresses IP pour construire l'historique.",
        "analysis_failed": "L'analyse a échoué. Veuillez vérifier le format de votre log.",
        "scan_error": "Erreur de scan :",
        "bookmarked_success": "📌 Ajouté aux favoris !",
        "simulating": "Simulation de",
        "no_abuse_data": "Aucune donnée AbuseIPDB disponible pour cette IP",
        "please_enter_ip": "Veuillez entrer une adresse IP",
        "scan_error": "Erreur de scan :",
        "risk_justification": "Justification",
        "bookmarked_success": "📌 Ajouté aux favoris !",
        "simulating": "Simulation de",
        "no_vt_data": "Aucune donnée VirusTotal",
        "please_enter_ip": "Veuillez entrer une adresse IP",
        "ip_not_found": "IP non trouvée",
        "please_enter_log": "Veuillez entrer un log réseau à analyser.",
        "immediate_containment": "Confinement Immédiat - Isoler les systèmes affectés",
        "threat_hunting": "Chasse aux Menaces - Rechercher les IOCs",
        "ids_update": "Mise à jour IDS - Appliquer les nouvelles règles Snort",
        "post_incident": "Revue Post-Incident - Documenter et améliorer",
        "unknown": "Inconnu",
        "private_network": "Réseau Privé",
        "malicious": "Malveillant",
        "suspicious": "Suspect",
        "app_title": "NetGuard AI SOC",
        "app_subtitle": "Centre d'Opérations de Sécurité IA",
        "tab_analyze": "🔍 Analyser un Log",
        "tab_chatbot": "🤖 Assistant IA",
        "tab_attacks": "🗂️ Attaques Connues",
        "tab_ip": "🌐 Scanner IP",
        "tab_dashboard": "📊 Tableau de Bord",
        "tab_soc": "🧠 Centre SOC",
        "tab_bookmarks": "📌 Favoris",
        "tab_threat": "🌍 Flux de Menaces",
        "security_analysis": "Analyse des journaux de sécurité",
        "paste_log": "Collez votre log réseau ci-dessous pour une analyse IA.",
        "analyze": "Analyser le Log",
        "risk_score": "Score de Risque",
        "threat_score": "Score de Menace",
        "confidence_score": "Score de Confiance",
        "mitre_mapping": "Cartographie MITRE ATT&CK",
        "attack_type": "Type d'Attaque",
        "explanation": "Explication",
        "solution": "Solution",
        "snort_rule": "Règle Snort",
        "recommendations": "Recommandations",
        "ioc": "Indicateurs de Compromission",
        "export_options": "Options d'Export",
        "pdf_report": "Rapport PDF",
        "json_export": "Export JSON",
        "csv_export": "Export CSV",
        "bookmark": "Ajouter aux Favoris",
        "analysis_complete": "Analyse terminée !",
        "no_analyses": "Aucune analyse pour le moment. Lancez votre première analyse.",
        "no_incidents": "Aucun incident analysé pour le moment.",
        "chatbot_title": "Assistant SOC IA",
        "chatbot_desc": "Posez des questions sur les menaces, MITRE ATT&CK, ou les stratégies de remédiation.",
        "ask_question": "Posez une question...",
        "send": "Envoyer",
        "clear": "Effacer",
        "known_attacks": "Base de Connaissances des Attaques",
        "search_attack": "Rechercher une Attaque",
        "risk_level": "Niveau de Risque",
        "ip_scanner": "Scanner IP",
        "ip_address": "Adresse IP",
        "scan_ip": "Scanner IP",
        "location": "Localisation",
        "country": "Pays",
        "city": "Ville",
        "threat_assessment": "Évaluation des Menaces",
        "status": "Statut",
        "isp": "FAI",
        "dashboard": "Tableau de Bord SOC",
        "risk_distribution": "Distribution des Risques",
        "risk_by_attack": "Score de Risque par Attaque",
        "mitre_stats": "Statistiques MITRE ATT&CK",
        "incident_history": "Historique des Incidents",
        "total_analyses": "Total Analyses",
        "high_risk": "Risque Élevé",
        "medium_risk": "Risque Moyen",
        "low_risk": "Risque Faible",
        "soc_center": "Centre d'Investigation SOC",
        "latest_incident": "Dernier Incident",
        "incident_timeline": "Chronologie de l'Incident",
        "kill_chain": "Chaîne d'Attaque MITRE ATT&CK",
        "recommended_response": "Réponse Recommandée",
        "simulate_attack": "Simuler une Attaque",
        "select_attack": "Sélectionner une Attaque",
        "bookmarks": "Incidents Favoris",
        "total_bookmarks": "Total des favoris",
        "remove": "Supprimer",
        "clear_all": "Effacer tous les favoris",
        "no_bookmarks": "Aucun favori pour le moment.",
        "threat_feed": "Flux de Renseignement sur les Menaces",
        "threat_feed_desc": "Renseignement sur les menaces en temps réel",
        "active_threats": "Menaces Actives",
        "ransomware_campaigns": "Campagnes Ransomware",
        "critical_cves": "CVE Critiques",
        "malicious_ips": "IP Malveillantes",
        "attacks_detected": "attaques détectées",
        "footer": "NetGuard AI SOC — Centre d'Opérations de Sécurité IA",
        "ti_history": "Historique des Renseignement sur les Menaces",
        "verdict": "Verdict",
        "scan_error": "Erreur de scan :",
        "bookmarked_success": "📌 Ajouté aux favoris !",
        "simulating": "Simulation de",
        "please_enter_ip": "Veuillez entrer une adresse IP",
        "ip_not_found": "IP non trouvée",
        "threat_map": "Carte Mondiale des Menaces",
        "ti_results": "Résultats des Renseignement sur les Menaces",
        "virustotal": "VirusTotal",
        "abuseipdb": "AbuseIPDB",
        "ip_not_found": "IP non trouvée",
        "malicious_detections": "Détections Malveillantes",
        "suspicious_detections": "Détections Suspectes",
        "abuse_score": "Score de Confiance d'Abus",
        "reports_count": "Nombre de Rapports",
        "no_snort_rule": "Aucune règle Snort générée - Format de log invalide",
        "usage_type": "Type d'Utilisation",
        "ioc_scanner_label": "IOC (IP, Domaine, URL ou Hash de fichier)",
        "ioc_scanner_placeholder": "8.8.8.8, example.com, https://example.com, ou un hash",
        "scan_ioc": "Analyser l'IOC",
        "please_enter_ioc": "Veuillez entrer une IP, un domaine, une URL ou un hash à analyser.",
        "validation_error": "Erreur de Validation",
        "invalid_ip_error": "Format d'adresse IP invalide. Veuillez entrer une adresse IPv4 ou IPv6 valide (ex: 8.8.8.8).",
        "invalid_domain_error": "Format de domaine invalide. Veuillez entrer un nom de domaine valide (ex: example.com).",
        "invalid_url_error": "Format d'URL invalide. Veuillez entrer une URL valide commençant par http:// ou https://.",
        "invalid_hash_error": "Format de hash invalide. Veuillez entrer un hash hexadécimal MD5 (32), SHA1 (40) ou SHA256 (64) valide.",
        "invalid_gibberish_error": "L'entrée ne semble pas être une adresse IP, un domaine, une URL ou un hash valide. Veuillez vérifier votre saisie et réessayer.",
        "detected_ioc_type": "Type d'IOC Détecté",
        "ioc_type_ip": "Adresse IP",
        "ioc_type_domain": "Domaine",
        "ioc_type_url": "URL",
        "ioc_type_hash": "Hash de Fichier",
        "domain_reputation": "Réputation du Domaine",
        "url_reputation": "Réputation de l'URL",
        "hash_reputation": "Réputation du Hash de Fichier",
        "suspicious_activity": "Activité Suspecte",
        "categorization": "Catégorisation",
        "votes_malicious": "Votes Malveillants",
        "votes_harmless": "Votes Inoffensifs",
        "file_type": "Type de Fichier",
        "file_names": "Noms de Fichiers Connus",
        "last_analysis_stats": "Statistiques de la Dernière Analyse",
        "total_incidents": "Total Incidents",
        "total_threats": "Total Menaces",
        "critical_risk": "Risque Critique",
        "avg_risk_score": "Score Risque Moyen",
        "avg_threat_score": "Score Menace Moyen",
        "avg_confidence": "Confiance Moyenne",
        "attack_distribution": "Distribution des Types d'Attaques",
        "attack_timeline": "Chronologie des Attaques",
        "threat_score_trend": "Évolution des Scores de Menace",
        "top_source_ips": "Top IPs Sources (Attaquants)",
        "top_target_ips": "Top IPs Cibles (Victimes)",
        "geo_analytics": "Analyses Géographiques",
        "top_countries": "Top Pays",
        "top_cities": "Top Villes",
        "top_isps": "Top FAI",
        "detections": "Détections",
        "timeline_hourly": "Par Heure",
        "timeline_daily": "Par Jour",
        "timeline_weekly": "Par Semaine",
        "timeline_monthly": "Par Mois",
        "filter_by": "Filtrer le Tableau de Bord",
        "filter_date_from": "Date Début",
        "filter_date_to": "Date Fin",
        "filter_attack": "Type d'Attaque",
        "filter_risk": "Niveau de Risque",
        "filter_mitre": "ID MITRE",
        "filter_src_ip": "IP Source",
        "filter_dst_ip": "IP Cible",
        "all_values": "Tous",
        "apply_filters": "Appliquer",
        "reset_filters": "Réinitialiser",
        "incident_table": "Table des Incidents",
        "single_incident_note": "Les pourcentages sont basés sur un seul incident.",
        "no_dashboard_data": "Aucune donnée disponible pour le tableau de bord.",
        "export_chart_png": "Exporter les Graphiques en PNG",
        "count": "Nombre",
        "percentage": "Pourcentage",
        "risk_score_col": "Score de Risque",
        "threat_score_col": "Score de Menace",
        "confidence_col": "Score de Confiance",
        "date_col": "Date",
        "mitre_id_col": "ID MITRE",
        "attack_type_col": "Type d'Attaque",
        "tab_cve": "🦠 Intelligence CVE",
        "tab_hunting": "🔎 Chasse aux Menaces",
        "cve_info_title": "Renseignement sur la Menace CVE",
        "cve_search_placeholder": "Entrez un identifiant CVE (ex. CVE-2024-4577)",
        "cve_lookup": "Rechercher CVE",
        "cve_description": "Description",
        "cve_cvss_score": "Score CVSS",
        "cve_severity": "Gravité",
        "cve_published": "Date de Publication",
        "cve_modified": "Dernière Modification",
        "cve_attack_vector": "Vecteur d'Attaque",
        "cve_affected_products": "Produits Affectés",
        "cve_references": "Liens de Référence",
        "cve_not_found": "Aucune information trouvée pour cet identifiant CVE.",
        "cve_invalid": "Format d'identifiant CVE invalide. Exemple : CVE-2024-4577",
        "cve_detected_in_log": "Références CVE Détectées dans le Journal",
        "exec_summary_title": "📋 Résumé Exécutif",
        "exec_overview": "Aperçu de l'Incident",
        "exec_assessment": "Évaluation de la Menace",
        "exec_risk_summary": "Résumé du Niveau de Risque",
        "exec_findings": "Conclusions Clés",
        "exec_actions": "Actions Recommandées",
        "latest_alerts": "🚨 Dernières Alertes",
        "latest_alerts_desc": "Flux en temps réel des événements de sécurité récemment détectés",
        "no_alerts": "Aucune alerte pour le moment. Analysez un journal pour alimenter le flux.",
        "alert_time": "Heure",
        "alert_type": "Type d'Attaque",
        "alert_severity": "Gravité",
        "alert_risk_score": "Score de Risque",
        "threat_hunting_title": "🔎 Recherche de Chasse aux Menaces",
        "threat_hunting_desc": "Recherchez dans les incidents, les renseignements sur les menaces et les données IOC",
        "search_placeholder": "Rechercher par IP, Domaine, URL, Hash, ID CVE, ID MITRE, Type d'Attaque ou Niveau de Risque",
        "search_button": "Rechercher",
        "search_results": "Résultats de Recherche",
        "no_search_results": "Aucun résultat correspondant trouvé.",
        "search_type_incident": "Incident",
        "search_type_ti": "Renseignement sur les Menaces",
        "search_type_ioc": "Réputation IOC",
        "ioc_stats_title": "📊 Statistiques Avancées des IOC",
        "total_iocs": "Total des IOC Extraits",
        "total_malicious_iocs": "Total des IOC Malveillants",
        "total_suspicious_iocs": "Total des IOC Suspects",
        "total_safe_iocs": "Total des IOC Sûrs",
        "ioc_breakdown_ips": "Adresses IP",
        "ioc_breakdown_domains": "Domaines",
        "ioc_breakdown_urls": "URLs",
        "ioc_breakdown_hashes": "Empreintes de Fichiers",
        "reputation": "Réputation",
        "threat_level": "Niveau de Menace",
        "detection_count": "Nombre de Détections",
        "final_verdict": "Verdict Final",
        "export_charts": "Exporter les Graphiques du Tableau de Bord",
        "export_png": "Exporter en PNG",
        "export_pdf": "Exporter en PDF",
        "export_unavailable": "L'export d'image de graphique nécessite le paquet 'kaleido'. Export des données sous-jacentes à la place.",
        "chart_risk_distribution": "Distribution des Risques",
        "chart_attack_distribution": "Distribution des Attaques",
        "chart_mitre_stats": "Statistiques MITRE",
        "chart_threat_trends": "Tendances des Menaces"
    },
    "ar": { 
        "no_snort_rule": "لا توجد قاعدة Snort - تنسيق سجل غير صالح",    
        "invalid_log": "تنسيق سجل غير صالح أو غير معروف",
        "unknown_attack": "نوع هجوم غير معروف",
        "unrecognized_activity": "نشاط غير معروف", 
        "no_threat_intel_history": "لا يوجد سجل لمعلومات التهديدات حتى الآن. قم بمسح عناوين IP لبناء السجل.",
        "geolocation": "الموقع الجغرافي لعناوين IP التي تم التحقيق فيها",
        "no_geolocation_data": "لا تتوفر بيانات الموقع الجغرافي للعناوين التي تم التحقيق فيها. قم بمسح بعض العناوين لملء الخريطة.",
        "previous_investigations": "التحقيقات السابقة مع درجات المخاطر ومعلومات التهديدات",
        "total_investigations": "إجمالي التحقيقات", 
        "analysis_failed": "فشل التحليل. يرجى التحقق من تنسيق السجل.",
        "scan_error": "خطأ في المسح:",
        "risk_justification": "مبرر المخاطرة",
        "bookmarked_success": "📌 تم الحفظ في الإشارات!",
        "simulating": "محاكاة",
        "no_vt_data": "لا توجد بيانات VirusTotal",
        "please_enter_ip": "الرجاء إدخال عنوان IP",
        "ip_not_found": "لم يتم العثور على IP",
        "scan_error": "خطأ في المسح:",
        "bookmarked_success": "📌 تم الحفظ في الإشارات!",
        "simulating": "محاكاة",
        "no_abuse_data": "لا توجد بيانات AbuseIPDB متاحة لهذا العنوان",
        "no_investigations": "لا توجد تحقيقات حالياً. قم بمسح عناوين IP.",
        "please_enter_ip": "الرجاء إدخال عنوان IP",
        "ip_not_found": "لم يتم العثور على IP",     
        "description": "الوصف",
        "please_enter_log": "الرجاء إدخال سجل شبكة للتحليل.",
        "immediate_containment": "الاحتواء الفوري - عزل الأنظمة المتضررة",
        "threat_hunting": "صيد التهديدات - البحث عن مؤشرات الاختراق",
        "ids_update": "تحديث IDS - تطبيق قواعد Snort الجديدة",
        "post_incident": "مراجعة ما بعد الحادث - التوثيق والتحسين",
        "unknown": "غير معروف",
        "private_network": "شبكة خاصة",
        "malicious": "خبيث",
        "suspicious": "مشبوه",                                                                                                                                  
        "app_title": "نت جارد AI - مركز العمليات الأمني",
        "app_subtitle": "مركز عمليات أمني مدعوم بالذكاء الاصطناعي",
        "tab_analyze": "🔍 تحليل السجل",
        "tab_chatbot": "🤖 المساعد الذكي",
        "tab_attacks": "🗂️ الهجمات المعروفة",
        "tab_ip": "🌐 فحص IP",
        "tab_dashboard": "📊 لوحة التحكم",
        "tab_soc": "🧠 مركز العمليات",
        "tab_bookmarks": "📌 الإشارات المرجعية",
        "tab_threat": "🌍 موجز التهديدات",
        "security_analysis": "تحليل سجلات الأمان",
        "paste_log": "الصق سجل الشبكة أدناه للتحليل بالذكاء الاصطناعي.",
        "analyze": "تحليل السجل",
        "risk_score": "درجة المخاطر",
        "threat_score": "درجة التهديد",
        "confidence_score": "درجة الثقة",
        "mitre_mapping": "تقنيات MITRE ATT&CK",
        "attack_type": "نوع الهجوم",
        "explanation": "شرح الحادث",
        "solution": "الحل المقترح",
        "snort_rule": "قاعدة Snort",
        "recommendations": "التوصيات الأمنية",
        "ioc": "مؤشرات الاختراق",
        "export_options": "خيارات التصدير",
        "pdf_report": "تقرير PDF",
        "json_export": "تصدير JSON",
        "csv_export": "تصدير CSV",
        "bookmark": "حفظ في الإشارات",
        "analysis_complete": "اكتمل التحليل!",
        "no_analyses": "لا توجد تحليلات بعد. قم بتشغيل أول تحليل.",
        "no_incidents": "لم يتم تحليل أي حوادث بعد.",
        "chatbot_title": "المساعد الأمني",
        "chatbot_desc": "اسأل عن التهديدات الأمنية وتقنيات MITRE ATT&CK.",
        "ask_question": "اطرح سؤالاً...",
        "send": "إرسال",
        "clear": "مسح",
        "known_attacks": "قاعدة بيانات الهجمات المعروفة",
        "search_attack": "بحث عن هجوم",
        "risk_level": "مستوى الخطورة",
        "ip_scanner": "فحص العناوين",
        "ip_address": "عنوان IP",
        "scan_ip": "فحص IP",
        "location": "الموقع",
        "country": "الدولة",
        "city": "المدينة",
        "threat_assessment": "تقييم التهديد",
        "status": "الحالة",
        "isp": "مزود الخدمة",
        "dashboard": "لوحة تحكم SOC",
        "risk_distribution": "توزيع المخاطر",
        "risk_by_attack": "درجة المخاطر حسب الهجوم",
        "mitre_stats": "إحصائيات MITRE ATT&CK",
        "incident_history": "سجل الحوادث",
        "total_analyses": "إجمالي التحليلات",
        "high_risk": "خطر عالٍ",
        "medium_risk": "خطر متوسط",
        "low_risk": "خطر منخفض",
        "soc_center": "مركز التحقيق SOC",
        "latest_incident": "آخر حادث",
        "incident_timeline": "الخط الزمني للحادث",
        "kill_chain": "سلسلة الهجوم MITRE ATT&CK",
        "recommended_response": "الاستجابة الموصى بها",
        "simulate_attack": "محاكاة هجوم",
        "select_attack": "اختر هجوماً",
        "bookmarks": "الحوادث المحفوظة",
        "total_bookmarks": "إجمالي الإشارات",
        "remove": "حذف",
        "clear_all": "مسح جميع الإشارات",
        "no_bookmarks": "لا توجد إشارات حالياً.",
        "threat_feed": "موجز معلومات التهديدات",
        "threat_feed_desc": "معلومات حية عن التهديدات من مصادر عالمية",
        "active_threats": "تهديدات نشطة",
        "ransomware_campaigns": "حملات الفدية",
        "critical_cves": "ثغرات حرجة",
        "malicious_ips": "عناوين خبيثة",
        "attacks_detected": "هجوماً مكتشفاً",
        "footer": "نت جارد AI - مركز عمليات أمني مدعوم بالذكاء الاصطناعي",
        "ti_history": "سجل معلومات التهديدات",
        "verdict": "الحكم",
        "threat_map": "خريطة التهديدات العالمية",
        "ti_results": "نتائج معلومات التهديدات",
        "virustotal": "فيروس توتال",
        "abuseipdb": "AbuseIPDB",
        "malicious_detections": "اكتشافات خبيثة",
        "suspicious_detections": "اكتشافات مشبوهة",
        "abuse_score": "درجة ثقة الإساءة",
        "reports_count": "عدد التقارير",
        "usage_type": "نوع الاستخدام",
        "scan_error": "خطأ في المسح:",
        "bookmarked_success": "📌 تم الحفظ في الإشارات!",
        "simulating": "محاكاة",
        "please_enter_ip": "الرجاء إدخال عنوان IP",
        "ip_not_found": "لم يتم العثور على IP",
        "ioc_scanner_label": "مؤشر اختراق (IP أو نطاق أو رابط أو بصمة ملف)",
        "ioc_scanner_placeholder": "8.8.8.8 أو example.com أو https://example.com أو بصمة ملف",
        "scan_ioc": "فحص المؤشر",
        "please_enter_ioc": "الرجاء إدخال عنوان IP أو نطاق أو رابط أو بصمة ملف للفحص.",
        "validation_error": "خطأ في التحقق",
        "invalid_ip_error": "صيغة عنوان IP غير صالحة. يرجى إدخال عنوان IPv4 أو IPv6 صالح (مثال: 8.8.8.8).",
        "invalid_domain_error": "صيغة النطاق غير صالحة. يرجى إدخال اسم نطاق صالح (مثال: example.com).",
        "invalid_url_error": "صيغة الرابط غير صالحة. يرجى إدخال رابط صالح يبدأ بـ http:// أو https://.",
        "invalid_hash_error": "صيغة البصمة غير صالحة. يرجى إدخال بصمة MD5 (32) أو SHA1 (40) أو SHA256 (64) بصيغة سداسية عشرية صحيحة.",
        "invalid_gibberish_error": "لا يبدو أن المدخل عنوان IP أو نطاق أو رابط أو بصمة ملف صالحة. يرجى التحقق من إدخالك والمحاولة مرة أخرى.",
        "detected_ioc_type": "نوع المؤشر المكتشف",
        "ioc_type_ip": "عنوان IP",
        "ioc_type_domain": "نطاق",
        "ioc_type_url": "رابط",
        "ioc_type_hash": "بصمة ملف",
        "domain_reputation": "سمعة النطاق",
        "url_reputation": "سمعة الرابط",
        "hash_reputation": "سمعة بصمة الملف",
        "suspicious_activity": "نشاط مشبوه",
        "categorization": "التصنيف",
        "votes_malicious": "أصوات ضارة",
        "votes_harmless": "أصوات غير ضارة",
        "file_type": "نوع الملف",
        "file_names": "أسماء الملفات المعروفة",
        "last_analysis_stats": "إحصائيات آخر تحليل",
        "total_incidents": "إجمالي الحوادث",
        "total_threats": "إجمالي التهديدات",
        "critical_risk": "خطر حرج",
        "avg_risk_score": "متوسط درجة المخاطر",
        "avg_threat_score": "متوسط درجة التهديد",
        "avg_confidence": "متوسط الثقة",
        "attack_distribution": "توزيع أنواع الهجمات",
        "attack_timeline": "الجدول الزمني للهجمات",
        "threat_score_trend": "تطور درجات التهديد",
        "top_source_ips": "أبرز عناوين IP المصدر (المهاجمون)",
        "top_target_ips": "أبرز عناوين IP الهدف (الضحايا)",
        "geo_analytics": "تحليلات جغرافية",
        "top_countries": "أبرز الدول",
        "top_cities": "أبرز المدن",
        "top_isps": "أبرز مزودي الخدمة",
        "detections": "اكتشافات",
        "timeline_hourly": "بالساعة",
        "timeline_daily": "بالأيام",
        "timeline_weekly": "بالأسابيع",
        "timeline_monthly": "بالأشهر",
        "filter_by": "تصفية لوحة التحكم",
        "filter_date_from": "من تاريخ",
        "filter_date_to": "إلى تاريخ",
        "filter_attack": "نوع الهجوم",
        "filter_risk": "مستوى الخطر",
        "filter_mitre": "رقم MITRE",
        "filter_src_ip": "عنوان IP المصدر",
        "filter_dst_ip": "عنوان IP الهدف",
        "all_values": "الكل",
        "apply_filters": "تطبيق",
        "reset_filters": "إعادة تعيين",
        "incident_table": "جدول بيانات الحوادث",
        "single_incident_note": "النسب المئوية مبنية على حادثة واحدة فقط.",
        "no_dashboard_data": "لا توجد بيانات متاحة للوحة التحكم.",
        "export_chart_png": "تصدير الرسوم البيانية بصيغة PNG",
        "count": "العدد",
        "percentage": "النسبة المئوية",
        "risk_score_col": "درجة المخاطر",
        "threat_score_col": "درجة التهديد",
        "confidence_col": "درجة الثقة",
        "date_col": "التاريخ",
        "mitre_id_col": "رقم MITRE",
        "attack_type_col": "نوع الهجوم",
        "tab_cve": "🦠 معلومات CVE",
        "tab_hunting": "🔎 اصطياد التهديدات",
        "cve_info_title": "معلومات تهديد CVE",
        "cve_search_placeholder": "أدخل رقم CVE (مثال: CVE-2024-4577)",
        "cve_lookup": "بحث CVE",
        "cve_description": "الوصف",
        "cve_cvss_score": "درجة CVSS",
        "cve_severity": "الخطورة",
        "cve_published": "تاريخ النشر",
        "cve_modified": "تاريخ آخر تعديل",
        "cve_attack_vector": "ناقل الهجوم",
        "cve_affected_products": "المنتجات المتأثرة",
        "cve_references": "روابط مرجعية",
        "cve_not_found": "لم يتم العثور على معلومات لهذا رقم CVE.",
        "cve_invalid": "صيغة رقم CVE غير صحيحة. مثال: CVE-2024-4577",
        "cve_detected_in_log": "مراجع CVE المكتشفة في السجل",
        "exec_summary_title": "📋 الملخص التنفيذي",
        "exec_overview": "نظرة عامة على الحادث",
        "exec_assessment": "تقييم التهديد",
        "exec_risk_summary": "ملخص مستوى الخطورة",
        "exec_findings": "النتائج الرئيسية",
        "exec_actions": "الإجراءات الموصى بها",
        "latest_alerts": "🚨 آخر التنبيهات",
        "latest_alerts_desc": "تغذية مباشرة لأحداث الأمان المكتشفة مؤخراً",
        "no_alerts": "لا توجد تنبيهات حالياً. قم بتحليل سجل لتغذية القائمة.",
        "alert_time": "الوقت",
        "alert_type": "نوع الهجوم",
        "alert_severity": "الخطورة",
        "alert_risk_score": "درجة الخطورة",
        "threat_hunting_title": "🔎 بحث اصطياد التهديدات",
        "threat_hunting_desc": "البحث عبر الحوادث ومعلومات التهديدات وبيانات IOC",
        "search_placeholder": "البحث بعنوان IP أو دومين أو رابط أو هاش أو رقم CVE أو رقم MITRE أو نوع الهجوم أو مستوى الخطورة",
        "search_button": "بحث",
        "search_results": "نتائج البحث",
        "no_search_results": "لم يتم العثور على نتائج مطابقة.",
        "search_type_incident": "حادثة",
        "search_type_ti": "معلومات التهديدات",
        "search_type_ioc": "سمعة IOC",
        "ioc_stats_title": "📊 إحصائيات IOC المتقدمة",
        "total_iocs": "إجمالي مؤشرات الاختراق المستخرجة",
        "total_malicious_iocs": "إجمالي المؤشرات الخبيثة",
        "total_suspicious_iocs": "إجمالي المؤشرات المشتبه بها",
        "total_safe_iocs": "إجمالي المؤشرات الآمنة",
        "ioc_breakdown_ips": "عناوين IP",
        "ioc_breakdown_domains": "النطاقات",
        "ioc_breakdown_urls": "الروابط",
        "ioc_breakdown_hashes": "بصمات الملفات",
        "reputation": "السمعة",
        "threat_level": "مستوى التهديد",
        "detection_count": "عدد الاكتشافات",
        "final_verdict": "الحكم النهائي",
        "export_charts": "تصدير رسوم لوحة التحكم",
        "export_png": "تصدير بصيغة PNG",
        "export_pdf": "تصدير بصيغة PDF",
        "export_unavailable": "يتطلب تصدير صور الرسوم البيانية حزمة 'kaleido'. سيتم تصدير البيانات الأساسية بدلاً من ذلك.",
        "chart_risk_distribution": "توزيع المخاطر",
        "chart_attack_distribution": "توزيع الهجمات",
        "chart_mitre_stats": "إحصائيات MITRE",
        "chart_threat_trends": "اتجاهات التهديدات"
    }
}

# ============================================================
# CONTENT TRANSLATIONS
# ============================================================

CONTENT_TRANSLATIONS = {
    "en": {
        "risk_level_high": "High",
        "risk_level_medium": "Medium", 
        "risk_level_low": "Low",
        "severity_critical": "Critical",
        "severity_high": "High",
        "severity_medium": "Medium",
        "severity_low": "Low"
    },
    "fr": {
        "risk_level_high": "Élevé",
        "risk_level_medium": "Moyen",
        "risk_level_low": "Faible",
        "severity_critical": "Critique",
        "severity_high": "Élevé",
        "severity_medium": "Moyen",
        "severity_low": "Faible"
    },
    "ar": {
        "risk_level_high": "عالي",
        "risk_level_medium": "متوسط",
        "risk_level_low": "منخفض",
        "severity_critical": "حرج",
        "severity_high": "عالي",
        "severity_medium": "متوسط",
        "severity_low": "منخفض"
    }
}

RISK_COLORS = {
    "HIGH": "#EF4444",
    "MEDIUM": "#F59E0B", 
    "LOW": "#10B981",
    "CRITICAL": "#DC2626"
}

# ============================================================
# THREAT INTELLIGENCE SERVICE (ENHANCED WITH CACHING)
# ============================================================

class ThreatIntelService:
    """Threat Intelligence service with VirusTotal and AbuseIPDB with caching"""
    
    # Cache for API results to avoid duplicate requests
    _vt_cache: Dict[str, Dict] = {}
    _abuse_cache: Dict[str, Dict] = {}
    _cache_ttl = timedelta(hours=1)  # Cache for 1 hour
    
    @classmethod
    def _is_cache_valid(cls, cache_entry: Dict) -> bool:
        if not cache_entry or "timestamp" not in cache_entry:
            return False
        return datetime.datetime.now() - cache_entry["timestamp"] < cls._cache_ttl
    
    @classmethod
    def check_virustotal_ip(cls, ip: str) -> Optional[Dict]:
        if not VT_API_KEY:
            return None
        
        # Check cache
        if ip in cls._vt_cache and cls._is_cache_valid(cls._vt_cache[ip]):
            return cls._vt_cache[ip].get("data")
        
        try:
            url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
            headers = {"x-apikey": VT_API_KEY}
            response = requests.get(url, headers=headers, timeout=10)
            if response.status_code == 200:
                data = response.json()
                attrs = data.get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                result = {
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                    "country": attrs.get("country", "Unknown"),
                    "as_owner": attrs.get("as_owner", "Unknown"),
                    "reputation": attrs.get("reputation", 0),
                    "source": "VirusTotal"
                }
                cls._vt_cache[ip] = {"data": result, "timestamp": datetime.datetime.now()}
                return result
        except:
            pass
        return None
    
    @classmethod
    def check_abuseipdb(cls, ip: str) -> Optional[Dict]:
        if not ABUSEIPDB_API_KEY:
            return None
        
        # Check cache
        if ip in cls._abuse_cache and cls._is_cache_valid(cls._abuse_cache[ip]):
            return cls._abuse_cache[ip].get("data")
        
        try:
            url = "https://api.abuseipdb.com/api/v2/check"
            headers = {"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}
            params = {"ipAddress": ip, "maxAgeInDays": 90, "verbose": True}
            response = requests.get(url, headers=headers, params=params, timeout=10)
            if response.status_code == 200:
                data = response.json().get("data", {})
                result = {
                    "abuse_score": data.get("abuseConfidenceScore", 0),
                    "total_reports": data.get("totalReports", 0),
                    "country": data.get("countryCode", "Unknown"),
                    "country_name": data.get("countryName", "Unknown"),
                    "isp": data.get("isp", "Unknown"),
                    "domain": data.get("domain", "Unknown"),
                    "usage_type": data.get("usageType", "Unknown"),
                    "is_public": data.get("isPublic", False),
                    "source": "AbuseIPDB"
                }
                cls._abuse_cache[ip] = {"data": result, "timestamp": datetime.datetime.now()}
                return result
        except:
            pass
        return None
    
    @classmethod
    def get_full_threat_intel(cls, ip: str) -> Dict:
        """Get combined threat intelligence from all sources"""
        vt_result = cls.check_virustotal_ip(ip)
        abuse_result = cls.check_abuseipdb(ip)
        
        return {
            "ip": ip,
            "virustotal": vt_result,
            "abuseipdb": abuse_result,
            "timestamp": datetime.datetime.now().isoformat()
        }

    @classmethod
    def check_virustotal_domain(cls, domain: str) -> Optional[Dict]:
        """Check a domain's reputation via VirusTotal."""
        if not VT_API_KEY:
            return None

        cache_key = f"domain:{domain}"
        if cache_key in cls._vt_cache and cls._is_cache_valid(cls._vt_cache[cache_key]):
            return cls._vt_cache[cache_key].get("data")

        try:
            url = f"https://www.virustotal.com/api/v3/domains/{domain}"
            headers = {"x-apikey": VT_API_KEY}
            response = requests.get(url, headers=headers, timeout=10)
            if response.status_code == 200:
                data = response.json()
                attrs = data.get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                categories = attrs.get("categories", {})
                result = {
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                    "reputation": attrs.get("reputation", 0),
                    "categories": categories,
                    "source": "VirusTotal"
                }
                cls._vt_cache[cache_key] = {"data": result, "timestamp": datetime.datetime.now()}
                return result
        except:
            pass
        return None

    @classmethod
    def check_virustotal_url(cls, target_url: str) -> Optional[Dict]:
        """Check a URL's reputation via VirusTotal (uses VT's URL identifier - base64 without padding)."""
        if not VT_API_KEY:
            return None

        cache_key = f"url:{target_url}"
        if cache_key in cls._vt_cache and cls._is_cache_valid(cls._vt_cache[cache_key]):
            return cls._vt_cache[cache_key].get("data")

        try:
            import base64
            url_id = base64.urlsafe_b64encode(target_url.encode()).decode().strip("=")
            api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
            headers = {"x-apikey": VT_API_KEY}
            response = requests.get(api_url, headers=headers, timeout=10)
            if response.status_code == 200:
                data = response.json()
                attrs = data.get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                result = {
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                    "reputation": attrs.get("reputation", 0),
                    "categories": attrs.get("categories", {}),
                    "final_url": attrs.get("last_final_url", target_url),
                    "source": "VirusTotal"
                }
                cls._vt_cache[cache_key] = {"data": result, "timestamp": datetime.datetime.now()}
                return result
        except:
            pass
        return None

    @classmethod
    def check_virustotal_hash(cls, file_hash: str) -> Optional[Dict]:
        """Check a file hash's reputation via VirusTotal."""
        if not VT_API_KEY:
            return None

        cache_key = f"hash:{file_hash.lower()}"
        if cache_key in cls._vt_cache and cls._is_cache_valid(cls._vt_cache[cache_key]):
            return cls._vt_cache[cache_key].get("data")

        try:
            url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
            headers = {"x-apikey": VT_API_KEY}
            response = requests.get(url, headers=headers, timeout=10)
            if response.status_code == 200:
                data = response.json()
                attrs = data.get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                result = {
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                    "reputation": attrs.get("reputation", 0),
                    "type_description": attrs.get("type_description", "Unknown"),
                    "names": attrs.get("names", []),
                    "md5": attrs.get("md5", ""),
                    "sha1": attrs.get("sha1", ""),
                    "sha256": attrs.get("sha256", ""),
                    "source": "VirusTotal"
                }
                cls._vt_cache[cache_key] = {"data": result, "timestamp": datetime.datetime.now()}
                return result
        except:
            pass
        return None

# ============================================================
# CVE THREAT INTELLIGENCE SERVICE (NEW - NVD API)
# ============================================================

class CVEIntelService:
    """Retrieve CVE threat intelligence from the NVD (NIST) public API"""

    _cve_cache: Dict[str, Dict] = {}
    _cache_ttl = timedelta(hours=6)

    @classmethod
    def _is_cache_valid(cls, cache_entry: Dict) -> bool:
        if not cache_entry or "timestamp" not in cache_entry:
            return False
        return datetime.datetime.now() - cache_entry["timestamp"] < cls._cache_ttl

    @classmethod
    def _severity_from_score(cls, score: Optional[float]) -> str:
        if score is None:
            return "UNKNOWN"
        if score >= 9.0:
            return "CRITICAL"
        if score >= 7.0:
            return "HIGH"
        if score >= 4.0:
            return "MEDIUM"
        if score > 0:
            return "LOW"
        return "UNKNOWN"

    @classmethod
    def get_cve_info(cls, cve_id: str) -> Optional[Dict]:
        """Fetch CVE details (description, CVSS, severity, dates, attack vector, refs)."""
        cve_id = cve_id.strip().upper()
        if not re.match(r'^CVE-\d{4}-\d{4,}$', cve_id):
            return None

        if cve_id in cls._cve_cache and cls._is_cache_valid(cls._cve_cache[cve_id]):
            return cls._cve_cache[cve_id].get("data")

        try:
            url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
            params = {"cveId": cve_id}
            response = requests.get(url, params=params, timeout=12)
            if response.status_code != 200:
                return None

            data = response.json()
            vulns = data.get("vulnerabilities", [])
            if not vulns:
                return None

            cve_data = vulns[0].get("cve", {})

            descriptions = {}
            for desc in cve_data.get("descriptions", []):
                lang = desc.get("lang", "en")
                descriptions[lang] = desc.get("value", "")

            cvss_score = None
            attack_vector = "Unknown"
            metrics = cve_data.get("metrics", {})
            for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                if key in metrics and metrics[key]:
                    metric = metrics[key][0]
                    cvss_data = metric.get("cvssData", {})
                    cvss_score = cvss_data.get("baseScore")
                    attack_vector = cvss_data.get("attackVector", cvss_data.get("accessVector", "Unknown"))
                    break

            severity = cls._severity_from_score(cvss_score)

            affected_products = []
            for config in cve_data.get("configurations", []):
                for node in config.get("nodes", []):
                    for cpe_match in node.get("cpeMatch", []):
                        if cpe_match.get("vulnerable") and cpe_match.get("criteria"):
                            affected_products.append(cpe_match["criteria"])
            affected_products = list(dict.fromkeys(affected_products))[:10]

            references = [ref.get("url") for ref in cve_data.get("references", []) if ref.get("url")]
            references = references[:8]

            result = {
                "cve_id": cve_id,
                "description": descriptions.get("en", "No description available."),
                "cvss_score": cvss_score,
                "severity": severity,
                "published_date": cve_data.get("published", "Unknown"),
                "last_modified_date": cve_data.get("lastModified", "Unknown"),
                "attack_vector": attack_vector,
                "affected_products": affected_products,
                "references": references,
                "source": "NVD"
            }

            cls._cve_cache[cve_id] = {"data": result, "timestamp": datetime.datetime.now()}
            return result
        except Exception:
            return None

# CVE severity -> translated labels and colors
CVE_SEVERITY_LABELS = {
    "en": {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "UNKNOWN": "Unknown"},
    "fr": {"CRITICAL": "Critique", "HIGH": "Élevé", "MEDIUM": "Moyen", "LOW": "Faible", "UNKNOWN": "Inconnu"},
    "ar": {"CRITICAL": "حرج", "HIGH": "عالي", "MEDIUM": "متوسط", "LOW": "منخفض", "UNKNOWN": "غير معروف"},
}

CVE_SEVERITY_COLORS = {
    "CRITICAL": "#DC2626",
    "HIGH": "#EF4444",
    "MEDIUM": "#F59E0B",
    "LOW": "#10B981",
    "UNKNOWN": "#6B7280"
}

def translate_cve_severity(severity: str, lang_code: str) -> str:
    return CVE_SEVERITY_LABELS.get(lang_code, CVE_SEVERITY_LABELS["en"]).get(severity, severity)
def translate_cve_description(description: str, lang_code: str) -> str:
    """Translate CVE description to current language using simple mapping for common terms"""
    if lang_code == "en":
        return description
    
    translations = {
        "fr": {
            "Improper Neutralization of Input During Web Page Generation": "Neutralisation incorrecte de l'entrée lors de la génération de page Web",
            "Cross-site Scripting": "Scripting intersite",
            "reflected": "réfléchi",
            "vulnerability": "vulnérabilité",
            "allows": "permet",
            "affects": "affecte",
            "versions": "versions",
            "through": "jusqu'à",
            "issue": "problème",
            "Security": "Sécurité",
            "bypass": "contourner",
            "authentication": "authentification",
            "arbitrary code execution": "exécution de code arbitraire",
            "remote code execution": "exécution de code à distance",
            "privilege escalation": "élévation de privilèges",
            "denial of service": "déni de service",
            "information disclosure": "divulgation d'informations",
            "buffer overflow": "dépassement de tampon",
            "SQL injection": "injection SQL",
            "Remote Code Execution": "Exécution de code à distance",
            "Elevation of Privilege": "Élévation de privilèges",
            "Information Disclosure": "Divulgation d'informations",
            "Denial of Service": "Déni de service"
        },
        "ar": {
            "Improper Neutralization of Input During Web Page Generation": "تحييد غير صحيح للمدخلات أثناء إنشاء صفحة الويب",
            "Cross-site Scripting": "البرمجة النصية عبر المواقع",
            "reflected": "منعكس",
            "vulnerability": "ثغرة أمنية",
            "allows": "تسمح",
            "affects": "تؤثر على",
            "versions": "الإصدارات",
            "through": "حتى",
            "issue": "مشكلة",
            "Security": "أمان",
            "bypass": "تجاوز",
            "authentication": "المصادقة",
            "arbitrary code execution": "تنفيذ تعليمات برمجية عشوائية",
            "remote code execution": "تنفيذ التعليمات البرمجية عن بعد",
            "privilege escalation": "رفع الامتيازات",
            "denial of service": "حرمان الخدمة",
            "information disclosure": "كشف المعلومات",
            "buffer overflow": "تجاوز سعة المخزن المؤقت",
            "SQL injection": "حقن SQL",
            "Remote Code Execution": "تنفيذ التعليمات البرمجية عن بعد",
            "Elevation of Privilege": "رفع الامتيازات",
            "Information Disclosure": "كشف المعلومات",
            "Denial of Service": "حرمان الخدمة"
        }
    }
    
    result = description
    if lang_code in translations:
        for eng, trans in translations[lang_code].items():
            result = result.replace(eng, trans)
            result = result.replace(eng.lower(), trans.lower())
    
    return result

# ============================================================
# ENHANCED INTELLIGENT RISK SCORING ENGINE
# ============================================================

# Trusted IPs that should never get high risk scores
TRUSTED_IPS = {
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220", "4.2.2.4", "4.2.2.2"
}

# High reputation companies that should have lower risk
HIGH_REPUTATION_ASNS = {
    "Google", "Cloudflare", "Cisco", "OpenDNS", "Quad9", "Microsoft", "Amazon", "AWS"
}

def is_trusted_ip(ip: str) -> bool:
    """Check if IP is trusted (should never get high risk scores)"""
    if ip in TRUSTED_IPS:
        return True
    return False

def calculate_intelligent_risk_score(ip: str, vt_data: Dict = None, abuse_data: Dict = None) -> Dict:
    """
    Calculate intelligent risk score based on multiple threat intelligence sources.
    Returns dict with score, risk_level, and justification.
    """
    # Trusted IPs always get LOW risk
    if is_trusted_ip(ip):
        return {
            "score": 5,
            "risk_level": "LOW",
            "justification": "Trusted/Well-known IP address",
            "confidence": 95
        }
    
    # Private IP ranges - LOW risk
    if ip.startswith(("10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.", "192.168.")):
        return {
            "score": 10,
            "risk_level": "LOW",
            "justification": "Private IP address (internal network)",
            "confidence": 90
        }
    
    score = 0
    justification_parts = []
    
    # VirusTotal analysis
    if vt_data:
        malicious = vt_data.get("malicious", 0)
        suspicious = vt_data.get("suspicious", 0)
        
        if malicious > 5:
            score += 60
            justification_parts.append(f"High malicious detections ({malicious})")
        elif malicious > 0:
            score += 35
            justification_parts.append(f"Known malicious detections ({malicious})")
        
        if suspicious > 5:
            score += 20
            justification_parts.append(f"Suspicious activity flagged ({suspicious})")
        elif suspicious > 0:
            score += 10
        
        # Check AS Owner reputation
        as_owner = vt_data.get("as_owner", "")
        for reputable in HIGH_REPUTATION_ASNS:
            if reputable.lower() in as_owner.lower():
                score = max(0, score - 30)
                justification_parts.append(f"Hosted by reputable provider ({reputable})")
                break
    
    # AbuseIPDB analysis
    if abuse_data:
        abuse_score = abuse_data.get("abuse_score", 0)
        total_reports = abuse_data.get("total_reports", 0)
        
        if abuse_score >= 75:
            score += 40
            justification_parts.append(f"High abuse confidence score ({abuse_score}%)")
        elif abuse_score >= 50:
            score += 20
            justification_parts.append(f"Medium abuse confidence score ({abuse_score}%)")
        elif abuse_score >= 25:
            score += 10
        
        if total_reports >= 10:
            score += 15
            justification_parts.append(f"Multiple abuse reports ({total_reports})")
        elif total_reports >= 3:
            score += 8
        
        # Check usage type - data centers and hosting may be higher risk
        usage_type = abuse_data.get("usage_type", "")
        if usage_type and "Data Center" in usage_type or "Hosting" in usage_type:
            if score > 0:
                justification_parts.append("Hosting/Data Center IP (higher potential for abuse)")
    
    # Cap score
    score = min(100, max(0, score))
    
    # Determine risk level
    if score >= 70:
        risk_level = "CRITICAL"
    elif score >= 50:
        risk_level = "HIGH"
    elif score >= 20:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"
    
    return {
        "score": score,
        "risk_level": risk_level,
        "justification": "; ".join(justification_parts) if justification_parts else "No threat intelligence indicators found",
        "confidence": 85 if vt_data or abuse_data else 60
    }


def calculate_ioc_risk_score(vt_data: Dict = None) -> Dict:
    """
    Calculate a smart risk score for non-IP IOCs (domain, URL, file hash)
    based on VirusTotal results. Falls back to a low-confidence heuristic
    score if VirusTotal data is unavailable.
    """
    if not vt_data:
        return {
            "score": 10,
            "risk_level": "LOW",
            "justification": "No VirusTotal data available for this indicator.",
            "confidence": 40
        }

    score = 0
    justification_parts = []

    malicious = vt_data.get("malicious", 0)
    suspicious = vt_data.get("suspicious", 0)
    reputation = vt_data.get("reputation", 0)

    if malicious > 10:
        score += 70
        justification_parts.append(f"High number of malicious detections ({malicious})")
    elif malicious > 0:
        score += 40
        justification_parts.append(f"Malicious detections found ({malicious})")

    if suspicious > 5:
        score += 20
        justification_parts.append(f"Multiple suspicious detections ({suspicious})")
    elif suspicious > 0:
        score += 10
        justification_parts.append(f"Some suspicious detections ({suspicious})")

    if reputation < 0:
        score += 10
        justification_parts.append(f"Negative community reputation ({reputation})")

    score = min(100, max(0, score))

    if score >= 70:
        risk_level = "CRITICAL"
    elif score >= 50:
        risk_level = "HIGH"
    elif score >= 20:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "score": score,
        "risk_level": risk_level,
        "justification": "; ".join(justification_parts) if justification_parts else "No malicious or suspicious indicators found in VirusTotal",
        "confidence": 85
    }

# ============================================================
# IOC REPUTATION VERDICT (NEW)
# ============================================================

VERDICT_LABELS = {
    "en": {"SAFE": "Safe", "SUSPICIOUS": "Suspicious", "MALICIOUS": "Malicious"},
    "fr": {"SAFE": "Sûr", "SUSPICIOUS": "Suspect", "MALICIOUS": "Malveillant"},
    "ar": {"SAFE": "آمن", "SUSPICIOUS": "مشتبه به", "MALICIOUS": "خبيث"},
}

def get_ioc_verdict(risk_level: str, detection_count: int = 0) -> str:
    """Map a risk level / detection count to a Safe / Suspicious / Malicious verdict."""
    if risk_level in ("CRITICAL", "HIGH") or detection_count > 5:
        return "MALICIOUS"
    if risk_level == "MEDIUM" or detection_count > 0:
        return "SUSPICIOUS"
    return "SAFE"

def translate_verdict(verdict: str, lang_code: str) -> str:
    return VERDICT_LABELS.get(lang_code, VERDICT_LABELS["en"]).get(verdict, verdict)

# ============================================================
# COMBINED THREAT INTELLIGENCE ENGINE
# ============================================================

class CombinedThreatIntelEngine:
    """Combines all threat intelligence sources for comprehensive analysis"""
    
    @classmethod
    def investigate_ip(cls, ip: str) -> Dict:
        """Perform full investigation on an IP address"""
        # Get threat intel from both sources
        vt_data = ThreatIntelService.check_virustotal_ip(ip)
        abuse_data = ThreatIntelService.check_abuseipdb(ip)
        
        # Calculate intelligent risk score
        risk_result = calculate_intelligent_risk_score(ip, vt_data, abuse_data)
        
        # Get geolocation
        geo_data = cls._get_geolocation(ip)
        
        result = {
            "ip": ip,
            "timestamp": datetime.datetime.now().isoformat(),
            "virustotal": vt_data,
            "abuseipdb": abuse_data,
            "risk_score": risk_result["score"],
            "risk_level": risk_result["risk_level"],
            "risk_justification": risk_result["justification"],
            "confidence": risk_result["confidence"],
            "geolocation": geo_data,
            "investigation_complete": True
        }
        
        # Store in history (avoid duplicates - keep most recent)
        history = st.session_state.ti_history
        existing = next((i for i in history if i.get("ip") == ip), None)
        if existing:
            history.remove(existing)
        history.insert(0, result)
        # Keep only last 50 investigations
        st.session_state.ti_history = history[:50]
        
        return result

    @classmethod
    def _store_ioc_history(cls, result: Dict):
        """Store a domain/URL/hash investigation in the IOC history (dedup by ioc value)."""
        history = st.session_state.ioc_ti_history
        existing = next((i for i in history if i.get("ioc") == result.get("ioc")), None)
        if existing:
            history.remove(existing)
        history.insert(0, result)
        st.session_state.ioc_ti_history = history[:50]

    @classmethod
    def investigate_domain(cls, domain: str) -> Dict:
        """Perform a reputation investigation on a domain using VirusTotal."""
        vt_data = ThreatIntelService.check_virustotal_domain(domain)
        risk_result = calculate_ioc_risk_score(vt_data)

        result = {
            "ioc": domain,
            "ioc_type": "domain",
            "timestamp": datetime.datetime.now().isoformat(),
            "virustotal": vt_data,
            "risk_score": risk_result["score"],
            "risk_level": risk_result["risk_level"],
            "risk_justification": risk_result["justification"],
            "confidence": risk_result["confidence"],
            "investigation_complete": True
        }
        cls._store_ioc_history(result)
        return result

    @classmethod
    def investigate_url(cls, target_url: str) -> Dict:
        """Perform a reputation investigation on a URL using VirusTotal."""
        vt_data = ThreatIntelService.check_virustotal_url(target_url)
        risk_result = calculate_ioc_risk_score(vt_data)

        result = {
            "ioc": target_url,
            "ioc_type": "url",
            "timestamp": datetime.datetime.now().isoformat(),
            "virustotal": vt_data,
            "risk_score": risk_result["score"],
            "risk_level": risk_result["risk_level"],
            "risk_justification": risk_result["justification"],
            "confidence": risk_result["confidence"],
            "investigation_complete": True
        }
        cls._store_ioc_history(result)
        return result

    @classmethod
    def investigate_hash(cls, file_hash: str) -> Dict:
        """Perform a reputation investigation on a file hash using VirusTotal."""
        vt_data = ThreatIntelService.check_virustotal_hash(file_hash)
        risk_result = calculate_ioc_risk_score(vt_data)

        result = {
            "ioc": file_hash,
            "ioc_type": "hash",
            "timestamp": datetime.datetime.now().isoformat(),
            "virustotal": vt_data,
            "risk_score": risk_result["score"],
            "risk_level": risk_result["risk_level"],
            "risk_justification": risk_result["justification"],
            "confidence": risk_result["confidence"],
            "investigation_complete": True
        }
        cls._store_ioc_history(result)
        return result

    @classmethod
    def get_ioc_history(cls) -> List[Dict]:
        """Get domain/URL/hash investigation history"""
        return st.session_state.ioc_ti_history


    @classmethod
    def _get_geolocation(cls, ip: str) -> Dict:
        """Get geolocation data for an IP"""
        try:
            response = requests.get(f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,lat,lon,isp,org", timeout=5)
            data = response.json()
            if data.get("status") == "success":
                return {
                    "country": data.get("country", "Unknown"),
                    "country_code": data.get("countryCode", ""),
                    "city": data.get("city", "Unknown"),
                    "lat": data.get("lat"),
                    "lon": data.get("lon"),
                    "isp": data.get("isp", "Unknown"),
                    "org": data.get("org", "Unknown")
                }
        except:
            pass
        return {"country": "Unknown", "city": "Unknown", "lat": None, "lon": None}
    
    @classmethod
    def get_history(cls) -> List[Dict]:
        """Get investigation history"""
        return st.session_state.ti_history
    
    @classmethod
    def clear_history(cls):
        """Clear investigation history"""
        st.session_state.ti_history = []

# ============================================================
# IOC ENRICHMENT ENGINE
# ============================================================

class IOCEnrichmentEngine:
    """Enrich extracted IOCs with threat intelligence"""
    
    @classmethod
    def enrich_iocs(cls, iocs: Dict) -> Dict:
        """Enrich extracted IOCs with threat intel"""
        enriched = {}
        
        for ioc_type, values in iocs.items():
            enriched[ioc_type] = []
            for value in values:
                enriched_item = {"value": value}
                
                # Enrich IP addresses
                if ioc_type == "IPv4" and not is_trusted_ip(value):
                    intel = CombinedThreatIntelEngine.investigate_ip(value)
                    enriched_item["threat_intel"] = {
                        "risk_score": intel["risk_score"],
                        "risk_level": intel["risk_level"],
                        "virustotal_malicious": intel.get("virustotal", {}).get("malicious", 0) if intel.get("virustotal") else 0,
                        "abuse_score": intel.get("abuseipdb", {}).get("abuse_score", 0) if intel.get("abuseipdb") else 0,
                        "country": intel.get("geolocation", {}).get("country", "Unknown")
                    }
                # Enrich Domains - real VirusTotal lookup with heuristic fallback
                elif ioc_type == "DOMAIN":
                    vt_data = ThreatIntelService.check_virustotal_domain(value)
                    if vt_data:
                        risk_result = calculate_ioc_risk_score(vt_data)
                        enriched_item["threat_intel"] = {
                            "risk_score": risk_result["score"],
                            "risk_level": risk_result["risk_level"],
                            "virustotal_malicious": vt_data.get("malicious", 0),
                            "virustotal_suspicious": vt_data.get("suspicious", 0)
                        }
                    else:
                        # Fallback heuristic if VirusTotal data is unavailable
                        suspicious_patterns = ["malware", "ransom", "crypt", "phish", "bitcoin", "wallet"]
                        is_suspicious = any(pattern in value.lower() for pattern in suspicious_patterns)
                        enriched_item["threat_intel"] = {
                            "risk_score": 45 if is_suspicious else 15,
                            "risk_level": "MEDIUM" if is_suspicious else "LOW",
                            "suspicious": is_suspicious
                        }
                # Enrich URLs - real VirusTotal lookup with heuristic fallback
                elif ioc_type == "URL":
                    vt_data = ThreatIntelService.check_virustotal_url(value)
                    if vt_data:
                        risk_result = calculate_ioc_risk_score(vt_data)
                        enriched_item["threat_intel"] = {
                            "risk_score": risk_result["score"],
                            "risk_level": risk_result["risk_level"],
                            "virustotal_malicious": vt_data.get("malicious", 0),
                            "virustotal_suspicious": vt_data.get("suspicious", 0)
                        }
                    else:
                        # Fallback heuristic if VirusTotal data is unavailable
                        suspicious_patterns = ["download", "update", "install", "exe", "zip"]
                        is_suspicious = any(pattern in value.lower() for pattern in suspicious_patterns)
                        enriched_item["threat_intel"] = {
                            "risk_score": 40 if is_suspicious else 10,
                            "risk_level": "MEDIUM" if is_suspicious else "LOW"
                        }
                # Enrich file hashes (MD5/SHA1/SHA256) via VirusTotal
                elif ioc_type in ("MD5", "SHA1", "SHA256"):
                    vt_data = ThreatIntelService.check_virustotal_hash(value)
                    if vt_data:
                        risk_result = calculate_ioc_risk_score(vt_data)
                        enriched_item["threat_intel"] = {
                            "risk_score": risk_result["score"],
                            "risk_level": risk_result["risk_level"],
                            "virustotal_malicious": vt_data.get("malicious", 0),
                            "virustotal_suspicious": vt_data.get("suspicious", 0),
                            "type_description": vt_data.get("type_description", "Unknown")
                        }
                    else:
                        enriched_item["threat_intel"] = {
                            "risk_score": 10,
                            "risk_level": "LOW"
                        }
                else:
                    enriched_item["threat_intel"] = {
                        "risk_score": 10,
                        "risk_level": "LOW"
                    }
                
                enriched[ioc_type].append(enriched_item)
        
        return enriched

# ============================================================
# ATTACK DATABASE - COMPLETE (28 ATTACKS)
# ============================================================

ATTACK_DATABASE = {
    "ICMP Ping Sweep": {
        "risk_level": "MEDIUM",
        "mitre_id": "T1046",
        "mitre_name": "Network Service Discovery",
        "mitre_desc": {
            "en": "Network reconnaissance using ICMP requests to identify active hosts.",
            "fr": "Reconnaissance réseau utilisant des requêtes ICMP pour identifier les hôtes actifs.",
            "ar": "استطلاع الشبكة باستخدام طلبات ICMP لتحديد المضيفين النشطين."
        },
        "snort": 'alert icmp any any -> $HOME_NET any (msg:"ICMP Ping Sweep"; threshold:type both,track by_src,count 10,seconds 5; sid:1000001;)',
        "solution": {
            "en": "Block non-essential ICMP and strengthen IDS to detect sweeps.",
            "fr": "Bloquer ICMP non essentiel et renforcer l'IDS pour détecter les balayages.",
            "ar": "حظر حركة ICMP غير الضرورية وتعزيز نظام كشف التسلل."
        },
        "explanation": {
            "en": "Network scanning technique using ICMP echo requests to discover live hosts.",
            "fr": "Technique de scan réseau utilisant des requêtes ICMP pour découvrir les hôtes actifs.",
            "ar": "تقنية مسح الشبكة باستخدام طلبات ICMP لاكتشاف المضيفين النشطين."
        }
    },
    "SYN Flood": {
        "risk_level": "HIGH",
        "mitre_id": "T1499",
        "mitre_name": "Endpoint Denial of Service",
        "mitre_desc": {
            "en": "DoS attack saturating TCP resources with SYN requests.",
            "fr": "Attaque DoS saturant les ressources TCP avec des requêtes SYN.",
            "ar": "هجوم حرمان خدمة يستنزف موارد TCP عبر طلبات SYN."
        },
        "snort": 'alert tcp any any -> $HOME_NET any (msg:"SYN Flood"; flags:S; threshold:type both,track by_src,count 100,seconds 1; sid:1000002;)',
        "solution": {
            "en": "Enable SYN cookies, rate-limit SYN packets, and use anti-DDoS protections.",
            "fr": "Activer SYN cookies, limiter le taux SYN et utiliser les protections anti-DDoS.",
            "ar": "تفعيل SYN cookies وتحديد معدل حزم SYN واستخدام حماية DDoS."
        },
        "explanation": {
            "en": "Denial of service attack that exhausts server resources with incomplete TCP connections.",
            "fr": "Attaque par déni de service qui épuise les ressources du serveur avec des connexions TCP incomplètes.",
            "ar": "هجوم حرمان خدمة يستنزف موارد الخادم باتصالات TCP غير مكتملة."
        }
    },
    "Port Scanning": {
        "risk_level": "MEDIUM",
        "mitre_id": "T1046",
        "mitre_name": "Network Service Discovery",
        "mitre_desc": {
            "en": "Network reconnaissance examining available ports on target systems.",
            "fr": "Reconnaissance réseau examinant les ports disponibles sur les systèmes cibles.",
            "ar": "استطلاع الشبكة عبر فحص المنافذ المتاحة على الأنظمة المستهدفة."
        },
        "snort": 'alert tcp any any -> $HOME_NET any (msg:"Port Scan"; flags:S; threshold:type both,track by_src,count 25,seconds 5; sid:1000007;)',
        "solution": {
            "en": "Limit scan rates by IP and monitor network port scan activity.",
            "fr": "Limiter les scans par IP et surveiller les scans de ports sur le réseau.",
            "ar": "تحديد عمليات المسح حسب IP ومراقبة مسح المنافذ على الشبكة."
        },
        "explanation": {
            "en": "Reconnaissance technique that identifies open ports and running services.",
            "fr": "Technique de reconnaissance qui identifie les ports ouverts et les services en cours d'exécution.",
            "ar": "تقنية استطلاع تحدد المنافذ المفتوحة والخدمات قيد التشغيل."
        }
    },
    "SSH Brute Force": {
        "risk_level": "HIGH",
        "mitre_id": "T1110",
        "mitre_name": "Brute Force",
        "mitre_desc": {
            "en": "Repeated authentication attempts against SSH service.",
            "fr": "Tentatives d'authentification répétées contre le service SSH.",
            "ar": "محاولات مصادقة متكررة ضد خدمة SSH."
        },
        "snort": 'alert tcp any any -> $HOME_NET 22 (msg:"SSH Brute Force"; threshold:type both,track by_src,count 5,seconds 60; sid:1000003;)',
        "solution": {
            "en": "Use key-based authentication, implement fail2ban, and block suspicious IPs.",
            "fr": "Utiliser l'authentification par clé, implémenter fail2ban et bloquer les IP suspectes.",
            "ar": "استخدام المصادقة بالمفاتيح وتطبيق fail2ban وحظر العناوين المشبوهة."
        },
        "explanation": {
            "en": "Password guessing attack targeting SSH service to gain unauthorized access.",
            "fr": "Attaque par dictionnaire ciblant le service SSH pour obtenir un accès non autorisé.",
            "ar": "هجوم تخمين كلمة المرور يستهدف خدمة SSH للحصول على وصول غير مصرح به."
        }
    },
    "HTTP SQL Injection": {
        "risk_level": "HIGH",
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application",
        "mitre_desc": {
            "en": "SQL injection attack through HTTP parameters.",
            "fr": "Attaque par injection SQL via les paramètres HTTP.",
            "ar": "هجوم حقن SQL عبر معلمات HTTP."
        },
        "snort": 'alert tcp any any -> $HOME_NET 80 (msg:"SQL Injection"; content:"UNION SELECT"; nocase; sid:1000005;)',
        "solution": {
            "en": "Use parameterized queries, input validation, and Web Application Firewall.",
            "fr": "Utiliser des requêtes paramétrées, la validation des entrées et un pare-feu applicatif.",
            "ar": "استخدام استعلامات معلمة والتحقق من المدخلات وجدار حماية التطبيقات."
        },
        "explanation": {
            "en": "Code injection technique that exploits database query vulnerabilities.",
            "fr": "Technique d'injection de code exploitant les vulnérabilités des requêtes de base de données.",
            "ar": "تقنية حقن الكود تستغل ثغرات استعلام قاعدة البيانات."
        }
    },
    "DNS Amplification": {
        "risk_level": "HIGH",
        "mitre_id": "T1498",
        "mitre_name": "Network Denial of Service",
        "mitre_desc": {
            "en": "DDoS attack exploiting DNS servers to amplify traffic volume.",
            "fr": "Attaque DDoS exploitant les serveurs DNS pour amplifier le trafic.",
            "ar": "هجوم DDoS يستغل خوادم DNS لتضخيم حجم حركة المرور."
        },
        "snort": 'alert udp any any -> $HOME_NET 53 (msg:"DNS Amplification"; dsize:>512; sid:1000004;)',
        "solution": {
            "en": "Disable DNS recursion for external clients and filter UDP port 53.",
            "fr": "Désactiver la récursion DNS pour les clients externes et filtrer UDP 53.",
            "ar": "تعطيل الاستعلام العودي للعملاء الخارجيين وتصفية منفذ UDP 53."
        },
        "explanation": {
            "en": "Attackers use open DNS resolvers to reflect and amplify traffic toward victims.",
            "fr": "Les attaquants utilisent des résolveurs DNS ouverts pour amplifier le trafic vers les victimes.",
            "ar": "يستخدم المهاجمون محللات DNS المفتوحة لتضخيم حركة المرور نحو الضحايا."
        }
    },
    "Ransomware C2": {
        "risk_level": "HIGH",
        "mitre_id": "T1486",
        "mitre_name": "Data Encrypted for Impact",
        "mitre_desc": {
            "en": "Ransomware communicating with command and control server.",
            "fr": "Ransomware communiquant avec un serveur de commande et contrôle.",
            "ar": "برنامج فدية يتواصل مع خادم القيادة والتحكم."
        },
        "snort": 'alert tcp any any -> any any (msg:"Ransomware C2 Communication"; content:"ransom"; nocase; sid:1000009;)',
        "solution": {
            "en": "Isolate infected hosts, block C2 domains, restore from clean backups.",
            "fr": "Isoler les hôtes infectés, bloquer les domaines C2, restaurer depuis des sauvegardes.",
            "ar": "عزل المضيفين المصابين وحظر نطاقات C2 والاستعادة من نسخ احتياطية نظيفة."
        },
        "explanation": {
            "en": "Ransomware beaconing to C2 server before encrypting files on the victim system.",
            "fr": "Ransomware communiquant avec le C2 avant de chiffrer les fichiers du système victime.",
            "ar": "برنامج الفدية يتصل بخادم C2 قبل تشفير ملفات النظام المصاب."
        }
    },
    "XSS Attack": {
        "risk_level": "MEDIUM",
        "mitre_id": "T1059",
        "mitre_name": "Command and Scripting Interpreter",
        "mitre_desc": {
            "en": "Cross-site scripting attack injecting malicious scripts into web pages.",
            "fr": "Attaque XSS injectant des scripts malveillants dans des pages web.",
            "ar": "هجوم XSS يحقن نصوصاً برمجية ضارة في صفحات الويب."
        },
        "snort": 'alert tcp any any -> $HOME_NET 80 (msg:"XSS Attack Detected"; content:"<script>"; nocase; sid:1000008;)',
        "solution": {
            "en": "Escape user inputs, implement Content Security Policy (CSP), use WAF.",
            "fr": "Échapper les entrées utilisateur, implémenter CSP, utiliser un WAF.",
            "ar": "تهريب مدخلات المستخدم وتطبيق سياسة أمان المحتوى واستخدام جدار حماية تطبيقات."
        },
        "explanation": {
            "en": "Attacker injects client-side scripts to steal session tokens or redirect users.",
            "fr": "L'attaquant injecte des scripts côté client pour voler des jetons de session.",
            "ar": "يحقن المهاجم نصوصاً برمجية من جانب العميل لسرقة رموز الجلسة أو إعادة توجيه المستخدمين."
        }
    },
    "Data Exfiltration": {
        "risk_level": "HIGH",
        "mitre_id": "T1041",
        "mitre_name": "Exfiltration Over C2 Channel",
        "mitre_desc": {
            "en": "Unauthorized transfer of sensitive data to external systems.",
            "fr": "Transfert non autorisé de données sensibles vers des systèmes externes.",
            "ar": "نقل غير مصرح به للبيانات الحساسة إلى أنظمة خارجية."
        },
        "snort": 'alert tcp $HOME_NET any -> any any (msg:"Data Exfiltration Detected"; content:"base64"; nocase; sid:1000011;)',
        "solution": {
            "en": "Monitor outbound traffic, enforce DLP policies, restrict access to sensitive data.",
            "fr": "Surveiller le trafic sortant, appliquer des politiques DLP, restreindre l'accès aux données.",
            "ar": "مراقبة حركة المرور الصادرة وتطبيق سياسات DLP وتقييد الوصول إلى البيانات الحساسة."
        },
        "explanation": {
            "en": "Attacker transfers confidential data outside the network using encoded channels.",
            "fr": "L'attaquant transfère des données confidentielles hors du réseau via des canaux encodés.",
            "ar": "ينقل المهاجم البيانات السرية خارج الشبكة عبر قنوات مشفرة."
        }
    },
    "Malware Beaconing": {
        "risk_level": "MEDIUM",
        "mitre_id": "T1095",
        "mitre_name": "Non-Application Layer Protocol",
        "mitre_desc": {
            "en": "Malware periodically communicating with C2 server to receive instructions.",
            "fr": "Malware communiquant périodiquement avec un serveur C2 pour recevoir des instructions.",
            "ar": "برنامج خبيث يتواصل دورياً مع خادم C2 لتلقي التعليمات."
        },
        "snort": 'alert tcp any any -> any any (msg:"Malware Beaconing"; content:"GET /ping"; nocase; sid:1000010;)',
        "solution": {
            "en": "Block known C2 domains, monitor outbound connections, use EDR solutions.",
            "fr": "Bloquer les domaines C2 connus, surveiller les connexions sortantes, utiliser EDR.",
            "ar": "حظر نطاقات C2 المعروفة ومراقبة الاتصالات الصادرة واستخدام حلول EDR."
        },
        "explanation": {
            "en": "Infected host sending regular beacons to attacker's server to await commands.",
            "fr": "Hôte infecté envoyant des signaux réguliers au serveur de l'attaquant pour attendre des commandes.",
            "ar": "المضيف المصاب يرسل إشارات منتظمة لخادم المهاجم في انتظار الأوامر."
        }
    },
    "ARP Spoofing": {
        "risk_level": "HIGH",
        "mitre_id": "T1557",
        "mitre_name": "Adversary-in-the-Middle",
        "mitre_desc": {
            "en": "ARP cache poisoning to intercept network traffic between hosts.",
            "fr": "Empoisonnement du cache ARP pour intercepter le trafic réseau entre hôtes.",
            "ar": "تسميم ذاكرة التخزين المؤقت ARP لاعتراض حركة المرور بين المضيفين."
        },
        "snort": 'alert arp any any -> any any (msg:"ARP Spoofing Detected"; arp-type request; sid:1000012;)',
        "solution": {
            "en": "Use dynamic ARP inspection, enable port security, use static ARP entries.",
            "fr": "Utiliser l'inspection ARP dynamique, activer la sécurité des ports.",
            "ar": "استخدام فحص ARP الديناميكي وتفعيل أمان المنافذ وإدخالات ARP ثابتة."
        },
        "explanation": {
            "en": "Attacker sends fake ARP replies to poison network cache and intercept traffic.",
            "fr": "L'attaquant envoie de fausses réponses ARP pour empoisonner le cache réseau.",
            "ar": "يرسل المهاجم ردود ARP مزيفة لتسميم ذاكرة التخزين المؤقت واعتراض الاتصالات."
        }
    },
    "VLAN Hopping": {
        "risk_level": "HIGH",
        "mitre_id": "T1600",
        "mitre_name": "Weaken Encryption",
        "mitre_desc": {
            "en": "Attack exploiting VLAN misconfiguration to access restricted network segments.",
            "fr": "Attaque exploitant une mauvaise configuration VLAN pour accéder à des segments réseau restreints.",
            "ar": "هجوم يستغل سوء إعداد VLAN للوصول إلى أجزاء الشبكة المقيدة."
        },
        "snort": 'alert tcp any any -> any any (msg:"VLAN Hopping Attempt"; content:"802.1q"; sid:1000013;)',
        "solution": {
            "en": "Disable DTP on all ports, use dedicated native VLAN, enable BPDU guard.",
            "fr": "Désactiver DTP sur tous les ports, utiliser un VLAN natif dédié, activer BPDU guard.",
            "ar": "تعطيل DTP على جميع المنافذ واستخدام VLAN أصلي مخصص وتفعيل BPDU guard."
        },
        "explanation": {
            "en": "Attacker gains access to VLANs they should not have access to via switch misconfiguration.",
            "fr": "L'attaquant accède à des VLANs non autorisés via une mauvaise configuration des commutateurs.",
            "ar": "يصل المهاجم إلى VLANs غير مصرح بها عبر سوء إعداد المحولات."
        }
    },
    "DHCP Starvation": {
        "risk_level": "MEDIUM",
        "mitre_id": "T1499",
        "mitre_name": "Endpoint Denial of Service",
        "mitre_desc": {
            "en": "Attack exhausting DHCP pool to prevent legitimate clients from getting IP addresses.",
            "fr": "Attaque épuisant le pool DHCP pour empêcher les clients légitimes d'obtenir des adresses IP.",
            "ar": "هجوم يستنزف مجموعة DHCP لمنع العملاء الشرعيين من الحصول على عناوين IP."
        },
        "snort": 'alert udp any 68 -> any 67 (msg:"DHCP Starvation Attack"; threshold:type both,track by_src,count 50,seconds 10; sid:1000014;)',
        "solution": {
            "en": "Enable DHCP snooping, limit DHCP requests per port, use port security.",
            "fr": "Activer DHCP snooping, limiter les requêtes DHCP par port, utiliser la sécurité des ports.",
            "ar": "تفعيل DHCP snooping وتحديد طلبات DHCP لكل منفذ واستخدام أمان المنافذ."
        },
        "explanation": {
            "en": "Attacker floods DHCP server with fake requests to exhaust available IP address pool.",
            "fr": "L'attaquant inonde le serveur DHCP de fausses requêtes pour épuiser le pool d'adresses IP.",
            "ar": "يغمر المهاجم خادم DHCP بطلبات مزيفة لاستنزاف مجموعة عناوين IP المتاحة."
        }
    },
    "LDAP Injection": {
        "risk_level": "HIGH",
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application",
        "mitre_desc": {
            "en": "Injection attack targeting LDAP directory services to bypass authentication.",
            "fr": "Attaque par injection ciblant les services d'annuaire LDAP pour contourner l'authentification.",
            "ar": "هجوم حقن يستهدف خدمات دليل LDAP لتجاوز المصادقة."
        },
        "snort": 'alert tcp any any -> $HOME_NET 389 (msg:"LDAP Injection Attempt"; content:"*)"; sid:1000015;)',
        "solution": {
            "en": "Sanitize LDAP inputs, use parameterized queries, implement least privilege.",
            "fr": "Assainir les entrées LDAP, utiliser des requêtes paramétrées, implémenter le moindre privilège.",
            "ar": "تنظيف مدخلات LDAP واستخدام استعلامات معلمة وتطبيق مبدأ الامتياز الأدنى."
        },
        "explanation": {
            "en": "Attacker manipulates LDAP queries to access unauthorized directory information.",
            "fr": "L'attaquant manipule les requêtes LDAP pour accéder à des informations d'annuaire non autorisées.",
            "ar": "يتلاعب المهاجم باستعلامات LDAP للوصول إلى معلومات الدليل غير المصرح بها."
        }
    },
    "RDP Brute Force": {
        "risk_level": "HIGH",
        "mitre_id": "T1110",
        "mitre_name": "Brute Force",
        "mitre_desc": {
            "en": "Repeated authentication attempts against Remote Desktop Protocol service.",
            "fr": "Tentatives d'authentification répétées contre le service RDP.",
            "ar": "محاولات مصادقة متكررة ضد خدمة سطح المكتب البعيد RDP."
        },
        "snort": 'alert tcp any any -> $HOME_NET 3389 (msg:"RDP Brute Force"; threshold:type both,track by_src,count 5,seconds 60; sid:1000016;)',
        "solution": {
            "en": "Enable NLA, use VPN for RDP access, implement account lockout policy.",
            "fr": "Activer NLA, utiliser VPN pour l'accès RDP, implémenter une politique de verrouillage.",
            "ar": "تفعيل NLA واستخدام VPN لوصول RDP وتطبيق سياسة قفل الحساب."
        },
        "explanation": {
            "en": "Attacker attempts to guess RDP credentials through automated password attacks.",
            "fr": "L'attaquant tente de deviner les identifiants RDP via des attaques par mot de passe automatisées.",
            "ar": "يحاول المهاجم تخمين بيانات اعتماد RDP عبر هجمات كلمة مرور آلية."
        }
    },
    "BGP Hijacking": {
        "risk_level": "HIGH",
        "mitre_id": "T1557",
        "mitre_name": "Adversary-in-the-Middle",
        "mitre_desc": {
            "en": "Attack manipulating BGP routing to redirect internet traffic.",
            "fr": "Attaque manipulant le routage BGP pour rediriger le trafic internet.",
            "ar": "هجوم يتلاعب بتوجيه BGP لإعادة توجيه حركة الإنترنت."
        },
        "snort": 'alert tcp any 179 -> any any (msg:"BGP Hijacking Attempt"; content:"OPEN"; sid:1000017;)',
        "solution": {
            "en": "Implement RPKI, use BGP route filtering, monitor routing tables.",
            "fr": "Implémenter RPKI, utiliser le filtrage de routes BGP, surveiller les tables de routage.",
            "ar": "تطبيق RPKI واستخدام تصفية مسارات BGP ومراقبة جداول التوجيه."
        },
        "explanation": {
            "en": "Attacker announces false BGP routes to intercept or blackhole traffic.",
            "fr": "L'attaquant annonce de fausses routes BGP pour intercepter ou bloquer le trafic.",
            "ar": "يعلن المهاجم عن مسارات BGP مزيفة لاعتراض حركة المرور أو حجبها."
        }
    },
    "ICMP Flood": {
        "risk_level": "HIGH",
        "mitre_id": "T1499",
        "mitre_name": "Endpoint Denial of Service",
        "mitre_desc": {
            "en": "DoS attack flooding target with ICMP echo requests.",
            "fr": "Attaque DoS inondant la cible de requêtes ICMP echo.",
            "ar": "هجوم حرمان خدمة يغمر الهدف بطلبات ICMP echo."
        },
        "snort": 'alert icmp any any -> $HOME_NET any (msg:"ICMP Flood"; threshold:type both,track by_src,count 100,seconds 1; sid:1000018;)',
        "solution": {
            "en": "Rate-limit ICMP traffic, block external ICMP at perimeter firewall.",
            "fr": "Limiter le taux de trafic ICMP, bloquer ICMP externe au pare-feu périmétrique.",
            "ar": "تحديد معدل حركة ICMP وحظر ICMP الخارجي على جدار الحماية."
        },
        "explanation": {
            "en": "Massive ICMP echo requests overwhelm target network resources.",
            "fr": "Des requêtes ICMP echo massives submergent les ressources réseau de la cible.",
            "ar": "طلبات ICMP echo ضخمة تطغى على موارد شبكة الهدف."
        }
    },
    "HTTP Flood": {
        "risk_level": "HIGH",
        "mitre_id": "T1499",
        "mitre_name": "Endpoint Denial of Service",
        "mitre_desc": {
            "en": "Layer 7 DDoS attack flooding web server with HTTP requests.",
            "fr": "Attaque DDoS de couche 7 inondant le serveur web de requêtes HTTP.",
            "ar": "هجوم DDoS من الطبقة السابعة يغمر خادم الويب بطلبات HTTP."
        },
        "snort": 'alert tcp any any -> $HOME_NET 80 (msg:"HTTP Flood"; threshold:type both,track by_src,count 200,seconds 1; sid:1000019;)',
        "solution": {
            "en": "Use CDN, implement rate limiting, deploy WAF with DDoS protection.",
            "fr": "Utiliser CDN, implémenter la limitation de débit, déployer WAF avec protection DDoS.",
            "ar": "استخدام CDN وتطبيق تحديد المعدل ونشر WAF مع حماية DDoS."
        },
        "explanation": {
            "en": "Botnet sends massive legitimate-looking HTTP requests to exhaust web server.",
            "fr": "Un botnet envoie des requêtes HTTP massives d'apparence légitime pour épuiser le serveur web.",
            "ar": "شبكة بوت ترسل طلبات HTTP ضخمة تبدو شرعية لاستنزاف خادم الويب."
        }
    },
    "Command Injection": {
        "risk_level": "HIGH",
        "mitre_id": "T1059",
        "mitre_name": "Command and Scripting Interpreter",
        "mitre_desc": {
            "en": "Injection of OS commands through vulnerable application inputs.",
            "fr": "Injection de commandes OS via des entrées d'application vulnérables.",
            "ar": "حقن أوامر نظام التشغيل عبر مدخلات التطبيق الضعيفة."
        },
        "snort": 'alert tcp any any -> $HOME_NET 80 (msg:"Command Injection"; content:"|3b|"; sid:1000020;)',
        "solution": {
            "en": "Validate and sanitize all inputs, use allowlists, avoid shell calls.",
            "fr": "Valider et assainir toutes les entrées, utiliser des listes blanches, éviter les appels shell.",
            "ar": "التحقق من جميع المدخلات وتعقيمها واستخدام القوائم البيضاء وتجنب استدعاءات shell."
        },
        "explanation": {
            "en": "Attacker injects OS commands via web input fields to execute arbitrary code.",
            "fr": "L'attaquant injecte des commandes OS via des champs de saisie web pour exécuter du code arbitraire.",
            "ar": "يحقن المهاجم أوامر نظام التشغيل عبر حقول الإدخال لتنفيذ كود عشوائي."
        }
    },
    "Path Traversal": {
        "risk_level": "HIGH",
        "mitre_id": "T1083",
        "mitre_name": "File and Directory Discovery",
        "mitre_desc": {
            "en": "Attack accessing files outside web root using directory traversal sequences.",
            "fr": "Attaque accédant aux fichiers hors de la racine web via des séquences de traversée.",
            "ar": "هجوم يصل إلى ملفات خارج جذر الويب باستخدام تسلسلات اجتياز الدليل."
        },
        "snort": 'alert tcp any any -> $HOME_NET 80 (msg:"Path Traversal"; content:"../"; sid:1000021;)',
        "solution": {
            "en": "Validate file paths, use chroot jail, implement proper access controls.",
            "fr": "Valider les chemins de fichiers, utiliser chroot jail, implémenter des contrôles d'accès.",
            "ar": "التحقق من مسارات الملفات واستخدام chroot jail وتطبيق ضوابط الوصول المناسبة."
        },
        "explanation": {
            "en": "Attacker uses ../ sequences to navigate outside web root and access sensitive files.",
            "fr": "L'attaquant utilise des séquences ../ pour naviguer hors de la racine web.",
            "ar": "يستخدم المهاجم تسلسلات ../ للتنقل خارج جذر الويب والوصول إلى الملفات الحساسة."
        }
    },
    "Cryptojacking": {
        "risk_level": "MEDIUM",
        "mitre_id": "T1496",
        "mitre_name": "Resource Hijacking",
        "mitre_desc": {
            "en": "Unauthorized use of system resources for cryptocurrency mining.",
            "fr": "Utilisation non autorisée des ressources système pour le minage de cryptomonnaie.",
            "ar": "استخدام غير مصرح به لموارد النظام لتعدين العملات المشفرة."
        },
        "snort": 'alert tcp any any -> any 3333 (msg:"Cryptojacking - Mining Pool"; sid:1000022;)',
        "solution": {
            "en": "Monitor CPU usage, block mining pool IPs, use endpoint protection.",
            "fr": "Surveiller l'utilisation CPU, bloquer les IPs des pools de minage, utiliser protection endpoint.",
            "ar": "مراقبة استخدام CPU وحظر عناوين IP لمجمعات التعدين واستخدام حماية النقاط الطرفية."
        },
        "explanation": {
            "en": "Malware hijacks CPU/GPU resources to mine cryptocurrency without user consent.",
            "fr": "Un malware détourne les ressources CPU/GPU pour miner des cryptomonnaies sans consentement.",
            "ar": "برنامج خبيث يختطف موارد CPU/GPU لتعدين العملات المشفرة دون موافقة المستخدم."
        }
    },
    "Zero-Day Exploit": {
        "risk_level": "HIGH",
        "mitre_id": "T1203",
        "mitre_name": "Exploitation for Client Execution",
        "mitre_desc": {
            "en": "Exploitation of unknown vulnerability before patch is available.",
            "fr": "Exploitation d'une vulnérabilité inconnue avant qu'un correctif soit disponible.",
            "ar": "استغلال ثغرة أمنية غير معروفة قبل توفر تصحيح لها."
        },
        "snort": 'alert tcp any any -> $HOME_NET any (msg:"Zero-Day Exploit Attempt"; content:"shellcode"; nocase; sid:1000023;)',
        "solution": {
            "en": "Use behavior-based detection, network segmentation, patch management.",
            "fr": "Utiliser la détection comportementale, la segmentation réseau, la gestion des correctifs.",
            "ar": "استخدام الكشف القائم على السلوك وتقسيم الشبكة وإدارة التصحيحات."
        },
        "explanation": {
            "en": "Attacker exploits previously unknown software vulnerability for system compromise.",
            "fr": "L'attaquant exploite une vulnérabilité logicielle inconnue pour compromettre le système.",
            "ar": "يستغل المهاجم ثغرة برمجية غير معروفة سابقاً لاختراق النظام."
        }
    },
    "Insider Threat": {
        "risk_level": "HIGH",
        "mitre_id": "T1078",
        "mitre_name": "Valid Accounts",
        "mitre_desc": {
            "en": "Malicious activity by authorized user abusing legitimate access.",
            "fr": "Activité malveillante d'un utilisateur autorisé abusant de son accès légitime.",
            "ar": "نشاط ضار من مستخدم مصرح له يسيء استخدام وصوله الشرعي."
        },
        "snort": 'alert tcp $HOME_NET any -> any any (msg:"Insider Threat - Unusual Data Access"; content:"SELECT * FROM"; nocase; threshold:type both,track by_src,count 50,seconds 60; sid:1000024;)',
        "solution": {
            "en": "Implement least privilege, user behavior analytics, DLP solutions.",
            "fr": "Implémenter le moindre privilège, l'analyse comportementale, les solutions DLP.",
            "ar": "تطبيق مبدأ الامتياز الأدنى وتحليلات سلوك المستخدم وحلول DLP."
        },
        "explanation": {
            "en": "Trusted insider misuses access privileges to steal or sabotage organizational data.",
            "fr": "Un initié de confiance abuse de ses privilèges d'accès pour voler ou saboter des données.",
            "ar": "يسيء موظف موثوق استخدام امتيازات الوصول لسرقة أو تخريب بيانات المنظمة."
        }
    },
    "APT Activity": {
        "risk_level": "CRITICAL",
        "mitre_id": "T1566",
        "mitre_name": "Phishing / Initial Access",
        "mitre_desc": {
            "en": "Advanced Persistent Threat actor conducting long-term targeted intrusion campaign.",
            "fr": "Acteur APT menant une campagne d'intrusion ciblée à long terme.",
            "ar": "جهة تهديد متقدمة ومستمرة تشن حملة اختراق مستهدفة طويلة الأمد."
        },
        "snort": 'alert tcp $HOME_NET any -> any any (msg:"APT Beaconing Pattern"; dsize:<128; threshold:type both,track by_src,count 30,seconds 300; sid:1000025;)',
        "solution": {
            "en": "Deploy EDR, threat hunting, network segmentation, and IOC-based blocking.",
            "fr": "Déployer EDR, chasse aux menaces, segmentation réseau et blocage basé sur les IOC.",
            "ar": "نشر EDR وصيد التهديدات وتقسيم الشبكة والحجب بناءً على مؤشرات الاختراق."
        },
        "explanation": {
            "en": "Sophisticated nation-state or organized group performing stealthy long-term espionage.",
            "fr": "Groupe organisé ou étatique menant une espionnage furtif à long terme.",
            "ar": "مجموعة منظمة أو حكومية تنفذ تجسسًا خفيًا طويل الأمد على الأنظمة المستهدفة."
        }
    },
    "Supply Chain Attack": {
        "risk_level": "CRITICAL",
        "mitre_id": "T1195",
        "mitre_name": "Supply Chain Compromise",
        "mitre_desc": {
            "en": "Adversary compromises software or hardware supply chain to infiltrate targets.",
            "fr": "L'adversaire compromet la chaîne d'approvisionnement logicielle ou matérielle.",
            "ar": "يخترق المهاجم سلسلة توريد البرمجيات أو الأجهزة للتسلل إلى الأهداف."
        },
        "snort": 'alert tcp $HOME_NET any -> any 443 (msg:"Supply Chain C2 Callback"; content:"update"; nocase; content:"checksum"; nocase; sid:1000026;)',
        "solution": {
            "en": "Verify software integrity via hashes, audit third-party libraries, use SBOMs.",
            "fr": "Vérifier l'intégrité des logiciels, auditer les bibliothèques tierces, utiliser les SBOM.",
            "ar": "التحقق من سلامة البرامج عبر التجزئة ومراجعة مكتبات الطرف الثالث واستخدام SBOM."
        },
        "explanation": {
            "en": "Attacker inserts malicious code into trusted software updates or third-party components.",
            "fr": "L'attaquant insère du code malveillant dans des mises à jour logicielles ou composants tiers.",
            "ar": "يدرج المهاجم كودًا خبيثًا في تحديثات البرامج الموثوقة أو مكونات الطرف الثالث."
        }
    },
    "Ransomware Deployment": {
        "risk_level": "CRITICAL",
        "mitre_id": "T1486",
        "mitre_name": "Data Encrypted for Impact",
        "mitre_desc": {
            "en": "Attacker encrypts victim files and demands ransom for decryption key.",
            "fr": "L'attaquant chiffre les fichiers victimes et demande une rançon pour la clé de déchiffrement.",
            "ar": "يقوم المهاجم بتشفير ملفات الضحية ويطالب بفدية مقابل مفتاح فك التشفير."
        },
        "snort": 'alert tcp $HOME_NET any -> any any (msg:"Ransomware File Encryption"; content:".encrypted"; nocase; threshold:type both,track by_src,count 20,seconds 10; sid:1000027;)',
        "solution": {
            "en": "Maintain offline backups, disable RDP, patch vulnerabilities, use EDR solutions.",
            "fr": "Maintenir des sauvegardes hors ligne, désactiver RDP, corriger les vulnérabilités.",
            "ar": "الاحتفاظ بنسخ احتياطية غير متصلة وتعطيل RDP وتصحيح الثغرات واستخدام EDR."
        },
        "explanation": {
            "en": "Malware that encrypts all accessible files and extorts payment for restoration.",
            "fr": "Malware qui chiffre tous les fichiers accessibles et extorque un paiement pour la restauration.",
            "ar": "برمجية خبيثة تشفر جميع الملفات المتاحة وتبتز المدفوعات مقابل الاستعادة."
        }
    },
    "Domain Controller Compromise": {
        "risk_level": "CRITICAL",
        "mitre_id": "T1078",
        "mitre_name": "Valid Accounts",
        "mitre_desc": {
            "en": "Attacker gains control of Active Directory Domain Controller.",
            "fr": "L'attaquant prend le contrôle du contrôleur de domaine Active Directory.",
            "ar": "يسيطر المهاجم على متحكم مجال Active Directory."
        },
        "snort": 'alert tcp any any -> $HOME_NET 445 (msg:"DC Compromise - SMB Admin Access"; content:"|00 00 00 00|"; content:"ADMIN$"; nocase; sid:1000028;)',
        "solution": {
            "en": "Enforce tiered admin model, monitor DC logins, enable Defender for Identity.",
            "fr": "Appliquer le modèle admin à niveaux, surveiller les connexions DC, activer Defender.",
            "ar": "تطبيق نموذج المشرف متعدد الطبقات ومراقبة تسجيلات دخول DC وتفعيل Defender for Identity."
        },
        "explanation": {
            "en": "Full compromise of the domain controller gives attacker total control over the AD environment.",
            "fr": "La compromission totale du DC donne à l'attaquant le contrôle total de l'environnement AD.",
            "ar": "يمنح الاختراق الكامل لمتحكم المجال المهاجمَ السيطرةَ الكاملة على بيئة AD."
        }
    },
    "Active Directory Takeover": {
        "risk_level": "CRITICAL",
        "mitre_id": "T1484",
        "mitre_name": "Domain Policy Modification",
        "mitre_desc": {
            "en": "Adversary modifies AD group policies or structure to maintain persistent access.",
            "fr": "L'adversaire modifie les politiques de groupe AD pour maintenir un accès persistant.",
            "ar": "يعدّل المهاجم سياسات مجموعة AD أو هيكلها للحفاظ على وصول دائم."
        },
        "snort": 'alert tcp any any -> $HOME_NET 389 (msg:"AD Takeover - LDAP Mass Query"; threshold:type both,track by_src,count 100,seconds 10; sid:1000029;)',
        "solution": {
            "en": "Audit GPO changes, restrict AD admin rights, enable advanced AD logging.",
            "fr": "Auditer les changements GPO, restreindre les droits admin AD, activer la journalisation avancée.",
            "ar": "مراجعة تغييرات GPO وتقييد حقوق مشرف AD وتفعيل تسجيل AD المتقدم."
        },
        "explanation": {
            "en": "Attacker abuses AD administrative features to establish persistent domain-wide control.",
            "fr": "L'attaquant abuse des fonctionnalités d'administration AD pour établir un contrôle de domaine persistant.",
            "ar": "يستغل المهاجم ميزات إدارة AD لإنشاء سيطرة دائمة على مستوى المجال."
        }
    },
    "Golden Ticket Attack": {
        "risk_level": "CRITICAL",
        "mitre_id": "T1558.001",
        "mitre_name": "Golden Ticket",
        "mitre_desc": {
            "en": "Attacker forges Kerberos TGT using stolen KRBTGT hash for unlimited domain access.",
            "fr": "L'attaquant forge un TGT Kerberos avec le hash KRBTGT volé pour un accès illimité.",
            "ar": "يزوّر المهاجم TGT Kerberos باستخدام hash KRBTGT المسروق للوصول غير المحدود."
        },
        "snort": 'alert tcp any any -> $HOME_NET 88 (msg:"Golden Ticket - Kerberos Anomaly"; content:"|6e 00|"; threshold:type both,track by_src,count 10,seconds 60; sid:1000030;)',
        "solution": {
            "en": "Rotate KRBTGT password twice, enable PAC validation, monitor Kerberos anomalies.",
            "fr": "Faire pivoter le mot de passe KRBTGT deux fois, activer la validation PAC.",
            "ar": "تدوير كلمة مرور KRBTGT مرتين وتفعيل التحقق من PAC ومراقبة شذوذات Kerberos."
        },
        "explanation": {
            "en": "Uses forged Kerberos tickets signed with the KRBTGT key to impersonate any domain user.",
            "fr": "Utilise des tickets Kerberos forgés signés avec la clé KRBTGT pour usurper n'importe quel utilisateur.",
            "ar": "يستخدم تذاكر Kerberos مزيفة موقّعة بمفتاح KRBTGT لانتحال هوية أي مستخدم في المجال."
        }
    },
    "Silver Ticket Attack": {
        "risk_level": "HIGH",
        "mitre_id": "T1558.002",
        "mitre_name": "Silver Ticket",
        "mitre_desc": {
            "en": "Attacker forges Kerberos service ticket using stolen service account hash.",
            "fr": "L'attaquant forge un ticket de service Kerberos avec le hash du compte de service volé.",
            "ar": "يزوّر المهاجم تذكرة خدمة Kerberos باستخدام hash حساب الخدمة المسروق."
        },
        "snort": 'alert tcp any any -> $HOME_NET 88 (msg:"Silver Ticket - Service Ticket Anomaly"; content:"|30 81|"; threshold:type both,track by_src,count 5,seconds 30; sid:1000031;)',
        "solution": {
            "en": "Rotate service account passwords, enable AES encryption for Kerberos, monitor TGS requests.",
            "fr": "Faire pivoter les mots de passe des comptes de service, activer AES pour Kerberos.",
            "ar": "تدوير كلمات مرور حسابات الخدمة وتفعيل تشفير AES لـ Kerberos ومراقبة طلبات TGS."
        },
        "explanation": {
            "en": "Forged service tickets allow access to specific services without contacting the KDC.",
            "fr": "Les tickets de service forgés permettent l'accès à des services spécifiques sans contacter le KDC.",
            "ar": "تتيح تذاكر الخدمة المزيفة الوصول إلى خدمات محددة دون الاتصال بـ KDC."
        }
    },
    "Data Wiper Malware": {
        "risk_level": "CRITICAL",
        "mitre_id": "T1485",
        "mitre_name": "Data Destruction",
        "mitre_desc": {
            "en": "Malware designed to irreversibly destroy data across systems.",
            "fr": "Malware conçu pour détruire irréversiblement les données sur les systèmes.",
            "ar": "برمجية خبيثة مصممة لتدمير البيانات بشكل لا رجعة فيه عبر الأنظمة."
        },
        "snort": 'alert tcp $HOME_NET any -> any any (msg:"Data Wiper - Mass File Deletion"; content:"DELETE"; content:"FORMAT"; nocase; threshold:type both,track by_src,count 100,seconds 5; sid:1000032;)',
        "solution": {
            "en": "Maintain immutable offline backups, deploy EDR with rollback, isolate infected hosts.",
            "fr": "Maintenir des sauvegardes immuables hors ligne, déployer EDR avec rollback, isoler les hôtes.",
            "ar": "الاحتفاظ بنسخ احتياطية ثابتة غير متصلة ونشر EDR مع التراجع وعزل المضيفين المصابين."
        },
        "explanation": {
            "en": "Destructive malware overwrites or deletes MBR, files, and backups to cause maximum damage.",
            "fr": "Malware destructeur qui écrase ou supprime le MBR, les fichiers et les sauvegardes.",
            "ar": "برمجية خبيثة مدمرة تكتب فوق MBR والملفات والنسخ الاحتياطية لإحداث أقصى ضرر."
        }
    },
    "Insider Data Theft": {
        "risk_level": "HIGH",
        "mitre_id": "T1052",
        "mitre_name": "Exfiltration Over Physical Medium",
        "mitre_desc": {
            "en": "Trusted employee exfiltrates sensitive data via USB, email, or cloud storage.",
            "fr": "Un employé de confiance exfiltre des données sensibles via USB, e-mail ou stockage cloud.",
            "ar": "يُسرّب موظف موثوق بيانات حساسة عبر USB أو البريد الإلكتروني أو التخزين السحابي."
        },
        "snort": 'alert tcp $HOME_NET any -> any 443 (msg:"Insider Data Theft - Large Upload"; dsize:>10000; threshold:type both,track by_src,count 50,seconds 60; sid:1000033;)',
        "solution": {
            "en": "Deploy DLP, restrict USB ports, monitor large data transfers, apply need-to-know access.",
            "fr": "Déployer DLP, restreindre les ports USB, surveiller les grands transferts de données.",
            "ar": "نشر DLP وتقييد منافذ USB ومراقبة نقل البيانات الكبيرة وتطبيق مبدأ الحاجة إلى المعرفة."
        },
        "explanation": {
            "en": "Malicious insider abuses legitimate access to steal intellectual property or sensitive data.",
            "fr": "Un initié malveillant abuse de son accès légitime pour voler la propriété intellectuelle.",
            "ar": "يسيء موظف ضار استخدام وصوله الشرعي لسرقة الملكية الفكرية أو البيانات الحساسة."
        }
    },
    "Cloud Account Takeover": {
        "risk_level": "CRITICAL",
        "mitre_id": "T1078.004",
        "mitre_name": "Cloud Accounts",
        "mitre_desc": {
            "en": "Attacker hijacks cloud service accounts (AWS, Azure, GCP) via credential theft.",
            "fr": "L'attaquant détourne des comptes cloud (AWS, Azure, GCP) via le vol de credentials.",
            "ar": "يستولي المهاجم على حسابات الخدمات السحابية (AWS, Azure, GCP) عبر سرقة بيانات الاعتماد."
        },
        "snort": 'alert tcp any any -> any 443 (msg:"Cloud Account Takeover - API Abuse"; content:"Authorization: Bearer"; content:"admin"; nocase; threshold:type both,track by_src,count 20,seconds 30; sid:1000034;)',
        "solution": {
            "en": "Enable MFA, monitor API calls, review IAM policies, use CASB solutions.",
            "fr": "Activer MFA, surveiller les appels API, réviser les politiques IAM, utiliser CASB.",
            "ar": "تفعيل MFA ومراقبة استدعاءات API ومراجعة سياسات IAM واستخدام حلول CASB."
        },
        "explanation": {
            "en": "Compromised cloud credentials allow full control over cloud resources and data.",
            "fr": "Des credentials cloud compromis permettent le contrôle total des ressources et données cloud.",
            "ar": "تتيح بيانات الاعتماد السحابية المخترقة السيطرة الكاملة على موارد وبيانات السحابة."
        }
    },
}

DEFAULT_RECOMMENDATIONS = {
    "en": [
        "Isolate compromised assets immediately",
        "Update and apply IDS/IPS signatures",
        "Validate threat indicators and block malicious addresses",
        "Strengthen authentication and segment critical networks",
        "Conduct post-incident review and restore from backups"
    ],
    "fr": [
        "Isoler immédiatement les actifs compromis",
        "Mettre à jour et appliquer les signatures IDS/IPS",
        "Valider les indicateurs de menace et bloquer les adresses malveillantes",
        "Renforcer l'authentification et segmenter les réseaux critiques",
        "Effectuer une revue post-incident et restaurer à partir des sauvegardes"
    ],
    "ar": [
        "عزل الأصول المخترقة فوراً",
        "تحديث وتطبيق توقيعات IDS/IPS",
        "التحقق من مؤشرات التهديد وحظر العناوين الضارة",
        "تعزيز المصادقة وتقسيم الشبكات الحيوية",
        "إجراء مراجعة ما بعد الحادث والاستعادة من النسخ الاحتياطية"
    ]
}

# ============================================================
# ARABIC TEXT PROCESSING
# ============================================================

def reshape_arabic_text(text):
    if not text:
        return ""
    if arabic_reshaper and get_display:
        try:
            reshaped = arabic_reshaper.reshape(str(text))
            return get_display(reshaped)
        except Exception:
            return text
    return text

def format_arabic_pdf_text(text):
    if not text:
        return ""
    if arabic_reshaper and get_display:
        try:
            reshaped = arabic_reshaper.reshape(str(text))
            return get_display(reshaped)
        except Exception:
            return text
    return text

def safe_pdf_text(text):
    if not text:
        return ""
    replacements = {
        '•': '-', '–': '-', '—': '-', '’': "'", '‘': "'",
        '“': '"', '”': '"', '…': '...', '€': 'EUR', '£': 'GBP',
        '°': ' deg', '©': '(c)', '®': '(r)', '™': '(tm)',
        '\u2022': '-', '\u2013': '-', '\u2014': '-', '\u2018': "'",
        '\u2019': "'", '\u201c': '"', '\u201d': '"', '\u2026': '...',
    }
    for char, replacement in replacements.items():
        text = text.replace(char, replacement)
    return text.encode('latin-1', errors='ignore').decode('latin-1')

def safe_pdf_text_unicode(text):
    """Safe text for Unicode fonts (Arabic/multilingual) - preserves all Unicode chars."""
    if not text:
        return ""
    replacements = {
        '\u2022': '-', '\u2013': '-', '\u2014': '-', '\u2018': "'",
        '\u2019': "'", '\u201c': '"', '\u201d': '"', '\u2026': '...',
    }
    for char, replacement in replacements.items():
        text = text.replace(char, replacement)
    return str(text)

# ============================================================
# ADVANCED IOC EXTRACTOR
# ============================================================

class IOCExtractor:
    """Extract all types of Indicators of Compromise from text"""
    
    PATTERNS = {
        "IPv4": r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b',
        "IPv6": r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b',
        "DOMAIN": r'\b(?:[a-zA-Z0-9][a-zA-Z0-9-]{0,61}[a-zA-Z0-9]\.)+[a-zA-Z]{2,}\b',
        "URL": r'https?://(?:[-\w.]|(?:%[\da-fA-F]{2}))+[/\w\.-]*',
        "EMAIL": r'\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b',
        "MD5": r'\b[a-fA-F0-9]{32}\b',
        "SHA1": r'\b[a-fA-F0-9]{40}\b',
        "SHA256": r'\b[a-fA-F0-9]{64}\b',
        "CVE": r'CVE-\d{4}-\d{4,}',
    }
    
    FILTER_DOMAINS = {'example.com', 'test.com', 'localhost', 'local', 'invalid'}
    
    @classmethod
    def extract_all(cls, text: str) -> Dict[str, List[str]]:
        results = {}
        for ioc_type, pattern in cls.PATTERNS.items():
            matches = re.findall(pattern, text, re.IGNORECASE)
            unique_matches = list(set(matches))
            if ioc_type == "DOMAIN":
                unique_matches = [d for d in unique_matches if d not in cls.FILTER_DOMAINS and len(d) > 3]
            elif ioc_type == "IPv4":
                unique_matches = [ip for ip in unique_matches if cls._is_valid_ipv4(ip)]
            if unique_matches:
                results[ioc_type] = unique_matches
        return results
    
    @staticmethod
    def _is_valid_ipv4(ip: str) -> bool:
        parts = ip.split('.')
        if len(parts) != 4:
            return False
        for part in parts:
            try:
                if int(part) < 0 or int(part) > 255:
                    return False
            except:
                return False
        return True

# ============================================================
# UTILITY FUNCTIONS
# ============================================================

ISO_FONT_PATH = Path(__file__).resolve().parent / "fonts" / "Amiri-Regular.ttf"

def get_font_path():
    if ISO_FONT_PATH.exists():
        return ISO_FONT_PATH
    return None

def safe_openai_chat(messages, temperature=0.2, max_tokens=700):
    if client is None:
        return ""
    try:
        response = client.chat.completions.create(
            model=OPENAI_MODEL, messages=messages, temperature=temperature, max_tokens=max_tokens
        )
        return response.choices[0].message.content
    except Exception as exc:
        st.session_state.openai_error = f"OpenAI API error: {str(exc)}"
        return ""

# ============================================================
# EXECUTIVE SUMMARY AI (NEW)
# ============================================================

EXEC_SUMMARY_LABELS = {
    "en": {
        "title": "📋 Executive Summary",
        "overview": "Incident Overview",
        "assessment": "Threat Assessment",
        "risk_summary": "Risk Level Summary",
        "findings": "Key Findings",
        "actions": "Recommended Actions",
    },
    "fr": {
        "title": "📋 Résumé Exécutif",
        "overview": "Aperçu de l'Incident",
        "assessment": "Évaluation de la Menace",
        "risk_summary": "Résumé du Niveau de Risque",
        "findings": "Conclusions Clés",
        "actions": "Actions Recommandées",
    },
    "ar": {
        "title": "📋 الملخص التنفيذي",
        "overview": "نظرة عامة على الحادث",
        "assessment": "تقييم التهديد",
        "risk_summary": "ملخص مستوى الخطورة",
        "findings": "النتائج الرئيسية",
        "actions": "الإجراءات الموصى بها",
    },
}

def _exec_summary_fallback(analysis_result: Dict, lang_code: str) -> Dict:
    """Template-based executive summary used when no AI client is configured."""
    attack_type = analysis_result.get("attack_type", "Unknown")
    risk_level = analysis_result.get("risk_level", "LOW")
    risk_score = analysis_result.get("risk_score", 0)
    mitre_id = analysis_result.get("mitre_id", "N/A")
    recs = analysis_result.get("recommendations", [])

    if lang_code == "fr":
        return {
            "overview": f"Un événement de sécurité de type « {attack_type} » a été détecté et analysé par le système. Cet événement est associé à la technique MITRE ATT&CK {mitre_id}.",
            "assessment": f"Le niveau de menace global est évalué à {translate_risk(risk_level, lang_code)} avec un score de risque de {risk_score}/100. Cela indique le niveau de criticité de l'incident pour l'organisation.",
            "risk_summary": f"Niveau de risque actuel : {translate_risk(risk_level, lang_code)} ({risk_score}/100). Une attention immédiate est requise si ce niveau est Élevé ou Critique.",
            "findings": f"L'analyse a identifié une activité correspondant au modèle « {attack_type} », cartographiée sur la technique {mitre_id} du framework MITRE ATT&CK.",
            "actions": "; ".join(recs[:5]) if recs else "Examiner les journaux associés, isoler les systèmes concernés si nécessaire, et appliquer les correctifs de sécurité recommandés.",
        }
    elif lang_code == "ar":
        return {
            "overview": f"تم اكتشاف وتحليل حدث أمني من نوع «{attack_type}» بواسطة النظام. يرتبط هذا الحدث بتقنية MITRE ATT&CK رقم {mitre_id}.",
            "assessment": f"تم تقييم مستوى التهديد العام بأنه {translate_risk(risk_level, lang_code)} بدرجة خطورة {risk_score}/100. يشير هذا إلى مستوى أهمية الحادث بالنسبة للمؤسسة.",
            "risk_summary": f"مستوى الخطورة الحالي: {translate_risk(risk_level, lang_code)} ({risk_score}/100). يلزم اتخاذ إجراء فوري إذا كان هذا المستوى عالياً أو حرجاً.",
            "findings": f"حدد التحليل نشاطاً يتطابق مع نمط «{attack_type}»، والذي يُصنَّف ضمن تقنية {mitre_id} من إطار عمل MITRE ATT&CK.",
            "actions": "؛ ".join(recs[:5]) if recs else "مراجعة السجلات ذات الصلة، وعزل الأنظمة المتأثرة إذا لزم الأمر، وتطبيق الإصلاحات الأمنية الموصى بها.",
        }
    else:
        return {
            "overview": f"A security event of type \"{attack_type}\" was detected and analyzed by the system. This event is mapped to MITRE ATT&CK technique {mitre_id}.",
            "assessment": f"The overall threat level is assessed as {translate_risk(risk_level, lang_code)} with a risk score of {risk_score}/100. This indicates the level of criticality of the incident for the organization.",
            "risk_summary": f"Current risk level: {translate_risk(risk_level, lang_code)} ({risk_score}/100). Immediate attention is required if this level is High or Critical.",
            "findings": f"The analysis identified activity matching the \"{attack_type}\" pattern, mapped to technique {mitre_id} of the MITRE ATT&CK framework.",
            "actions": "; ".join(recs[:5]) if recs else "Review related logs, isolate affected systems if necessary, and apply the recommended security fixes.",
        }

def generate_executive_summary(analysis_result: Dict, lang_code: str) -> Dict:
    """Generate a professional, management-friendly executive summary using AI,
    with a deterministic template fallback when AI is unavailable."""

    attack_type = analysis_result.get("attack_type", "Unknown")
    risk_level = analysis_result.get("risk_level", "LOW")
    risk_score = analysis_result.get("risk_score", 0)
    mitre_id = analysis_result.get("mitre_id", "N/A")
    explanation = analysis_result.get("explanation", "")
    recs = analysis_result.get("recommendations", [])

    if client is None:
        return _exec_summary_fallback(analysis_result, lang_code)

    lang_name = {"en": "English", "fr": "French", "ar": "Arabic"}.get(lang_code, "English")

    prompt = f"""You are a cybersecurity analyst writing an executive summary for company management.
Write the summary entirely in {lang_name}. Do not mix languages.

Incident details:
- Attack type: {attack_type}
- MITRE ATT&CK ID: {mitre_id}
- Risk level: {risk_level}
- Risk score: {risk_score}/100
- Technical explanation: {explanation}
- Suggested technical recommendations: {', '.join(recs[:5]) if recs else 'N/A'}

Respond ONLY with a JSON object (no markdown, no code fences) with exactly these keys:
"overview": 2-3 sentence incident overview for management,
"assessment": 2-3 sentence threat assessment in business terms,
"risk_summary": 1-2 sentence summary of the risk level and its business impact,
"findings": 2-3 sentence summary of key technical findings in plain language,
"actions": 3-5 short recommended actions, written as a single string separated by semicolons.
All text must be in {lang_name}."""

    try:
        raw = safe_openai_chat(
            [{"role": "system", "content": "You write concise, professional, management-friendly cybersecurity executive summaries."},
             {"role": "user", "content": prompt}],
            temperature=0.3,
            max_tokens=700
        )
        if not raw:
            return _exec_summary_fallback(analysis_result, lang_code)

        cleaned = raw.strip()
        if cleaned.startswith("```"):
            cleaned = re.sub(r'^```(json)?', '', cleaned).strip()
            cleaned = re.sub(r'```$', '', cleaned).strip()

        parsed = json.loads(cleaned)
        for key in ["overview", "assessment", "risk_summary", "findings", "actions"]:
            if key not in parsed or not parsed[key]:
                fallback = _exec_summary_fallback(analysis_result, lang_code)
                parsed[key] = fallback[key]
        return parsed
    except Exception:
        return _exec_summary_fallback(analysis_result, lang_code)

def calculate_risk_score(risk_level):
    scores = {"CRITICAL": 95, "HIGH": 85, "MEDIUM": 60, "LOW": 30}
    base_score = scores.get(risk_level, 50)
    variation = random.randint(-5, 5)
    return max(0, min(100, base_score + variation))

def calculate_threat_score(log_text, attack_type):
    text = f"{log_text} {attack_type}".lower()
    score = 40
    if "ssh" in text: score += 20
    if "icmp" in text or "ping" in text: score += 10
    if "sql" in text or "injection" in text: score += 25
    if "ddos" in text or "dos" in text: score += 30
    if "ransom" in text or "malware" in text: score += 20
    return min(100, max(0, score))

def calculate_confidence_score(log_text, attack_type):
    confidence = 70
    if len(log_text.strip()) > 50: confidence += 10
    if any(w in log_text.lower() for w in ["detected", "alert", "attack"]): confidence += 10
    if attack_type and attack_type.lower() in log_text.lower(): confidence += 10
    return min(95, confidence)
def is_valid_log(log_text: str) -> bool:
    """
    Strict validation: checks whether the input looks like a real network or security log.
    Rejects gibberish, random text, isolated IPs, plain sentences, and any input
    that lacks the structural markers of a recognizable log format.
    """
    if not log_text or len(log_text.strip()) < 15:
        return False

    text = log_text.strip()
    text_lower = text.lower()

    # --- Reject obvious gibberish ---
    # If the text has no spaces and is a single long token, reject it
    words = re.findall(r'\S+', text)
    if len(words) == 1 and len(words[0]) > 12:
        # Single token ≥ 13 chars with no structure → gibberish
        return False

    # Reject if average word length is unrealistically high (gibberish pattern)
    if words:
        avg_len = sum(len(w) for w in words) / len(words)
        if avg_len > 18 and len(words) <= 3:
            return False

    # Reject pure numeric / dotted-number strings with no other content
    if re.fullmatch(r'[\d\s.,:;]+', text):
        return False

    # Reject lone IP / domain with no surrounding context
    stripped_of_ip = re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', '', text).strip()
    if not stripped_of_ip or len(stripped_of_ip) < 5:
        return False

    # --- Strong patterns that unambiguously identify a network/security log ---
    strong_patterns = [
        # Snort / IDS formats
        r'\[\*\*\].*\[\*\*\]',                              # Snort alert block
        r'\[\d+:\d+:\d+\]',                                 # Snort SID
        r'Classification:\s*\S',                            # Snort classification
        r'(?:alert|drop|reject|pass)\s+(?:tcp|udp|icmp|ip)\s', # Snort rule start
        # Timestamp + IP + direction (most common log formats)
        r'\d{2}[/:]\d{2}[/:]\d{2,4}.*\b(?:\d{1,3}\.){3}\d{1,3}\b.*(?:->|→|to\s|from\s|src\s|dst\s)',
        r'\b(?:\d{1,3}\.){3}\d{1,3}\b.*(?:->|→)\s*\b(?:\d{1,3}\.){3}\d{1,3}\b',  # IP -> IP
        # Authentication / authorization failures
        r'(?:failed|invalid)\s+(?:password|user|login|authentication|auth)\b',
        r'(?:authentication|login)\s+(?:failure|failed|error|denied)',
        r'(?:access|permission)\s+denied.*\b(?:\d{1,3}\.){3}\d{1,3}\b',
        # SSH / FTP / Web server events
        r'\bssh\b.*(?:failed|refused|closed|accepted|brute)',
        r'(?:GET|POST|PUT|DELETE|HEAD|OPTIONS)\s+/\S+\s+HTTP/',
        # Attack indicators
        r'\b(?:syn|udp|icmp|http|dns)\s+(?:flood|storm|attack)',
        r'\bport[\s-]?scan(?:ning)?\b',
        r'\bbrute[_\s-]?force\b',
        r'\bsql\s+injection\b',
        r'\b(?:xss|cross.site.script)',
        r'\bpath\s+traversal\b',
        r'\b(?:malware|ransomware|trojan|rootkit|backdoor|exploit)\b',
        r'\bddos\b|\bdos\s+attack\b',
        # Firewall / IDS / system logs
        r'\b(?:firewall|iptables|pf|ufw|nftables)\b.*(?:block|drop|reject|allow|accept|deny)',
        r'\b(?:blocked|dropped|rejected)\b.*\b(?:\d{1,3}\.){3}\d{1,3}\b',
        r'\b(?:syslog|kern\.|daemon\.|auth\.)\b',
        # Windows Event Log
        r'\bEvent(?:ID|Code)?\s*[:=]\s*\d+',
        r'\bWindows\s+(?:Security|System|Application)\s+(?:Log|Event)',
        r'\bLogon\s+(?:Type|Failure|Success)\b',
        # Network protocol specifics
        r'\b(?:tcp|udp)\s+(?:src|dst|sport|dport)\s*(?:[:=]?\s*\d+)',
        r'\bport\s*\d{1,5}\b.*(?:block|open|close|connect|listen)',
        # CVE references
        r'\bCVE-\d{4}-\d{4,}\b',
        # Generic syslog-format timestamps
        r'(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}',
        # ISO / epoch timestamps
        r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}',
        r'\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.',
        # Process/service failure patterns
        r'(?:service|daemon|process)\s+(?:failed|stopped|crashed|killed|restarted)',
        r'(?:connection\s+(?:refused|reset|timeout|timed.out))',
    ]

    for pattern in strong_patterns:
        if re.search(pattern, text, re.IGNORECASE):
            return True

    # --- Composite check: at least 3 structural indicators ---
    has_valid_ip = bool(re.search(
        r'\b(25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.(25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)'
        r'\.(25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.(25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b',
        text))
    has_timestamp = bool(re.search(r'\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}', text))
    has_protocol = bool(re.search(r'\b(tcp|udp|icmp|http|https|ftp|ssh|dns|smtp|snmp|tls|ssl)\b', text_lower))
    has_port = bool(re.search(r'\bport\s*\d{1,5}\b|:\d{1,5}\b', text_lower))
    has_security_kw = bool(re.search(
        r'\b(attack|threat|alert|block|deny|denied|failed|detected|scan|flood|'
        r'inject|exploit|refuse|refused|drop|dropped|critical|warning|error|'
        r'unauthorized|suspicious|malicious|intrusion)\b', text_lower))
    has_direction = bool(re.search(r'\s*->\s*|\s*→\s*|\bfrom\b.*\bto\b', text))
    has_log_structure = bool(re.search(r'\[.*\]|\b(?:INFO|WARN|ERROR|CRIT|DEBUG|NOTICE)\b', text))

    indicator_count = sum([has_valid_ip, has_timestamp, has_protocol, has_port,
                           has_security_kw, has_direction, has_log_structure])
    return indicator_count >= 3

# ============================================================
# ADVANCED IOC INPUT VALIDATION
# ============================================================

IPV4_REGEX = re.compile(
    r'^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}'
    r'(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$'
)

IPV6_REGEX = re.compile(
    r'^(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}$|'
    r'^(?:[A-Fa-f0-9]{1,4}:){1,7}:$|'
    r'^(?:[A-Fa-f0-9]{1,4}:){1,6}:[A-Fa-f0-9]{1,4}$|'
    r'^(?:[A-Fa-f0-9]{1,4}:){1,5}(?::[A-Fa-f0-9]{1,4}){1,2}$|'
    r'^(?:[A-Fa-f0-9]{1,4}:){1,4}(?::[A-Fa-f0-9]{1,4}){1,3}$|'
    r'^(?:[A-Fa-f0-9]{1,4}:){1,3}(?::[A-Fa-f0-9]{1,4}){1,4}$|'
    r'^(?:[A-Fa-f0-9]{1,4}:){1,2}(?::[A-Fa-f0-9]{1,4}){1,5}$|'
    r'^[A-Fa-f0-9]{1,4}:(?:(?::[A-Fa-f0-9]{1,4}){1,6})$|'
    r'^:(?:(?::[A-Fa-f0-9]{1,4}){1,7}|:)$'
)

DOMAIN_REGEX = re.compile(
    r'^(?=.{1,253}$)(?!-)(?:[A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,63}$'
)

URL_REGEX = re.compile(
    r'^(https?|ftp)://'
    r'(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}'
    r'(:\d{1,5})?'
    r'(/[^\s]*)?$',
    re.IGNORECASE
)

HASH_REGEX = re.compile(r'^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$')


def is_valid_ip(value: str) -> bool:
    """Validate that a string is a syntactically correct IPv4 or IPv6 address."""
    if not value:
        return False
    value = value.strip()
    if IPV4_REGEX.match(value):
        return True
    if IPV6_REGEX.match(value):
        return True
    return False


def is_valid_domain(value: str) -> bool:
    """Validate that a string is a syntactically correct domain name."""
    if not value:
        return False
    value = value.strip().rstrip('.')
    if is_valid_ip(value):
        return False
    return bool(DOMAIN_REGEX.match(value))


def is_valid_url(value: str) -> bool:
    """Validate that a string is a syntactically correct URL (http/https/ftp)."""
    if not value:
        return False
    return bool(URL_REGEX.match(value.strip()))


def is_valid_hash(value: str) -> bool:
    """Validate that a string is a syntactically correct MD5/SHA1/SHA256 hash."""
    if not value:
        return False
    return bool(HASH_REGEX.match(value.strip()))


def detect_ioc_type(value: str) -> Optional[str]:
    """
    Detect the IOC type of a single input value: 'ip', 'domain', 'url', or 'hash'.
    Returns None if the value does not match any known IOC format (gibberish).
    """
    if not value or not value.strip():
        return None
    value = value.strip()

    if is_valid_url(value):
        return "url"
    if is_valid_ip(value):
        return "ip"
    if is_valid_hash(value):
        return "hash"
    if is_valid_domain(value):
        return "domain"
    return None


def validate_ioc_input(value: str, ui_text: dict) -> Dict:
    """
    Validate a single IOC input (IP, domain, URL, or hash) before analysis.

    Returns a dict:
        {
            "valid": bool,
            "ioc_type": "ip" | "domain" | "url" | "hash" | None,
            "error": str | None   # translated error message if invalid
        }
    """
    if not value or not value.strip():
        return {"valid": False, "ioc_type": None, "error": ui_text.get('please_enter_ioc', 'Please enter an IOC to scan.')}

    value = value.strip()
    ioc_type = detect_ioc_type(value)

    if ioc_type is None:
        # Try to give a more specific error if it "looks like" one of the formats but is malformed
        if '.' in value and re.match(r'^[\d.]+$', value):
            # looks like an attempted IP
            return {"valid": False, "ioc_type": None, "error": ui_text.get('invalid_ip_error', 'Invalid IP address format.')}
        if re.match(r'^[a-fA-F0-9]+$', value) and len(value) > 8 and len(value) not in (32, 40, 64):
            # hex string of unusual length -> probably a malformed hash attempt
            return {"valid": False, "ioc_type": None, "error": ui_text.get('invalid_hash_error', 'Invalid hash format.')}
        if value.lower().startswith(("http://", "https://", "ftp://")):
            return {"valid": False, "ioc_type": None, "error": ui_text.get('invalid_url_error', 'Invalid URL format.')}
        if '.' in value and not is_valid_domain(value):
            return {"valid": False, "ioc_type": None, "error": ui_text.get('invalid_domain_error', 'Invalid domain format.')}
        # Generic gibberish / unrecognized text
        return {"valid": False, "ioc_type": None, "error": ui_text.get('invalid_gibberish_error', 'The input is not a valid IP, domain, URL, or hash.')}

    return {"valid": True, "ioc_type": ioc_type, "error": None}


def extract_ioc_indicators(log_text):
    iocs = IOCExtractor.extract_all(log_text)
    result = []
    for ioc_type, values in iocs.items():
        if values:
            result.append({"type": ioc_type, "values": values})
    st.session_state.last_iocs = iocs
    return result

# ============================================================
# INTELLIGENT LOG ANALYSIS ENGINE (generic, no predefined attack type required)
# ============================================================

# Generic event detection patterns, grouped by event category.
# Each entry: (regex_pattern, severity, description, root_cause, recommendation)
INTELLIGENT_LOG_PATTERNS = {
    "Error": [
        (r'\berror\b', "Error",
         "Generic error message detected in the log.",
         "An application or system component reported an unexpected condition.",
         "Review the surrounding log context and application stack trace to identify the failing component."),
        (r'\bexception\b|\btraceback\b|\bstack ?trace\b', "Error",
         "Application exception or stack trace detected.",
         "An unhandled exception occurred in the application code.",
         "Inspect the exception details, fix the underlying code defect, and add proper error handling."),
        (r'\bfatal\b', "Critical",
         "Fatal error reported by a service or process.",
         "A critical, unrecoverable error caused a process or service to abort.",
         "Restart the affected service, review crash logs, and investigate the root cause immediately."),
    ],
    "Warning": [
        (r'\bwarn(ing)?\b', "Warning",
         "Warning message detected in the log.",
         "A non-critical condition was flagged by the system that may require attention.",
         "Monitor the condition; investigate if warnings increase in frequency."),
        (r'\bdeprecat(ed|ion)\b', "Warning",
         "Deprecated feature or API usage detected.",
         "The system is using a deprecated component or configuration option.",
         "Plan migration to the supported replacement before the deprecated feature is removed."),
        (r'\btimeout\b|\btimed out\b', "Warning",
         "Operation timeout detected.",
         "A request or connection exceeded its expected response time, possibly due to network latency or an overloaded service.",
         "Check network connectivity and the performance/load of the target service."),
    ],
    "Critical Events": [
        (r'\bcritical\b|\bcrash(ed)?\b|\bpanic\b|\bsegfault\b', "Critical",
         "Critical system event detected (crash, panic, or segmentation fault).",
         "A core process or kernel module failed unexpectedly, potentially causing service downtime.",
         "Collect crash dumps, restart affected services, and escalate to engineering for root-cause analysis."),
        (r'\bdisk full\b|\bout of memory\b|\boom\b|\bno space left\b', "Critical",
         "Resource exhaustion detected (disk or memory).",
         "The host has run out of a critical resource (disk space or memory), which can halt services.",
         "Free up disk space or memory immediately, and add monitoring/alerts for resource thresholds."),
    ],
    "Service Failures": [
        (r'\bservice (?:unavailable|down|stopped|failed|crashed)\b|\bcould not start\b|\bfailed to start\b|\bunable to (?:connect|bind|start)\b', "Error",
         "Service failure or unavailability detected.",
         "A service failed to start, bind to its port, or crashed during operation.",
         "Check service logs and configuration, verify port availability, and restart the service."),
        (r'\bconnection refused\b|\bconnection reset\b|\bbroken pipe\b', "Error",
         "Connection failure between services or hosts detected.",
         "A remote service is not listening, was reset, or the connection was interrupted mid-transfer.",
         "Verify the target service is running and reachable, and check firewall/network ACLs."),
    ],
    "Authentication Failures": [
        (r'\bauthentication failed\b|\bauth failed\b|\blogin failed\b|\binvalid (?:password|credentials|username)\b|\baccess denied\b|\bunauthorized\b|\b401\b|\bpermission denied\b', "Warning",
         "Authentication or authorization failure detected.",
         "A user or service attempted to authenticate with invalid credentials, or lacked sufficient permissions.",
         "Verify credentials, check for repeated failures from the same source (possible brute force), and enforce account lockout policies."),
        (r'\bfailed password\b|\bbrute[- ]?force\b|\binvalid user\b', "Security Threat",
         "Possible authentication brute-force attempt detected.",
         "Repeated failed login attempts suggest an automated credential-guessing attack.",
         "Block the offending source IP, enable rate limiting/account lockout, and enforce MFA."),
    ],
    "Network Problems": [
        (r'\bpacket loss\b|\bunreachable\b|\bno route to host\b|\blink down\b|\binterface down\b', "Warning",
         "Network connectivity problem detected.",
         "A network path, link, or interface is unavailable, causing packet loss or unreachable hosts.",
         "Check physical/virtual network links, routing tables, and interface status on affected devices."),
        (r'\bdns (?:resolution failed|failure|error)\b|\bname resolution\b|\bnxdomain\b', "Warning",
         "DNS resolution failure detected.",
         "A hostname could not be resolved, possibly due to DNS server issues or misconfiguration.",
         "Verify DNS server availability and the correctness of DNS records/configuration."),
        (r'\bhigh latency\b|\bretransmission\b|\bcongestion\b', "Warning",
         "Network performance degradation detected.",
         "High latency or retransmissions indicate network congestion or bandwidth saturation.",
         "Investigate bandwidth utilization, QoS policies, and upstream network health."),
    ],
    "Configuration Issues": [
        (r'\bconfig(?:uration)? error\b|\binvalid config(?:uration)?\b|\bmissing (?:parameter|configuration|config)\b|\bsyntax error\b|\bmalformed\b', "Error",
         "Configuration error detected.",
         "A configuration file or parameter is missing, invalid, or malformed, preventing correct operation.",
         "Validate the configuration file syntax and required parameters against documentation."),
        (r'\bcertificate (?:expired|invalid|error)\b|\bssl (?:error|handshake failed)\b|\btls (?:error|handshake failed)\b', "Error",
         "SSL/TLS or certificate configuration issue detected.",
         "An expired, invalid, or misconfigured certificate is preventing secure connections.",
         "Renew or correctly install the certificate and verify the TLS configuration."),
    ],
    "Security Incidents": [
        (r'\bmalware\b|\bransomware\b|\btrojan\b|\brootkit\b|\bbackdoor\b|\bvirus detected\b', "Security Threat",
         "Malware-related event detected.",
         "Security tooling reported the presence or activity of malicious software.",
         "Isolate the affected host immediately, run a full malware scan, and follow incident response procedures."),
        (r'\bintrusion\b|\bexploit\b|\bcompromis(e|ed)\b|\bbreach\b|\bunauthorized access\b', "Security Threat",
         "Security incident or compromise indicator detected.",
         "Evidence suggests unauthorized access or exploitation of a vulnerability.",
         "Initiate incident response: isolate affected systems, preserve evidence, and notify the SOC team."),
    ],
    "Suspicious Activities": [
        (r'\bport scan\b|\bnmap\b|\bscanning\b', "Warning",
         "Port/network scanning activity detected.",
         "A source is probing multiple ports or hosts, typical of reconnaissance activity.",
         "Monitor the source IP, consider blocking it, and verify if the scan was authorized."),
        (r'\bunusual\b|\banomal(y|ous)\b|\bsuspicious\b', "Warning",
         "Suspicious or anomalous activity flagged.",
         "Behavior deviates from expected baselines and may indicate misuse or compromise.",
         "Correlate with other logs and threat intelligence to determine if further investigation is needed."),
    ],
    "Attack Indicators": [
        (r'\bsql injection\b|\bunion select\b|\bor 1=1\b|\b\' or \'\b', "Security Threat",
         "SQL Injection attack pattern detected.",
         "An attacker attempted to manipulate database queries via crafted input.",
         "Sanitize and parameterize all database inputs; deploy a WAF rule to block the pattern."),
        (r'<script>|\bxss\b|javascript:|onerror=', "Security Threat",
         "Cross-Site Scripting (XSS) attack pattern detected.",
         "An attacker attempted to inject malicious script content.",
         "Apply output encoding/escaping and a Content Security Policy (CSP); deploy WAF rules."),
        (r'\.\./\.\.|\bpath traversal\b', "Security Threat",
         "Path traversal attack pattern detected.",
         "An attacker attempted to access files outside the intended directory.",
         "Sanitize file path inputs and enforce strict access controls on the file system."),
        (r'\bddos\b|\bsyn flood\b|\bicmp flood\b|\bhttp flood\b', "Security Threat",
         "Denial-of-Service (DoS/DDoS) attack pattern detected.",
         "A high volume of traffic was generated to overwhelm a service or host.",
         "Enable rate limiting, deploy DDoS mitigation services, and block offending sources."),
        (r'\bcommand injection\b|;[\s]*(rm |cat |wget |curl )|\|\s*(rm |cat |wget |curl )', "Security Threat",
         "Command injection attack pattern detected.",
         "An attacker attempted to execute arbitrary OS commands via application input.",
         "Avoid passing user input to shell commands; use safe APIs and strict input validation."),
        (r'\bgolden ticket\b|\bkerberoast(ing)?\b|\bpass[- ]the[- ]hash\b', "Security Threat",
         "Active Directory / Kerberos attack technique detected.",
         "Indicators suggest credential abuse techniques targeting Active Directory.",
         "Rotate KRBTGT and affected credentials, audit domain controller logs, and enforce least privilege."),
    ],
}

# Mapping of attack-indicator keywords to MITRE ATT&CK techniques (used when
# the intelligent scanner finds an "Attack Indicators" category match).
INTELLIGENT_MITRE_MAP = [
    (r'sql injection|union select|or 1=1', "T1190", "Exploit Public-Facing Application",
     "Exploitation of a public-facing application via SQL Injection."),
    (r'<script>|xss|javascript:|onerror=', "T1059.007", "JavaScript",
     "Execution of malicious JavaScript via Cross-Site Scripting."),
    (r'\.\./\.\.|path traversal', "T1083", "File and Directory Discovery",
     "Path traversal used to access files outside the intended directory."),
    (r'ddos|syn flood|icmp flood|http flood', "T1498", "Network Denial of Service",
     "Flooding network or application resources to deny availability."),
    (r'command injection|;\s*(rm |cat |wget |curl )|\|\s*(rm |cat |wget |curl )', "T1059", "Command and Scripting Interpreter",
     "Execution of arbitrary OS commands via command injection."),
    (r'golden ticket', "T1558.001", "Golden Ticket",
     "Forged Kerberos TGT used to impersonate any account in the domain."),
    (r'kerberoast', "T1558.003", "Kerberoasting",
     "Extraction of service account credentials via Kerberos ticket requests."),
    (r'pass[- ]the[- ]hash', "T1550.002", "Pass the Hash",
     "Authentication using a captured password hash without cracking it."),
    (r'brute[- ]?force|failed password|invalid user', "T1110", "Brute Force",
     "Repeated authentication attempts to guess valid credentials."),
    (r'port scan|nmap|scanning', "T1046", "Network Service Discovery",
     "Scanning to discover open ports and running services."),
    (r'malware|ransomware|trojan|rootkit|backdoor', "T1059", "Command and Scripting Interpreter",
     "Indicators of malicious software execution on the host."),
]

SEVERITY_ORDER = {"Information": 0, "Warning": 1, "Error": 2, "Critical": 3, "Security Threat": 4}

SEVERITY_ICON = {
    "Information": "ℹ️",
    "Warning": "🟡",
    "Error": "🟠",
    "Critical": "🔴",
    "Security Threat": "🚨",
}


def intelligent_log_analysis(log_text: str) -> Dict:
    """
    Generic, attack-type-agnostic log analysis.

    Scans the provided log text (line by line) for errors, warnings, critical
    events, service failures, authentication failures, network problems,
    configuration issues, security incidents, suspicious activities, and
    attack indicators. Each finding is classified by severity and includes a
    description, root cause (when possible), and recommendation.

    If attack indicators are found, attempts to map them to MITRE ATT&CK.
    Also extracts IP addresses found in the log and runs threat reputation
    analysis on each via CombinedThreatIntelEngine.

    Returns a dict with:
        - findings: list of finding dicts
        - severity_summary: counts per severity level
        - overall_severity: highest severity observed
        - mitre_mappings: list of MITRE technique dicts (deduplicated)
        - ip_reputation: list of IP reputation dicts
    """
    if not log_text or not log_text.strip():
        return {
            "findings": [],
            "severity_summary": {},
            "overall_severity": "Information",
            "mitre_mappings": [],
            "ip_reputation": []
        }

    findings = []
    matched_categories_text = set()  # avoid duplicate identical findings per category/pattern
    lines = log_text.splitlines() or [log_text]

    for line_num, line in enumerate(lines, start=1):
        line_stripped = line.strip()
        if not line_stripped:
            continue
        line_lower = line_stripped.lower()

        for category, patterns in INTELLIGENT_LOG_PATTERNS.items():
            for pattern, severity, description, root_cause, recommendation in patterns:
                if re.search(pattern, line_lower, re.IGNORECASE):
                    dedup_key = (category, pattern, line_stripped[:200])
                    if dedup_key in matched_categories_text:
                        continue
                    matched_categories_text.add(dedup_key)
                    findings.append({
                        "line_number": line_num,
                        "line_text": line_stripped[:300],
                        "category": category,
                        "severity": severity,
                        "description": description,
                        "root_cause": root_cause,
                        "recommendation": recommendation,
                    })

    # If nothing matched at all, mark as informational (no anomalies found)
    if not findings:
        findings.append({
            "line_number": 0,
            "line_text": "",
            "category": "Information",
            "severity": "Information",
            "description": "No errors, warnings, critical events, or attack indicators were detected in the provided log.",
            "root_cause": "N/A",
            "recommendation": "No action required. Continue routine monitoring.",
        })

    # Severity summary
    severity_summary = {}
    for f in findings:
        severity_summary[f["severity"]] = severity_summary.get(f["severity"], 0) + 1

    overall_severity = max(
        (f["severity"] for f in findings),
        key=lambda s: SEVERITY_ORDER.get(s, 0)
    )

    # MITRE mapping for attack indicators
    mitre_mappings = []
    seen_mitre = set()
    log_lower_full = log_text.lower()
    for pattern, mitre_id, mitre_name, mitre_desc in INTELLIGENT_MITRE_MAP:
        if re.search(pattern, log_lower_full, re.IGNORECASE):
            if mitre_id not in seen_mitre:
                seen_mitre.add(mitre_id)
                mitre_mappings.append({
                    "mitre_id": mitre_id,
                    "mitre_name": mitre_name,
                    "description": mitre_desc
                })

    # IP extraction and reputation analysis
    ip_reputation = []
    try:
        extracted = IOCExtractor.extract_all(log_text)
        for ip in extracted.get("IPv4", []):
            if is_trusted_ip(ip):
                ip_reputation.append({
                    "ip": ip,
                    "risk_level": "LOW",
                    "risk_score": 0,
                    "verdict": "Trusted / Known-good IP",
                    "details": {}
                })
                continue
            try:
                intel = CombinedThreatIntelEngine.investigate_ip(ip)
                ip_reputation.append({
                    "ip": ip,
                    "risk_level": intel.get("risk_level", "LOW"),
                    "risk_score": intel.get("risk_score", 0),
                    "verdict": intel.get("risk_level", "LOW"),
                    "details": intel
                })
            except Exception:
                ip_reputation.append({
                    "ip": ip,
                    "risk_level": "UNKNOWN",
                    "risk_score": 0,
                    "verdict": "Reputation lookup failed",
                    "details": {}
                })
    except Exception:
        pass

    return {
        "findings": findings,
        "severity_summary": severity_summary,
        "overall_severity": overall_severity,
        "mitre_mappings": mitre_mappings,
        "ip_reputation": ip_reputation
    }


def build_timeline(attack_name):
    base = datetime.datetime.now() - datetime.timedelta(minutes=20)
    return [
        {"time": (base + datetime.timedelta(minutes=5)).strftime("%H:%M"), "step": f"Initial signal detected - {attack_name}"},
        {"time": (base + datetime.timedelta(minutes=12)).strftime("%H:%M"), "step": f"Attack pattern confirmed"},
        {"time": (base + datetime.timedelta(minutes=18)).strftime("%H:%M"), "step": "Containment recommendations generated"}
    ]

def get_ip_reputation(ip, lang_code="en"):
    """Get IP reputation with VirusTotal and AbuseIPDB integration (enhanced with intelligent scoring)"""
    if not ip:
        return {"score": 10, "status": "Unknown", "status_display": "Unknown", "justification": ""}
    
    intel_result = CombinedThreatIntelEngine.investigate_ip(ip)
    risk_level_display = translate_risk(intel_result["risk_level"], lang_code)
    justification_translated = translate_risk_justification(intel_result["risk_justification"], lang_code)
    
    return {
        "score": intel_result["risk_score"],
        "status": intel_result["risk_level"],
        "status_display": risk_level_display,
        "justification": justification_translated,
        "virustotal": intel_result.get("virustotal"),
        "abuseipdb": intel_result.get("abuseipdb"),
        "geolocation": intel_result.get("geolocation", {})
    }
# ============================================================
# ENHANCED PDF GENERATION WITH THREAT INTEL SECTION
# ============================================================

def generate_pdf_enhanced(analysis_result, lang_code, threat_intel_data=None):
    """Enhanced PDF generation with Threat Intelligence section"""
    from fpdf import FPDF
    pdf = FPDF()
    pdf.add_page()

    is_arabic = (lang_code == "ar")
    arabic_font_name = None

    # Arabic font setup
    if is_arabic:
        candidate_paths = [
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "fonts", "Amiri-Regular.ttf"),
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "Amiri-Regular.ttf"),
            "/usr/share/fonts/truetype/amiri/Amiri-Regular.ttf",
        ]
        for fp in candidate_paths:
            if os.path.exists(fp):
                try:
                    pdf.add_font("Amiri", "", fp, uni=True)
                    arabic_font_name = "Amiri"
                except Exception:
                    pass
                break

    def T_text(text):
        if is_arabic and arabic_font_name:
            raw = safe_pdf_text_unicode(str(text))
            if arabic_reshaper and get_display:
                try:
                    reshaped = arabic_reshaper.reshape(raw)
                    return get_display(reshaped)
                except Exception:
                    return raw
            return raw
        return safe_pdf_text(str(text))

    def set_font_normal(size=10):
        if is_arabic and arabic_font_name:
            pdf.set_font(arabic_font_name, "", size)
        else:
            pdf.set_font("Helvetica", "", size)

    def set_font_bold(size=12):
        if is_arabic and arabic_font_name:
            pdf.set_font(arabic_font_name, "", size)
        else:
            pdf.set_font("Helvetica", "B", size)

    # Translation labels
    if lang_code == "fr":
        TL = {
            "title": "Rapport de Securite - NetGuard AI SOC",
            "risk_level": "Niveau de Risque",
            "risk_score": "Score de Risque",
            "mitre": "Cartographie MITRE ATT&CK",
            "attack_type": "Type d'Attaque",
            "explanation": "Explication",
            "solution": "Solution",
            "snort": "Regle Snort",
            "recommendations": "Recommandations",
            "footer": "NetGuard AI SOC - Centre d'Operations de Securite",
            "date": "Date",
            "threat_intel": "Renseignement sur les Menaces",
            "virustotal": "VirusTotal",
            "abuseipdb": "AbuseIPDB",
            "verdict": "Verdict final",
            "investigation_summary": "Resume de l'enquete",
            "exec_summary": "Resume Executif"
        }
    elif lang_code == "ar":
        TL = {
            "title": "تقرير أمني - نت جارد AI",
            "risk_level": "مستوى الخطورة",
            "risk_score": "درجة المخاطر",
            "mitre": "تقنيات MITRE ATT&CK",
            "attack_type": "نوع الهجوم",
            "explanation": "شرح الحادث",
            "solution": "الحل المقترح",
            "snort": "قاعدة Snort",
            "recommendations": "التوصيات الأمنية",
            "footer": "نت جارد AI - مركز عمليات الأمن السيبراني",
            "date": "التاريخ",
            "threat_intel": "معلومات التهديدات",
            "virustotal": "فيروس توتال",
            "abuseipdb": "AbuseIPDB",
            "verdict": "الحكم النهائي",
            "investigation_summary": "ملخص التحقيق",
            "exec_summary": "الملخص التنفيذي"
        }
    else:
        TL = {
            "title": "Security Report - NetGuard AI SOC",
            "risk_level": "Risk Level",
            "risk_score": "Risk Score",
            "mitre": "MITRE ATT&CK Mapping",
            "attack_type": "Attack Type",
            "explanation": "Explanation",
            "solution": "Solution",
            "snort": "Snort Rule",
            "recommendations": "Recommendations",
            "footer": "NetGuard AI SOC - Professional Security Operations Center",
            "date": "Date",
            "threat_intel": "Threat Intelligence",
            "virustotal": "VirusTotal",
            "abuseipdb": "AbuseIPDB",
            "verdict": "Final Verdict",
            "investigation_summary": "Investigation Summary",
            "exec_summary": "Executive Summary"
        }

    # Header
    pdf.set_fill_color(79, 70, 229)
    pdf.rect(0, 0, 210, 40, 'F')
    set_font_bold(16)
    pdf.set_text_color(255, 255, 255)
    pdf.set_xy(0, 10)
    pdf.cell(210, 10, T_text(TL["title"]), align="C", ln=1)

    pdf.set_text_color(200, 200, 200)
    set_font_normal(9)
    pdf.set_xy(0, 28)
    pdf.cell(0, 6, T_text(f"{TL['date']}: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"), ln=1, align="C")
    pdf.set_y(50)

    # Risk banner
    risk_color = RISK_COLORS.get(analysis_result["risk_level"], "#6B7280")
    pdf.set_fill_color(int(risk_color[1:3], 16), int(risk_color[3:5], 16), int(risk_color[5:7], 16))
    pdf.set_text_color(255, 255, 255)
    set_font_bold(12)
    pdf.cell(95, 12, T_text(f"{TL['risk_level']}: {analysis_result['risk_level_display']}"), fill=True, border=0)
    pdf.cell(95, 12, T_text(f"{TL['risk_score']}: {analysis_result['risk_score']}/100"), fill=True, ln=1, border=0)
    pdf.ln(5)

    # Executive Summary Section (NEW)
    try:
        _exec_summary = generate_executive_summary(analysis_result, lang_code)
    except Exception:
        _exec_summary = None

    if _exec_summary:
        pdf.set_text_color(0, 0, 0)
        set_font_bold(12)
        pdf.set_fill_color(31, 41, 55)
        pdf.set_text_color(255, 255, 255)
        pdf.cell(0, 8, T_text(f"📋 {TL['exec_summary']}"), ln=1, fill=True)
        pdf.set_text_color(0, 0, 0)
        pdf.ln(3)

        _es_labels = EXEC_SUMMARY_LABELS.get(lang_code, EXEC_SUMMARY_LABELS["en"])
        for _es_key, _es_field in [("overview", "overview"), ("assessment", "assessment"),
                                     ("risk_summary", "risk_summary"), ("findings", "findings"),
                                     ("actions", "actions")]:
            set_font_bold(10)
            pdf.cell(0, 6, T_text(f"{_es_labels.get(_es_key, _es_key)}:"), ln=1)
            set_font_normal(9)
            pdf.multi_cell(0, 5, T_text(str(_exec_summary.get(_es_field, ""))))
            pdf.ln(1)
        pdf.ln(3)

    # Threat Intelligence Section (NEW)
    if threat_intel_data:
        pdf.set_text_color(0, 0, 0)
        set_font_bold(12)
        pdf.set_fill_color(31, 41, 55)
        pdf.set_text_color(255, 255, 255)
        pdf.cell(0, 8, T_text(f"🔍 {TL['threat_intel']}"), ln=1, fill=True)
        pdf.set_text_color(0, 0, 0)
        pdf.ln(3)

        # VirusTotal Section
        vt_data = threat_intel_data.get("virustotal")
        if vt_data:
            set_font_bold(11)
            pdf.cell(0, 7, T_text(f"🦠 {TL['virustotal']}"), ln=1)
            set_font_normal(9)
            pdf.multi_cell(0, 5, T_text(f"  Malicious: {vt_data.get('malicious', 0)} | Suspicious: {vt_data.get('suspicious', 0)} | Undetected: {vt_data.get('undetected', 0)}"))
            pdf.ln(2)

        # AbuseIPDB Section
        abuse_data = threat_intel_data.get("abuseipdb")
        if abuse_data:
            set_font_bold(11)
            pdf.cell(0, 7, T_text(f"⚠️ {TL['abuseipdb']}"), ln=1)
            set_font_normal(9)
            pdf.multi_cell(0, 5, T_text(f"  Abuse Score: {abuse_data.get('abuse_score', 0)}% | Reports: {abuse_data.get('total_reports', 0)}"))
            pdf.multi_cell(0, 5, T_text(f"  ISP: {abuse_data.get('isp', 'Unknown')} | Usage: {abuse_data.get('usage_type', 'Unknown')}"))
            pdf.ln(2)

        # Final Verdict
        set_font_bold(11)
        pdf.cell(0, 7, T_text(f"🎯 {TL['verdict']}"), ln=1)
        set_font_normal(9)
        pdf.multi_cell(0, 5, T_text(f"  {threat_intel_data.get('risk_justification', 'No specific threat indicators found.')}"))
        pdf.ln(5)

    # MITRE
    pdf.set_text_color(0, 0, 0)
    set_font_bold(12)
    pdf.cell(0, 8, T_text(TL["mitre"]), ln=1)
    set_font_normal(10)
    pdf.multi_cell(0, 6, T_text(f"{analysis_result['mitre_id']} - {analysis_result['mitre_name']}"))
    pdf.ln(3)
    pdf.multi_cell(0, 5, T_text(analysis_result['mitre_description']))
    pdf.ln(3)

    # Attack type
    set_font_bold(12)
    pdf.cell(0, 8, T_text(TL["attack_type"]), ln=1)
    set_font_normal(10)
    pdf.multi_cell(0, 5, T_text(analysis_result['attack_type']))
    pdf.ln(2)

    # Explanation
    set_font_bold(10)
    pdf.cell(0, 6, T_text(f"{TL['explanation']}:"), ln=1)
    set_font_normal(10)
    pdf.multi_cell(0, 5, T_text(analysis_result['explanation']))
    pdf.ln(2)

    # Solution
    set_font_bold(10)
    pdf.cell(0, 6, T_text(f"{TL['solution']}:"), ln=1)
    set_font_normal(10)
    pdf.multi_cell(0, 5, T_text(analysis_result['solution']))
    pdf.ln(5)

    # Snort rule
    pdf.set_fill_color(31, 41, 55)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Courier", "B", 10)
    pdf.cell(0, 8, safe_pdf_text(TL["snort"]), ln=1, fill=True)
    pdf.set_text_color(5, 150, 105)
    pdf.set_font("Courier", "", 8)
    pdf.multi_cell(0, 5, safe_pdf_text(analysis_result['snort_rule']))
    pdf.ln(5)

    # Recommendations
    pdf.set_text_color(0, 0, 0)
    set_font_bold(12)
    pdf.cell(0, 8, T_text(TL["recommendations"]), ln=1)
    set_font_normal(10)
    for rec in analysis_result['recommendations']:
        pdf.multi_cell(0, 5, T_text(f"- {rec}"))
        pdf.ln(1)

    # Footer
    pdf.set_y(260)
    set_font_normal(8)
    pdf.set_text_color(100, 116, 139)
    pdf.cell(0, 5, T_text(TL["footer"]), ln=1, align="C")

    output = pdf.output(dest='S')
    return bytes(output) if isinstance(output, (bytes, bytearray)) else output.encode('latin-1')

# Keep original generate_pdf for backward compatibility
generate_pdf = generate_pdf_enhanced

# ============================================================
# MULTI-LANGUAGE CSV EXPORT
# ============================================================

def export_csv_by_language(analysis_result, lang_code: str) -> bytes:
    output = StringIO()
    
    if lang_code == "fr":
        headers = ["Horodatage", "Type d'Attaque", "Niveau de Risque", "Score de Risque", "Score de Menace", "Score de Confiance", "ID MITRE", "Technique MITRE"]
        risk_trans = {"HIGH": "Élevé", "MEDIUM": "Moyen", "LOW": "Faible", "CRITICAL": "Critique"}
    elif lang_code == "ar":
        headers = ["التاريخ والوقت", "نوع الهجوم", "مستوى الخطر", "درجة المخاطر", "درجة التهديد", "درجة الثقة", "معرف MITRE", "تقنية MITRE"]
        risk_trans = {"HIGH": "عالي", "MEDIUM": "متوسط", "LOW": "منخفض", "CRITICAL": "حرج"}
    else:
        headers = ["Timestamp", "Attack Type", "Risk Level", "Risk Score", "Threat Score", "Confidence Score", "MITRE ID", "MITRE Technique"]
        risk_trans = {"HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "CRITICAL": "Critical"}
    
    writer = csv.writer(output)
    writer.writerow(headers)
    writer.writerow([
        datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        analysis_result.get('attack_type', ''),
        risk_trans.get(analysis_result.get('risk_level', 'MEDIUM'), analysis_result.get('risk_level', 'MEDIUM')),
        analysis_result.get('risk_score', 0),
        analysis_result.get('threat_score', 0),
        analysis_result.get('confidence_score', 0),
        analysis_result.get('mitre_id', ''),
        analysis_result.get('mitre_name', '')
    ])
    
    return output.getvalue().encode('utf-8')

def export_history_csv_by_language(history, lang_code: str) -> bytes:
    output = StringIO()
    
    if lang_code == "fr":
        headers = ["Horodatage", "Type d'Attaque", "Niveau de Risque", "Score de Risque", "Score de Menace", "Score de Confiance", "ID MITRE", "Technique MITRE"]
        risk_trans = {"HIGH": "Élevé", "MEDIUM": "Moyen", "LOW": "Faible", "CRITICAL": "Critique"}
    elif lang_code == "ar":
        headers = ["التاريخ والوقت", "نوع الهجوم", "مستوى الخطر", "درجة المخاطر", "درجة التهديد", "درجة الثقة", "معرف MITRE", "تقنية MITRE"]
        risk_trans = {"HIGH": "عالي", "MEDIUM": "متوسط", "LOW": "منخفض", "CRITICAL": "حرج"}
    else:
        headers = ["Timestamp", "Attack Type", "Risk Level", "Risk Score", "Threat Score", "Confidence Score", "MITRE ID", "MITRE Technique"]
        risk_trans = {"HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "CRITICAL": "Critical"}
    
    writer = csv.writer(output)
    writer.writerow(headers)
    
    for item in history:
        writer.writerow([
            item.get('date', ''),
            item.get('attack_type', ''),
            risk_trans.get(item.get('risk_level', 'MEDIUM'), item.get('risk_level', 'MEDIUM')),
            item.get('risk_score', 0),
            item.get('threat_score', 0),
            item.get('confidence_score', 0),
            item.get('mitre_id', ''),
            item.get('mitre_name', '')
        ])
    
    return output.getvalue().encode('utf-8')

# ============================================================
# JSON EXPORT
# ============================================================

def export_complete_json(analysis_result, iocs: Dict, lang_code: str) -> bytes:
    export_data = {
        "export_timestamp": datetime.datetime.now().isoformat(),
        "tool": "NetGuard AI SOC",
        "version": "2.0",
        "analysis": {
            "attack_type": analysis_result.get("attack_type"),
            "risk_level": analysis_result.get("risk_level"),
            "risk_level_display": analysis_result.get("risk_level_display"),
            "risk_score": analysis_result.get("risk_score"),
            "threat_score": analysis_result.get("threat_score"),
            "confidence_score": analysis_result.get("confidence_score"),
        },
        "mitre_attack": {
            "technique_id": analysis_result.get("mitre_id"),
            "technique_name": analysis_result.get("mitre_name"),
            "description": analysis_result.get("mitre_description")
        },
        "ioc_indicators": iocs,
        "recommendations": analysis_result.get("recommendations", []),
        "snort_rule": analysis_result.get("snort_rule"),
        "metadata": {
            "analysis_language": lang_code,
            "timestamp": datetime.datetime.now().isoformat()
        }
    }
    return json.dumps(export_data, indent=2, ensure_ascii=False).encode('utf-8')

# ============================================================
# CENTRALIZED ANALYSIS ENGINE
# ============================================================

# Sentinel used to identify invalid-log results throughout the UI
INVALID_LOG_MARKER = "__INVALID_LOG_FORMAT__"

def analyze_log_centralized(log_text):
    if not log_text or not log_text.strip():
        return None
    
    # Vérifier si c'est un log valide
    if not is_valid_log(log_text):
        return {
            "__invalid_log__": True,          # ← sentinel flag
            "attack_type": INVALID_LOG_MARKER,
            "risk_level": "LOW",
            "risk_score": 0,
            "threat_score": 0,
            "confidence_score": 0,
            "mitre_id": "N/A",
            "mitre_name": "Invalid Log Format",
            "mitre_desc": {
                "en": "The provided text does not match any known network log format.",
                "fr": "Le texte fourni ne correspond à aucun format de log réseau connu.",
                "ar": "النص المقدم لا يتطابق مع أي تنسيق سجل شبكة معروف."
            },
            "snort_rule": {
                "en": "# No Snort rule — invalid log format",
                "fr": "# Aucune règle Snort - Format de log invalide",
                "ar": "# لا توجد قاعدة Snort - تنسيق سجل غير صالح"
            },
            "solution": {
                "en": "Please provide a valid network log containing IP addresses, protocols, or security event indicators.",
                "fr": "Veuillez fournir un log réseau valide contenant des adresses IP, des protocoles ou des indicateurs d'événements de sécurité.",
                "ar": "يرجى تقديم سجل شبكة صالح يحتوي على عناوين IP أو بروتوكولات أو مؤشرات أحداث أمنية."
            },
            "explanation": {
                "en": "The input text does not contain recognizable network security indicators.",
                "fr": "Le texte d'entrée ne contient pas d'indicateurs de sécurité réseau reconnaissables.",
                "ar": "النص المدخل لا يحتوي على مؤشرات أمنية شبكية يمكن التعرف عليها."
            },
            "ioc_indicators": []
        }
    
    # Le reste du code existant pour les logs valides...
    log_lower = log_text.lower()
    
    attack_type = None
    for attack_name in ATTACK_DATABASE.keys():
        if attack_name.lower() in log_lower:
            attack_type = attack_name
            break
    
    if not attack_type:
        if "ping" in log_lower or "icmp" in log_lower:
            attack_type = "ICMP Ping Sweep"
        elif "syn" in log_lower and ("flood" in log_lower or "dos" in log_lower):
            attack_type = "SYN Flood"
        elif "port" in log_lower and ("scan" in log_lower or "scanning" in log_lower):
            attack_type = "Port Scanning"
        elif "ssh" in log_lower and ("brute" in log_lower or "failed" in log_lower):
            attack_type = "SSH Brute Force"
        elif "sql" in log_lower and "injection" in log_lower:
            attack_type = "HTTP SQL Injection"
        else:
            return {
                "attack_type": "Unknown Attack Type",
                "attack_category": {
                    "en": "Suspicious Activity",
                    "fr": "Activité Suspecte",
                    "ar": "نشاط مشبوه"
                },
                "risk_level": "LOW",
                "risk_score": 15,
                "threat_score": 10,
                "confidence_score": 20,
                "mitre_id": "Unknown",
                "mitre_name": "Unrecognized Activity",
                "mitre_desc": {
                    "en": "The log does not match any known attack pattern in the database.",
                    "fr": "Le log ne correspond à aucun modèle d'attaque connu dans la base de données.",
                    "ar": "السجل لا يتطابق مع أي نمط هجوم معروف في قاعدة البيانات."
                },
                "snort_rule": {
                    "en": "# No Snort rule generated - Unrecognized activity",
                    "fr": "# Aucune règle Snort générée - Activité inconnue",
                    "ar": "# لا توجد قاعدة Snort - نشاط غير معروف"
                },
                "solution": {
                    "en": "Review the log manually or check for custom attack patterns.",
                    "fr": "Examinez le log manuellement ou vérifiez les modèles d'attaque personnalisés.",
                    "ar": "راجع السجل يدويًا أو تحقق من أنماط الهجوم المخصصة."
                },
                "explanation": {
                    "en": "The system could not identify a specific attack pattern from this log.",
                    "fr": "Le système n'a pas pu identifier un modèle d'attaque spécifique à partir de ce log.",
                    "ar": "لم يتمكن النظام من تحديد نمط هجوم محدد من هذا السجل."
                },
                "ioc_indicators": extract_ioc_indicators(log_text)
            }
    
    attack_data = ATTACK_DATABASE.get(attack_type, ATTACK_DATABASE["ICMP Ping Sweep"])
    
    risk_level = attack_data["risk_level"]
    risk_score = calculate_risk_score(risk_level)
    threat_score = calculate_threat_score(log_text, attack_type)
    confidence_score = calculate_confidence_score(log_text, attack_type)
    
    return {
        "attack_type": attack_type,
        "risk_level": risk_level,
        "risk_score": risk_score,
        "threat_score": threat_score,
        "confidence_score": confidence_score,
        "mitre_id": attack_data["mitre_id"],
        "mitre_name": attack_data["mitre_name"],
        "mitre_desc": attack_data["mitre_desc"],
        "snort_rule": attack_data["snort"],
        "solution": attack_data["solution"],
        "explanation": attack_data["explanation"],
        "ioc_indicators": extract_ioc_indicators(log_text)
    }
def _get_localized_snort_rule(snort_rule, target_lang):
    if isinstance(snort_rule, dict):
        return snort_rule.get(target_lang, snort_rule.get("en", str(snort_rule)))
    return snort_rule
def translate_analysis_result(analysis_result, target_lang):
    snort_rule_localized = _get_localized_snort_rule(analysis_result.get("snort_rule", ""), target_lang)
    
    if target_lang == "en":
        return {
            "attack_type": analysis_result["attack_type"],
            "risk_level": analysis_result["risk_level"],
            "risk_level_display": CONTENT_TRANSLATIONS["en"][f"risk_level_{analysis_result['risk_level'].lower()}"],
            "risk_score": analysis_result["risk_score"],
            "threat_score": analysis_result["threat_score"],
            "confidence_score": analysis_result["confidence_score"],
            "mitre_id": analysis_result["mitre_id"],
            "mitre_name": analysis_result["mitre_name"],
            "mitre_description": analysis_result["mitre_desc"]["en"],
            "attack_category": analysis_result.get("attack_category", {}).get("en", ""),
            "snort_rule": snort_rule_localized,
            "explanation": analysis_result["explanation"]["en"],
            "solution": analysis_result["solution"]["en"],
            "recommendations": DEFAULT_RECOMMENDATIONS["en"],
            "ioc_indicators": analysis_result["ioc_indicators"]
        }
    elif target_lang == "fr":
        return {
            "attack_type": analysis_result["attack_type"],
            "risk_level": analysis_result["risk_level"],
            "risk_level_display": CONTENT_TRANSLATIONS["fr"][f"risk_level_{analysis_result['risk_level'].lower()}"],
            "risk_score": analysis_result["risk_score"],
            "threat_score": analysis_result["threat_score"],
            "confidence_score": analysis_result["confidence_score"],
            "mitre_id": analysis_result["mitre_id"],
            "mitre_name": analysis_result["mitre_name"],
            "mitre_description": analysis_result["mitre_desc"]["fr"],
            "attack_category": analysis_result.get("attack_category", {}).get("fr", ""),
            "snort_rule": snort_rule_localized,
            "explanation": analysis_result["explanation"]["fr"],
            "solution": analysis_result["solution"]["fr"],
            "recommendations": DEFAULT_RECOMMENDATIONS["fr"],
            "ioc_indicators": analysis_result["ioc_indicators"]
        }
    else:  # Arabe
        return {
            "attack_type": analysis_result["attack_type"],
            "risk_level": analysis_result["risk_level"],
            "risk_level_display": CONTENT_TRANSLATIONS["ar"][f"risk_level_{analysis_result['risk_level'].lower()}"],
            "risk_score": analysis_result["risk_score"],
            "threat_score": analysis_result["threat_score"],
            "confidence_score": analysis_result["confidence_score"],
            "mitre_id": analysis_result["mitre_id"],
            "mitre_name": analysis_result["mitre_name"],
            "mitre_description": analysis_result["mitre_desc"]["ar"],
            "attack_category": analysis_result.get("attack_category", {}).get("ar", ""),
            "snort_rule": snort_rule_localized,
            "explanation": analysis_result["explanation"]["ar"],
            "solution": analysis_result["solution"]["ar"],
            "recommendations": DEFAULT_RECOMMENDATIONS["ar"],
            "ioc_indicators": analysis_result["ioc_indicators"]
        }

# ============================================================
# SESSION STATE INITIALIZATION
# ============================================================

if "history" not in st.session_state:
    st.session_state.history = []
if "bookmarks" not in st.session_state:
    st.session_state.bookmarks = []
if "last_result" not in st.session_state:
    st.session_state.last_result = None
if "chat_messages" not in st.session_state:
    st.session_state.chat_messages = []
if "openai_error" not in st.session_state:
    st.session_state.openai_error = ""
if "last_iocs" not in st.session_state:
    st.session_state.last_iocs = {}
if "ti_history" not in st.session_state:
    st.session_state.ti_history = []
if "ioc_ti_history" not in st.session_state:
    st.session_state.ioc_ti_history = []
if "alert_feed" not in st.session_state:
    st.session_state.alert_feed = []

# ============================================================

# ============================================================
# MAIN INTERFACE - Analysis Language Selector
# ============================================================

analysis_lang = st.selectbox(
    UI_LABELS['analysis_language'],
    ["English", "Français", "Arabic 🇸🇦"],
    index=0
)

lang_map = {"English": "en", "Français": "fr", "Arabic 🇸🇦": "ar"}
current_lang = lang_map[analysis_lang]


ui_text = get_ui_text(analysis_lang)

# UI HEADER
# ============================================================

# Obtenir les textes traduits
st.markdown(f"""
<div class="banner">
    <h1>⚡ {ui_text['app_title']}</h1>
    <h2>{ui_text['app_subtitle']}</h2>
    <p>[ Microsoft AI Skills Fest Hackathon 2026 ] — Advanced Threat Detection System</p>
    <p style="font-size:0.8rem; opacity:0.7;">>>> SYSTEM ONLINE | ALL MODULES ACTIVE | MONITORING...</p>
</div>
""", unsafe_allow_html=True)

if st.session_state.openai_error:
    st.error(f"⚠️ {st.session_state.openai_error}")

col1, col2, col3, col4 = st.columns(4)
with col1:
    st.metric(ui_text['total_analyses'], len(st.session_state.history))
with col2:
    high_count = len([h for h in st.session_state.history if h.get("risk_level") in ["HIGH", "CRITICAL"]])
    st.metric(ui_text['high_risk'], high_count)
with col3:
    medium_count = len([h for h in st.session_state.history if h.get("risk_level") == "MEDIUM"])
    st.metric(ui_text['medium_risk'], medium_count)
with col4:
    low_count = len([h for h in st.session_state.history if h.get("risk_level") == "LOW"])
    st.metric(ui_text['low_risk'], low_count)

st.markdown("---")
# ============================================================
# TABS
# ============================================================

# Mettre à jour ui_text après sélection de langue
ui_text = get_ui_text(analysis_lang)

# CSS pour l'arabe
if analysis_lang == "Arabic 🇸🇦":
    st.markdown("""
    <style>
        * {
            font-family: 'Segoe UI', 'Tahoma', 'Courier New', monospace !important;
        }
        /* Preserve the icon font for Material icons (expander arrows, etc.) */
        [data-testid="stIconMaterial"],
        span[class*="material-symbols"],
        [data-testid="stExpander"] summary svg,
        [data-testid="stExpander"] details > summary::before {
            font-family: 'Material Symbols Outlined', 'Material Icons' !important;
        }
        /* RTL only for text content, NOT for the app shell/icons */
        .stMarkdown p, .stMarkdown li, .stMarkdown h1, .stMarkdown h2, .stMarkdown h3,
        .stMarkdown h4, .stMarkdown span, .stWrite p {
            direction: rtl;
            text-align: right;
        }
        /* Labels only RTL for text, not the whole widget */
        [data-testid="stWidgetLabel"] p {
            direction: rtl;
            text-align: right;
        }
        .stTabs [data-baseweb="tab-list"] {
            gap: 8px;
        }
        /* Fix expander header overlap in RTL: only flip text direction
           inside the label, leave icons/arrows untouched */
        [data-testid="stExpander"] summary p,
        [data-testid="stExpander"] summary span:not([data-testid]):not([class*="material"]) {
            direction: rtl;
            text-align: right;
            unicode-bidi: plaintext;
        }
    </style>
    """, unsafe_allow_html=True)

# Add Threat Map and TI History tabs
tab1, tab2, tab3, tab4, tab5, tab6, tab7, tab8, tab9, tab10, tab11, tab12 = st.tabs([
    ui_text['tab_analyze'], ui_text['tab_chatbot'], ui_text['tab_attacks'],
    ui_text['tab_ip'], ui_text['tab_dashboard'], ui_text['tab_soc'], 
    ui_text['tab_bookmarks'], ui_text['tab_threat'], "🗺️ Threat Map", "📜 TI History",
    ui_text.get('tab_cve', '🦠 CVE Intelligence'), ui_text.get('tab_hunting', '🔎 Threat Hunting')
])

# ============================================================
# TAB 1: Log Analysis (COMPLETELY TRANSLATED)
# ============================================================

with tab1:
    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    st.markdown(f"**📝 {ui_text['security_analysis']}**")
    st.markdown(ui_text['paste_log'])
    
    log_input = st.text_area("Log Input", height=220, 
        placeholder="Example: [**] [1:1000001:1] ICMP Ping Sweep Detected [**]\nClassification: Attempted Information Leak\n06/05-22:14:32.123456 192.168.1.10 -> 192.168.1.20",
        label_visibility="collapsed")
    
    if st.button(ui_text['analyze'], use_container_width=True):
        if not log_input.strip():
            st.warning(ui_text.get('please_enter_log', 'Please enter a network log to analyze.'))
        else:
            with st.spinner("Analyzing log with AI..."):
                analysis = analyze_log_centralized(log_input)
                
                if analysis and analysis.get("__invalid_log__"):
                    # ─── INVALID LOG: display ONLY the multilingual validation message ───
                    if current_lang == "fr":
                        st.markdown("""
<div style="background:linear-gradient(135deg,#2a0000,#400000);border:2px solid #FF3333;
border-radius:14px;padding:24px 28px;margin:16px 0;">
<h3 style="color:#FF3333;margin-top:0;">⚠️ Format de journal invalide</h3>
<p style="color:#ffaaaa;font-size:1.05rem;margin:0;">
Les données fournies ne correspondent à aucun format de journal réseau ou de sécurité reconnu.
</p></div>""", unsafe_allow_html=True)
                    elif current_lang == "ar":
                        st.markdown("""
<div dir="rtl" style="background:linear-gradient(135deg,#2a0000,#400000);border:2px solid #FF3333;
border-radius:14px;padding:24px 28px;margin:16px 0;text-align:right;">
<h3 style="color:#FF3333;margin-top:0;">⚠️ تنسيق سجل غير صالح</h3>
<p style="color:#ffaaaa;font-size:1.05rem;margin:0;">
النص المقدم لا يتطابق مع أي تنسيق سجل شبكة أو سجل أمني معروف.
</p></div>""", unsafe_allow_html=True)
                    else:
                        st.markdown("""
<div style="background:linear-gradient(135deg,#2a0000,#400000);border:2px solid #FF3333;
border-radius:14px;padding:24px 28px;margin:16px 0;">
<h3 style="color:#FF3333;margin-top:0;">⚠️ Invalid Log Format</h3>
<p style="color:#ffaaaa;font-size:1.05rem;margin:0;">
The provided input does not match any recognized network or security log format.
</p></div>""", unsafe_allow_html=True)
                    # ─── END: do not generate scores, attack type, snort, etc. ───

                elif analysis:
                    translated = translate_analysis_result(analysis, current_lang)
                    
                    risk_level = translated["risk_level"]
                    if risk_level in ["HIGH", "CRITICAL"]:
                        st.markdown(f'<div class="risk-card risk-high">🔴 Risk Level: {translated["risk_level_display"]} - Critical Threat Detected</div>', unsafe_allow_html=True)
                    elif risk_level == "MEDIUM":
                        st.markdown(f'<div class="risk-card risk-medium">🟡 Risk Level: {translated["risk_level_display"]} - Suspicious Activity</div>', unsafe_allow_html=True)
                    else:
                        st.markdown(f'<div class="risk-card risk-low">🟢 Risk Level: {translated["risk_level_display"]} - Low Threat</div>', unsafe_allow_html=True)
                    
                    col_a, col_b, col_c = st.columns(3)
                    with col_a:
                        st.metric(ui_text['risk_score'], f"{translated['risk_score']}/100")
                    with col_b:
                        st.metric(ui_text['threat_score'], f"{translated['threat_score']}/100")
                    with col_c:
                        st.metric(ui_text['confidence_score'], f"{translated['confidence_score']}/100")

                    # ============================================================
                    # INTELLIGENT LOG ANALYSIS (generic, no predefined attack type required)
                    # ============================================================
                    st.markdown("---")

                    _ila_titles = {
                        "en": "🧠 Intelligent Log Analysis",
                        "fr": "🧠 Analyse Intelligente du Journal",
                        "ar": "🧠 تحليل السجل الذكي",
                    }
                    _ila_overall = {
                        "en": "Overall Severity",
                        "fr": "Gravité Globale",
                        "ar": "الخطورة الإجمالية",
                    }
                    _ila_findings = {
                        "en": "🔎 Findings",
                        "fr": "🔎 Résultats",
                        "ar": "🔎 النتائج",
                    }
                    _ila_category = {
                        "en": "Event Category",
                        "fr": "Catégorie d'Événement",
                        "ar": "فئة الحدث",
                    }
                    _ila_severity = {
                        "en": "Severity",
                        "fr": "Gravité",
                        "ar": "الخطورة",
                    }
                    _ila_desc = {
                        "en": "Description",
                        "fr": "Description",
                        "ar": "الوصف",
                    }
                    _ila_root = {
                        "en": "Root Cause",
                        "fr": "Cause Racine",
                        "ar": "السبب الجذري",
                    }
                    _ila_rec = {
                        "en": "Recommendation",
                        "fr": "Recommandation",
                        "ar": "التوصية",
                    }
                    _ila_mitre = {
                        "en": "#### 🔗 Additional MITRE ATT&CK Mappings",
                        "fr": "#### 🔗 Cartographies MITRE ATT&CK Supplémentaires",
                        "ar": "#### 🔗 تقنيات MITRE ATT&CK إضافية",
                    }
                    _ila_ip_rep = {
                        "en": "#### 🌐 IP Reputation Analysis",
                        "fr": "#### 🌐 Analyse de Réputation IP",
                        "ar": "#### 🌐 تحليل سمعة عنوان IP",
                    }
                    _ila_line = {
                        "en": "Line",
                        "fr": "Ligne",
                        "ar": "سطر",
                    }

                    st.markdown(f"### {_ila_titles.get(current_lang, _ila_titles['en'])}")
                    intel_analysis = intelligent_log_analysis(log_input)

                    overall_sev = intel_analysis["overall_severity"]
                    overall_icon = SEVERITY_ICON.get(overall_sev, "ℹ️")
                    st.markdown(f"**{_ila_overall.get(current_lang, 'Overall Severity')}:** {overall_icon} {overall_sev}")

                    # Severity summary counts
                    if intel_analysis["severity_summary"]:
                        sum_cols = st.columns(len(intel_analysis["severity_summary"]))
                        for idx, (sev, count) in enumerate(intel_analysis["severity_summary"].items()):
                            with sum_cols[idx]:
                                st.metric(f"{SEVERITY_ICON.get(sev, 'ℹ️')} {sev}", count)

                    # Detailed findings
                    st.markdown(_ila_findings.get(current_lang, "🔎 Findings"))
                    _severity_badge_map = {
                        "Critical": "risk-badge-CRITICAL",
                        "Security Threat": "risk-badge-CRITICAL",
                        "Error": "risk-badge-HIGH",
                        "Warning": "risk-badge-MEDIUM",
                        "Information": "risk-badge-LOW",
                    }
                    for finding in intel_analysis["findings"]:
                        icon = SEVERITY_ICON.get(finding["severity"], "ℹ️")
                        _summary_text = f"{icon} [{finding['severity']}] {finding['category']}"
                        if finding["line_number"]:
                            _summary_text += f" — {_ila_line.get(current_lang, 'Line')} {finding['line_number']}"

                        _badge_class = _severity_badge_map.get(finding["severity"], "risk-badge-LOW")

                        _body_lines = []
                        if finding["line_text"]:
                            _line_safe = str(finding["line_text"]).replace('"', '&quot;').replace('<', '&lt;')
                            _body_lines.append(f'<div class="snort-inline">{_line_safe}</div>')
                        _body_lines.append(f"<b>{_ila_category.get(current_lang, 'Event Category')}:</b> {finding['category']}")
                        _body_lines.append(f"<b>{_ila_severity.get(current_lang, 'Severity')}:</b> {icon} {finding['severity']}")
                        _body_lines.append(f"<b>{_ila_desc.get(current_lang, 'Description')}:</b> {finding['description']}")
                        _body_lines.append(f"<b>{_ila_root.get(current_lang, 'Root Cause')}:</b> {finding['root_cause']}")
                        _body_lines.append(f"<b>{_ila_rec.get(current_lang, 'Recommendation')}:</b> {finding['recommendation']}")
                        _body_html = "<br>".join(_body_lines)

                        st.markdown(f"""
<details class="atk-card">
  <summary><span>{_summary_text}</span><span class="{_badge_class}">{finding['severity']}</span></summary>
  <div class="atk-body">{_body_html}</div>
</details>""", unsafe_allow_html=True)

                    # MITRE mappings from intelligent scan
                    if intel_analysis["mitre_mappings"]:
                        st.markdown(_ila_mitre.get(current_lang, "#### 🔗 Additional MITRE ATT&CK Mappings"))
                        for m in intel_analysis["mitre_mappings"]:
                            st.markdown(f"- **{m['mitre_id']}** — {m['mitre_name']}: {m['description']}")

                    # IP reputation analysis
                    if intel_analysis["ip_reputation"]:
                        st.markdown(_ila_ip_rep.get(current_lang, "#### 🌐 IP Reputation Analysis"))
                        for ip_info in intel_analysis["ip_reputation"]:
                            risk_color = "🔴" if ip_info["risk_level"] in ["HIGH", "CRITICAL"] else "🟡" if ip_info["risk_level"] == "MEDIUM" else "🟢"
                            risk_display = translate_risk(ip_info["risk_level"], current_lang)
                            st.markdown(f"- **{ip_info['ip']}** {risk_color} — {ui_text.get('risk_level','Risk')}: {risk_display} ({ip_info['risk_score']}/100) — {ip_info['verdict']}")
                            details = ip_info.get("details", {})
                            if details.get("virustotal"):
                                vt = details["virustotal"]
                                st.caption(f"  VirusTotal: {vt.get('malicious',0)} {ui_text.get('malicious_detections','malicious')}, {vt.get('suspicious',0)} {ui_text.get('suspicious_detections','suspicious')}")
                            if details.get("abuseipdb"):
                                ab = details["abuseipdb"]
                                st.caption(f"  AbuseIPDB: {ab.get('abuse_score',0)}% {ui_text.get('abuse_score','confidence')}, {ab.get('total_reports',0)} {ui_text.get('reports_count','reports')}")
                            if details.get("geolocation", {}).get("country"):
                                st.caption(f"  📍 {ui_text.get('location','Location')}: {details['geolocation'].get('country', 'Unknown')}")


                    st.markdown(f"**{translated['mitre_id']}** — {translated['mitre_name']}")
                    st.markdown(f"*{translated['mitre_description']}*")
                    
                    st.markdown(f"### 🎯 {ui_text['attack_type']}")
                    st.write(translated['attack_type'])
                    if translated.get('attack_category'):
                        st.markdown(f"**{ui_text.get('categorization', 'Categorization')}:** 🟡 {translated['attack_category']}")
                    
                    st.markdown(f"### 📖 {ui_text['explanation']}")
                    st.write(translated['explanation'])
                    
                    st.markdown(f"### 💡 {ui_text['solution']}")
                    st.write(translated['solution'])

                    # ============================================================
                    # CVE THREAT INTELLIGENCE SECTION (NEW)
                    # ============================================================
                    _cve_ids_found = []
                    for ioc in translated.get('ioc_indicators', []):
                        if ioc['type'] == "CVE":
                            _cve_ids_found.extend(ioc['values'])
                    _cve_ids_found = list(dict.fromkeys(_cve_ids_found))

                    if _cve_ids_found:
                        st.markdown(f"### 🦠 {ui_text.get('cve_info_title', 'CVE Threat Intelligence')}")
                        st.caption(ui_text.get('cve_detected_in_log', 'CVE References Detected in Log'))
                        for _cve_id in _cve_ids_found:
                            with st.spinner(f"Fetching {_cve_id}..."):
                                _cve_info = CVEIntelService.get_cve_info(_cve_id)
                            if _cve_info:
                                _sev = _cve_info["severity"]
                                _sev_display = translate_cve_severity(_sev, current_lang)
                                _sev_icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢", "UNKNOWN": "⚪"}.get(_sev, "⚪")
                                _summary_text = f"{_sev_icon} {_cve_info['cve_id']} — {_sev_display}"
                                _badge_class = "risk-badge-" + (_sev if _sev in ("CRITICAL","HIGH","MEDIUM","LOW") else "LOW")

                                _body_lines = []
                                _body_lines.append(f"<b>{ui_text.get('cve_cvss_score','CVSS Score')}:</b> {_cve_info['cvss_score'] if _cve_info['cvss_score'] is not None else 'N/A'}")
                                _body_lines.append(f"<b>{ui_text.get('cve_severity','Severity')}:</b> {_sev_icon} {_sev_display}")
                                _body_lines.append(f"<b>{ui_text.get('cve_attack_vector','Attack Vector')}:</b> {_cve_info['attack_vector']}")
                                _body_lines.append(f"<b>{ui_text.get('cve_published','Published Date')}:</b> {_cve_info['published_date'][:10] if _cve_info['published_date'] != 'Unknown' else 'Unknown'}")
                                _body_lines.append(f"<b>{ui_text.get('cve_modified','Last Modified Date')}:</b> {_cve_info['last_modified_date'][:10] if _cve_info['last_modified_date'] != 'Unknown' else 'Unknown'}")

                                description_translated = translate_cve_description(_cve_info['description'], current_lang)
                                _desc_safe = str(description_translated).replace('"', '&quot;').replace('<', '&lt;')
                                _body_lines.append(f"<b>{ui_text.get('cve_description','Description')}:</b> {_desc_safe}")

                                if _cve_info['affected_products']:
                                    _prods = ", ".join(f"<code>{p}</code>" for p in _cve_info['affected_products'][:10])
                                    _body_lines.append(f"<b>{ui_text.get('cve_affected_products','Affected Products')}:</b> {_prods}")

                                if _cve_info['references']:
                                    _refs = "<br>".join(f"- {r}" for r in _cve_info['references'][:8])
                                    _body_lines.append(f"<b>{ui_text.get('cve_references','Reference Links')}:</b><br>{_refs}")

                                _body_html = "<br>".join(_body_lines)

                                st.markdown(f"""
<details class="atk-card">
  <summary><span>{_summary_text}</span><span class="{_badge_class}">{_sev_display}</span></summary>
  <div class="atk-body">{_body_html}</div>
</details>""", unsafe_allow_html=True)
                            else:
                                st.warning(f"{_cve_id}: {ui_text.get('cve_not_found', 'No information found for this CVE ID.')}")

                    # ============================================================
                    # EXECUTIVE SUMMARY AI (NEW)
                    # ============================================================
                    st.markdown(f"### {ui_text.get('exec_summary_title', '📋 Executive Summary')}")
                    with st.spinner("Generating executive summary..."):
                        _exec_summary = generate_executive_summary(translated, current_lang)
                    st.session_state['last_exec_summary'] = _exec_summary

                    if current_lang == "ar":
                        st.markdown(f'<div dir="rtl" style="text-align:right">', unsafe_allow_html=True)

                    st.markdown(f"**{ui_text.get('exec_overview','Incident Overview')}**")
                    st.write(_exec_summary.get("overview", ""))
                    st.markdown(f"**{ui_text.get('exec_assessment','Threat Assessment')}**")
                    st.write(_exec_summary.get("assessment", ""))
                    st.markdown(f"**{ui_text.get('exec_risk_summary','Risk Level Summary')}**")
                    st.write(_exec_summary.get("risk_summary", ""))
                    st.markdown(f"**{ui_text.get('exec_findings','Key Findings')}**")
                    st.write(_exec_summary.get("findings", ""))
                    st.markdown(f"**{ui_text.get('exec_actions','Recommended Actions')}**")
                    st.write(_exec_summary.get("actions", ""))

                    if current_lang == "ar":
                        st.markdown('</div>', unsafe_allow_html=True)

                    # ENHANCED IOC DISPLAY WITH ENRICHMENT
                    if translated['ioc_indicators']:
                        st.markdown(f"### 🚩 {ui_text['ioc']}")
                        for ioc in translated['ioc_indicators']:
                            _summary_text = f"🔍 {ioc['type']}: {', '.join(ioc['values'][:3])}" + (f" +{len(ioc['values'])-3} more" if len(ioc['values']) > 3 else "")
                            _body_lines = []
                            _overall_badge = "LOW"

                            for value in ioc['values']:
                                # Enrich IP addresses
                                if ioc['type'] == "IPv4" and not is_trusted_ip(value):
                                    intel = CombinedThreatIntelEngine.investigate_ip(value)
                                    risk_color = "🔴" if intel["risk_level"] in ["HIGH", "CRITICAL"] else "🟡" if intel["risk_level"] == "MEDIUM" else "🟢"
                                    if intel["risk_level"] in ("HIGH", "CRITICAL"):
                                        _overall_badge = intel["risk_level"]
                                    elif intel["risk_level"] == "MEDIUM" and _overall_badge == "LOW":
                                        _overall_badge = "MEDIUM"
                                    _line = f"<b>{value}</b> {risk_color} - Risk: {intel['risk_level']} ({intel['risk_score']}/100)"
                                    if intel.get("virustotal"):
                                        vt = intel["virustotal"]
                                        _line += f"<br>&nbsp;&nbsp;VirusTotal: {vt.get('malicious',0)} malicious, {vt.get('suspicious',0)} suspicious"
                                    if intel.get("abuseipdb"):
                                        ab = intel["abuseipdb"]
                                        _line += f"<br>&nbsp;&nbsp;AbuseIPDB: {ab.get('abuse_score',0)}% confidence, {ab.get('total_reports',0)} reports"
                                    if intel.get("geolocation", {}).get("country"):
                                        _line += f"<br>&nbsp;&nbsp;Location: {intel['geolocation'].get('country', 'Unknown')}"
                                    _body_lines.append(_line)
                                # Enrich Domains via VirusTotal
                                elif ioc['type'] == "DOMAIN":
                                    vt_data = ThreatIntelService.check_virustotal_domain(value)
                                    if vt_data:
                                        risk_result = calculate_ioc_risk_score(vt_data)
                                        risk_color = "🔴" if risk_result["risk_level"] in ["HIGH", "CRITICAL"] else "🟡" if risk_result["risk_level"] == "MEDIUM" else "🟢"
                                        if risk_result["risk_level"] in ("HIGH", "CRITICAL"):
                                            _overall_badge = risk_result["risk_level"]
                                        elif risk_result["risk_level"] == "MEDIUM" and _overall_badge == "LOW":
                                            _overall_badge = "MEDIUM"
                                        _line = (f"<b>{value}</b> {risk_color} - Risk: {risk_result['risk_level']} ({risk_result['score']}/100)"
                                                 f"<br>&nbsp;&nbsp;VirusTotal: {vt_data.get('malicious',0)} malicious, {vt_data.get('suspicious',0)} suspicious")
                                    else:
                                        _line = f"{value}<br>&nbsp;&nbsp;{ui_text.get('no_vt_data', 'No VirusTotal data')}"
                                    _body_lines.append(_line)
                                # Enrich URLs via VirusTotal
                                elif ioc['type'] == "URL":
                                    vt_data = ThreatIntelService.check_virustotal_url(value)
                                    if vt_data:
                                        risk_result = calculate_ioc_risk_score(vt_data)
                                        risk_color = "🔴" if risk_result["risk_level"] in ["HIGH", "CRITICAL"] else "🟡" if risk_result["risk_level"] == "MEDIUM" else "🟢"
                                        if risk_result["risk_level"] in ("HIGH", "CRITICAL"):
                                            _overall_badge = risk_result["risk_level"]
                                        elif risk_result["risk_level"] == "MEDIUM" and _overall_badge == "LOW":
                                            _overall_badge = "MEDIUM"
                                        _line = (f"<b>{value}</b> {risk_color} - Risk: {risk_result['risk_level']} ({risk_result['score']}/100)"
                                                 f"<br>&nbsp;&nbsp;VirusTotal: {vt_data.get('malicious',0)} malicious, {vt_data.get('suspicious',0)} suspicious")
                                    else:
                                        _line = f"{value}<br>&nbsp;&nbsp;{ui_text.get('no_vt_data', 'No VirusTotal data')}"
                                    _body_lines.append(_line)
                                # Enrich file hashes via VirusTotal
                                elif ioc['type'] in ("MD5", "SHA1", "SHA256"):
                                    vt_data = ThreatIntelService.check_virustotal_hash(value)
                                    if vt_data:
                                        risk_result = calculate_ioc_risk_score(vt_data)
                                        risk_color = "🔴" if risk_result["risk_level"] in ["HIGH", "CRITICAL"] else "🟡" if risk_result["risk_level"] == "MEDIUM" else "🟢"
                                        if risk_result["risk_level"] in ("HIGH", "CRITICAL"):
                                            _overall_badge = risk_result["risk_level"]
                                        elif risk_result["risk_level"] == "MEDIUM" and _overall_badge == "LOW":
                                            _overall_badge = "MEDIUM"
                                        _line = (f"<b>{value}</b> {risk_color} - Risk: {risk_result['risk_level']} ({risk_result['score']}/100)"
                                                 f"<br>&nbsp;&nbsp;VirusTotal: {vt_data.get('malicious',0)} malicious, {vt_data.get('suspicious',0)} suspicious | "
                                                 f"{ui_text.get('file_type','File Type')}: {vt_data.get('type_description','Unknown')}")
                                    else:
                                        _line = f"{value}<br>&nbsp;&nbsp;{ui_text.get('no_vt_data', 'No VirusTotal data')}"
                                    _body_lines.append(_line)
                                else:
                                    _body_lines.append(f"{value}")

                            _badge_class = "risk-badge-" + _overall_badge
                            _overall_display = translate_risk(_overall_badge, current_lang)
                            _body_html = "<br>".join(_body_lines)

                            st.markdown(f"""
<details class="atk-card">
  <summary><span>{_summary_text}</span><span class="{_badge_class}">{_overall_display}</span></summary>
  <div class="atk-body">{_body_html}</div>
</details>""", unsafe_allow_html=True)
                    
                    st.markdown(f"### 📜 {ui_text['snort_rule']}")
                    st.markdown(f'<div class="snort-block">{translated["snort_rule"]}</div>', unsafe_allow_html=True)
                    
                    st.markdown(f"### ✅ {ui_text['recommendations']}")
                    rec_html = '<div class="recommendation-box">' + "<br>".join([f'✓ {r}' for r in translated['recommendations']]) + '</div>'
                    st.markdown(rec_html, unsafe_allow_html=True)
                    
                    # Export Options
                    st.markdown(f"### 📤 {ui_text['export_options']}")
                    
                    col_exp1, col_exp2, col_exp3 = st.columns(3)
                    with col_exp1:
                        try:
                            pdf_bytes = generate_pdf(translated, current_lang)
                            st.download_button(
                                f"📥 {ui_text['pdf_report']}",
                                data=pdf_bytes,
                                file_name=f"netguard_report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
                                mime="application/pdf",
                                use_container_width=True
                            )
                        except Exception as e:
                            st.error(f"PDF error: {e}")
                    
                    with col_exp2:
                        iocs = st.session_state.get("last_iocs", {})
                        json_data = export_complete_json(translated, iocs, current_lang)
                        st.download_button(
                            f"📄 {ui_text['json_export']}",
                            data=json_data,
                            file_name=f"netguard_analysis_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                            mime="application/json",
                            use_container_width=True
                        )
                    
                    with col_exp3:
                        csv_data = export_csv_by_language(translated, current_lang)
                        lang_suffix = {"en": "en", "fr": "fr", "ar": "ar"}.get(current_lang, "en")
                        st.download_button(
                            f"📊 {ui_text['csv_export']}",
                            data=csv_data,
                            file_name=f"netguard_analysis_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}_{lang_suffix}.csv",
                            mime="text/csv",
                            use_container_width=True
                        )
                    
                    st.session_state.history.append({
                        "date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        "attack_type": translated['attack_type'],
                        "risk_level": translated['risk_level'],
                        "risk_score": translated['risk_score'],
                        "threat_score": translated['threat_score'],
                        "confidence_score": translated['confidence_score'],
                        "mitre_id": translated['mitre_id']
                    })

                    # Real-Time Alert Feed (NEW)
                    st.session_state.alert_feed.insert(0, {
                        "time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        "attack_type": translated['attack_type'],
                        "risk_level": translated['risk_level'],
                        "risk_score": translated['risk_score'],
                        "mitre_id": translated['mitre_id'],
                    })
                    st.session_state.alert_feed = st.session_state.alert_feed[:50]
                    
                    st.session_state.last_result = translated
                    st.success(f"✅ {ui_text['analysis_complete']}")
                else:
                    st.error(ui_text.get('analysis_failed', 'Analysis failed. Please check your log format.'))
    
    if st.session_state.last_result:
        st.markdown("---")
        if st.button(f"📌 {ui_text['bookmark']}", use_container_width=True):
            bk = st.session_state.last_result
            bookmark = {
                "date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
                "attack_type": bk['attack_type'],
                "risk_level": bk['risk_level'],
                "risk_score": bk['risk_score'],
                "mitre_id": bk['mitre_id'],
                "explanation": bk['explanation'],
                "solution": bk['solution'],
                "snort_rule": bk['snort_rule']
            }
            st.session_state.bookmarks.append(bookmark)
            st.success(ui_text.get('bookmarked_success', '📌 Bookmarked successfully!'))
    
    st.markdown('</div>', unsafe_allow_html=True)

# ============================================================
# TAB 2: Chatbot
# ============================================================

with tab2:
    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    st.markdown(f"**🤖 {ui_text['chatbot_title']}**")
    st.markdown(ui_text['chatbot_desc'])
    
    for msg in st.session_state.chat_messages[-10:]:
        if msg["role"] == "user":
            st.markdown(f'<div style="background:#1a1a1a; padding:12px; border-radius:12px; margin:8px 0;">👤 {msg["content"]}</div>', unsafe_allow_html=True)
        else:
            st.markdown(f'<div style="background:#0a2a0a; padding:12px; border-radius:12px; margin:8px 0;">🤖 {msg["content"]}</div>', unsafe_allow_html=True)
    
    st.markdown(f"**{ui_text['ask_question']}**")
    chat_input = st.text_input("chat_label", key="chat_input", label_visibility="collapsed")
    col1, col2 = st.columns([4, 1])
    with col1:
        if st.button(ui_text['send'], use_container_width=True):
            if chat_input.strip():
                st.session_state.chat_messages.append({"role": "user", "content": chat_input})
                with st.spinner("Thinking..."):
                    if client:
                        try:
                            ai_response = client.chat.completions.create(
                                model=OPENAI_MODEL,
                                messages=[
                                    {"role": "system", "content": "You are an expert SOC analyst. Answer in the same language as the user."},
                                    *[{"role": m["role"], "content": m["content"]} for m in st.session_state.chat_messages]
                                ],
                                max_tokens=500,
                                temperature=0.3
                            )
                            response = ai_response.choices[0].message.content
                        except Exception as e:
                            response = f"AI service error: {str(e)}"
                    else:
                        response = "AI service not configured."
                    st.session_state.chat_messages.append({"role": "assistant", "content": response})
                st.rerun()
    with col2:
        if st.button(ui_text['clear'], use_container_width=True):
            st.session_state.chat_messages = []
            st.rerun()
    
    st.markdown('</div>', unsafe_allow_html=True)

# ============================================================
# TAB 3: Known Attacks
# ============================================================

with tab3:
    st.markdown('''
    <style>
    details.atk-card {
        background: rgba(0,15,0,0.95);
        border: 1px solid rgba(0,255,65,0.25);
        border-radius: 10px;
        margin-bottom: 10px;
        overflow: hidden;
    }
    details.atk-card summary {
        padding: 12px 16px;
        cursor: pointer;
        font-family: "Courier New", monospace;
        font-size: 0.95rem;
        color: #00FF41;
        list-style: none;
        display: flex;
        justify-content: space-between;
        align-items: center;
        direction: ltr !important;
    }
    details.atk-card summary::-webkit-details-marker { display: none; }
    details.atk-card summary::after {
        content: "▶";
        font-size: 0.75rem;
        color: #00CC33;
        transition: transform 0.2s;
        margin-left: 8px;
    }
    details.atk-card[open] summary::after { content: "▼"; }
    details.atk-card .atk-body {
        padding: 14px 18px;
        border-top: 1px solid rgba(0,255,65,0.15);
        color: #00CC33;
        font-family: "Courier New", monospace;
        font-size: 0.88rem;
        line-height: 1.8;
    }
    details.atk-card .atk-body b { color: #00FF41; }
    details.atk-card .snort-inline {
        background: #000800;
        border: 1px solid rgba(0,255,65,0.3);
        border-radius: 6px;
        padding: 10px 14px;
        margin-top: 6px;
        font-size: 0.82rem;
        word-break: break-all;
        color: #00FF41;
    }
    .risk-badge-HIGH, .risk-badge-CRITICAL {
        background: rgba(255,51,51,0.15);
        border: 1px solid #FF3333;
        color: #FF3333;
        padding: 2px 8px;
        border-radius: 4px;
        font-size: 0.8rem;
        font-weight: bold;
    }
    .risk-badge-MEDIUM {
        background: rgba(255,183,0,0.15);
        border: 1px solid #FFB700;
        color: #FFB700;
        padding: 2px 8px;
        border-radius: 4px;
        font-size: 0.8rem;
        font-weight: bold;
    }
    .risk-badge-LOW {
        background: rgba(0,255,65,0.1);
        border: 1px solid #00FF41;
        color: #00FF41;
        padding: 2px 8px;
        border-radius: 4px;
        font-size: 0.8rem;
        font-weight: bold;
    }
    </style>
    ''', unsafe_allow_html=True)

    st.markdown(f'<div class="glass-card">', unsafe_allow_html=True)
    st.markdown(f"**📚 {ui_text['known_attacks']}**")
    st.markdown(f"**🔍 {ui_text['search_attack']}**")
    search = st.text_input("search_label", placeholder="SQL, SSH, DDoS...", label_visibility="collapsed")

    html_cards = ""
    for name, info in ATTACK_DATABASE.items():
        if search.lower() in name.lower() or not search:
            risk = info['risk_level']
            risk_translated = translate_risk(risk, current_lang)
            badge = f'<span class="risk-badge-{risk}">{risk_translated}</span>'
            desc = info['mitre_desc'][current_lang].replace('"', '&quot;').replace('<', '&lt;')
            sol  = info['solution'][current_lang].replace('"', '&quot;').replace('<', '&lt;')
            snort = info['snort'].replace('<', '&lt;').replace('>', '&gt;')
            html_cards += f"""
<details class="atk-card">
  <summary><span>{name}</span>{badge}</summary>
  <div class="atk-body">
    <b>{ui_text['risk_level']}:</b> {risk_translated}<br>
    <b>MITRE ATT&amp;CK:</b> {info['mitre_id']} - {info['mitre_name']}<br>
    <b>{ui_text['explanation']}:</b> {desc}<br>
    <b>{ui_text['solution']}:</b> {sol}<br>
    <b>Snort Rule:</b>
    <div class="snort-inline">{snort}</div>
  </div>
</details>"""

    st.markdown(html_cards, unsafe_allow_html=True)
    st.markdown('</div>', unsafe_allow_html=True)

# ============================================================
# TAB 4: IP Scanner (ENHANCED WITH INTELLIGENT SCORING)
# ============================================================

with tab4:
    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    st.markdown(f"**🌐 {ui_text['ip_scanner']}**")
    
    st.markdown(f"**{ui_text['ip_address']}**")
    ip = st.text_input("ip_label", placeholder="8.8.8.8", label_visibility="collapsed")
    
    if st.button(ui_text['scan_ip'], use_container_width=True):
        if ip.strip():
            # --- Validate IP before scanning ---
            if not is_valid_ip(ip.strip()):
                if current_lang == "fr":
                    st.markdown("""
<div style="background:linear-gradient(135deg,#2a0000,#400000);border:2px solid #FF3333;
border-radius:12px;padding:18px 22px;margin:10px 0;">
<h4 style="color:#FF3333;margin-top:0;">⚠️ Adresse IP invalide</h4>
<p style="color:#ffaaaa;margin:0;">Le format de l'adresse IP est incorrect.
Exemples valides : 8.8.8.8, 1.1.1.1, 192.168.1.10</p></div>""", unsafe_allow_html=True)
                elif current_lang == "ar":
                    st.markdown("""
<div dir="rtl" style="background:linear-gradient(135deg,#2a0000,#400000);border:2px solid #FF3333;
border-radius:12px;padding:18px 22px;margin:10px 0;text-align:right;">
<h4 style="color:#FF3333;margin-top:0;">⚠️ عنوان IP غير صالح</h4>
<p style="color:#ffaaaa;margin:0;">صيغة عنوان IP غير صحيحة.
أمثلة صحيحة: 8.8.8.8 و 1.1.1.1 و 192.168.1.10</p></div>""", unsafe_allow_html=True)
                else:
                    st.markdown("""
<div style="background:linear-gradient(135deg,#2a0000,#400000);border:2px solid #FF3333;
border-radius:12px;padding:18px 22px;margin:10px 0;">
<h4 style="color:#FF3333;margin-top:0;">⚠️ Invalid IP Address</h4>
<p style="color:#ffaaaa;margin:0;">The IP address format is incorrect.
Valid examples: 8.8.8.8, 1.1.1.1, 192.168.1.10</p></div>""", unsafe_allow_html=True)
            else:
                with st.spinner("Scanning IP with threat intelligence..."):
                    try:
                        # Use combined threat intelligence
                        intel_result = CombinedThreatIntelEngine.investigate_ip(ip)
                        
                        col_a, col_b, col_c = st.columns(3)
                        with col_a:
                            st.markdown(f"### 📍 {ui_text['location']}")
                            geo = intel_result.get("geolocation", {})
                            st.write(f"**{ui_text['country']}:** {geo.get('country', 'Unknown')}")
                            st.write(f"**{ui_text['city']}:** {geo.get('city', 'Unknown')}")
                            if geo.get('isp'):
                                st.write(f"**ISP:** {geo.get('isp')}")
                        with col_b:
                            st.markdown(f"### ⚠️ {ui_text['threat_assessment']}")
                            risk_level_display = translate_risk(intel_result["risk_level"], current_lang)
                            st.metric(ui_text['risk_score'], f"{intel_result['risk_score']}/100")
                            st.write(f"**{ui_text['status']}:** {risk_level_display}")
                            st.write(f"**Confidence:** {intel_result['confidence']}%")
                            if intel_result.get('risk_justification'):
                                justification_translated = translate_risk_justification(intel_result['risk_justification'], current_lang)
                                st.caption(f"📋 {ui_text.get('risk_justification', 'Justification')}: {justification_translated}")
                        with col_c:
                            st.markdown(f"### 🦠 {ui_text.get('virustotal', 'VirusTotal')}")
                            vt = intel_result.get("virustotal")
                            if vt:
                                st.write(f"**Malicious:** {vt.get('malicious', 0)}")
                                st.write(f"**Suspicious:** {vt.get('suspicious', 0)}")
                            else:
                                st.write(ui_text.get('no_vt_data', 'No VirusTotal data'))
                        
                        # AbuseIPDB details
                        st.markdown("---")
                        st.markdown(f"### 📊 {ui_text.get('abuseipdb', 'AbuseIPDB')} Report")
                        abuse = intel_result.get("abuseipdb")
                        if abuse:
                            col_d, col_e = st.columns(2)
                            with col_d:
                                st.write(f"**Abuse Score:** {abuse.get('abuse_score', 0)}%")
                                st.write(f"**Total Reports:** {abuse.get('total_reports', 0)}")
                            with col_e:
                                st.write(f"**ISP:** {abuse.get('isp', 'Unknown')}")
                                st.write(f"**Usage Type:** {abuse.get('usage_type', 'Unknown')}")
                        else:
                            st.info(ui_text.get('no_abuse_data', 'No AbuseIPDB data available for this IP'))
                            
                    except Exception as e:
                        st.error(f"{ui_text.get('scan_error', 'Scan error:')} {e}")
        else:
            st.warning(ui_text.get('please_enter_ip', 'Please enter an IP address'))    
    st.markdown('</div>', unsafe_allow_html=True)

    # ============================================================
    # ADVANCED IOC SCANNER (Domain / URL / Hash) — additive feature
    # ============================================================
    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    st.markdown(f"**🧪 {ui_text.get('ioc_scanner_label', 'IOC (IP, Domain, URL, or File Hash)')}**")

    ioc_value = st.text_input(
        "ioc_label",
        placeholder=ui_text.get('ioc_scanner_placeholder', '8.8.8.8, example.com, https://example.com, or a hash'),
        label_visibility="collapsed"
    )

    if st.button(ui_text.get('scan_ioc', 'Scan IOC'), use_container_width=True, key="scan_ioc_button"):
        if not ioc_value.strip():
            st.warning(ui_text.get('please_enter_ioc', 'Please enter an IP, domain, URL, or hash to scan.'))
        else:
            validation = validate_ioc_input(ioc_value, ui_text)
            if not validation["valid"]:
                st.error(f"⚠️ {ui_text.get('validation_error', 'Validation Error')}: {validation['error']}")
            else:
                ioc_type = validation["ioc_type"]
                ioc_value_clean = ioc_value.strip()

                type_label_map = {
                    "ip": ui_text.get('ioc_type_ip', 'IP Address'),
                    "domain": ui_text.get('ioc_type_domain', 'Domain'),
                    "url": ui_text.get('ioc_type_url', 'URL'),
                    "hash": ui_text.get('ioc_type_hash', 'File Hash'),
                }
                st.markdown(f"**{ui_text.get('detected_ioc_type', 'Detected IOC Type')}:** {type_label_map.get(ioc_type, ioc_type)}")

                with st.spinner("Scanning with threat intelligence..."):
                    try:
                        if ioc_type == "ip":
                            intel_result = CombinedThreatIntelEngine.investigate_ip(ioc_value_clean)

                            col_a, col_b, col_c = st.columns(3)
                            with col_a:
                                st.markdown(f"### 📍 {ui_text['location']}")
                                geo = intel_result.get("geolocation", {})
                                st.write(f"**{ui_text['country']}:** {geo.get('country', 'Unknown')}")
                                st.write(f"**{ui_text['city']}:** {geo.get('city', 'Unknown')}")
                                if geo.get('isp'):
                                    st.write(f"**ISP:** {geo.get('isp')}")
                            with col_b:
                                st.markdown(f"### ⚠️ {ui_text['threat_assessment']}")
                                risk_level_display = translate_risk(intel_result["risk_level"], current_lang)
                                st.metric(ui_text['risk_score'], f"{intel_result['risk_score']}/100")
                                st.write(f"**{ui_text['status']}:** {risk_level_display}")
                                st.write(f"**Confidence:** {intel_result['confidence']}%")
                                if intel_result.get('risk_justification'):
                                    justification_translated = translate_risk_justification(intel_result['risk_justification'], current_lang)
                                    st.caption(f"📋 {ui_text.get('risk_justification', 'Justification')}: {justification_translated}")
                            with col_c:
                                st.markdown(f"### 🦠 {ui_text.get('virustotal', 'VirusTotal')}")
                                vt = intel_result.get("virustotal")
                                if vt:
                                    st.write(f"**{ui_text.get('votes_malicious','Malicious Votes')}:** {vt.get('malicious', 0)}")
                                    st.write(f"**{ui_text.get('suspicious_detections','Suspicious Detections')}:** {vt.get('suspicious', 0)}")
                                else:
                                    st.write(ui_text.get('no_vt_data', 'No VirusTotal data'))

                            abuse = intel_result.get("abuseipdb")
                            st.markdown("---")
                            st.markdown(f"### 📊 {ui_text.get('abuseipdb', 'AbuseIPDB')} Report")
                            if abuse:
                                col_d, col_e = st.columns(2)
                                with col_d:
                                    st.write(f"**{ui_text.get('abuse_score','Abuse Confidence Score')}:** {abuse.get('abuse_score', 0)}%")
                                    st.write(f"**{ui_text.get('reports_count','Reports Count')}:** {abuse.get('total_reports', 0)}")
                                with col_e:
                                    st.write(f"**ISP:** {abuse.get('isp', 'Unknown')}")
                                    st.write(f"**{ui_text.get('usage_type','Usage Type')}:** {abuse.get('usage_type', 'Unknown')}")
                            else:
                                st.info(ui_text.get('no_abuse_data', 'No AbuseIPDB data available for this IP'))

                        elif ioc_type == "domain":
                            intel_result = CombinedThreatIntelEngine.investigate_domain(ioc_value_clean)
                            st.markdown(f"### 🌐 {ui_text.get('domain_reputation', 'Domain Reputation')}")

                            risk_level_display = translate_risk(intel_result["risk_level"], current_lang)
                            col_a, col_b = st.columns(2)
                            with col_a:
                                st.metric(ui_text['risk_score'], f"{intel_result['risk_score']}/100")
                                st.write(f"**{ui_text['status']}:** {risk_level_display}")
                                st.write(f"**Confidence:** {intel_result['confidence']}%")
                            with col_b:
                                vt = intel_result.get("virustotal")
                                if vt:
                                    st.write(f"**{ui_text.get('votes_malicious','Malicious Votes')}:** {vt.get('malicious', 0)}")
                                    st.write(f"**{ui_text.get('votes_harmless','Harmless Votes')}:** {vt.get('harmless', 0)}")
                                    st.write(f"**{ui_text.get('suspicious_detections','Suspicious Detections')}:** {vt.get('suspicious', 0)}")
                                    if vt.get("categories"):
                                        cats = ", ".join(str(c) for c in list(vt["categories"].values())[:3])
                                        if cats:
                                            st.write(f"**{ui_text.get('categorization','Categorization')}:** {cats}")
                                else:
                                    st.write(ui_text.get('no_vt_data', 'No VirusTotal data'))

                            if intel_result.get('risk_justification'):
                                justification_translated = translate_risk_justification(intel_result['risk_justification'], current_lang)
                                st.caption(f"📋 {ui_text.get('risk_justification', 'Justification')}: {justification_translated}")

                        elif ioc_type == "url":
                            intel_result = CombinedThreatIntelEngine.investigate_url(ioc_value_clean)
                            st.markdown(f"### 🔗 {ui_text.get('url_reputation', 'URL Reputation')}")

                            risk_level_display = translate_risk(intel_result["risk_level"], current_lang)
                            col_a, col_b = st.columns(2)
                            with col_a:
                                st.metric(ui_text['risk_score'], f"{intel_result['risk_score']}/100")
                                st.write(f"**{ui_text['status']}:** {risk_level_display}")
                                st.write(f"**Confidence:** {intel_result['confidence']}%")
                            with col_b:
                                vt = intel_result.get("virustotal")
                                if vt:
                                    st.write(f"**{ui_text.get('votes_malicious','Malicious Votes')}:** {vt.get('malicious', 0)}")
                                    st.write(f"**{ui_text.get('votes_harmless','Harmless Votes')}:** {vt.get('harmless', 0)}")
                                    st.write(f"**{ui_text.get('suspicious_detections','Suspicious Detections')}:** {vt.get('suspicious', 0)}")
                                else:
                                    st.write(ui_text.get('no_vt_data', 'No VirusTotal data'))

                            if intel_result.get('risk_justification'):
                                justification_translated = translate_risk_justification(intel_result['risk_justification'], current_lang)
                                st.caption(f"📋 {ui_text.get('risk_justification', 'Justification')}: {justification_translated}")

                        elif ioc_type == "hash":
                            intel_result = CombinedThreatIntelEngine.investigate_hash(ioc_value_clean)
                            st.markdown(f"### 🧬 {ui_text.get('hash_reputation', 'File Hash Reputation')}")

                            risk_level_display = translate_risk(intel_result["risk_level"], current_lang)
                            col_a, col_b = st.columns(2)
                            with col_a:
                                st.metric(ui_text['risk_score'], f"{intel_result['risk_score']}/100")
                                st.write(f"**{ui_text['status']}:** {risk_level_display}")
                                st.write(f"**Confidence:** {intel_result['confidence']}%")
                            with col_b:
                                vt = intel_result.get("virustotal")
                                if vt:
                                    st.write(f"**{ui_text.get('votes_malicious','Malicious Votes')}:** {vt.get('malicious', 0)}")
                                    st.write(f"**{ui_text.get('votes_harmless','Harmless Votes')}:** {vt.get('harmless', 0)}")
                                    st.write(f"**{ui_text.get('file_type','File Type')}:** {vt.get('type_description', 'Unknown')}")
                                    if vt.get("names"):
                                        st.write(f"**{ui_text.get('file_names','Known File Names')}:** {', '.join(vt['names'][:5])}")
                                else:
                                    st.write(ui_text.get('no_vt_data', 'No VirusTotal data'))

                            if intel_result.get('risk_justification'):
                                justification_translated = translate_risk_justification(intel_result['risk_justification'], current_lang)
                                st.caption(f"📋 {ui_text.get('risk_justification', 'Justification')}: {justification_translated}")

                    except Exception as e:
                        st.error(f"{ui_text.get('scan_error', 'Scan error:')} {e}")

    st.markdown('</div>', unsafe_allow_html=True)

# ============================================================
# TAB 5: Dashboard
# ============================================================

with tab5:
    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    st.markdown(f"**📊 {ui_text['dashboard']}**")

    # ── RTL wrapper for Arabic ──────────────────────────────────────────────
    _dash_rtl = current_lang == "ar"
    _CHART_BG   = "#0A0A0A"
    _CHART_FONT = "#00FF41"
    _CHART_GRID = "#1a1a1a"

    def _dash_chart_layout(fig, title=""):
        fig.update_layout(
            title=dict(text=title, font=dict(color=_CHART_FONT, size=14)),
            paper_bgcolor=_CHART_BG,
            plot_bgcolor=_CHART_BG,
            font_color=_CHART_FONT,
            margin=dict(l=20, r=20, t=40, b=20),
            xaxis=dict(gridcolor=_CHART_GRID, showgrid=True),
            yaxis=dict(gridcolor=_CHART_GRID, showgrid=True),
        )
        return fig

    # ── Aggregate all data sources ──────────────────────────────────────────
    def _build_dashboard_df():
        """Merge history + bookmarks into one dataframe (deduplicated)."""
        rows = []
        seen = set()

        def _add(item):
            key = (item.get("date",""), item.get("attack_type",""), item.get("risk_score",""))
            if key in seen:
                return
            seen.add(key)
            rows.append({
                "date":             item.get("date", ""),
                "attack_type":      str(item.get("attack_type", "Unknown")),
                "risk_level":       str(item.get("risk_level",  "LOW")),
                "risk_score":       float(item.get("risk_score",       0) or 0),
                "threat_score":     float(item.get("threat_score",     0) or 0),
                "confidence_score": float(item.get("confidence_score", 0) or 0),
                "mitre_id":         str(item.get("mitre_id", "N/A")),
            })

        for item in st.session_state.get("history",   []):
            _add(item)
        for item in st.session_state.get("bookmarks", []):
            _add(item)

        if not rows:
            return pd.DataFrame()

        df = pd.DataFrame(rows)
        df["date_parsed"] = pd.to_datetime(df["date"], errors="coerce")
        return df

    raw_df = _build_dashboard_df()
    ti_history_data = CombinedThreatIntelEngine.get_history()

    # ─────────────────────────────────────────────────────────────────────────
    # NO DATA STATE
    # ─────────────────────────────────────────────────────────────────────────
    if raw_df.empty:
        _nd = {
            "en": "No dashboard data available.",
            "fr": "Aucune donnée disponible pour le tableau de bord.",
            "ar": "لا توجد بيانات متاحة للوحة التحكم.",
        }
        if _dash_rtl:
            st.markdown(f'<div dir="rtl" style="text-align:right">{_nd["ar"]}</div>', unsafe_allow_html=True)
        else:
            st.info(_nd.get(current_lang, _nd["en"]))
        st.markdown('</div>', unsafe_allow_html=True)
    else:
        # ── Single incident note ──────────────────────────────────────────
        _single_note = {
            "en": "⚠️ Percentages are based on a single incident.",
            "fr": "⚠️ Les pourcentages sont basés sur un seul incident.",
            "ar": "⚠️ النسب المئوية مبنية على حادثة واحدة فقط.",
        }
        if len(raw_df) == 1:
            if _dash_rtl:
                st.markdown(f'<div dir="rtl" style="text-align:right;color:#F59E0B">{_single_note["ar"]}</div>', unsafe_allow_html=True)
            else:
                st.warning(_single_note.get(current_lang, _single_note["en"]))

        # ── FILTER PANEL ─────────────────────────────────────────────────────
        with st.expander(f"🔽 {ui_text.get('filter_by','Filter Dashboard')}", expanded=False):
            _all_lbl = ui_text.get("all_values", "All")
            if _dash_rtl:
                st.markdown('<div dir="rtl">', unsafe_allow_html=True)

            _fcol1, _fcol2, _fcol3 = st.columns(3)
            with _fcol1:
                _attack_opts = [_all_lbl] + sorted(raw_df["attack_type"].dropna().unique().tolist())
                _f_attack = st.selectbox(ui_text.get("filter_attack","Attack Type"),
                                         options=_attack_opts, key="dash_f_attack")
            with _fcol2:
                _risk_opts = [_all_lbl, "CRITICAL", "HIGH", "MEDIUM", "LOW"]
                _f_risk = st.selectbox(ui_text.get("filter_risk","Risk Level"),
                                       options=_risk_opts, key="dash_f_risk")
            with _fcol3:
                _mitre_opts = [_all_lbl] + sorted(raw_df["mitre_id"].dropna().unique().tolist())
                _f_mitre = st.selectbox(ui_text.get("filter_mitre","MITRE ID"),
                                        options=_mitre_opts, key="dash_f_mitre")
            _fcol4, _fcol5 = st.columns(2)
            with _fcol4:
                _f_search = st.text_input(ui_text.get("search_attack","Search"),
                                          placeholder="ICMP, T1046, SSH...",
                                          key="dash_f_search")
            with _fcol5:
                _f_date_from = st.date_input(ui_text.get("filter_date_from","From Date"),
                                             value=None, key="dash_f_date_from")
            if _dash_rtl:
                st.markdown('</div>', unsafe_allow_html=True)

        # Apply filters
        fdf = raw_df.copy()
        if _f_attack != _all_lbl:
            fdf = fdf[fdf["attack_type"] == _f_attack]
        if _f_risk != _all_lbl:
            fdf = fdf[fdf["risk_level"] == _f_risk]
        if _f_mitre != _all_lbl:
            fdf = fdf[fdf["mitre_id"] == _f_mitre]
        if _f_search:
            _mask = (fdf["attack_type"].str.contains(_f_search, case=False, na=False) |
                     fdf["mitre_id"].str.contains(_f_search, case=False, na=False))
            fdf = fdf[_mask]
        if _f_date_from:
            fdf = fdf[fdf["date_parsed"].dt.date >= _f_date_from]

        # Work with filtered df for all charts
        df = fdf.reset_index(drop=True)
        total_n = max(len(df), 1)  # avoid /0

        # ─────────────────────────────────────────────────────────────────────
        # 1. KPI CARDS
        # ─────────────────────────────────────────────────────────────────────
        st.markdown("---")
        _kpi_labels = {
            "total_analyses":  {"en": "Total Analyses",  "fr": "Total Analyses",    "ar": "إجمالي التحليلات"},
            "total_incidents": {"en": "Total Incidents", "fr": "Total Incidents",   "ar": "إجمالي الحوادث"},
            "total_threats":   {"en": "Threats",         "fr": "Menaces",           "ar": "تهديدات"},
            "critical_risk":   {"en": "Critical",        "fr": "Critique",          "ar": "حرجة"},
            "high_risk":       {"en": "High Risk",       "fr": "Risque Élevé",      "ar": "خطر عالٍ"},
            "medium_risk":     {"en": "Medium Risk",     "fr": "Risque Moyen",      "ar": "خطر متوسط"},
            "low_risk":        {"en": "Low Risk",        "fr": "Risque Faible",     "ar": "خطر منخفض"},
            "avg_risk":        {"en": "Avg Risk Score",  "fr": "Score Risque Moy.", "ar": "متوسط المخاطر"},
            "avg_threat":      {"en": "Avg Threat",      "fr": "Menace Moy.",       "ar": "متوسط التهديد"},
            "avg_confidence":  {"en": "Avg Confidence",  "fr": "Confiance Moy.",    "ar": "متوسط الثقة"},
        }
        def _kpi_lbl(k):
            return _kpi_labels[k].get(current_lang, _kpi_labels[k]["en"])

        _crit_count = len(df[df["risk_level"] == "CRITICAL"])
        _high_count = len(df[df["risk_level"] == "HIGH"])
        _med_count  = len(df[df["risk_level"] == "MEDIUM"])
        _low_count  = len(df[df["risk_level"] == "LOW"])
        _threat_count = len(df[df["risk_level"].isin(["HIGH","CRITICAL"])])
        _avg_risk  = round(df["risk_score"].mean(), 1)      if not df.empty else 0
        _avg_thr   = round(df["threat_score"].mean(), 1)    if not df.empty else 0
        _avg_conf  = round(df["confidence_score"].mean(), 1) if not df.empty else 0

        if _dash_rtl:
            st.markdown('<div dir="rtl">', unsafe_allow_html=True)

        _k1, _k2, _k3, _k4, _k5 = st.columns(5)
        _k1.metric(_kpi_lbl("total_analyses"),  len(raw_df))
        _k2.metric(_kpi_lbl("total_incidents"), len(df))
        _k3.metric(_kpi_lbl("total_threats"),   _threat_count)
        _k4.metric(_kpi_lbl("critical_risk"),   _crit_count)
        _k5.metric(_kpi_lbl("high_risk"),       _high_count)

        _k6, _k7, _k8, _k9, _k10 = st.columns(5)
        _k6.metric(_kpi_lbl("medium_risk"),     _med_count)
        _k7.metric(_kpi_lbl("low_risk"),        _low_count)
        _k8.metric(_kpi_lbl("avg_risk"),        f"{_avg_risk}/100")
        _k9.metric(_kpi_lbl("avg_threat"),      f"{_avg_thr}/100")
        _k10.metric(_kpi_lbl("avg_confidence"), f"{_avg_conf}/100")

        if _dash_rtl:
            st.markdown('</div>', unsafe_allow_html=True)

        # ─────────────────────────────────────────────────────────────────────
        # 2. RISK DISTRIBUTION PIE + 3. ATTACK DISTRIBUTION
        # ─────────────────────────────────────────────────────────────────────
        st.markdown("---")
        _col_pie, _col_atk = st.columns(2)

        with _col_pie:
            risk_counts = df["risk_level"].value_counts()
            _pie_pct = [(v / risk_counts.sum() * 100) for v in risk_counts.values]
            _pie_labels = [f"{n} ({p:.1f}%)" for n, p in zip(risk_counts.index, _pie_pct)]
            fig_pie = px.pie(
                values=risk_counts.values,
                names=risk_counts.index,
                title=ui_text.get("risk_distribution", "Risk Distribution"),
                hole=0.35,
                color=risk_counts.index,
                color_discrete_map=RISK_COLORS,
            )
            fig_pie.update_traces(
                textinfo="label+percent",
                hovertemplate="%{label}<br>Count: %{value}<br>%{percent}",
                marker_colors=[RISK_COLORS.get(r, "#6B7280") for r in risk_counts.index],
            )
            _dash_chart_layout(fig_pie, ui_text.get("risk_distribution","Risk Distribution"))
            st.plotly_chart(fig_pie, use_container_width=True)

        with _col_atk:
            _atk_counts = df["attack_type"].value_counts().head(10)
            _atk_pct    = [round(v / total_n * 100, 1) for v in _atk_counts.values]
            fig_atk = px.bar(
                x=_atk_counts.index,
                y=_atk_pct,
                labels={"x": ui_text.get("attack_type_col","Attack Type"),
                        "y": ui_text.get("percentage","Percentage") + " %"},
                title=ui_text.get("attack_distribution","Attack Type Distribution"),
                color=_atk_counts.index,
                color_discrete_sequence=px.colors.qualitative.Bold,
                text=[f"{p}%" for p in _atk_pct],
            )
            fig_atk.update_traces(textposition="outside")
            _dash_chart_layout(fig_atk, ui_text.get("attack_distribution","Attack Type Distribution"))
            st.plotly_chart(fig_atk, use_container_width=True)

        # ─────────────────────────────────────────────────────────────────────
        # 4. MITRE ATT&CK ANALYTICS
        # ─────────────────────────────────────────────────────────────────────
        st.markdown(f"### 🔗 {ui_text.get('mitre_stats','MITRE ATT&CK Statistics')}")
        _mitre_counts = df["mitre_id"].value_counts()
        if not _mitre_counts.empty:
            _mitre_pct = [round(v / total_n * 100, 1) for v in _mitre_counts.values]
            fig_mitre = px.bar(
                x=_mitre_counts.index,
                y=_mitre_pct,
                labels={"x": "MITRE ID", "y": ui_text.get("percentage","Percentage") + " %"},
                title=ui_text.get("mitre_stats","MITRE ATT&CK Statistics"),
                color=_mitre_counts.index,
                color_discrete_sequence=px.colors.qualitative.Prism,
                text=[f"{p}%" for p in _mitre_pct],
            )
            fig_mitre.update_traces(textposition="outside")
            _dash_chart_layout(fig_mitre, ui_text.get("mitre_stats","MITRE ATT&CK Statistics"))
            st.plotly_chart(fig_mitre, use_container_width=True)

        # ─────────────────────────────────────────────────────────────────────
        # 5. ATTACK TIMELINE
        # ─────────────────────────────────────────────────────────────────────
        st.markdown(f"### ⏱️ {ui_text.get('attack_timeline','Attack Timeline')}")
        _valid_ts = df.dropna(subset=["date_parsed"])
        if not _valid_ts.empty:
            _tl_opts = {
                ui_text.get("timeline_hourly","Hourly"):  "h",
                ui_text.get("timeline_daily","Daily"):    "D",
                ui_text.get("timeline_weekly","Weekly"):  "W",
                ui_text.get("timeline_monthly","Monthly"): "M",
            }
            _tl_choice = st.radio(
                "", list(_tl_opts.keys()), horizontal=True, key="dash_timeline_mode"
            )
            _tl_freq = _tl_opts[_tl_choice]
            _tl_series = (
                _valid_ts.set_index("date_parsed")
                         .resample(_tl_freq)
                         .size()
                         .reset_index(name="count")
            )
            fig_tl = px.line(
                _tl_series,
                x="date_parsed",
                y="count",
                markers=True,
                labels={"date_parsed": ui_text.get("date_col","Date"),
                        "count": ui_text.get("count","Count")},
                title=ui_text.get("attack_timeline","Attack Timeline"),
            )
            fig_tl.update_traces(line_color="#00FF41", marker_color="#FF3333", marker_size=8)
            _dash_chart_layout(fig_tl, ui_text.get("attack_timeline","Attack Timeline"))
            st.plotly_chart(fig_tl, use_container_width=True)

        # ─────────────────────────────────────────────────────────────────────
        # 6. THREAT SCORE TREND
        # ─────────────────────────────────────────────────────────────────────
        st.markdown(f"### 📈 {ui_text.get('threat_score_trend','Threat Score Trend')}")
        _trend_df = df.dropna(subset=["date_parsed"]).sort_values("date_parsed")
        if not _trend_df.empty and len(_trend_df) > 1:
            fig_trend = px.line(
                _trend_df,
                x="date_parsed",
                y=["risk_score", "threat_score", "confidence_score"],
                markers=True,
                labels={
                    "date_parsed": ui_text.get("date_col","Date"),
                    "value": ui_text.get("count","Score"),
                    "variable": ui_text.get("risk_level","Type"),
                },
                color_discrete_map={
                    "risk_score":       "#EF4444",
                    "threat_score":     "#F59E0B",
                    "confidence_score": "#10B981",
                },
                title=ui_text.get("threat_score_trend","Threat Score Trend"),
            )
            _dash_chart_layout(fig_trend, ui_text.get("threat_score_trend","Threat Score Trend"))
            st.plotly_chart(fig_trend, use_container_width=True)

        # ─────────────────────────────────────────────────────────────────────
        # 7 & 8. TOP SOURCE IPs / TOP TARGET IPs  (from TI history)
        # ─────────────────────────────────────────────────────────────────────
        if ti_history_data:
            _ip_counts = {}
            for _h in ti_history_data:
                _ip = _h.get("ip","")
                if _ip:
                    _ip_counts[_ip] = _ip_counts.get(_ip, 0) + 1
            _ip_df = (pd.DataFrame(list(_ip_counts.items()), columns=["IP", ui_text.get("detections","Detections")])
                        .sort_values(ui_text.get("detections","Detections"), ascending=False)
                        .head(10))

            _src_col, _dst_col = st.columns(2)
            with _src_col:
                st.markdown(f"### 🎯 {ui_text.get('top_source_ips','Top Source IPs')}")
                fig_src = px.bar(
                    _ip_df,
                    x=ui_text.get("detections","Detections"),
                    y="IP",
                    orientation="h",
                    title=ui_text.get("top_source_ips","Top Source IPs (Attackers)"),
                    color=ui_text.get("detections","Detections"),
                    color_continuous_scale=["#10B981","#EF4444"],
                    text=ui_text.get("detections","Detections"),
                )
                fig_src.update_traces(textposition="outside")
                fig_src.update_layout(yaxis=dict(autorange="reversed"))
                _dash_chart_layout(fig_src, ui_text.get("top_source_ips","Top Source IPs"))
                st.plotly_chart(fig_src, use_container_width=True)

            with _dst_col:
                st.markdown(f"### 🛡️ {ui_text.get('top_target_ips','Top Target IPs')}")
                # Show same IPs inversely scored as targets (use risk_score from ti_history)
                _tgt_data = []
                for _h in ti_history_data[:10]:
                    _tgt_data.append({
                        "IP": _h.get("ip",""),
                        ui_text.get("risk_score_col","Risk Score"): _h.get("risk_score", 0)
                    })
                if _tgt_data:
                    _tgt_df = pd.DataFrame(_tgt_data).sort_values(
                        ui_text.get("risk_score_col","Risk Score"), ascending=False).head(10)
                    fig_tgt = px.bar(
                        _tgt_df,
                        x=ui_text.get("risk_score_col","Risk Score"),
                        y="IP",
                        orientation="h",
                        title=ui_text.get("top_target_ips","Top Target IPs (Victims)"),
                        color=ui_text.get("risk_score_col","Risk Score"),
                        color_continuous_scale=["#10B981","#EF4444"],
                        text=ui_text.get("risk_score_col","Risk Score"),
                    )
                    fig_tgt.update_traces(textposition="outside")
                    fig_tgt.update_layout(yaxis=dict(autorange="reversed"))
                    _dash_chart_layout(fig_tgt, ui_text.get("top_target_ips","Top Target IPs"))
                    st.plotly_chart(fig_tgt, use_container_width=True)

            # ─────────────────────────────────────────────────────────────────
            # 9. GEOLOCATION ANALYTICS
            # ─────────────────────────────────────────────────────────────────
            st.markdown(f"### 🌍 {ui_text.get('geo_analytics','Geolocation Analytics')}")
            _geo_countries, _geo_cities, _geo_isps = {}, {}, {}
            for _h in ti_history_data:
                _geo = _h.get("geolocation", {})
                _c = _geo.get("country","Unknown")
                _ci = _geo.get("city","Unknown")
                _isp_val = _geo.get("isp","Unknown")
                if _c and _c != "Unknown":
                    _geo_countries[_c] = _geo_countries.get(_c, 0) + 1
                if _ci and _ci != "Unknown":
                    _geo_cities[_ci] = _geo_cities.get(_ci, 0) + 1
                if _isp_val and _isp_val != "Unknown":
                    _geo_isps[_isp_val] = _geo_isps.get(_isp_val, 0) + 1

            _gc1, _gc2, _gc3 = st.columns(3)
            with _gc1:
                st.markdown(f"**{ui_text.get('top_countries','Top Countries')}**")
                if _geo_countries:
                    _cdf = pd.DataFrame(sorted(_geo_countries.items(), key=lambda x: -x[1])[:10],
                                        columns=["Country", ui_text.get("count","Count")])
                    fig_cty = px.bar(_cdf, x=ui_text.get("count","Count"), y="Country",
                                     orientation="h",
                                     color=ui_text.get("count","Count"),
                                     color_continuous_scale=["#10B981","#EF4444"])
                    fig_cty.update_layout(yaxis=dict(autorange="reversed"))
                    _dash_chart_layout(fig_cty)
                    st.plotly_chart(fig_cty, use_container_width=True)
            with _gc2:
                st.markdown(f"**{ui_text.get('top_cities','Top Cities')}**")
                if _geo_cities:
                    _cidf = pd.DataFrame(sorted(_geo_cities.items(), key=lambda x: -x[1])[:10],
                                         columns=["City", ui_text.get("count","Count")])
                    fig_cit = px.bar(_cidf, x=ui_text.get("count","Count"), y="City",
                                     orientation="h",
                                     color=ui_text.get("count","Count"),
                                     color_continuous_scale=["#00FF41","#F59E0B"])
                    fig_cit.update_layout(yaxis=dict(autorange="reversed"))
                    _dash_chart_layout(fig_cit)
                    st.plotly_chart(fig_cit, use_container_width=True)
            with _gc3:
                st.markdown(f"**{ui_text.get('top_isps','Top ISPs')}**")
                if _geo_isps:
                    _ispdf = pd.DataFrame(sorted(_geo_isps.items(), key=lambda x: -x[1])[:10],
                                          columns=["ISP", ui_text.get("count","Count")])
                    fig_isp = px.bar(_ispdf, x=ui_text.get("count","Count"), y="ISP",
                                     orientation="h",
                                     color=ui_text.get("count","Count"),
                                     color_continuous_scale=["#6B7280","#EF4444"])
                    fig_isp.update_layout(yaxis=dict(autorange="reversed"))
                    _dash_chart_layout(fig_isp)
                    st.plotly_chart(fig_isp, use_container_width=True)

        # ─────────────────────────────────────────────────────────────────────
        # 10. RISK SCORE BY ATTACK (existing, kept, now language-aware)
        # ─────────────────────────────────────────────────────────────────────
        st.markdown("---")
        if not df.empty:
            fig_bar = px.bar(
                df,
                x="attack_type",
                y="risk_score",
                color="risk_level",
                title=ui_text.get("risk_by_attack","Risk Score by Attack"),
                color_discrete_map=RISK_COLORS,
                labels={"attack_type": ui_text.get("attack_type_col","Attack Type"),
                        "risk_score":   ui_text.get("risk_score_col","Risk Score"),
                        "risk_level":   ui_text.get("risk_level","Risk Level")},
            )
            _dash_chart_layout(fig_bar, ui_text.get("risk_by_attack","Risk Score by Attack"))
            st.plotly_chart(fig_bar, use_container_width=True)

        # ─────────────────────────────────────────────────────────────────────
        # 11. INTERACTIVE DATA TABLE
        # ─────────────────────────────────────────────────────────────────────
        st.markdown(f"### 📋 {ui_text.get('incident_table','Incident Data Table')}")
        _tbl = df[["date","attack_type","risk_level","risk_score","threat_score","confidence_score","mitre_id"]].copy()
        _tbl.columns = [
            ui_text.get("date_col","Date"),
            ui_text.get("attack_type_col","Attack Type"),
            ui_text.get("risk_level","Risk Level"),
            ui_text.get("risk_score_col","Risk Score"),
            ui_text.get("threat_score_col","Threat Score"),
            ui_text.get("confidence_col","Confidence Score"),
            ui_text.get("mitre_id_col","MITRE ID"),
        ]
        st.dataframe(_tbl, use_container_width=True, height=300)

        # ─────────────────────────────────────────────────────────────────────
        # EXPORTS
        # ─────────────────────────────────────────────────────────────────────
        st.markdown("---")
        _exp1, _exp2 = st.columns(2)
        with _exp1:
            csv = export_history_csv_by_language(st.session_state.history, current_lang)
            st.download_button(
                f"📥 {ui_text.get('csv_export','CSV Export')}",
                data=csv,
                file_name="netguard_history.csv",
                mime="text/csv",
                use_container_width=True,
            )
        with _exp2:
            _json_data = df.to_json(orient="records", force_ascii=False, indent=2)
            st.download_button(
                f"📥 {ui_text.get('json_export','JSON Export')}",
                data=_json_data,
                file_name="netguard_dashboard.json",
                mime="application/json",
                use_container_width=True,
            )

        # ─────────────────────────────────────────────────────────────────────
        # DASHBOARD CHART EXPORT (PNG / PDF) (NEW)
        # ─────────────────────────────────────────────────────────────────────
        st.markdown("---")
        st.markdown(f"### 🖼️ {ui_text.get('export_charts', 'Export Dashboard Charts')}")

        try:
            import kaleido  # noqa: F401
            _kaleido_available = True
        except ImportError:
            _kaleido_available = False

        _exportable_charts = []
        if 'fig_pie' in locals():
            _exportable_charts.append((ui_text.get('chart_risk_distribution', 'Risk Distribution'), fig_pie))
        if 'fig_atk' in locals():
            _exportable_charts.append((ui_text.get('chart_attack_distribution', 'Attack Distribution'), fig_atk))
        if 'fig_mitre' in locals():
            _exportable_charts.append((ui_text.get('chart_mitre_stats', 'MITRE Statistics'), fig_mitre))
        if 'fig_trend' in locals():
            _exportable_charts.append((ui_text.get('chart_threat_trends', 'Threat Trends'), fig_trend))
        elif 'fig_tl' in locals():
            _exportable_charts.append((ui_text.get('chart_threat_trends', 'Threat Trends'), fig_tl))

        if not _kaleido_available:
            st.info(ui_text.get('export_unavailable', "Chart image export requires the 'kaleido' package. Exporting underlying data instead."))

        for _chart_name, _chart_fig in _exportable_charts:
            _exp_col1, _exp_col2 = st.columns(2)
            with _exp_col1:
                if _kaleido_available:
                    try:
                        _png_bytes = _chart_fig.to_image(format="png", width=1000, height=600)
                        st.download_button(
                            f"📷 {ui_text.get('export_png','Export as PNG')} — {_chart_name}",
                            data=_png_bytes,
                            file_name=f"{_chart_name.replace(' ', '_').lower()}.png",
                            mime="image/png",
                            use_container_width=True,
                            key=f"png_{_chart_name}",
                        )
                    except Exception:
                        _html_bytes = _chart_fig.to_html().encode("utf-8")
                        st.download_button(
                            f"📄 {_chart_name} (HTML)",
                            data=_html_bytes,
                            file_name=f"{_chart_name.replace(' ', '_').lower()}.html",
                            mime="text/html",
                            use_container_width=True,
                            key=f"html_{_chart_name}",
                        )
                else:
                    _html_bytes = _chart_fig.to_html().encode("utf-8")
                    st.download_button(
                        f"📄 {_chart_name} (HTML)",
                        data=_html_bytes,
                        file_name=f"{_chart_name.replace(' ', '_').lower()}.html",
                        mime="text/html",
                        use_container_width=True,
                        key=f"html_{_chart_name}",
                    )
            with _exp_col2:
                if _kaleido_available:
                    try:
                        _pdf_bytes = _chart_fig.to_image(format="pdf", width=1000, height=600)
                        st.download_button(
                            f"📑 {ui_text.get('export_pdf','Export as PDF')} — {_chart_name}",
                            data=_pdf_bytes,
                            file_name=f"{_chart_name.replace(' ', '_').lower()}.pdf",
                            mime="application/pdf",
                            use_container_width=True,
                            key=f"pdf_{_chart_name}",
                        )
                    except Exception:
                        pass

        st.markdown('</div>', unsafe_allow_html=True)

# ============================================================
# TAB 6: SOC Center
# ============================================================

with tab6:
    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    st.markdown(f"**🎯 {ui_text['soc_center']}**")
    
    if st.session_state.history:
        latest = st.session_state.history[-1]
        
        st.markdown(f"### 🔍 {ui_text['latest_incident']}: {latest['attack_type']}")
        st.markdown(f"**{ui_text['risk_level']}:** {translate_risk(latest['risk_level'], current_lang)} | **{ui_text['risk_score']}:** {latest['risk_score']}/100 | **MITRE:** {latest['mitre_id']}")
        
        st.markdown("---")
        st.markdown(f"### 📅 {ui_text['incident_timeline']}")
        timeline = build_timeline(latest['attack_type'])
        for event in timeline:
            st.markdown(f"• **{event['time']}** — {event['step']}")
        
        st.markdown("---")
        st.markdown(f"### 🔄 {ui_text['kill_chain']}")
        kill_chain = ["Reconnaissance", "Weaponization", "Delivery", "Exploitation", "Installation", "C2", "Actions"]
        cols = st.columns(7)
        for i, phase in enumerate(kill_chain):
            cols[i].metric(phase, "✓" if i < 4 else "○")
        
        st.markdown("---")
        st.markdown(f"### 🛡️ {ui_text['recommended_response']}")
        st.markdown(f"""
        1. **{ui_text['immediate_containment']}**
        2. **{ui_text['threat_hunting']}**
        3. **{ui_text['ids_update']}**
        4. **{ui_text['post_incident']}**
        """)
    else:
        st.info(ui_text['no_incidents'])
    
    st.markdown("---")
    st.markdown("---")
    st.markdown(f"### 🎮 {ui_text['simulate_attack']}")

    st.markdown(f"**{ui_text['select_attack']}**")
    demo_attack = st.selectbox("select_attack_label", list(ATTACK_DATABASE.keys()), label_visibility="collapsed")

    if st.button(ui_text['simulate_attack'], use_container_width=True):
        st.success(f"{ui_text.get('simulating', 'Simulating')} {demo_attack}...")
        demo = ATTACK_DATABASE[demo_attack]
    
    # Récupération sécurisée avec .get()
        description = demo['mitre_desc'].get(current_lang, demo['mitre_desc'].get('en', 'Description non disponible'))
        solution_text = demo['solution'].get(current_lang, demo['solution'].get('en', 'Solution non disponible'))
    
        st.markdown(f"**{ui_text['risk_level']}:** {translate_risk(demo['risk_level'], current_lang)}")
        st.markdown(f"**MITRE:** {demo['mitre_id']} - {demo['mitre_name']}")
        st.markdown(f"**📝 {ui_text.get('description', 'Description')}:** {description}")
        st.markdown(f"**💡 {ui_text.get('solution', 'Solution')}:** {solution_text}")
        st.code(demo['snort'], language="text")
    
    st.markdown('</div>', unsafe_allow_html=True)

# ============================================================
# TAB 7: Bookmarks
# ============================================================

with tab7:
    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    st.markdown(f"**📌 {ui_text['bookmarks']}**")

    if st.session_state.bookmarks:
        st.markdown(f"**{ui_text['total_bookmarks']}: {len(st.session_state.bookmarks)}**")
        st.markdown("---")

        for i, bk in enumerate(reversed(st.session_state.bookmarks)):
            _risk_display = translate_risk(bk['risk_level'], current_lang)
            _summary_text = f"📌 {bk['attack_type']} — {_risk_display} — {bk['date']}"
            _badge_class = "risk-badge-" + bk['risk_level']

            _body_lines = []
            _body_lines.append(f"<b>{ui_text['risk_score']}:</b> {bk['risk_score']}/100")
            _body_lines.append(f"<b>MITRE:</b> {bk['mitre_id']}")
            _body_lines.append(f"<b>{ui_text['attack_type']}:</b> {bk['attack_type']}")
            _body_lines.append(f"<b>{ui_text['risk_level']}:</b> {_risk_display}")
            _explanation = str(bk['explanation']).replace('"', '&quot;').replace('<', '&lt;')
            _solution = str(bk['solution']).replace('"', '&quot;').replace('<', '&lt;')
            _snort = str(bk['snort_rule']).replace('<', '&lt;').replace('>', '&gt;')
            _body_lines.append(f"<b>{ui_text['explanation']}:</b> {_explanation}")
            _body_lines.append(f"<b>{ui_text['solution']}:</b> {_solution}")
            _body_html = "<br>".join(_body_lines)
            _body_html += f'<div class="snort-inline">{_snort}</div>'

            st.markdown(f"""
<details class="atk-card">
  <summary><span>{_summary_text}</span><span class="{_badge_class}">{_risk_display}</span></summary>
  <div class="atk-body">{_body_html}</div>
</details>""", unsafe_allow_html=True)

            if st.button(f"🗑️ {ui_text['remove']}", key=f"del_bk_{i}"):
                st.session_state.bookmarks.pop(len(st.session_state.bookmarks) - 1 - i)
                st.rerun()

        if st.button(f"🗑️ {ui_text['clear_all']}", use_container_width=True):
            st.session_state.bookmarks = []
            st.rerun()
    else:
        st.info(ui_text['no_bookmarks'])

    st.markdown('</div>', unsafe_allow_html=True)

# ============================================================
# TAB 8: Threat Feed
# ============================================================

with tab8:
    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    st.markdown(f"**🌍 {ui_text['threat_feed']}**")
    st.markdown(ui_text['threat_feed_desc'])
    
    tcol1, tcol2, tcol3, tcol4 = st.columns(4)
    with tcol1:
        st.metric(ui_text['active_threats'], "2,847", delta="+12%")
    with tcol2:
        st.metric(ui_text['ransomware_campaigns'], "23", delta="+3")
    with tcol3:
        st.metric(ui_text['critical_cves'], "156", delta="+8")
    with tcol4:
        st.metric(ui_text['malicious_ips'], "12,456", delta="+5%")
    
    st.markdown("---")
    st.markdown(f"### 🔴 {ui_text['critical_cves']}")
    
    recent_cves = [
        {"id": "CVE-2024-6387", "severity": "CRITICAL", "description": "OpenSSH Signal Handler Race Condition", "date": "2024-07-09"},
        {"id": "CVE-2024-4762", "severity": "HIGH", "description": "Chrome V8 Type Confusion", "date": "2024-07-15"},
        {"id": "CVE-2024-38189", "severity": "CRITICAL", "description": "Microsoft Project Remote Code Execution", "date": "2024-08-13"},
    ]
    
    for cve in recent_cves:
        severity_color = "🔴" if cve["severity"] == "CRITICAL" else "🟡"
        st.markdown(f"{severity_color} **{cve['id']}** - {cve['description']} ({cve['date']})")
    
    st.markdown("---")
    st.markdown(f"### 🦠 {ui_text['ransomware_campaigns']}")
    
    ransomware_campaigns = [
        {"name": "LockBit 4.0", "target": "Healthcare, Education", "status": "Active"},
        {"name": "BlackCat/ALPHV", "target": "Finance, Energy", "status": "Active"},
        {"name": "Clop", "target": "Corporate, Government", "status": "Active"},
    ]
    
    for rc in ransomware_campaigns:
        st.markdown(f"💀 **{rc['name']}** - Targets: {rc['target']} | Status: {rc['status']}")
    
    st.markdown("---")
    st.markdown(f"### 🌐 {ui_text['malicious_ips']}")
    
    malicious_ips = [
        {"ip": "185.130.5.253", "country": "RU", "attacks": 1245},
        {"ip": "45.155.205.233", "country": "NL", "attacks": 892},
        {"ip": "103.156.212.89", "country": "CN", "attacks": 756},
    ]
    
    for mi in malicious_ips:
        st.markdown(f"🚫 **{mi['ip']}** - {mi['country']} | {mi['attacks']} {ui_text['attacks_detected']}")
    
    st.markdown('</div>', unsafe_allow_html=True)

# ============================================================
# TAB 9: Threat Map (NEW)
# ============================================================

with tab9:
    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    st.markdown(f"**🗺️ {ui_text.get('threat_map', 'Global Threat Map')}**")
    st.markdown(ui_text.get('geolocation', 'Geolocation of investigated IP addresses'))
    
    # Get investigation history
    ti_history = CombinedThreatIntelEngine.get_history()
    
    if ti_history:
        # Prepare data for map
        map_data = []
        for item in ti_history:
            geo = item.get("geolocation", {})
            if geo.get("lat") and geo.get("lon"):
                map_data.append({
                    "lat": geo["lat"],
                    "lon": geo["lon"],
                    "ip": item["ip"],
                    "risk_level": item["risk_level"],
                    "risk_score": item["risk_score"],
                    "country": geo.get("country", "Unknown"),
                    "city": geo.get("city", "Unknown")
                })
        
        if map_data:
            df_map = pd.DataFrame(map_data)
            
            # Traduire les niveaux de risque
            risk_labels = {
                "CRITICAL": translate_risk("CRITICAL", current_lang),
                "HIGH": translate_risk("HIGH", current_lang),
                "MEDIUM": translate_risk("MEDIUM", current_lang),
                "LOW": translate_risk("LOW", current_lang)
            }
            df_map["risk_level_display"] = df_map["risk_level"].map(lambda x: risk_labels.get(x, x))
            
            fig = px.scatter_geo(
                df_map,
                lat="lat",
                lon="lon",
                hover_name="ip",
                hover_data={
                    "country": True,
                    "city": True,
                    "risk_level_display": True,
                    "risk_score": True,
                    "lat": False,
                    "lon": False
                },
                size=[15] * len(df_map),
                color="risk_level",
                color_discrete_map={
                    "CRITICAL": "red",
                    "HIGH": "orange",
                    "MEDIUM": "gold",
                    "LOW": "lightgreen"
                },
                title=ui_text.get('threat_map', 'Threat Intelligence Locations'),
                projection="natural earth"
            )
            fig.update_layout(
                paper_bgcolor="#0A0A0A",
                geo=dict(
                    bgcolor="#0A0A0A",
                    lakecolor="#1a3a1a",
                    landcolor="#1a2a1a",
                    coastlinecolor="#00FF41",
                    showcountries=True,
                    countrycolor="#00CC33"
                ),
                font_color="#00FF41",
                title_font_color="#00FF41"
            )
            st.plotly_chart(fig, use_container_width=True)
            st.caption(f"📍 {len(map_data)} {ui_text.get('ip_addresses', 'IP addresses')} {ui_text.get('geolocated', 'geolocated')}")
        else:
            st.info(ui_text.get('no_geolocation_data', 'No geolocation data available for investigated IPs. Scan some IPs to populate the map.'))
    else:
        st.info(ui_text.get('no_investigations', 'No IP investigations yet. Use the IP Scanner tab to investigate IP addresses.'))
    
    st.markdown('</div>', unsafe_allow_html=True)# ============================================================
# TAB 10: Threat Intelligence History (NEW)
# ============================================================

with tab10:
    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    st.markdown(f"**📜 {ui_text.get('ti_history', 'Threat Intelligence History')}**")
    st.markdown(ui_text.get('previous_investigations', 'Previous IP investigations with risk scores and threat intelligence'))
    
    ti_history = CombinedThreatIntelEngine.get_history()
    
    if ti_history:
        st.markdown(f"**{ui_text.get('total_investigations', 'Total investigations')}:** {len(ti_history)}")
        
        for idx, item in enumerate(ti_history[:20]):
            if item["risk_level"] in ["CRITICAL", "HIGH"]:
                risk_emoji = "🔴"
            elif item["risk_level"] == "MEDIUM":
                risk_emoji = "🟡"
            else:
                risk_emoji = "🟢"
            
            risk_level_display = translate_risk(item["risk_level"], current_lang)

            # Build body content as HTML (matches Known Attacks atk-card style)
            _body_lines = []
            _body_lines.append(f"<b>{ui_text.get('risk_score', 'Risk Score')}:</b> {item['risk_score']}/100")
            _body_lines.append(f"<b>{ui_text.get('risk_level', 'Risk Level')}:</b> {risk_level_display}")
            _body_lines.append(f"<b>{ui_text.get('confidence', 'Confidence')}:</b> {item['confidence']}%")
            justification_translated = translate_risk_justification(item['risk_justification'], current_lang)
            _body_lines.append(f"<b>{ui_text.get('risk_justification', 'Justification')}:</b> {justification_translated}")

            vt = item.get("virustotal")
            if vt:
                _body_lines.append(f"<b>{ui_text.get('virustotal', 'VirusTotal')}:</b> "
                                    f"{ui_text.get('malicious_detections', 'Malicious')}: {vt.get('malicious', 0)} | "
                                    f"{ui_text.get('suspicious_detections', 'Suspicious')}: {vt.get('suspicious', 0)}")
            else:
                _body_lines.append(f"<i>{ui_text.get('no_vt_data', 'No VirusTotal data')}</i>")

            abuse = item.get("abuseipdb")
            if abuse:
                _abuse_line = (f"<b>{ui_text.get('abuseipdb', 'AbuseIPDB')}:</b> "
                                f"{ui_text.get('abuse_score', 'Abuse Score')}: {abuse.get('abuse_score', 0)}% | "
                                f"{ui_text.get('reports_count', 'Total Reports')}: {abuse.get('total_reports', 0)}")
                if abuse.get('isp'):
                    _abuse_line += f" | ISP: {abuse.get('isp', 'Unknown')}"
                if abuse.get('usage_type'):
                    _abuse_line += f" | {ui_text.get('usage_type', 'Usage Type')}: {abuse.get('usage_type', 'Unknown')}"
                _body_lines.append(_abuse_line)

            geo = item.get("geolocation", {})
            if geo.get("country"):
                location_str = geo.get('country', 'Unknown')
                if geo.get('city'):
                    location_str += f" - {geo['city']}"
                _body_lines.append(f"<b>{ui_text.get('location', 'Location')}:</b> {location_str}")

            _summary_text = f"{risk_emoji} {item['ip']} - {risk_level_display} ({item['risk_score']}/100) - {item['timestamp'][:19]}"
            _badge_class = "risk-badge-" + item["risk_level"]
            _body_html = "<br>".join(_body_lines)

            st.markdown(f"""
<details class="atk-card">
  <summary><span>{_summary_text}</span><span class="{_badge_class}">{risk_level_display}</span></summary>
  <div class="atk-body">{_body_html}</div>
</details>""", unsafe_allow_html=True)
        
        if st.button(f"🗑️ {ui_text.get('clear_history', 'Clear History')}", use_container_width=True):
            CombinedThreatIntelEngine.clear_history()
            st.rerun()
    else:
        st.info(ui_text.get('no_threat_intel_history', 'No threat intelligence history yet. Scan IP addresses to build history.'))

    # ============================================================
    # IOC (Domain / URL / Hash) Investigation History — additive feature
    # ============================================================
    ioc_history = CombinedThreatIntelEngine.get_ioc_history()
    if ioc_history:
        st.markdown("---")
        st.markdown(f"**🧪 {ui_text.get('ioc_scanner_label', 'IOC (IP, Domain, URL, or File Hash)')} — {ui_text.get('ti_history', 'Threat Intelligence History')}**")
        st.markdown(f"**{ui_text.get('total_investigations', 'Total investigations')}:** {len(ioc_history)}")

        type_label_map = {
            "domain": ui_text.get('ioc_type_domain', 'Domain'),
            "url": ui_text.get('ioc_type_url', 'URL'),
            "hash": ui_text.get('ioc_type_hash', 'File Hash'),
        }

        for idx, item in enumerate(ioc_history[:20]):
            if item["risk_level"] in ["CRITICAL", "HIGH"]:
                risk_emoji = "🔴"
            elif item["risk_level"] == "MEDIUM":
                risk_emoji = "🟡"
            else:
                risk_emoji = "🟢"

            risk_level_display = translate_risk(item["risk_level"], current_lang)
            ioc_label = type_label_map.get(item["ioc_type"], item["ioc_type"])

            _body_lines = []
            _body_lines.append(f"<b>{ui_text.get('risk_score', 'Risk Score')}:</b> {item['risk_score']}/100")
            _body_lines.append(f"<b>{ui_text.get('risk_level', 'Risk Level')}:</b> {risk_level_display}")
            _body_lines.append(f"<b>{ui_text.get('confidence', 'Confidence')}:</b> {item['confidence']}%")
            justification_translated = translate_risk_justification(item['risk_justification'], current_lang)
            _body_lines.append(f"<b>{ui_text.get('risk_justification', 'Justification')}:</b> {justification_translated}")

            vt = item.get("virustotal")
            if vt:
                _vt_line = (f"<b>{ui_text.get('virustotal', 'VirusTotal')}:</b> "
                             f"{ui_text.get('malicious_detections', 'Malicious')}: {vt.get('malicious', 0)} | "
                             f"{ui_text.get('suspicious_detections', 'Suspicious')}: {vt.get('suspicious', 0)}")
                if item["ioc_type"] == "hash" and vt.get("type_description"):
                    _vt_line += f" | {ui_text.get('file_type', 'File Type')}: {vt.get('type_description')}"
                _body_lines.append(_vt_line)
            else:
                _body_lines.append(f"<i>{ui_text.get('no_vt_data', 'No VirusTotal data')}</i>")

            _summary_text = f"{risk_emoji} [{ioc_label}] {item['ioc']} - {risk_level_display} ({item['risk_score']}/100) - {item['timestamp'][:19]}"
            _badge_class = "risk-badge-" + item["risk_level"]
            _body_html = "<br>".join(_body_lines)

            st.markdown(f"""
<details class="atk-card">
  <summary><span>{_summary_text}</span><span class="{_badge_class}">{risk_level_display}</span></summary>
  <div class="atk-body">{_body_html}</div>
</details>""", unsafe_allow_html=True)

        if st.button(f"🗑️ {ui_text.get('clear_history', 'Clear History')}", use_container_width=True, key="clear_ioc_history"):
            st.session_state.ioc_ti_history = []
            st.rerun()

    st.markdown('</div>', unsafe_allow_html=True)

# ============================================================
# TAB 11: CVE Threat Intelligence (NEW)
# ============================================================

with tab11:
    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    st.markdown(f"**🦠 {ui_text.get('cve_info_title', 'CVE Threat Intelligence')}**")

    _cve_rtl = current_lang == "ar"
    if _cve_rtl:
        st.markdown('<div dir="rtl" style="text-align:right">', unsafe_allow_html=True)

    cve_input = st.text_input(
        "cve_label",
        placeholder=ui_text.get('cve_search_placeholder', 'Enter a CVE ID (e.g. CVE-2024-4577)'),
        label_visibility="collapsed"
    )

    if st.button(ui_text.get('cve_lookup', 'Lookup CVE'), use_container_width=True, key="cve_lookup_button"):
        cve_clean = cve_input.strip().upper()
        if not cve_clean:
            st.warning(ui_text.get('please_enter_ioc', 'Please enter a value to scan.'))
        elif not re.match(r'^CVE-\d{4}-\d{4,}$', cve_clean):
            st.error(f"⚠️ {ui_text.get('cve_invalid', 'Invalid CVE ID format. Example: CVE-2024-4577')}")
        else:
            with st.spinner(f"Fetching {cve_clean}..."):
                cve_info = CVEIntelService.get_cve_info(cve_clean)

            if cve_info:
                sev = cve_info["severity"]
                sev_display = translate_cve_severity(sev, current_lang)
                sev_icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢", "UNKNOWN": "⚪"}.get(sev, "⚪")

                st.markdown(f"## {sev_icon} {cve_info['cve_id']}")

                ccol1, ccol2, ccol3 = st.columns(3)
                with ccol1:
                    st.metric(ui_text.get('cve_cvss_score', 'CVSS Score'),
                              f"{cve_info['cvss_score']}" if cve_info['cvss_score'] is not None else "N/A")
                with ccol2:
                    st.metric(ui_text.get('cve_severity', 'Severity'), sev_display)
                with ccol3:
                    st.metric(ui_text.get('cve_attack_vector', 'Attack Vector'), cve_info['attack_vector'])

                st.markdown("---")
                dcol1, dcol2 = st.columns(2)
                with dcol1:
                    st.markdown(f"**{ui_text.get('cve_published', 'Published Date')}:** "
                                f"{cve_info['published_date'][:10] if cve_info['published_date'] != 'Unknown' else 'Unknown'}")
                with dcol2:
                    st.markdown(f"**{ui_text.get('cve_modified', 'Last Modified Date')}:** "
                                f"{cve_info['last_modified_date'][:10] if cve_info['last_modified_date'] != 'Unknown' else 'Unknown'}")

                    st.markdown(f"### 📝 {ui_text.get('cve_description', 'Description')}")
                    description_translated = translate_cve_description(cve_info['description'], current_lang)
                    st.write(description_translated)

                if cve_info['affected_products']:
                    st.markdown(f"### 💻 {ui_text.get('cve_affected_products', 'Affected Products')}")
                    for prod in cve_info['affected_products']:
                        st.markdown(f"- `{prod}`")

                if cve_info['references']:
                    st.markdown(f"### 🔗 {ui_text.get('cve_references', 'Reference Links')}")
                    for ref in cve_info['references']:
                        st.markdown(f"- {ref}")
            else:
                st.warning(f"{cve_clean}: {ui_text.get('cve_not_found', 'No information found for this CVE ID.')}")

    if _cve_rtl:
        st.markdown('</div>', unsafe_allow_html=True)

    st.markdown('</div>', unsafe_allow_html=True)

# ============================================================
# TAB 12: Threat Hunting, Latest Alerts & IOC Statistics (NEW)
# ============================================================

with tab12:
    _hunt_rtl = current_lang == "ar"

    # ── LATEST ALERTS PANEL ─────────────────────────────────────────────
    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    st.markdown(f"**{ui_text.get('latest_alerts', '🚨 Latest Alerts')}**")
    st.markdown(ui_text.get('latest_alerts_desc', 'Real-time feed of recently detected security events'))

    if _hunt_rtl:
        st.markdown('<div dir="rtl" style="text-align:right">', unsafe_allow_html=True)

    if st.session_state.alert_feed:
        alert_rows = []
        for a in st.session_state.alert_feed[:15]:
            alert_rows.append({
                ui_text.get('alert_time', 'Time'): a['time'],
                ui_text.get('alert_type', 'Attack Type'): a['attack_type'],
                ui_text.get('alert_severity', 'Severity'): translate_risk(a['risk_level'], current_lang),
                ui_text.get('alert_risk_score', 'Risk Score'): f"{a['risk_score']}/100",
                "MITRE ID": a['mitre_id'],
            })
        st.dataframe(pd.DataFrame(alert_rows), use_container_width=True, height=300)
    else:
        st.info(ui_text.get('no_alerts', 'No alerts yet. Analyze a log to populate the feed.'))

    if _hunt_rtl:
        st.markdown('</div>', unsafe_allow_html=True)
    st.markdown('</div>', unsafe_allow_html=True)

    # ── ADVANCED IOC STATISTICS ──────────────────────────────────────────
    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    st.markdown(f"**{ui_text.get('ioc_stats_title', '📊 Advanced IOC Statistics')}**")

    if _hunt_rtl:
        st.markdown('<div dir="rtl" style="text-align:right">', unsafe_allow_html=True)

    _ti_hist = CombinedThreatIntelEngine.get_history()
    _ioc_hist = CombinedThreatIntelEngine.get_ioc_history()

    _total_iocs = len(_ti_hist) + len(_ioc_hist)
    _malicious_count = 0
    _suspicious_count = 0
    _safe_count = 0

    _breakdown = {"ip": 0, "domain": 0, "url": 0, "hash": 0}

    for _item in _ti_hist:
        _verdict = get_ioc_verdict(_item.get("risk_level", "LOW"),
                                    _item.get("virustotal", {}).get("malicious", 0) if _item.get("virustotal") else 0)
        if _verdict == "MALICIOUS":
            _malicious_count += 1
        elif _verdict == "SUSPICIOUS":
            _suspicious_count += 1
        else:
            _safe_count += 1
        _breakdown["ip"] += 1

    for _item in _ioc_hist:
        _verdict = get_ioc_verdict(_item.get("risk_level", "LOW"),
                                    _item.get("virustotal", {}).get("malicious", 0) if _item.get("virustotal") else 0)
        if _verdict == "MALICIOUS":
            _malicious_count += 1
        elif _verdict == "SUSPICIOUS":
            _suspicious_count += 1
        else:
            _safe_count += 1
        _itype = _item.get("ioc_type", "domain")
        if _itype in _breakdown:
            _breakdown[_itype] += 1
        elif _itype in ("md5", "sha1", "sha256"):
            _breakdown["hash"] += 1

    _ic1, _ic2, _ic3, _ic4 = st.columns(4)
    _ic1.metric(ui_text.get('total_iocs', 'Total IOCs Extracted'), _total_iocs)
    _ic2.metric(ui_text.get('total_malicious_iocs', 'Total Malicious IOCs'), _malicious_count)
    _ic3.metric(ui_text.get('total_suspicious_iocs', 'Total Suspicious IOCs'), _suspicious_count)
    _ic4.metric(ui_text.get('total_safe_iocs', 'Total Safe IOCs'), _safe_count)

    st.markdown("---")
    _ic5, _ic6, _ic7, _ic8 = st.columns(4)
    _ic5.metric(ui_text.get('ioc_breakdown_ips', 'IP Addresses'), _breakdown["ip"])
    _ic6.metric(ui_text.get('ioc_breakdown_domains', 'Domains'), _breakdown["domain"])
    _ic7.metric(ui_text.get('ioc_breakdown_urls', 'URLs'), _breakdown["url"])
    _ic8.metric(ui_text.get('ioc_breakdown_hashes', 'File Hashes'), _breakdown["hash"])

    if _hunt_rtl:
        st.markdown('</div>', unsafe_allow_html=True)
    st.markdown('</div>', unsafe_allow_html=True)

    # ── THREAT HUNTING SEARCH ────────────────────────────────────────────
    st.markdown('<div class="glass-card">', unsafe_allow_html=True)
    st.markdown(f"**{ui_text.get('threat_hunting_title', '🔎 Threat Hunting Search')}**")
    st.markdown(ui_text.get('threat_hunting_desc', 'Search across incidents, threat intelligence, and IOC data'))

    if _hunt_rtl:
        st.markdown('<div dir="rtl" style="text-align:right">', unsafe_allow_html=True)

    hunt_query = st.text_input(
        "hunt_label",
        placeholder=ui_text.get('search_placeholder', 'Search by IP, Domain, URL, Hash, CVE ID, MITRE ID, Attack Type, or Risk Level'),
        label_visibility="collapsed"
    )

    if st.button(ui_text.get('search_button', 'Search'), use_container_width=True, key="threat_hunt_button"):
        q = hunt_query.strip().lower()
        if not q:
            st.warning(ui_text.get('please_enter_ioc', 'Please enter a search term.'))
        else:
            results = []

            # Search incident history
            for h in st.session_state.history:
                haystack = " ".join(str(v) for v in h.values()).lower()
                if q in haystack:
                    results.append({
                        "category": ui_text.get('search_type_incident', 'Incident'),
                        "label": f"{h.get('attack_type','')} — {translate_risk(h.get('risk_level','LOW'), current_lang)} ({h.get('risk_score',0)}/100)",
                        "detail": f"{ui_text.get('date_col','Date')}: {h.get('date','')} | MITRE: {h.get('mitre_id','')}"
                    })

            # Search IP threat intel history
            for item in _ti_hist:
                haystack = " ".join(str(v) for v in [
                    item.get("ip",""), item.get("risk_level",""),
                    item.get("geolocation",{}).get("country",""),
                    item.get("geolocation",{}).get("city","")
                ]).lower()
                if q in haystack:
                    results.append({
                        "category": ui_text.get('search_type_ti', 'Threat Intelligence'),
                        "label": f"{item['ip']} — {translate_risk(item['risk_level'], current_lang)} ({item['risk_score']}/100)",
                        "detail": f"{ui_text.get('location','Location')}: {item.get('geolocation',{}).get('country','Unknown')} | {item['timestamp'][:19]}"
                    })

            # Search IOC (domain/url/hash) history
            for item in _ioc_hist:
                haystack = " ".join(str(v) for v in [
                    item.get("ioc",""), item.get("risk_level","")
                ]).lower()
                if q in haystack:
                    _verdict = get_ioc_verdict(item.get("risk_level","LOW"),
                                                item.get("virustotal",{}).get("malicious",0) if item.get("virustotal") else 0)
                    results.append({
                        "category": ui_text.get('search_type_ioc', 'IOC Reputation'),
                        "label": f"[{item.get('ioc_type','').upper()}] {item['ioc']} — {translate_risk(item['risk_level'], current_lang)} ({item['risk_score']}/100)",
                        "detail": f"{ui_text.get('final_verdict','Final Verdict')}: {translate_verdict(_verdict, current_lang)} | {item['timestamp'][:19]}"
                    })

            # CVE ID direct lookup
            if re.match(r'^cve-\d{4}-\d{4,}$', q):
                cve_info = CVEIntelService.get_cve_info(q.upper())
                if cve_info:
                    sev_display = translate_cve_severity(cve_info["severity"], current_lang)
                    results.append({
                        "category": "CVE",
                        "label": f"{cve_info['cve_id']} — {sev_display} (CVSS {cve_info['cvss_score']})",
                        "detail": cve_info['description'][:200]
                    })

            if results:
                st.markdown(f"### {ui_text.get('search_results', 'Search Results')} ({len(results)})")
                for r in results[:30]:
                    _summary_text = f"[{r['category']}] {r['label']}"
                    _detail_escaped = str(r['detail']).replace('<', '&lt;').replace('>', '&gt;')
                    st.markdown(f"""
<details class="atk-card">
  <summary><span>{_summary_text}</span></summary>
  <div class="atk-body">{_detail_escaped}</div>
</details>""", unsafe_allow_html=True)
            else:
                st.info(ui_text.get('no_search_results', 'No matching results found.'))

    if _hunt_rtl:
        st.markdown('</div>', unsafe_allow_html=True)
    st.markdown('</div>', unsafe_allow_html=True)


st.markdown(f'<div class="footer-note">🛡️ {ui_text["footer"]}</div>', unsafe_allow_html=True)