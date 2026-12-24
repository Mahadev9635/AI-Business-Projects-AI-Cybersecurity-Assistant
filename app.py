import streamlit as st
import pandas as pd
import re
import math
from urllib.parse import urlparse
from openai import OpenAI
from datetime import datetime

st.set_page_config(page_title="AI Cybersecurity Assistant", page_icon="🛡️", layout="wide")

st.title("🛡️ AI Cybersecurity Assistant")
st.caption("Your personal defensive security and cyber awareness workspace")

st.sidebar.header("AI Provider")
provider = st.sidebar.selectbox("Choose provider", [
    "Gemini", "Groq", "OpenAI", "OpenRouter", "DeepSeek",
    "Mistral", "Custom OpenAI-compatible"
])

defaults = {
    "Gemini": ("https://generativelanguage.googleapis.com/v1beta/openai/", "gemini-3.5-flash-lite"),
    "Groq": ("https://api.groq.com/openai/v1", "llama-3.3-70b-versatile"),
    "OpenAI": ("https://api.openai.com/v1", "gpt-4o-mini"),
    "OpenRouter": ("https://openrouter.ai/api/v1", "openai/gpt-4o-mini"),
    "DeepSeek": ("https://api.deepseek.com", "deepseek-chat"),
    "Mistral": ("https://api.mistral.ai/v1", "mistral-small-latest"),
    "Custom OpenAI-compatible": ("", "")
}

base_url, default_model = defaults[provider]
base_url = st.sidebar.text_input("API base URL", value=base_url)
model = st.sidebar.text_input("Model name", value=default_model)
api_key = st.sidebar.text_input("Your API key", type="password")
st.sidebar.caption("API key is used for this session only. Never share or commit it.")

SYSTEM_PROMPT = """
You are a defensive cybersecurity assistant and cyber safety educator.
Help users protect their own devices, accounts, applications and websites.
Explain security concepts in beginner-friendly language.
You may help with security awareness, secure configuration, incident response,
defensive checklists, vulnerability remediation and authorized security reviews.
Do not provide instructions for credential theft, malware deployment, evasion,
unauthorized access, exploitation of real targets or destructive activity.
When information is uncertain, clearly say so. Never claim a website was scanned
or a vulnerability was confirmed unless actual authorized evidence was supplied.
"""

def ask_ai(prompt):
    if not api_key:
        return "Please enter your API key in the sidebar first."
    try:
        client = OpenAI(api_key=api_key, base_url=base_url or None)
        result = client.chat.completions.create(
            model=model,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt}
            ],
            temperature=0.4
        )
        return result.choices[0].message.content or "No response received."
    except Exception as e:
        return f"AI request failed: {e}"

def password_check(password):
    score = 0
    tips = []
    if len(password) >= 12:
        score += 2
    else:
        tips.append("Use at least 12 characters.")
    if re.search(r"[A-Z]", password):
        score += 1
    else:
        tips.append("Add uppercase letters.")
    if re.search(r"[a-z]", password):
        score += 1
    else:
        tips.append("Add lowercase letters.")
    if re.search(r"\d", password):
        score += 1
    else:
        tips.append("Add numbers.")
    if re.search(r"[^A-Za-z0-9]", password):
        score += 1
    else:
        tips.append("Add special characters.")
    if len(password) >= 16:
        score += 1
    if score >= 6:
        rating = "Strong"
    elif score >= 4:
        rating = "Moderate"
    else:
        rating = "Weak"
    return rating, score, tips

def inspect_url(url):
    value = url.strip()
    if not value:
        return ["Enter a URL to analyze."]
    candidate = value if "://" in value else "https://" + value
    try:
        parsed = urlparse(candidate)
        host = parsed.hostname or ""
    except Exception:
        return ["The URL could not be parsed. Check the format."]
    findings = []
    if parsed.scheme != "https":
        findings.append("The URL does not use HTTPS.")
    if host.startswith("xn--") or ".xn--" in host:
        findings.append("The domain contains internationalized/punycode characters.")
    if re.search(r"\d+\.\d+\.\d+\.\d+", host):
        findings.append("The host appears to use an IP address instead of a domain.")
    if "@" in value:
        findings.append("The URL contains an @ symbol; inspect the actual destination carefully.")
    if len(value) > 100:
        findings.append("The URL is unusually long.")
    if host.count("-") >= 3:
        findings.append("The domain contains several hyphens.")
    if not findings:
        findings.append("No basic URL warning signs detected. This does NOT prove the site is safe.")
    return findings

if "chat_history" not in st.session_state:
    st.session_state.chat_history = []
if "security_reports" not in st.session_state:
    st.session_state.security_reports = []

tabs = st.tabs([
    "Dashboard", "Password Checker", "Phishing Analyzer",
    "Website Checklist", "Risk Assessment", "AI Security Chat", "Reports"
])

with tabs[0]:
    st.subheader("Security Dashboard")
    a, b, c = st.columns(3)
    a.metric("Tools available", "6")
    b.metric("Reports created", len(st.session_state.security_reports))
    c.metric("Mode", "Defensive")
    st.info("Use these tools to improve security awareness and review your own systems.")
    st.markdown("""
    **Available tools**
    - Password strength estimation
    - Suspicious message and URL review
    - Website security checklist
    - Security risk assessment
    - AI cybersecurity guidance
    - Downloadable security reports
    """)
    st.warning("This application provides guidance and heuristic checks, not a professional penetration test or guarantee of security.")

with tabs[1]:
    st.subheader("🔐 Password Strength Checker")
    st.write("Check password characteristics locally. Your password is not sent to the AI.")
    password = st.text_input("Enter a test password", type="password", key="password_test")
    if st.button("Check password strength"):
        if password:
            rating, score, tips = password_check(password)
            st.metric("Estimated strength", rating, f"{score}/7")
            st.progress(score / 7)
            if tips:
                st.write("**Suggestions**")
                for tip in tips:
                    st.write("- " + tip)
            else:
                st.success("Good characteristics. Use a unique password and a password manager.")
            st.caption("This is a simple educational estimate, not a password-cracking test.")
        else:
            st.warning("Enter a password first.")

with tabs[2]:
    st.subheader("🎣 Phishing Message & URL Analyzer")
    message = st.text_area("Paste a suspicious email, SMS or message", height=150)
    url = st.text_input("Optional URL to inspect")
    if st.button("Analyze for warning signs", type="primary"):
        combined = (message + " " + url).lower()
        indicators = {
            "Urgent or threatening language": ["urgent", "immediately", "account suspended", "act now", "final warning"],
            "Credential or payment request": ["password", "otp", "bank details", "credit card", "verify your account"],
            "Prize or unexpected reward": ["you won", "claim prize", "free gift", "lottery"],
            "Suspicious link language": ["click here", "login now", "confirm your identity"]
        }
        found = []
        for label, words in indicators.items():
            if any(word in combined for word in words):
                found.append(label)
        if url.strip():
            findings = inspect_url(url)
            st.write("**URL checks**")
            for item in findings:
                st.write("- " + item)
        st.write("**Message indicators**")
        if found:
            for item in found:
                st.warning(item)
        else:
            st.success("No common keyword indicators detected.")
        st.caption("Keyword checks can produce false positives and false negatives. Never open suspicious links or share OTPs/passwords.")
        if st.button("Get AI analysis", key="phishing_ai"):
            with st.spinner("Analyzing..."):
                st.markdown(ask_ai(
                    "Review this message for phishing warning signs. Explain evidence, uncertainty and safe next steps. Do not open links or assume the message is genuine.\n\n" + message + "\nURL: " + url
                ))

with tabs[3]:
    st.subheader("🌐 Website Security Checklist")
    st.write("Review a website you own or are authorized to manage. This is a manual checklist, not a live scan.")
    website = st.text_input("Website/domain name")
    checks = [
        "HTTPS is enabled and HTTP redirects to HTTPS",
        "TLS certificate is valid and renewed",
        "Admin accounts use multi-factor authentication",
        "Software, plugins and dependencies are updated",
        "Strong unique passwords are used",
        "Regular backups are maintained and tested",
        "Security headers are configured",
        "Sensitive data is not exposed in public pages",
        "Access permissions follow least privilege",
        "Logs and security alerts are reviewed"
    ]
    selected = []
    for item in checks:
        if st.checkbox(item, key="check_" + str(checks.index(item))):
            selected.append(item)
    if st.button("Create website review"):
        total = len(checks)
        completed = len(selected)
        missing = [item for item in checks if item not in selected]
        st.metric("Checklist completion", f"{completed}/{total}", f"{round(completed/total*100)}%")
        st.progress(completed / total)
        st.session_state.security_reports.append({
            "date": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "type": "Website checklist",
            "target": website or "Not specified",
            "score": f"{completed}/{total}",
            "findings": "; ".join(missing) if missing else "All checklist items marked complete"
        })
        if missing:
            st.write("**Items to review**")
            for item in missing:
                st.write("- " + item)
        else:
            st.success("All checklist items marked complete. Continue periodic reviews.")

with tabs[4]:
    st.subheader("⚠️ Security Risk Assessment")
    asset = st.text_input("Asset or system name")
    likelihood = st.selectbox("Likelihood", ["Low", "Medium", "High"])
    impact = st.selectbox("Potential impact", ["Low", "Medium", "High"])
    description = st.text_area("Describe the concern or possible threat")
    levels = {"Low": 1, "Medium": 2, "High": 3}
    score = levels[likelihood] * levels[impact]
    risk = "Low" if score <= 2 else "Medium" if score <= 4 else "High"
    st.metric("Estimated risk level", risk, f"Score: {score}/9")
    if st.button("Generate risk recommendations"):
        prompt = f"""
Assess this defensive security concern.
Asset: {asset}
Likelihood selected: {likelihood}
Impact selected: {impact}
Description: {description}
Provide practical mitigation steps, priority and residual risk.
Do not claim a confirmed vulnerability.
"""
        with st.spinner("Preparing recommendations..."):
            st.markdown(ask_ai(prompt))
        st.session_state.security_reports.append({
            "date": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "type": "Risk assessment",
            "target": asset or "Not specified",
            "score": risk,
            "findings": description
        })

with tabs[5]:
    st.subheader("🤖 AI Cybersecurity Assistant")
    st.caption("Ask about cyber safety, defensive security, secure configuration and incident response.")
    for entry in st.session_state.chat_history:
        with st.chat_message(entry["role"]):
            st.markdown(entry["content"])
    question = st.chat_input("Ask a cybersecurity question...")
    if question:
        st.session_state.chat_history.append({"role": "user", "content": question})
        with st.chat_message("user"):
            st.markdown(question)
        with st.chat_message("assistant"):
            with st.spinner("Thinking..."):
                answer = ask_ai(question)
                st.markdown(answer)
        st.session_state.chat_history.append({"role": "assistant", "content": answer})
    if st.button("Clear chat history"):
        st.session_state.chat_history = []
        st.rerun()

with tabs[6]:
    st.subheader("📄 Security Reports")
    if st.session_state.security_reports:
        df = pd.DataFrame(st.session_state.security_reports)
        st.dataframe(df, use_container_width=True)
        st.download_button(
            "Download CSV report",
            df.to_csv(index=False).encode("utf-8-sig"),
            file_name="cybersecurity_report.csv",
            mime="text/csv"
        )
        report_text = "\n\n".join(
            f"Date: {r['date']}\nType: {r['type']}\nTarget: {r['target']}\nScore: {r['score']}\nFindings: {r['findings']}"
            for r in st.session_state.security_reports
        )
        st.download_button(
            "Download TXT report",
            report_text,
            file_name="cybersecurity_report.txt",
            mime="text/plain"
        )
        if st.button("Clear reports"):
            st.session_state.security_reports = []
            st.rerun()
    else:
        st.info("No reports yet. Complete a checklist or risk assessment first.")

st.divider()
st.caption("AI output and heuristic checks may be inaccurate. Verify findings before making security decisions. Use only on systems you own or are authorized to assess.")
