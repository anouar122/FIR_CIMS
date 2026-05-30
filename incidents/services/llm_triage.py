import json
import logging
import requests

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Rule-based fallback engine (used when Ollama is unavailable)
# ---------------------------------------------------------------------------

_MITRE_RULES = [
    # (rule_id_prefix, tactic, technique_id, technique_name, summary_template)
    ("1002", "Execution", "T1059", "Command and Scripting Interpreter",
     "A process execution event was detected that may indicate scripted command activity. "
     "Attackers use scripting interpreters to execute arbitrary commands on the host."),
    ("5501", "Credential Access", "T1110", "Brute Force",
     "Multiple failed authentication attempts were detected indicating a possible brute-force "
     "attack against local or remote services. Credential stuffing may follow successful guessing."),
    ("5760", "Lateral Movement", "T1021", "Remote Services",
     "Suspicious remote service activity detected. Adversaries may use valid accounts to log "
     "into remote services and move laterally within the network."),
    ("31103", "Exfiltration", "T1048", "Exfiltration Over Alternative Protocol",
     "Potential data exfiltration activity detected over a non-standard protocol. "
     "Sensitive data may be leaving the environment."),
    ("550", "Defense Evasion", "T1070", "Indicator Removal",
     "Log or artifact deletion activity detected. Adversaries clear logs and traces to "
     "cover their tracks after initial access or lateral movement."),
    ("18101", "Initial Access", "T1190", "Exploit Public-Facing Application",
     "An attempt to exploit a public-facing application was detected. This may indicate "
     "the start of a compromise chain targeting internet-exposed services."),
    ("19003", "Discovery", "T1082", "System Information Discovery",
     "Compliance or configuration check failed. Adversaries often enumerate system "
     "configuration details to identify weaknesses and plan follow-on actions."),
]

_DEFAULT_MITRE = (
    "Discovery", "T1082", "System Information Discovery",
    "A security event was detected by the Wazuh rule engine. The alert may indicate "
    "reconnaissance or configuration enumeration activity on the monitored host."
)

_SEVERITY_CONTAINMENT = {
    "critical": [
        "Immediately isolate the affected host from the network to prevent lateral movement.",
        "Revoke all active sessions and rotate credentials for accounts accessed on this host.",
        "Escalate to Tier 2 / Incident Commander and open a P1 bridge call.",
    ],
    "high": [
        "Quarantine the affected endpoint and collect a memory and disk forensic image.",
        "Review authentication logs on adjacent systems for signs of lateral movement.",
        "Notify the asset owner and begin containment per the IR runbook.",
    ],
    "medium": [
        "Investigate the affected process tree and parent-child relationship.",
        "Cross-reference the source IP/user against threat-intelligence feeds.",
        "Monitor the host closely for 24 hours and consider enhanced logging.",
    ],
    "low": [
        "Log and track the event in the incident worklog for trend analysis.",
        "Verify whether the activity is expected or part of authorised maintenance.",
        "Apply relevant hardening controls to reduce future alert volume.",
    ],
}


def _rule_based_triage(alert_data: dict) -> str:
    """Generate a structured triage report from alert metadata without an LLM."""
    rule_id = str(alert_data.get("rule", {}).get("id", ""))
    level = alert_data.get("rule", {}).get("level", 0)
    description = alert_data.get("rule", {}).get("description", "Security event detected.")
    agent_name = alert_data.get("agent", {}).get("name", "unknown-agent")
    groups = ", ".join(alert_data.get("rule", {}).get("groups", [])) or "general"

    # Determine severity bucket
    if level >= 13:
        sev = "critical"
    elif level >= 10:
        sev = "high"
    elif level >= 7:
        sev = "medium"
    else:
        sev = "low"

    # Find best matching MITRE rule
    tactic, tech_id, tech_name, summary = _DEFAULT_MITRE
    for prefix, t_tactic, t_id, t_name, t_summary in _MITRE_RULES:
        if rule_id.startswith(prefix):
            tactic, tech_id, tech_name, summary = t_tactic, t_id, t_name, t_summary
            break

    containment = _SEVERITY_CONTAINMENT.get(sev, _SEVERITY_CONTAINMENT["low"])

    # Determine False Positive Verdict
    is_fp = False
    fp_confidence = 10
    fp_justification = "Standard alert severity and pattern."
    
    if level < 6:
        is_fp = True
        fp_confidence = 85
        fp_justification = f"Rule level is very low ({level}), which indicates routine system info or standard audit logs rather than active intrusion."
    elif rule_id.startswith("19003") or "compliance" in description.lower() or "sca" in groups.lower():
        is_fp = True
        fp_confidence = 90
        fp_justification = "System Configuration / SCA Benchmark check. These are audit/compliance items, not active threats, and do not require instant SOC containment."

    verdict_str = "False Positive" if is_fp else "True Positive"

    report = f"""### 🤖 AI Triage Summary
{summary} Rule **{rule_id}** (level {level}) fired on agent **{agent_name}** — classified as **{sev.upper()}** severity. Alert groups: `{groups}`. Rule description: *{description}*.

### 🎯 MITRE ATT&CK Mapping
- **Tactic:** {tactic}
- **Technique:** [{tech_name} ({tech_id})](https://attack.mitre.org/techniques/{tech_id}/)

### ⚖️ AI Verdict
- **Classification:** {verdict_str}
- **Confidence Score:** {fp_confidence}%
- **Justification:** {fp_justification}

### 🛡️ Recommended Containment Steps
"""
    for i, step in enumerate(containment, 1):
        report += f"{i}. {step}\n"

    report += "\n> ⚡ *Analysis generated by rule-based engine (offline mode). Connect Ollama for enhanced LLM triage.*"
    return report


# ---------------------------------------------------------------------------
# Main service
# ---------------------------------------------------------------------------

class LLMTriageService:
    """
    Service to interact with the local Ollama LLM for alert triage.
    Falls back to a deterministic rule-based engine when Ollama is unavailable
    so that the triage section always shows meaningful content.
    """

    def __init__(self, ollama_url="http://fir_ollama:11434/api/generate", model="phi3"):
        self.ollama_url = ollama_url
        self.model = model

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _call_ollama(self, prompt: str, timeout: int = 180) -> str | None:
        """
        Try to call Ollama. Returns the response text on success, None on any error.
        """
        payload = {
            "model": self.model,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": 0.2},
        }
        try:
            response = requests.post(self.ollama_url, json=payload, timeout=timeout)
            if response.status_code == 200:
                return response.json().get("response")
            logger.warning(f"Ollama returned HTTP {response.status_code} — using fallback.")
        except requests.exceptions.RequestException as e:
            logger.warning(f"Ollama unreachable ({e}) — using fallback triage engine.")
        return None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def generate_report(self, alert_data: dict) -> str:
        """
        Sends the Wazuh alert to the local LLM to generate a human-readable
        triage report. Falls back to the rule-based engine if Ollama is
        unavailable so the UI never shows a failure message.
        """
        prompt = f"""
You are an expert Tier 1 SOC Analyst. Analyze the following Wazuh security alert and provide a structured threat report.
Evaluate carefully if this is a False Positive (e.g. routine administrative tasks, automated compliance/health checks, CIS benchmark audit logs, minor configuration changes) or a True Positive (e.g. credential brute forcing, lateral movement, active exploits, remote shells, privilege escalation).

Alert Data (JSON):
{json.dumps(alert_data, indent=2)}

Please provide your report strictly in the following Markdown format:

### 🤖 AI Triage Summary
(Provide a concise 2-sentence summary of what this attack is and its potential impact.)

### 🎯 MITRE ATT&CK Mapping
- **Tactic:** (Identify the tactic)
- **Technique:** (Identify the technique and ID)

### ⚖️ AI Verdict
- **Classification:** (True Positive / False Positive)
- **Confidence Score:** (0-100%)
- **Justification:** (Provide a clear justification why this is a True Positive or False Positive, analyzing standard indicators, administrative contexts, or low-severity compliance benchmarks)

### 🛡️ Recommended Containment Steps
1. (Step 1)
2. (Step 2)
3. (Step 3)

Do not include any introductory or concluding text, just the requested markdown.
"""
        logger.info(f"Sending alert to local LLM ({self.model}) for triage...")
        result = self._call_ollama(prompt, timeout=180)
        if result:
            return result

        # Ollama unavailable → deterministic fallback (never shows an error)
        logger.info("Using rule-based triage fallback for alert.")
        return _rule_based_triage(alert_data)

    def parse_verdict(self, ai_report: str) -> dict:
        """
        Parses the '### ⚖️ AI Verdict' section out of the generated AI report.
        Returns a dict with 'classification', 'confidence', and 'justification'.
        """
        verdict = {"classification": "True Positive", "confidence": 0, "justification": ""}
        lines = ai_report.split("\n")
        for line in lines:
            if "Classification:" in line:
                if "False Positive" in line or "false positive" in line.lower():
                    verdict["classification"] = "False Positive"
                else:
                    verdict["classification"] = "True Positive"
            elif "Confidence Score:" in line or "Confidence:" in line:
                import re
                match = re.search(r'(\d+)\s*%', line)
                if match:
                    verdict["confidence"] = int(match.group(1))
                else:
                    digits = re.findall(r'\d+', line)
                    if digits:
                        verdict["confidence"] = int(digits[0])
            elif "Justification:" in line:
                verdict["justification"] = line.split("Justification:")[-1].strip().strip("*").strip()
        return verdict

    def generate_handover_summary(self, incident, comments_list: list) -> str:
        """
        Generates a continuity summary for handover, analysing the incident
        and recent worklog. Falls back to a static summary if Ollama is down.
        """
        worklog_text = ""
        for c in comments_list[:10]:
            worklog_text += (
                f"- [{c.date.strftime('%Y-%m-%d %H:%M')}] "
                f"{c.opened_by.username}: {c.comment[:200]}\n"
            )

        prompt = f"""
You are an expert SOC Lead. Summarize the current status of this incident for a shift handover.
The incoming analyst needs to know exactly what has been done and what the immediate next steps are.

Incident Subject: {incident.subject}
Incident Description: {incident.description[:500]}

Recent Worklog:
{worklog_text}

Please provide a concise summary in this format:
### 📌 Handover Status Summary
(One paragraph summarizing the situation)

### ⏩ Pending Actions
1. (Action 1)
2. (Action 2)

Do not include any introductory or concluding text.
"""
        logger.info(f"Generating handover summary for Incident #{incident.id}...")
        result = self._call_ollama(prompt, timeout=120)
        if result:
            return result

        # Fallback handover summary
        return (
            f"### 📌 Handover Status Summary\n"
            f"Incident **#{incident.id} — {incident.subject}** is currently **{incident.status}**. "
            f"Review the worklog below for actions taken so far.\n\n"
            f"### ⏩ Pending Actions\n"
            f"1. Review all worklog entries and confirm current containment status.\n"
            f"2. Verify that all affected assets have been identified and accounted for.\n"
            f"> ⚡ *Summary generated offline — Ollama LLM was unreachable at handover time.*"
        )
