"""
FULL END-TO-END FLOW TEST
=========================
Wazuh Alert -> FIR Incident Creation -> AI Triage (phi3) -> Incident visible in FIR

Run this INSIDE the fir container:
  docker cp test_full_flow.py fir:/app/test_full_flow.py
  docker exec fir python /app/test_full_flow.py
"""
import os
import django
import sys
import uuid
from datetime import datetime

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'fir.settings')
django.setup()

from django.contrib.auth.models import User
from incidents.models import Incident
from incidents.integrations.wazuh.mapper import normalize_alert, resolve_reference_objects
from incidents.services.lifecycle import get_or_create_status
from incidents.services.assignment import assign_incident
from incidents.services.llm_triage import LLMTriageService

SEPARATOR = "=" * 60

def banner(msg):
    print(f"\n{SEPARATOR}")
    print(f"  {msg}")
    print(SEPARATOR)

def step(n, msg):
    print(f"\n[STEP {n}] {msg}")

# ─── MOCK WAZUH ALERT ─────────────────────────────────────────
MOCK_ALERT = {
    "_id": str(uuid.uuid4()),
    "timestamp": datetime.now().isoformat(),
    "rule": {
        "level": 12,
        "description": "SSHD brute force trying to get access to the system.",
        "id": "5712",
        "mitre": {
            "id": ["T1110.001"],
            "tactic": ["Credential Access"],
            "technique": ["Brute Force: Password Guessing"]
        }
    },
    "agent": {
        "id": "001",
        "name": "production-web-server",
        "ip": "192.168.1.50"
    },
    "data": {
        "srcip": "203.0.113.99",
        "dstuser": "root",
        "program_name": "sshd"
    },
    "location": "/var/log/auth.log"
}

banner("FULL SOC PIPELINE TEST — WAZUH → AI → FIR")

# ─── STEP 1: Simulate Wazuh Detection ─────────────────────────
step(1, "Wazuh Detection Simulation")
print(f"   Rule ID   : {MOCK_ALERT['rule']['id']}")
print(f"   Severity  : Level {MOCK_ALERT['rule']['level']} (Critical)")
print(f"   Threat    : {MOCK_ALERT['rule']['description']}")
print(f"   Source IP : {MOCK_ALERT['data']['srcip']}")
print(f"   Target    : {MOCK_ALERT['agent']['name']} ({MOCK_ALERT['agent']['ip']})")
print(f"   MITRE     : {MOCK_ALERT['rule']['mitre']['id'][0]} — {MOCK_ALERT['rule']['mitre']['tactic'][0]}")
print("   STATUS    : ALERT TRIGGERED")

# ─── STEP 2: Normalize & Create FIR Incident ──────────────────
step(2, "Creating FIR Incident from Wazuh Alert")
normalized = normalize_alert(MOCK_ALERT)

# Clean up old test incident if exists
subject = normalized["subject"]
if Incident.objects.filter(subject=subject).exists():
    Incident.objects.filter(subject=subject).delete()
    print("   [!] Removed old test incident to avoid duplicates")

service_user = User.objects.filter(is_superuser=True).first()
category, severity, detection = resolve_reference_objects(normalized)

incident = Incident.objects.create(
    subject=normalized["subject"],
    description=normalized["description"],
    category=category,
    detection=detection,
    severity=severity,
    is_incident=normalized["is_incident"],
    opened_by=service_user,
    status=get_or_create_status("Open", fallback_flag="initial"),
)
print(f"   Incident #{incident.id} created: {incident.subject}")

# ─── STEP 3: AI Triage (phi3 via Ollama) ──────────────────────
step(3, "Engaging phi3 AI Analyst (this takes ~30-60 seconds...)")
print("   Connecting to http://fir_ollama:11434/api/generate")

llm = LLMTriageService()  # uses fir_ollama:11434 by default
ai_report = llm.generate_report(MOCK_ALERT)

if "AI Triage Failed" in ai_report:
    print(f"   ERROR: {ai_report}")
    sys.exit(1)

print("   AI Triage report generated successfully!")
print("\n--- AI REPORT PREVIEW ---")
print(ai_report[:500] + "..." if len(ai_report) > 500 else ai_report)
print("--- END PREVIEW ---")

# Attach AI report to the incident description
incident.description = f"{ai_report}\n\n---\n**Raw Wazuh Alert Details:**\n{incident.description}"
incident.save()
print("\n   AI report saved to incident description.")

# ─── STEP 4: Process Artifacts ────────────────────────────────
step(4, "Extracting & Correlating Artifacts (IPs, IOCs)")
incident.refresh_artifacts()
print("   Artifacts processed.")

# ─── STEP 5: Auto-Assignment ──────────────────────────────────
step(5, "Running Intelligent SOC Assignment Engine")
assignment = assign_incident(incident, triggered_by=service_user, automate=True)
if assignment:
    print(f"   Assigned to: {assignment['user'].username} (Score: {assignment['score']})")
else:
    print("   No assignment made (no eligible analysts found).")

# ─── FINAL REPORT ─────────────────────────────────────────────
banner("PIPELINE COMPLETE — ALL STEPS PASSED")
print(f"\n  Incident ID : #{incident.id}")
print(f"  Subject     : {incident.subject}")
print(f"  Severity    : {incident.severity}")
print(f"  Status      : {incident.status}")
print(f"  AI Triage   : ATTACHED")
print(f"\n  View in FIR : http://localhost:8000/en/incidents/{incident.id}")
print(f"\n{SEPARATOR}\n")
