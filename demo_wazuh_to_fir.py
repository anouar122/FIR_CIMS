import os
import django
import sys
import uuid
from datetime import datetime

# Setup Django environment
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'fir.settings')
django.setup()

from django.contrib.auth.models import User
from incidents.models import Incident, Log
from incidents.integrations.wazuh.mapper import normalize_alert, resolve_reference_objects
from incidents.services.lifecycle import get_or_create_status
from incidents.services.assignment import assign_incident

def simulate_wazuh_alert():
    print("=== Wazuh-to-FIR Integration Demo ===")
    
    # 1. Create a mock Wazuh alert (Brute force attack simulation)
    mock_alert = {
        "_id": str(uuid.uuid4()),
        "timestamp": datetime.now().isoformat(),
        "rule": {
            "level": 12,
            "description": "SSHD brute force trying to get access to the system.",
            "id": "5712",
            "mitre": {
                "id": ["T1110.001"],
                "tactic": ["Credential Access"]
            }
        },
        "agent": {
            "id": "001",
            "name": "production-web-server",
            "ip": "192.168.1.50"
        },
        "data": {
            "srcip": "203.0.113.42",
            "dstuser": "root"
        },
        "location": "/var/log/auth.log"
    }

    print(f"[*] Simulating detection: {mock_alert['rule']['description']}")
    
    # 2. Normalize and Ingest
    normalized = normalize_alert(mock_alert)
    
    # Check if already exists to avoid duplicates
    if Incident.objects.filter(subject=normalized["subject"]).exists():
        print("[!] Incident already exists in FIR. Removing old one for demo...")
        Incident.objects.filter(subject=normalized["subject"]).delete()

    service_user = User.objects.filter(is_superuser=True).first()
    category, severity, detection = resolve_reference_objects(normalized)
    
    print("[*] Sending to FIR pipeline...")
    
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
    
    # 3. Process Artifacts (IPs, etc.)
    incident.refresh_artifacts()
    
    # --- AI TRIAGE INTEGRATION ---
    print("[*] Engaging Local AI Analyst for Triage...")
    from incidents.services.llm_triage import LLMTriageService
    llm = LLMTriageService(ollama_url="http://localhost:11434/api/generate") # localhost since running from outside docker
    ai_report = llm.generate_report(mock_alert)
    incident.description = f"{ai_report}\n\n---\n**Raw Wazuh Alert / Details:**\n{incident.description}"
    incident.save()
    
    # 4. Auto-Assign
    print("[*] Triggering Intelligent SOC Assignment...")
    assignment = assign_incident(incident, triggered_by=service_user, automate=True)
    
    print(f"\n[SUCCESS] Incident Created: #{incident.id}")
    print(f"Subject: {incident.subject}")
    if assignment:
        print(f"Assigned to: {assignment['user'].username} (Score: {assignment['score']})")
    
    print("\n--- Next Steps for Demonstration ---")
    print("1. Open FIR Dashboard in your browser.")
    print("2. You should see a real-time notification popup for the new incident.")
    print("3. Navigate to 'Audit Log' to show the automated 'SYSTEM' trail.")
    print("4. Open the Incident Details to show the correlated artifacts and MITRE mapping.")

if __name__ == "__main__":
    simulate_wazuh_alert()
