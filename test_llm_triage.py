"""
Quick test: sends a simulated Wazuh alert to the local phi3 LLM
and prints the AI triage report to the terminal.
"""
import sys
sys.path.insert(0, '.')

import django
import os
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'fir.settings.base')

import requests
import json

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "phi3"

FAKE_ALERT = {
    "id": "TEST-001",
    "timestamp": "2026-05-02T21:55:00Z",
    "rule": {
        "id": "5710",
        "level": 10,
        "description": "Multiple SSH login failures followed by a success (possible brute-force attack)",
        "mitre": {"id": ["T1110"], "tactic": ["Credential Access"], "technique": ["Brute Force"]}
    },
    "agent": {"name": "web-server-01", "ip": "192.168.1.105"},
    "data": {
        "srcip": "45.33.32.156",
        "srcport": "42821",
        "dstuser": "root",
        "program_name": "sshd"
    },
    "location": "/var/log/auth.log"
}

prompt = f"""
You are an expert Tier 1 SOC Analyst. Analyze the following Wazuh security alert and provide a structured threat report.

Alert Data (JSON):
{json.dumps(FAKE_ALERT, indent=2)}

Please provide your report strictly in the following Markdown format:

### 🤖 AI Triage Summary
(Provide a concise 2-sentence summary of what this attack is and its potential impact.)

### 🎯 MITRE ATT&CK Mapping
- **Tactic:** (Identify the tactic)
- **Technique:** (Identify the technique and ID)

### 🛡️ Recommended Containment Steps
1. (Step 1)
2. (Step 2)
3. (Step 3)

Do not include any introductory or concluding text, just the requested markdown.
"""

payload = {
    "model": MODEL,
    "prompt": prompt,
    "stream": False,
    "options": {"temperature": 0.2}
}

print("="*60)
print(f"  Sending test alert to phi3 LLM at {OLLAMA_URL}")
print("="*60)
print(f"\n[ALERT] SSH Brute Force detected on web-server-01 from 45.33.32.156\n")
print("Waiting for AI response (this may take 30-60 seconds)...\n")

try:
    response = requests.post(OLLAMA_URL, json=payload, timeout=120)
    if response.status_code == 200:
        result = response.json()
        print("="*60)
        print("  AI TRIAGE REPORT (phi3)")
        print("="*60)
        print(result.get("response", "No response"))
        print("\n✅ LLM is working correctly and integrated with FIR!")
    else:
        print(f"❌ Error: Status {response.status_code} - {response.text}")
except Exception as e:
    print(f"❌ Connection error: {e}")
    print("Make sure the fir_ollama container is running on port 11434.")
