import requests
import json

OLLAMA_URL = "http://fir_ollama:11434/api/generate"
MODEL = "phi3"

FAKE_ALERT = {
    "rule": {
        "id": "5710",
        "level": 10,
        "description": "SSH brute-force: multiple login failures then success"
    },
    "agent": {"name": "web-server-01", "ip": "192.168.1.105"},
    "data": {"srcip": "45.33.32.156", "dstuser": "root"}
}

prompt = (
    "You are a SOC Analyst. Analyze this Wazuh alert:\n"
    + json.dumps(FAKE_ALERT, indent=2)
    + "\n\nReply ONLY in this format:\n"
    "### AI Triage Summary\n(2 sentences max)\n"
    "### MITRE ATT&CK\n- Tactic:\n- Technique:\n"
    "### Containment Steps\n1.\n2.\n3."
)

payload = {
    "model": MODEL,
    "prompt": prompt,
    "stream": False,
    "options": {"temperature": 0.2}
}

print("Sending test alert to phi3 LLM at", OLLAMA_URL)
try:
    r = requests.post(OLLAMA_URL, json=payload, timeout=180)
    if r.status_code == 200:
        print("\n=== AI TRIAGE REPORT ===")
        print(r.json().get("response", "No response"))
        print("=== SUCCESS: LLM IS WORKING ===")
    else:
        print("Error:", r.status_code, r.text)
except Exception as e:
    print("Connection error:", e)
