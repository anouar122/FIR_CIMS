import requests
import json

# Test the Wazuh webhook endpoint
webhook_url = "http://127.0.0.1:8000/api/webhook/wazuh/"
test_alert = {
    "alerts": [
        {
            "_id": "test-webhook-001",
            "timestamp": "2026-04-28T19:00:00.000+0000",
            "rule": {
                "id": "5712",
                "level": 12,
                "description": "Webhook Auto Execution Check",
                "mitre": {
                    "id": ["T1110.001"],
                    "tactic": ["Credential Access"]
                }
            },
            "agent": {
                "id": "001",
                "name": "test-server",
                "ip": "192.168.1.100"
            },
            "data": {
                "srcip": "203.0.113.42",
                "dstuser": "root",
                "md5": "d41d8cd98f00b204e9800998ecf8427e",
                "process_name": "malware.exe"
            },
            "location": "/var/log/auth.log"
        }
    ]
}

print("Testing Wazuh webhook endpoint...")
print(f"URL: {webhook_url}")
print(f"Payload: {json.dumps(test_alert, indent=2)}")

try:
    response = requests.post(webhook_url, json=test_alert, timeout=10)
    print(f"Status Code: {response.status_code}")
    print(f"Response: {response.text}")
except Exception as e:
    print(f"Error: {e}")
