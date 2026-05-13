#!/usr/bin/env python3
import sys
import json
import urllib.request
import urllib.error
import os

# Wazuh Integration Custom Webhook Script
# Read alert JSON from argument file path
alert_file = sys.argv[1]

try:
    with open(alert_file, 'r') as f:
        alert_data = json.load(f)

    # Format payload for FIR - No wrapping, just send the alert
    data = json.dumps(alert_data).encode('utf-8')

    # The webhook url is passed from ossec.conf or hardcoded here
    FIR_WEBHOOK = "http://fir:8000/api/webhook/wazuh/"

    req = urllib.request.Request(FIR_WEBHOOK, data=data, headers={'Content-Type': 'application/json'})

    with urllib.request.urlopen(req, timeout=10) as response:
        resp_data = response.read()
        # Log success to integrations.log
        print(f"Success: {resp_data.decode('utf-8')}")
except Exception as e:
    # Log error to integrations.log
    print(f"Error: {str(e)}")
    sys.exit(1)
