import time
import requests
import json
import urllib3
import sys

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

WAZUH_API = "https://127.0.0.1:55001"
FIR_API = "http://127.0.0.1:8000/api"

print("Waiting for Wazuh Docker stack to fully start (this may take a few minutes)...")
start_time = time.time()
wazuh_up = False

while time.time() - start_time < 600: # Wait up to 10 minutes
    try:
        res = requests.get(WAZUH_API, verify=False, timeout=5)
        if res.status_code in [200, 401]:
            print(f"Wazuh API is UP! (status {res.status_code})")
            wazuh_up = True
            break
    except requests.exceptions.RequestException:
        pass
    time.sleep(10)

if not wazuh_up:
    print("Wazuh failed to start within 10 minutes.")
    sys.exit(1)

# Now wait for FIR server to be reachable (in case of reload)
time.sleep(5)

print("\nAuthenticating with FIR as soc_manager...")
auth_data = {"username": "soc_manager", "password": "SOC_Manager1@2026"}
try:
    res = requests.post(f"{FIR_API}/token/", json=auth_data)
    if res.status_code == 200:
        token = res.json().get("token")
        print("Obtained FIR Token.")
    else:
        print("Failed to authenticate with FIR:", res.text)
        sys.exit(1)
except Exception as e:
    print("Error connecting to FIR API:", e)
    sys.exit(1)

headers = {
    "X-Api": f"Token {token}",
    "Content-Type": "application/json"
}

print("\nTriggering the Wazuh integration poll in FIR...")
poll_res = requests.post(f"{FIR_API}/automation/poll_wazuh", json={"limit": 50}, headers=headers)
print("Poll status code:", poll_res.status_code)
try:
    print("Poll results:", json.dumps(poll_res.json(), indent=2))
except:
    print("Raw response:", poll_res.text)

print("\nFetching latest incidents...")
inc_res = requests.get(f"{FIR_API}/incidents?ordering=-date&limit=5", headers=headers)
if inc_res.status_code == 200:
    results = inc_res.json().get('results', inc_res.json())
    for inc in results:
        print(f"- ID: {inc.get('id')} | Subject: {inc.get('subject')} | Status: {inc.get('status')} | By: {inc.get('opened_by_username', 'System')}")
else:
    print("Failed to fetch incidents:", inc_res.text)
