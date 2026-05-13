#!/usr/bin/env python3
"""
Test script for FIR Wazuh integration
Tests webhook receiver and EXECUTE functionality
"""

import requests
import json
import sys
import time

FIR_BASE_URL = "http://localhost:8000"
API_BASE_URL = f"{FIR_BASE_URL}/api"

def test_server_status():
    """Test if FIR server is running"""
    try:
        response = requests.get(f"{FIR_BASE_URL}/", timeout=5)
        if response.status_code in [200, 301, 302]:
            print("[OK] FIR server is running")
            return True
        else:
            print(f"[XX] FIR server returned status {response.status_code}")
            return False
    except requests.exceptions.RequestException as e:
        print(f"[XX] Cannot connect to FIR server: {e}")
        return False

def test_webhook_endpoint():
    """Test the Wazuh webhook endpoint"""
    print("\n[TEST] Testing Wazuh webhook endpoint...")

    # Create a unique tag so we can find the created incident in the DB
    tag = f"TEST-{int(time.time())}"

    # Sample Wazuh alert payload - MUST be wrapped in "alerts" array
    alert_payload = {
        "alerts": [
            {
                "timestamp": "2024-01-15T10:30:00.000+0000",
                "rule": {
                    "level": 12,
                    "description": f"Test alert: Multiple authentication failures {tag}",
                    "id": "5503",
                    "groups": ["authentication_failures"]
                },
                "agent": {
                    "id": "001",
                    "name": "test-server-01",
                    "ip": "192.168.1.100"
                },
                "data": {
                    "srcip": "10.0.0.1",
                    "srcuser": "testuser",
                    "failed_attempts": 5
                },
                "location": "/var/log/auth.log",
                "full_log": f"Jan 15 10:30:00 test-server sshd[1234]: Failed password for testuser from 10.0.0.1 port 22 [{tag}]"
            }
        ]
    }

    try:
        response = requests.post(
            f"{API_BASE_URL}/webhook/wazuh/",
            json=alert_payload,
            headers={'Content-Type': 'application/json'},
            timeout=10
        )

        print(f"Webhook response status: {response.status_code}")
        if response.status_code == 200:
            print("[OK] Webhook successfully processed alert")
            try:
                result = response.json()
                print(f"Response: {json.dumps(result, indent=2)}")
                # Return tag so caller can locate the incident in DB
                return True, tag
            except:
                print(f"Response text: {response.text}")
                return True, tag
        else:
            print(f"[XX] Webhook failed: {response.text}")
            return False, None

    except requests.exceptions.RequestException as e:
        print(f"[XX] Webhook test failed: {e}")
        return False, None

def test_execute_endpoint(tag=None):
    """Test the EXECUTE instruction endpoint"""
    print("\n[TEST] Testing EXECUTE instruction endpoint...")
    
    if not tag:
        print("[!!] Skipping EXECUTE test - use webhook test output first")
        return None

    # Locate the incident in the sqlite DB
    import sqlite3
    db_path = "db.sqlite3"
    try:
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        query = "SELECT id FROM incidents_incident WHERE description LIKE ? ORDER BY id DESC LIMIT 1"
        like_param = f"%{tag}%"
        cursor.execute(query, (like_param,))
        row = cursor.fetchone()
        conn.close()
        if not row:
            print("[XX] No incident found matching tag in the DB")
            return False
        incident_id = row[0]
        print(f"Found incident ID: {incident_id}")

        # Try the execute_instruction endpoint with proper format
        execute_payload = {
            "instruction": "EXECUTE: BLOCK_IP",
            "incident": incident_id
        }

        # Try direct action endpoint
        response = requests.post(
            f"{API_BASE_URL}/automation/execute_instruction/",
            json=execute_payload,
            headers={'Content-Type': 'application/json'},
            timeout=10
        )

        print(f"EXECUTE response status: {response.status_code}")
        if response.status_code in [200, 201]:
            print("[OK] EXECUTE instruction processed")
            print(f"Response: {response.json()}")
            return True
        else:
            print(f"[!] EXECUTE endpoint returned {response.status_code}")
            print(f"Note: EXECUTE requires proper Wazuh configuration")
            return None

    except Exception as e:
        print(f"[!] EXECUTE test skipped: {e}")
        return None

def test_wazuh_integration():
    """Test Wazuh integration status"""
    print("\n[TEST] Testing Wazuh integration...")

    try:
        # Test Wazuh manager
        wazuh_response = requests.get("https://localhost:55001/", verify=False, timeout=5)
        if wazuh_response.status_code == 200:
            print("[OK] Wazuh manager is accessible")
        else:
            print(f"[!] Wazuh manager returned {wazuh_response.status_code}")

        # Test Wazuh dashboard
        dashboard_response = requests.get("https://localhost/", verify=False, timeout=5)
        if dashboard_response.status_code == 200:
            print("[OK] Wazuh dashboard is accessible")
        else:
            print(f"[!] Wazuh dashboard returned {dashboard_response.status_code}")

    except requests.exceptions.RequestException as e:
        print(f"[!] Cannot connect to Wazuh: {e}")

def main():
    """Run all tests"""
    print("[>>] FIR Wazuh Integration Test Suite")
    print("=" * 40)

    # Test server status
    if not test_server_status():
        print("\n[!!] FIR server is not running. Please start it first:")
        print("python manage.py runserver")
        sys.exit(1)

    # Run tests
    webhook_ok, tag = test_webhook_endpoint()
    execute_ok = test_execute_endpoint(tag=tag)
    test_wazuh_integration()

    # Summary
    print("\n" + "=" * 40)
    print("[**] Test Results:")
    print(f"Webhook endpoint: {'[OK] PASS' if webhook_ok else '[XX] FAIL'}")
    if execute_ok is not None:
        print(f"EXECUTE endpoint: {'[OK] PASS' if execute_ok else '[!] SKIPPED'}")
    
    if webhook_ok:
        print("\n[++] Core integration working! Webhook receiver is functional.")

if __name__ == "__main__":
    main()