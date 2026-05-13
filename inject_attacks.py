"""
Injects simulated high-severity attack alerts into the Wazuh Indexer
and then triggers the FIR ingestion pipeline to pull them in as incidents.
"""
import requests
import json
import urllib3
from datetime import datetime, timezone

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

INDEXER_URL = "https://127.0.0.1:9200"
INDEXER_CREDS = ("admin", "SecretPassword")
INDEX_NAME = f"wazuh-alerts-4.x-{datetime.now().strftime('%Y.%m.%d')}"

now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+0000")

ATTACK_ALERTS = [
    {
        "timestamp": now,
        "@timestamp": now,
        "rule": {
            "level": 10,
            "description": "sshd: Brute force attack (multiple failed logins)",
            "id": "5763",
            "groups": ["syslog", "sshd", "authentication_failures"],
            "mitre": {"id": ["T1110"], "tactic": ["Credential Access"], "technique": ["Brute Force"]},
        },
        "agent": {"id": "001", "name": "production-server-01"},
        "manager": {"name": "wazuh.manager"},
        "id": "1777200000.100001",
        "location": "/var/log/auth.log",
        "decoder": {"name": "sshd"},
        "data": {"srcip": "185.234.218.40", "srcport": "4521", "srcuser": "root"},
        "full_log": "Apr 26 03:00:01 server sshd[1234]: Failed password for root from 185.234.218.40 port 4521 ssh2",
    },
    {
        "timestamp": now,
        "@timestamp": now,
        "rule": {
            "level": 13,
            "description": "Rootkit detected: hidden process found on disk",
            "id": "510",
            "groups": ["rootcheck", "rootkit"],
            "mitre": {"id": ["T1014"], "tactic": ["Defense Evasion"], "technique": ["Rootkit"]},
        },
        "agent": {"id": "001", "name": "production-server-01"},
        "manager": {"name": "wazuh.manager"},
        "id": "1777200000.100002",
        "location": "rootcheck",
        "decoder": {"name": "rootcheck"},
        "data": {"file": "/usr/bin/.hidden_backdoor"},
        "full_log": "Rootkit Hidden process detected: /usr/bin/.hidden_backdoor",
    },
    {
        "timestamp": now,
        "@timestamp": now,
        "rule": {
            "level": 12,
            "description": "Web attack: SQL Injection attempt detected",
            "id": "31106",
            "groups": ["web", "attack", "sql_injection"],
            "mitre": {"id": ["T1190"], "tactic": ["Initial Access"], "technique": ["Exploit Public-Facing Application"]},
        },
        "agent": {"id": "002", "name": "web-server-01"},
        "manager": {"name": "wazuh.manager"},
        "id": "1777200000.100003",
        "location": "/var/log/apache2/access.log",
        "decoder": {"name": "apache-access"},
        "data": {"srcip": "192.168.100.55", "url": "/index.php?id=1 UNION SELECT * FROM users--"},
        "full_log": '192.168.100.55 - - [26/Apr/2026] "GET /index.php?id=1 UNION SELECT * FROM users-- HTTP/1.1" 200 512',
    },
    {
        "timestamp": now,
        "@timestamp": now,
        "rule": {
            "level": 15,
            "description": "Malware detected: ransomware-like file encryption activity",
            "id": "87105",
            "groups": ["malware", "ransomware"],
            "mitre": {"id": ["T1486"], "tactic": ["Impact"], "technique": ["Data Encrypted for Impact"]},
        },
        "agent": {"id": "003", "name": "fileserver-01"},
        "manager": {"name": "wazuh.manager"},
        "id": "1777200000.100004",
        "location": "/var/log/syslog",
        "decoder": {"name": "syslog"},
        "data": {"file": "/home/user/documents/budget.xlsx.locked"},
        "full_log": "ALERT: Mass file encryption detected. 847 files renamed with .locked extension in /home/user/",
    },
    {
        "timestamp": now,
        "@timestamp": now,
        "rule": {
            "level": 9,
            "description": "Unauthorized sudo privilege escalation attempt",
            "id": "5401",
            "groups": ["syslog", "sudo", "privilege_escalation"],
            "mitre": {"id": ["T1548"], "tactic": ["Privilege Escalation"], "technique": ["Abuse Elevation Control Mechanism"]},
        },
        "agent": {"id": "001", "name": "production-server-01"},
        "manager": {"name": "wazuh.manager"},
        "id": "1777200000.100005",
        "location": "/var/log/auth.log",
        "decoder": {"name": "sudo"},
        "data": {"srcuser": "www-data", "dstuser": "root", "command": "/bin/bash"},
        "full_log": "Apr 26 03:01:15 server sudo: www-data : user NOT in sudoers ; TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash",
    },
]


def inject_to_indexer():
    print("=" * 60)
    print("  INJECTING SIMULATED ATTACK ALERTS INTO WAZUH INDEXER")
    print("=" * 60)

    # Ensure index exists
    r = requests.put(
        f"{INDEXER_URL}/{INDEX_NAME}",
        auth=INDEXER_CREDS,
        verify=False,
        headers={"Content-Type": "application/json"},
        json={"settings": {"number_of_shards": 1}},
    )
    if r.status_code not in (200, 400):  # 400 = already exists, that's fine
        print(f"Warning creating index: {r.status_code}")

    injected = 0
    for alert in ATTACK_ALERTS:
        doc_id = alert["id"].replace(".", "-")
        r = requests.put(
            f"{INDEXER_URL}/{INDEX_NAME}/_doc/{doc_id}",
            auth=INDEXER_CREDS,
            verify=False,
            headers={"Content-Type": "application/json"},
            json=alert,
        )
        if r.status_code in (200, 201):
            injected += 1
            print(f"  [+] Injected: Level {alert['rule']['level']} - {alert['rule']['description']}")
        else:
            print(f"  [!] Failed to inject {doc_id}: {r.status_code} {r.text[:100]}")

    print(f"\nSuccessfully injected {injected}/{len(ATTACK_ALERTS)} attack alerts.")
    return injected


def trigger_fir_poll():
    print("\n" + "=" * 60)
    print("  TRIGGERING FIR INGESTION PIPELINE")
    print("=" * 60)

    import os
    import django

    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "fir.settings")
    django.setup()

    from incidents.models import IncidentAutomationState, Incident
    from incidents.integrations.wazuh.poller import run_wazuh_poll

    # Reset cursor so the poller picks up all new alerts
    IncidentAutomationState.objects.filter(source="wazuh_poller").update(last_cursor="")

    print("  Polling Wazuh Indexer for new alerts...")
    result = run_wazuh_poll(limit=100)
    print(f"  Poll result: processed={result['processed']} created={result['created']}")

    print("\n" + "=" * 60)
    print("  NEW INCIDENTS IN FIR")
    print("=" * 60)
    incidents = Incident.objects.filter(subject__startswith="[Wazuh]").order_by("-id")[:10]
    if not incidents:
        print("  No Wazuh incidents found yet.")
    for inc in incidents:
        assigned = inc.coordination_entries.filter(is_active=True).first()
        analyst = assigned.user.username if assigned else "Unassigned"
        print(f"  ID:{inc.id:3d} | {inc.severity} | {inc.subject[:55]}")
        print(f"         Assigned to: {analyst} | Status: {inc.status}")
    return result


if __name__ == "__main__":
    injected = inject_to_indexer()
    if injected > 0:
        import time
        print("\nWaiting 3 seconds for Indexer to index documents...")
        time.sleep(3)
        trigger_fir_poll()
    else:
        print("\nNo alerts injected. Check Indexer connectivity.")
