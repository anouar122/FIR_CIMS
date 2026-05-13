import requests
import urllib3
import json
import os
import django

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# 1. Check if injected attacks are in indexer
print("=" * 60)
print("  CHECKING INJECTED ATTACKS IN WAZUH INDEXER")
print("=" * 60)

ids = ["1777200000.100001", "1777200000.100002", "1777200000.100003", "1777200000.100004", "1777200000.100005"]

body = {
    "query": {"terms": {"id": ids}},
    "size": 10
}

r = requests.get(
    "https://127.0.0.1:9200/wazuh-alerts-*/_search",
    auth=("admin", "SecretPassword"),
    verify=False,
    json=body,
    headers={"Content-Type": "application/json"}
)
data = r.json()
hits = data.get("hits", {}).get("hits", [])
print(f"Found {len(hits)} injected attack alerts in Indexer:")
for h in hits:
    src = h["_source"]
    rule = src.get("rule", {})
    level = rule.get("level", "?")
    desc = rule.get("description", "?")
    print(f"  - Level {level} | {desc}")

# 2. Now pull all alerts and check levels
print()
print("Checking total alerts with level >= 8 in Indexer:")
body2 = {
    "query": {"range": {"rule.level": {"gte": 8}}},
    "size": 20,
    "_source": ["id", "rule.level", "rule.description", "agent.name"]
}
r2 = requests.get(
    "https://127.0.0.1:9200/wazuh-alerts-*/_search",
    auth=("admin", "SecretPassword"),
    verify=False,
    json=body2,
    headers={"Content-Type": "application/json"}
)
data2 = r2.json()
hits2 = data2.get("hits", {}).get("hits", [])
print(f"Total high-severity alerts: {len(hits2)}")
for h in hits2:
    src = h["_source"]
    rule = src.get("rule", {})
    print(f"  ID: {src.get('id','?')} | Level {rule.get('level','?')} | {rule.get('description','?')}")
