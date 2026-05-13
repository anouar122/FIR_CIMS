"""
Test: LLM Triage Fallback Engine
Verifies that the triage service NEVER returns an error message,
even when Ollama is completely unreachable.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(__file__))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "fir.settings")

import django
django.setup()

# Force UTF-8 output on Windows so emoji in reports don't crash the console
if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
    import io
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

from incidents.services.llm_triage import LLMTriageService, _rule_based_triage

results = []

ALERTS = {
    "SCA / Discovery (rule 19003, level 5)": {
        "rule": {"id": "19003", "level": 5,
                 "description": "CIS Benchmark check failed.", "groups": ["sca"]},
        "agent": {"id": "000", "name": "wazuh.manager"},
    },
    "Brute-Force SSH (rule 5501, level 10)": {
        "rule": {"id": "5501", "level": 10,
                 "description": "SSHD brute force detected.", "groups": ["authentication_failed"]},
        "agent": {"id": "001", "name": "production-web"},
        "data": {"srcip": "203.0.113.42"},
    },
    "Critical Malware (rule 10023, level 14)": {
        "rule": {"id": "10023", "level": 14,
                 "description": "Malicious process execution detected.", "groups": ["malware"]},
        "agent": {"id": "002", "name": "fileserver-01"},
    },
}


def check(name, report):
    failed = "AI Triage Failed" in report or "Could not reach" in report
    status = "FAIL" if failed else "PASS"
    print(f"\n{'-'*60}")
    print(f"[{status}]  {name}")
    print(f"{'-'*60}")
    # Print only first 400 chars to keep output readable
    print(report[:400])
    results.append((name, not failed))


# ---------------------------------------------------------
# TEST 1: Direct rule-based fallback (zero network calls)
# ---------------------------------------------------------
print("\n" + "="*60)
print("  TEST 1: Direct rule-based fallback (no network required)")
print("="*60)

for alert_name, alert_data in ALERTS.items():
    report = _rule_based_triage(alert_data)
    check(alert_name, report)


# ---------------------------------------------------------
# TEST 2: Full service with Ollama dead
# ---------------------------------------------------------
print("\n" + "="*60)
print("  TEST 2: LLMTriageService - Ollama unreachable (dead host)")
print("="*60)

svc = LLMTriageService(
    ollama_url="http://127.0.0.2:1/api/generate",
    model="phi3"
)

for alert_name, alert_data in ALERTS.items():
    report = svc.generate_report(alert_data)
    check(alert_name, report)


# ---------------------------------------------------------
# Summary
# ---------------------------------------------------------
print("\n" + "="*60)
passed = sum(1 for _, ok in results if ok)
total  = len(results)
print(f"  RESULT: {passed}/{total} tests passed")
if passed == total:
    print("  ALL PASS -- AI Triage NEVER fails, fallback is working correctly!")
else:
    print("  SOME TESTS FAILED -- check output above.")
print("="*60 + "\n")
