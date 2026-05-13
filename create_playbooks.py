import os
import django

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'fir.settings')
django.setup()

from incidents.models import IncidentCategory, Playbook, PlaybookStep


def create_playbook(cat_name, playbook_name, steps):
    cat = IncidentCategory.objects.filter(name=cat_name).first()
    if not cat:
        print(f"  [SKIP] Category '{cat_name}' not found — skipping.")
        return

    pb, created = Playbook.objects.get_or_create(category=cat, defaults={'name': playbook_name})
    if not created:
        pb.name = playbook_name
        pb.save()
        pb.steps.all().delete()
        print(f"  [UPDATE] Playbook: {playbook_name}")
    else:
        print(f"  [CREATE] Playbook: {playbook_name}")

    for i, step_data in enumerate(steps, 1):
        if len(step_data) == 3:
            title, desc, key = step_data
        else:
            title, desc = step_data
            key = None
        PlaybookStep.objects.create(
            playbook=pb, order=i, title=title, description=desc, action_key=key
        )
    print(f"  -> {len(steps)} steps created.")


print("\n=== Initializing SOC Playbooks ===\n")

# ------------------------------------------------------------------ #
# Phishing
# ------------------------------------------------------------------ #
create_playbook('Phishing', 'Phishing Standard Response', [
    ('Email Header Analysis',
     'Inspect SPF, DKIM, DMARC records and verify source IP reputation. Check relay path for anomalies.'),
    ('URL & Attachment Extraction',
     'Safely sandbox and detonate suspicious attachments or URLs in an isolated environment.'),
    ('Block Malicious Indicators',
     'Block malicious sender IPs and domains on proxy/firewall/DNS layer.', 'block_ip'),
    ('User Notification',
     'Notify the affected user(s) with clear instructions. Request credential reset if link was clicked.'),
    ('Global Mailbox Search',
     'Search all inboxes for the same sender, subject, or attachment hash to determine campaign scope.'),
    ('Incident Closure',
     'Document findings, root cause, and recommended controls. Close incident when contained.'),
])

# ------------------------------------------------------------------ #
# Malware
# ------------------------------------------------------------------ #
create_playbook('Malware', 'Malware Triage & Remediation', [
    ('Network Isolation',
     'Immediately isolate the infected host from the network to prevent lateral movement and C2 callbacks.',
     'isolate_host'),
    ('Process Containment',
     'Identify and terminate the malicious process tree. Check parent/child relationships.',
     'kill_process'),
    ('Forensic Acquisition',
     'Capture volatile memory (RAM) dump, running processes, network connections, and disk image before remediation.'),
    ('Malware Analysis',
     'Determine malware family, persistence mechanisms (registry, cron, WMI), and C2 communication channels.'),
    ('Block C2 Communication',
     'Add firewall rules to block all identified C2 IPs and domains at the perimeter.',
     'block_ip'),
    ('Remediation & Recovery',
     'Perform system cleaning or full reimaging. Restore from verified clean backup. Validate integrity.'),
    ('Post-Incident Review',
     'Document timeline, attack vector, IOCs, and implement detection rules to prevent recurrence.'),
])

# ------------------------------------------------------------------ #
# Intrusion
# ------------------------------------------------------------------ #
create_playbook('Intrusion', 'Unauthorized Access Response', [
    ('Isolate Compromised Host',
     'Quarantine the affected system immediately to prevent lateral movement to other segments.',
     'isolate_host'),
    ('Block Attacker IP',
     'Apply firewall rule to block the attacker source IP at perimeter and on the affected host.',
     'block_ip'),
    ('Log Review & Timeline',
     'Analyze auth logs, VPN logs, and system logs to establish a precise entry time, method, and attacker path.'),
    ('Credential Reset',
     'Immediately revoke and reset all compromised credentials. Disable affected accounts. Audit MFA.'),
    ('Persistence Search',
     'Check for new local/domain accounts, SSH authorized_keys, scheduled tasks, startup items, and backdoors.'),
    ('Threat Actor Kill-Chain',
     'Kill any identified attacker processes or shells still running on the compromised system.',
     'kill_process'),
    ('Vulnerability Patching',
     'Identify the exploitation vector (CVE, misconfig, weak password) and apply the required patch or control.'),
])

# ------------------------------------------------------------------ #
# Brute Force
# ------------------------------------------------------------------ #
create_playbook('Brute Force', 'Brute Force Attack Response', [
    ('Block Attacker IP',
     'Immediately block the source IP(s) at the firewall. Apply geo-blocking if applicable.',
     'block_ip'),
    ('Account Lockout Review',
     'Identify targeted accounts. Check if any succeeded. Review account lockout policies.'),
    ('Credential Verification',
     'Force password reset for all targeted accounts. Enable MFA if not already enforced.'),
    ('Isolate Compromised Host',
     'If any login succeeded, isolate the host immediately for forensic investigation.',
     'isolate_host'),
    ('Kill Attacker Session',
     'Terminate any active attacker sessions or processes identified on the compromised host.',
     'kill_process'),
    ('Harden Authentication',
     'Implement rate-limiting, CAPTCHA, IP allowlisting, and MFA on the targeted service.'),
    ('Monitor & Close',
     'Monitor for resumed activity for 48h. Document IOCs and close the incident.'),
])

# ------------------------------------------------------------------ #
# DDoS / DoS
# ------------------------------------------------------------------ #
create_playbook('DDoS', 'DDoS / DoS Mitigation Response', [
    ('Traffic Analysis',
     'Identify attack type (volumetric, protocol, application-layer). Capture traffic samples.'),
    ('Source Blocking',
     'Apply upstream rate-limiting and block primary attack source IPs at the perimeter.',
     'block_ip'),
    ('CDN / Scrubbing Activation',
     'Enable DDoS scrubbing service or upstream provider mitigation. Route traffic via scrubbing center.'),
    ('Service Triage',
     'Assess which services are affected. Implement fallback or load-shedding if needed.'),
    ('Capacity Scaling',
     'Scale affected services horizontally. Enable auto-scaling or CDN failover if available.'),
    ('Post-Attack Review',
     'Analyze attack vectors, update firewall rules and blacklists. File abuse reports for attacker IPs.'),
])

print("\n=== All SOC Playbooks Initialized Successfully ===\n")
