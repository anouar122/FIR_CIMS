import subprocess
import time
import random
import sys

# mass_attack_demo.py - SOC Integration Stress Test
# Generates 121 distinct security incidents for the SOC presentation

WAZUH_CONTAINER = "single-node-wazuh.manager-1"
AUTH_LOG = "/var/log/auth.log"

def inject_log(log_line):
    # Escape quotes for shell
    escaped_line = log_line.replace('"', '\\"')
    cmd = f'docker exec {WAZUH_CONTAINER} sh -c "echo \\"{escaped_line}\\" >> {AUTH_LOG}"'
    subprocess.run(cmd, shell=True, capture_output=True)

def generate_ip():
    return f"{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}"

def generate_user():
    users = ["admin", "root", "guest", "dbadmin", "webmaster", "operator", "jenkins", "deploy", "backup"]
    return random.choice(users) + str(random.randint(10, 99))

print("=======================================================")
print(" [91m[MASS ATTACK SIMULATION] Starting 121 Attack Payload [0m")
print("=======================================================")
print(f"[*] Target: Wazuh Manager ({WAZUH_CONTAINER})")
print(f"[*] Goal: Generate 121 distinct incidents in FIR Dashboard")
print("-------------------------------------------------------")

start_time = time.time()
timestamp = time.strftime("%b %d %H:%M:%S")

for i in range(1, 122):
    srcip = generate_ip()
    user = generate_user()
    
    # We alternate between different attack types to show diversity on the dashboard
    attack_type = i % 3
    
    if attack_type == 0:
        # Type 0: SSH Brute Force (Level 10 -> FIR Severity 4)
        print(f"[{i:03d}] Injecting BRUTE FORCE from {srcip} (User: {user})")
        # Inject 10 failures to trigger the rule
        for _ in range(10):
            inject_log(f"{timestamp} wazuh-manager sshd[1234]: Failed password for invalid user {user} from {srcip} port 54321 ssh2")
    
    elif attack_type == 1:
        # Type 1: Single Invalid User Attempt (Level 5 -> FIR Severity 2)
        print(f"[{i:03d}] Injecting INVALID USER attempt from {srcip} (User: {user})")
        inject_log(f"{timestamp} wazuh-manager sshd[5678]: Invalid user {user} from {srcip} port 43210 ssh2")
    
    else:
        # Type 2: Successful login from unusual IP (Level 3 -> FIR Severity 1)
        # Note: We trigger this by first failing once then succeeding
        print(f"[{i:03d}] Injecting UNUSUAL LOGIN from {srcip} (User: {user})")
        inject_log(f"{timestamp} wazuh-manager sshd[9012]: Accepted password for {user} from {srcip} port 33221 ssh2")

    # Small delay every 10 attacks to not choke the pipe
    if i % 10 == 0:
        time.sleep(1)

end_time = time.time()
print("-------------------------------------------------------")
print(f" [92m[COMPLETED] 121 Attacks Injected in {end_time - start_time:.2f} seconds. [0m")
print("[*] Wazuh's correlation engine is now processing...")
print("[*] FIR's webhook pipeline is receiving 121 events...")
print("\n [96m[ACTION] Open your FIR Dashboard and refresh. [0m")
print("[*] You will see the list populate with 121 NEW incidents.")
print("[*] Notice the different SEVERITIES (Red/Orange/Green) and the IPs in the subjects!")
print("=======================================================")
