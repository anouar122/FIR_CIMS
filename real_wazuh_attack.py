import subprocess
import time
import sys
import datetime

RED = '\033[91m'
GREEN = '\033[92m'
YELLOW = '\033[93m'
CYAN = '\033[96m'
RESET = '\033[0m'

def print_typewriter(text, delay=0.03):
    for char in text:
        sys.stdout.write(char)
        sys.stdout.flush()
        time.sleep(delay)
    print()

def trigger_real_wazuh_bruteforce():
    print(f"\n{CYAN}======================================================={RESET}")
    print_typewriter(f"{YELLOW}[*] Launching REAL SSH Brute Force Simulation against Wazuh...{RESET}")
    print(f"{CYAN}======================================================={RESET}\n")
    
    # We simulate the attack by injecting 10 failed login attempts directly into the Wazuh Manager's auth.log
    # This proves that Wazuh's internal IDS engine (ossec-analysisd) actually reads the log, parses the decoder,
    # matches Rule 5710, correlates it into Rule 5712, and triggers the active response webhook to FIR!

    attacker_ip = "203.0.113.42"
    
    script_content = f"""#!/bin/sh
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do
  D=$(date +"%b %d %H:%M:%S")
  echo "$D wazuh-manager sshd[100$i]: Invalid user fakeadmin from {attacker_ip} port 54321 ssh2" >> /var/log/auth.log
  echo "Injecting: $D (fakeadmin)"
  sleep 0.2
done
"""
    with open("attack_tmp.sh", "w", newline="\n") as f:
        f.write(script_content)
        
    print(f"[{YELLOW}*{RESET}] Copying attack payload to Wazuh Manager...")
    subprocess.run("docker cp attack_tmp.sh single-node-wazuh.manager-1:/tmp/attack.sh", shell=True)
    subprocess.run("docker exec single-node-wazuh.manager-1 chmod +x /tmp/attack.sh", shell=True)
    
    print(f"[{YELLOW}*{RESET}] Executing brute force against Wazuh internal SSH monitor...")
    subprocess.run("docker exec single-node-wazuh.manager-1 sh /tmp/attack.sh", shell=True)

    print("\n")
    print_typewriter(f"{GREEN}[SUCCESS] Attack completed!{RESET}")
    time.sleep(1)
    print_typewriter(f"[*] Wazuh's internal correlation engine is analyzing the logs...")
    time.sleep(2)
    print_typewriter(f"[*] Wait ~5 seconds. Wazuh will trigger Rule 5712 (SSHD Brute Force) and automatically push the webhook to FIR.")
    print_typewriter(f"[*] {CYAN}Check your FIR Dashboard now to see the new incident appear automatically!{RESET}")

if __name__ == "__main__":
    trigger_real_wazuh_bruteforce()
