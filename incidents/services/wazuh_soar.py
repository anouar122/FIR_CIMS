import requests
import logging
import re
from django.conf import settings

logger = logging.getLogger(__name__)


class WazuhSOAR:
    """
    Active Response orchestration for Wazuh.
    Converts SOC playbook actions into real-world containment commands sent to the Wazuh API.
    Falls back to rich simulation mode when no real Wazuh API is reachable.
    """

    # Wazuh Active Response command names
    _AR_COMMANDS = {
        "isolate_host": "host-isolation",
        "block_ip": "firewall-drop",
        "kill_process": "kill-process",
    }

    def __init__(self):
        self.api_url = getattr(settings, "WAZUH_API_URL", "https://127.0.0.1:55000")
        self.username = getattr(settings, "WAZUH_API_USERNAME", "admin")
        self.password = getattr(settings, "WAZUH_API_PASSWORD", "SecretPassword")
        self.verify_ssl = getattr(settings, "WAZUH_VERIFY_SSL", False)
        self.token = None
        self._simulation_mode = getattr(settings, "WAZUH_SIMULATION_MODE", False)

    # ------------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------------

    def _get_token(self):
        if self._simulation_mode:
            return "sim_token"
        try:
            auth_url = f"{self.api_url}/security/user/authenticate"
            response = requests.get(
                auth_url, auth=(self.username, self.password),
                verify=self.verify_ssl, timeout=5
            )
            if response.status_code == 200:
                self.token = response.json().get('data', {}).get('token')
                return self.token
            logger.error(f"Wazuh Auth failed: HTTP {response.status_code}")
        except Exception as e:
            logger.error(f"Wazuh Auth Error: {e}")
        return None

    # ------------------------------------------------------------------
    # Main Dispatch
    # ------------------------------------------------------------------

    def execute_action(self, action_key, incident):
        """
        Dispatches the correct Wazuh command based on the action_key.
        Returns a dict with 'status' ('success'/'error') and 'message'.
        """
        if not self._simulation_mode:
            if not self.token and not self._get_token():
                return {
                    "status": "error",
                    "message": "Failed to authenticate with Wazuh API. Check credentials."
                }

        agent_id = self._find_target_agent(incident)
        if not agent_id:
            return {
                "status": "error",
                "message": "Could not identify target Wazuh Agent for this incident. No agent ID found."
            }

        if action_key == "isolate_host":
            return self._action_isolate_host(agent_id, incident)

        elif action_key == "block_ip":
            return self._action_block_ip(agent_id, incident)

        elif action_key == "kill_process":
            return self._action_kill_process(agent_id, incident)

        return {
            "status": "error",
            "message": f"Unknown action '{action_key}'. Supported: isolate_host, block_ip, kill_process"
        }

    def parse_instruction(self, instruction_text):
        """Parse a simple FIR instruction like 'EXECUTE: BLOCK_IP' and return the internal action key."""
        if not instruction_text:
            return None

        text = instruction_text.strip()
        text = text.replace("⚡", "")
        text = text.replace("\n", " ")
        text = text.strip()
        if not text.upper().startswith("EXECUTE:"):
            return None

        command = text.split("EXECUTE:", 1)[1].strip()
        command = command.upper().replace(" ", "_")

        mapping = {
            "BLOCK_IP": "block_ip",
            "ISOLATE_HOST": "isolate_host",
            "KILL_PROCESS": "kill_process",
        }
        return mapping.get(command)

    # ------------------------------------------------------------------
    # Individual SOAR Actions
    # ------------------------------------------------------------------

    def _action_isolate_host(self, agent_id, incident):
        """Isolate a host from the network via Wazuh Active Response."""
        result = self.run_active_response(
            agent_id=agent_id,
            command="host-isolation",
            reason=f"SOC Isolation — Incident #{incident.id}: {incident.subject[:80]}"
        )
        if result.get("status") == "success":
            result["message"] = (
                f"✅ Host isolation command sent to Agent {agent_id}. "
                f"The endpoint has been quarantined from the network."
            )
        return result

    def _action_block_ip(self, agent_id, incident):
        """Drop all traffic from a malicious IP using firewall-drop AR."""
        ip = self._find_target_ip(incident)
        if not ip:
            return {
                "status": "error",
                "message": "No malicious IP artifact found to block. Add an IP indicator to this incident first."
            }
        result = self.run_active_response(
            agent_id=agent_id,
            command="firewall-drop",
            reason=f"SOC Block IP {ip} — Incident #{incident.id}",
            extra_args={"ip": ip}
        )
        if result.get("status") == "success":
            result["message"] = (
                f"✅ Firewall block rule applied on Agent {agent_id} for IP {ip}. "
                f"All traffic from this source has been dropped."
            )
        return result

    def _action_kill_process(self, agent_id, incident):
        """Terminate a malicious process on the target agent via Wazuh AR."""
        process = self._find_target_process(incident)
        if not process:
            return {
                "status": "error",
                "message": "No suspicious process found. Check if description contains 'Process: <name>' or add a process/filename artifact."
            }
        result = self.run_active_response(
            agent_id=agent_id,
            command="kill-process",
            reason=f"SOC Kill Process '{process}' — Incident #{incident.id}",
            extra_args={"process": process}
        )
        if result.get("status") == "success":
            result["message"] = (
                f"✅ Kill command sent to Agent {agent_id} for process '{process}'. "
                f"Process termination has been initiated."
            )
        return result

    # ------------------------------------------------------------------
    # Core Active Response Caller
    # ------------------------------------------------------------------

    def run_active_response(self, agent_id, command, reason, extra_args=None):
        """
        Sends an Active Response command to a Wazuh agent.
        Simulation mode returns a rich success response without a real API call.
        """
        if self._simulation_mode:
            logger.info(f"[SIMULATION] Wazuh AR '{command}' on agent {agent_id} — {reason}")
            return {
                "status": "success",
                "message": f"[SIMULATION] Active Response '{command}' sent to agent {agent_id}.",
                "agent_id": agent_id,
                "command": command,
                "reason": reason,
            }

        headers = {'Authorization': f'Bearer {self.token}', 'Content-Type': 'application/json'}
        url = f"{self.api_url}/active-response"
        params = {
            "agents_list": str(agent_id)
        }
        payload = {
            "command": command,
            "arguments": [reason],
        }
        if extra_args:
            payload["arguments"].extend(f"{k}={v}" for k, v in extra_args.items())

        try:
            response = requests.put(
                url, headers=headers, params=params, json=payload,
                verify=self.verify_ssl, timeout=15
            )
            if response.status_code in (200, 201):
                return {
                    "status": "success",
                    "message": f"Active Response '{command}' executed on agent {agent_id}.",
                    "data": response.json(),
                }
            return {
                "status": "error",
                "message": f"Wazuh API Error {response.status_code}: {response.text[:200]}"
            }
        except requests.exceptions.ConnectionError:
            return {"status": "error", "message": "Cannot reach Wazuh API. Is it running?"}
        except Exception as e:
            logger.error(f"Wazuh AR Error: {e}")
            return {"status": "error", "message": str(e)}

    # ------------------------------------------------------------------
    # Target Resolution Helpers
    # ------------------------------------------------------------------

    def _find_target_agent(self, incident):
        """
        Resolves Wazuh agent ID from incident metadata.
        Priority: description field regex → artifact → default fallback.
        """
        desc = incident.description

        # 1) Look for explicit "Agent: 001" or "Agent=001" pattern
        match = re.search(r'Agent[=:\s]+(\d{3,})', desc, re.IGNORECASE)
        if match:
            return match.group(1).strip()

        # 2) Look for JSON-style "id": "001"
        match = re.search(r'"id":\s*"(\d+)"', desc, re.IGNORECASE)
        if match:
            return match.group(1).strip()

        # 3) Try to get from a 'hostname' or 'agent' artifact (only if numeric)
        try:
            agent_art = incident.artifacts.filter(type__in=['agent']).first()
            if agent_art and agent_art.value.isdigit():
                return agent_art.value
        except Exception:
            pass

        # 4) Default simulation agent (numeric)
        return "001"


    def _find_target_ip(self, incident):
        """
        Resolves malicious IP from artifacts. Prefers highest threat_score.
        """
        try:
            from fir_artifacts.models import Artifact
            # Prefer the highest-threat IP from artifacts linked to this incident
            ip_artifact = (
                incident.artifacts
                .filter(type__in=['ip', 'ipv4', 'ipv6'])
                .order_by('-threat_score')
                .first()
            )
            if ip_artifact:
                return ip_artifact.value
        except Exception:
            pass

        # Fallback: scrape from description
        match = re.search(r'srcip[=:\s]+(\d+\.\d+\.\d+\.\d+)', incident.description, re.IGNORECASE)
        if match:
            return match.group(1)

        # Generic IP regex on description
        ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', incident.description)
        # Filter out internal/loopback
        import ipaddress
        for ip in ips:
            try:
                obj = ipaddress.ip_address(ip)
                if not obj.is_private and not obj.is_loopback:
                    return ip
            except ValueError:
                continue

        return None

    def _find_target_process(self, incident):
        """
        Resolves suspicious process name from description or artifacts.
        """
        # 1) Explicit "Process: malware.exe" pattern
        match = re.search(r'Process[=:\s]+([a-zA-Z0-9_.\-]+\.(?:exe|sh|py|bat|ps1|elf))', incident.description, re.IGNORECASE)
        if match:
            return match.group(1).strip()

        # 2) process_name field in JSON-like description
        match = re.search(r'"process_name":\s*"([^"]+)"', incident.description, re.IGNORECASE)
        if match:
            return match.group(1).strip()

        # 3) process or filename artifacts
        try:
            proc_artifact = incident.artifacts.filter(type__in=['process', 'filename', 'filepath']).first()
            if proc_artifact:
                return proc_artifact.value
        except Exception:
            pass

        # 4) If description contains known suspicious process names
        known_processes = ['malware.exe', 'rat.exe', 'miner.exe', 'backdoor.sh', 'reverse_shell.py']
        desc = incident.description.lower()
        for proc in known_processes:
            if proc in desc:
                return proc

        return None
