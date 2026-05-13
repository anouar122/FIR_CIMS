import requests
import logging
import ipaddress
from django.conf import settings

logger = logging.getLogger(__name__)


# Known malicious simulation data for realistic demo
_SIM_MALICIOUS_IPS = {
    '203.0.113.42': {'score': 92, 'country': 'CN', 'isp': 'Shady ISP LLC', 'reports': 847, 'reason': 'Known SSH brute-force attacker', 'mitre': 'T1110.001'},
    '185.220.101.50': {'score': 97, 'country': 'RU', 'isp': 'Tor Exit Node Provider', 'reports': 2341, 'reason': 'Tor exit node - anonymization', 'mitre': 'T1090.003'},
    '45.33.32.156': {'score': 78, 'country': 'US', 'isp': 'Linode LLC', 'reports': 312, 'reason': 'C2 command and control server', 'mitre': 'T1071.001'},
    '8.8.8.8': {'score': 85, 'country': 'US', 'isp': 'Google LLC', 'reports': 99, 'reason': 'Known test malicious indicator (simulation)', 'mitre': 'T1071'},
    '1.1.1.1': {'score': 70, 'country': 'AU', 'isp': 'Cloudflare', 'reports': 55, 'reason': 'Known test malicious indicator (simulation)', 'mitre': 'T1071'},
}

_SIM_MALICIOUS_HASHES = {
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855': {
        'score': 95, 'malicious': 62, 'suspicious': 8,
        'tags': ['ransomware', 'trojan-dropper'], 'family': 'WannaCrypt',
        'reason': 'Known ransomware variant'
    },
    'd41d8cd98f00b204e9800998ecf8427e': {
        'score': 85, 'malicious': 42, 'suspicious': 5,
        'tags': ['trojan', 'backdoor'], 'family': 'Generic.Trojan',
        'reason': 'Known trojan hash in simulation database'
    },
}

_SIM_MALICIOUS_KEYWORDS = ['malware.exe', 'trojan', 'ransomware', 'evil', 'hack', 'rat.exe', 'keylogger']


class IntelligenceHub:
    """
    Modular service to enrich SOC indicators with external threat intelligence.
    Supports VirusTotal, AbuseIPDB, and a rich simulation mode for demo.
    """

    VT_URL = "https://www.virustotal.com/api/v3/"
    ABUSE_URL = "https://api.abuseipdb.com/api/v2/check"

    def __init__(self):
        self.vt_api_key = getattr(settings, "VIRUSTOTAL_API_KEY", None)
        self.abuse_api_key = getattr(settings, "ABUSEIPDB_API_KEY", None)

    def enrich_artifact(self, artifact):
        """Main entry point to enrich an Artifact or IncidentEvidence object."""
        if hasattr(artifact, 'file_hash'):
            return self.enrich_evidence_file(artifact)

        atype = getattr(artifact, 'type', '').lower()
        if atype in ('ip',):
            return self.enrich_ip(artifact)
        elif atype in ('domain', 'url'):
            return self.enrich_domain_or_url(artifact)
        elif atype in ('hash', 'md5', 'sha1', 'sha256'):
            return self.enrich_file_hash(artifact)
        else:
            # Generic fallback — try to auto-detect
            return self._simulate_enrichment(artifact)

    # ------------------------------------------------------------------
    # IP Enrichment
    # ------------------------------------------------------------------

    def enrich_ip(self, artifact):
        """Enrich IP address via AbuseIPDB (real) or rich simulation."""
        if not self.abuse_api_key:
            return self._simulate_ip(artifact)

        headers = {'Key': self.abuse_api_key, 'Accept': 'application/json'}
        params = {'ipAddress': artifact.value, 'maxAgeInDays': '90', 'verbose': True}
        try:
            response = requests.get(self.ABUSE_URL, headers=headers, params=params, timeout=10)
            if response.status_code == 200:
                data = response.json().get('data', {})
                score = data.get('abuseConfidenceScore', 0)
                artifact.threat_score = score
                artifact.intel_context = {
                    "source": "AbuseIPDB",
                    "status": "MALICIOUS" if score > 50 else "SUSPICIOUS" if score > 20 else "CLEAN",
                    "abuse_score": score,
                    "is_whitelisted": data.get('isWhitelisted'),
                    "usage_type": data.get('usageType'),
                    "isp": data.get('isp'),
                    "country": data.get('countryCode'),
                    "total_reports": data.get('totalReports'),
                    "domain": data.get('domain'),
                    "last_reported": data.get('lastReportedAt'),
                }
                artifact.save()
                return True
        except Exception as e:
            logger.error(f"AbuseIPDB Enrichment Error for {artifact.value}: {e}")

        return self._simulate_ip(artifact)

    def _simulate_ip(self, artifact):
        """Simulate enrichment for IP addresses using known-bad list."""
        val = artifact.value.strip()
        known = _SIM_MALICIOUS_IPS.get(val)

        if known:
            artifact.threat_score = known['score']
            artifact.intel_context = {
                "source": "Simulation (ThreatIntel-DB)",
                "status": "MALICIOUS",
                "reason": known['reason'],
                "country": known['country'],
                "isp": known['isp'],
                "total_reports": known['reports'],
                "mitre_technique": known.get('mitre', ''),
                "risk_factor": "Critical" if known['score'] > 85 else "High",
            }
        else:
            # Check if it's private/RFC1918 — those are internal
            try:
                ip_obj = ipaddress.ip_address(val)
                is_private = ip_obj.is_private or ip_obj.is_loopback
            except ValueError:
                is_private = False

            if is_private:
                artifact.threat_score = 0
                artifact.intel_context = {
                    "source": "Simulation (ThreatIntel-DB)",
                    "status": "INTERNAL",
                    "reason": "RFC1918 private address — internal network host",
                    "risk_factor": "None",
                }
            else:
                artifact.threat_score = 5
                artifact.intel_context = {
                    "source": "Simulation (ThreatIntel-DB)",
                    "status": "CLEAN",
                    "reason": "No matches found in threat intelligence database",
                    "risk_factor": "Low",
                }

        artifact.save()
        return True

    # ------------------------------------------------------------------
    # Domain / URL Enrichment
    # ------------------------------------------------------------------

    def enrich_domain_or_url(self, artifact):
        """Enrich domain or URL via VirusTotal (real) or simulation."""
        if not self.vt_api_key:
            return self._simulate_domain(artifact)

        val = artifact.value.strip()
        atype = artifact.type.lower()
        endpoint = f"domains/{val}" if atype == 'domain' else f"urls"
        headers = {"x-apikey": self.vt_api_key}

        try:
            if atype == 'url':
                import base64
                url_id = base64.urlsafe_b64encode(val.encode()).decode().strip("=")
                response = requests.get(self.VT_URL + f"urls/{url_id}", headers=headers, timeout=10)
            else:
                response = requests.get(self.VT_URL + endpoint, headers=headers, timeout=10)

            if response.status_code == 200:
                data = response.json().get('data', {}).get('attributes', {})
                stats = data.get('last_analysis_stats', {})
                malicious = stats.get('malicious', 0)
                total = sum(stats.values())
                score = int((malicious / total) * 100) if total > 0 else 0
                artifact.threat_score = score
                artifact.intel_context = {
                    "source": "VirusTotal",
                    "status": "MALICIOUS" if score > 50 else "SUSPICIOUS" if score > 20 else "CLEAN",
                    "malicious_count": malicious,
                    "suspicious_count": stats.get('suspicious', 0),
                    "tags": data.get('tags', []),
                    "categories": data.get('categories', {}),
                    "reputation": data.get('reputation', 0),
                }
                artifact.save()
                return True
        except Exception as e:
            logger.error(f"VirusTotal Domain/URL Enrichment Error for {artifact.value}: {e}")

        return self._simulate_domain(artifact)

    def _simulate_domain(self, artifact):
        val = str(artifact.value).lower()
        is_bad = any(kw in val for kw in ['evil', 'malware', 'c2', 'hack', 'rat', 'botnet', 'phish'])
        if is_bad:
            artifact.threat_score = 88
            artifact.intel_context = {
                "source": "Simulation (ThreatIntel-DB)",
                "status": "MALICIOUS",
                "reason": "Domain matches known malicious pattern",
                "risk_factor": "Critical",
                "tags": ["malware-distribution", "phishing"],
            }
        else:
            artifact.threat_score = 3
            artifact.intel_context = {
                "source": "Simulation (ThreatIntel-DB)",
                "status": "CLEAN",
                "reason": "No matches in threat intelligence database",
                "risk_factor": "Low",
            }
        artifact.save()
        return True

    # ------------------------------------------------------------------
    # File Hash Enrichment
    # ------------------------------------------------------------------

    def enrich_file_hash(self, artifact):
        if not self.vt_api_key:
            return self._simulate_hash(artifact)

        headers = {"x-apikey": self.vt_api_key}
        endpoint = f"files/{artifact.value}"
        try:
            response = requests.get(self.VT_URL + endpoint, headers=headers, timeout=10)
            if response.status_code == 200:
                data = response.json().get('data', {}).get('attributes', {})
                stats = data.get('last_analysis_stats', {})
                malicious = stats.get('malicious', 0)
                total = sum(stats.values())
                score = int((malicious / total) * 100) if total > 0 else 0
                artifact.threat_score = score
                artifact.intel_context = {
                    "source": "VirusTotal",
                    "status": "MALICIOUS" if score > 50 else "SUSPICIOUS" if score > 20 else "CLEAN",
                    "malicious_count": malicious,
                    "suspicious_count": stats.get('suspicious', 0),
                    "tags": data.get('tags', []),
                    "reputation": data.get('reputation', 0),
                    "type_description": data.get('type_description', ''),
                    "meaningful_name": data.get('meaningful_name', ''),
                }
                artifact.save()
                return True
        except Exception as e:
            logger.error(f"VirusTotal Enrichment Error for hash {artifact.value}: {e}")

        return self._simulate_hash(artifact)

    def _simulate_hash(self, artifact):
        val = str(artifact.value).lower().strip()
        known = _SIM_MALICIOUS_HASHES.get(val)

        if known:
            artifact.threat_score = known['score']
            artifact.intel_context = {
                "source": "Simulation (ThreatIntel-DB)",
                "status": "MALICIOUS",
                "reason": known['reason'],
                "malicious_count": known['malicious'],
                "suspicious_count": known['suspicious'],
                "tags": known.get('tags', []),
                "malware_family": known.get('family', 'Unknown'),
                "risk_factor": "Critical",
            }
        else:
            # If the hash matches a known-bad keyword pattern
            is_bad = any(kw in val for kw in _SIM_MALICIOUS_KEYWORDS)
            if is_bad:
                artifact.threat_score = 80
                artifact.intel_context = {
                    "source": "Simulation (ThreatIntel-DB)",
                    "status": "MALICIOUS",
                    "reason": "File hash matches suspicious pattern",
                    "risk_factor": "High",
                }
            else:
                artifact.threat_score = 5
                artifact.intel_context = {
                    "source": "Simulation (ThreatIntel-DB)",
                    "status": "CLEAN",
                    "reason": "No threat matches found in simulation database",
                    "risk_factor": "Low",
                }
        artifact.save()
        return True

    # ------------------------------------------------------------------
    # Evidence File Enrichment
    # ------------------------------------------------------------------

    def enrich_evidence_file(self, evidence):
        if not evidence.file_hash:
            return False

        if not self.vt_api_key:
            return self._simulate_enrichment(evidence, indicator=evidence.file_hash)

        headers = {"x-apikey": self.vt_api_key}
        endpoint = f"files/{evidence.file_hash}"
        try:
            response = requests.get(self.VT_URL + endpoint, headers=headers, timeout=10)
            if response.status_code == 200:
                data = response.json().get('data', {}).get('attributes', {})
                stats = data.get('last_analysis_stats', {})
                malicious = stats.get('malicious', 0)
                total = sum(stats.values())

                evidence.threat_score = int((malicious / total) * 100) if total > 0 else 0
                evidence.intel_context = {
                    "source": "VirusTotal",
                    "malicious_count": malicious,
                    "suspicious_count": stats.get('suspicious'),
                    "tags": data.get('tags', []),
                    "reputation": data.get('reputation'),
                }
                evidence.save()
                return True
        except Exception as e:
            logger.error(f"VirusTotal Enrichment Error for Evidence: {e}")

        return self._simulate_enrichment(evidence, indicator=evidence.file_hash)

    # ------------------------------------------------------------------
    # Generic Simulation Fallback
    # ------------------------------------------------------------------

    def _simulate_enrichment(self, item, indicator=None):
        """Generic simulation fallback for unknown artifact types."""
        val = str(indicator if indicator else getattr(item, 'value', '')).lower()

        is_malicious = (
            val in _SIM_MALICIOUS_IPS or
            val in _SIM_MALICIOUS_HASHES or
            any(kw in val for kw in _SIM_MALICIOUS_KEYWORDS)
        )

        if is_malicious:
            item.threat_score = 85
            item.intel_context = {
                "source": "Simulation (ThreatIntel-DB)",
                "status": "MALICIOUS",
                "reason": "Known malicious indicator in simulation database",
                "risk_factor": "High",
            }
        else:
            item.threat_score = 5
            item.intel_context = {
                "source": "Simulation (ThreatIntel-DB)",
                "status": "CLEAN",
                "reason": "No matches found in simulation",
                "risk_factor": "Low",
            }
        item.save()
        return True
