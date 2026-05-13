import requests
from django.conf import settings


class WazuhClient:
    def __init__(self):
        self.base_url = getattr(settings, "WAZUH_API_URL", "").rstrip("/")
        self.indexer_url = getattr(settings, "WAZUH_INDEXER_URL", "https://127.0.0.1:9200").rstrip("/")
        self.username = getattr(settings, "WAZUH_INDEXER_USERNAME", "admin")
        self.password = getattr(settings, "WAZUH_INDEXER_PASSWORD", "SecretPassword")
        self.verify_ssl = getattr(settings, "WAZUH_INDEXER_VERIFY_SSL", True)
        self.index_pattern = getattr(settings, "WAZUH_INDEXER_INDEX_PATTERN", "wazuh-alerts-*")
        self.timeout = getattr(settings, "WAZUH_TIMEOUT_SECONDS", 20)
        self._token = None

    def _headers(self):
        headers = {"Content-Type": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def authenticate(self):
        if not self.base_url:
            raise RuntimeError("WAZUH_API_URL is not configured")
        url = f"{self.base_url}/security/user/authenticate"
        response = requests.get(
            url,
            auth=(getattr(settings, "WAZUH_API_USERNAME", "wazuh-wui"), getattr(settings, "WAZUH_API_PASSWORD", "MyS3cr37P450r.*-")),
            verify=getattr(settings, "WAZUH_VERIFY_SSL", False),
            timeout=self.timeout,
        )
        response.raise_for_status()
        data = response.json().get("data", {})
        token = data.get("token")
        if not token:
            raise RuntimeError("Unable to obtain Wazuh token")
        self._token = token
        return token

    def get_alerts(self, offset=0, limit=50):
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        url = f"{self.indexer_url}/{self.index_pattern}/_search"
        params = {"size": limit, "from": offset}

        response = requests.get(
            url,
            params=params,
            auth=(self.username, self.password),
            verify=self.verify_ssl,
            timeout=self.timeout,
        )
        response.raise_for_status()
        data = response.json()
        hits = data.get("hits", {}).get("hits", [])

        alerts = []
        for h in hits:
            alert = h.get("_source", {})
            alert["_id"] = h.get("_id")
            alerts.append(alert)
        return alerts
