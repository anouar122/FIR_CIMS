from incidents.models import IncidentCategory, Label, SeverityChoice


def _severity_from_level(level):
    if level >= 15:
        return "Critical"
    if level >= 12:
        return "High"
    if level >= 7:
        return "Medium"
    return "Low"


def normalize_alert(alert):
    rule = alert.get("rule", {})
    level = int(rule.get("level", 1))
    source = alert.get("agent", {}).get("name", "unknown-agent")
    srcip = alert.get("data", {}).get("srcip") or alert.get("data", {}).get("src_ip")
    srcuser = alert.get("data", {}).get("srcuser") or alert.get("data", {}).get("dstuser")
    
    title = rule.get("description") or f"Wazuh alert from {source}"
    
    # Construct a more descriptive subject
    subject_parts = [f"[Wazuh] {title}"]
    if srcip:
        subject_parts.append(f"({srcip})")
    if srcuser:
        subject_parts.append(f"user:{srcuser}")
    
    # Map category based on Wazuh groups
    groups = rule.get("groups", [])
    category_name = "Security Assess."  # Default
    if any(g in groups for g in ["malware", "virus", "trojan"]):
        category_name = "Malware"
    elif any(g in groups for g in ["authentication_failed", "authentication_success", "sshd", "bruteforce"]):
        category_name = "Compromise"
    elif any(g in groups for g in ["vulnerability"]):
        category_name = "Vulnerability"
    elif any(g in groups for g in ["web", "attack"]):
        category_name = "Compromise"

    return {
        "external_id": str(alert.get("id") or alert.get("_id") or ""),
        "subject": " ".join(subject_parts),
        "description": (
            f"Wazuh rule={rule.get('id', 'N/A')} level={level}\n"
            f"Agent={source}\n"
            f"Source IP={srcip if srcip else 'N/A'}\n"
            f"Source User={srcuser if srcuser else 'N/A'}\n"
            f"Groups={', '.join(groups)}\n\n"
            f"--- Raw Alert ---\n"
            f"{str(alert)[:2000]}"
        ),
        "severity_name": _severity_from_level(level),
        "category_name": category_name,
        "detection_name": "SOC",
        "is_incident": level >= 5,
    }


def resolve_reference_objects(normalized):
    category = IncidentCategory.objects.filter(name__iexact=normalized["category_name"]).first()
    if not category:
        fallback_category = IncidentCategory.objects.first()
        if not fallback_category:
            raise RuntimeError(
                "At least one IncidentCategory must exist before Wazuh ingestion can run"
            )
        category = fallback_category
    severity = SeverityChoice.objects.filter(name__iexact=normalized["severity_name"]).first()
    if not severity:
        severity = SeverityChoice.objects.first()
    detection = Label.objects.filter(group__name="detection", name__iexact=normalized["detection_name"]).first()
    if not detection:
        detection = Label.objects.filter(group__name="detection").first()
    return category, severity, detection
