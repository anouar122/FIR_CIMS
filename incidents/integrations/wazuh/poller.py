from django.contrib.auth.models import User
from django.conf import settings
from django.utils import timezone

from incidents.integrations.wazuh.client import WazuhClient
from incidents.integrations.wazuh.mapper import normalize_alert, resolve_reference_objects
from incidents.models import Incident, IncidentAutomationState
from incidents.services.assignment import assign_incident
from incidents.services.lifecycle import get_or_create_status


SOURCE_NAME = "wazuh_poller"


def _service_user():
    user = User.objects.filter(is_superuser=True).order_by("id").first()
    if user:
        return user
    user = User.objects.filter(is_staff=True).order_by("id").first()
    if user:
        return user
    raise RuntimeError("No staff or superuser account found for Wazuh ingestion ownership")


def run_wazuh_poll(limit=50):
    if not getattr(settings, "SOC_AUTOMATION_ENABLED", True):
        return {"processed": 0, "created": 0, "cursor": "", "status": "disabled"}
    state, _ = IncidentAutomationState.objects.get_or_create(source=SOURCE_NAME)
    state.status = "running"
    state.save(update_fields=["status", "updated_at"])

    client = WazuhClient()
    alerts = client.get_alerts(limit=limit, offset=0)
    created = 0
    service_user = _service_user()
    cursor = state.last_cursor
    newest_cursor = cursor

    for alert in alerts:
        normalized = normalize_alert(alert)
        external_id = normalized["external_id"]
        if cursor and external_id and external_id <= cursor:
            continue
        if Incident.objects.filter(subject=normalized["subject"]).exists():
            continue
        category, severity, detection = resolve_reference_objects(normalized)
        incident = Incident.objects.create(
            subject=normalized["subject"],
            description=normalized["description"],
            category=category,
            detection=detection,
            severity=severity,
            is_incident=normalized["is_incident"],
            opened_by=service_user,
            status=get_or_create_status("Open", fallback_flag="initial"),
        )
        incident.refresh_artifacts()
        
        # Automatic Intelligence Enrichment
        from incidents.services.intel_hub import IntelligenceHub
        hub = IntelligenceHub()
        for artifact in incident.artifacts.all():
            hub.enrich_artifact(artifact)
            
        assign_incident(incident, triggered_by=service_user, automate=True)
        created += 1
        if external_id:
            newest_cursor = max(newest_cursor, external_id) if newest_cursor else external_id

    state.last_run_at = timezone.now()
    state.last_cursor = newest_cursor or state.last_cursor
    state.status = "idle"
    state.details = f"processed={len(alerts)} created={created}"
    state.save()
    return {"processed": len(alerts), "created": created, "cursor": state.last_cursor}
