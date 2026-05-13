from datetime import timedelta

from django.conf import settings
from django.utils import timezone

from incidents.models import (
    AnalystProfile,
    IncidentCoordination,
    IncidentEscalationLog,
)
from incidents.services.lifecycle import get_or_create_status, status_to_stage


def _escalation_target(incident, current_user=None):
    severity = (getattr(incident.severity, "name", "") or "").lower()
    
    # Critical always goes to Manager
    if severity == "critical":
        return AnalystProfile.TIER_MANAGER, "Critical severity override to SOC Management"

    # Hierarchy logic: Next tier up
    profile = getattr(current_user, 'analyst_profile', None) if current_user else None
    current_tier = profile.tier if profile else "T1"
    
    if current_tier == "T1":
        return AnalystProfile.TIER_T2, "Escalation from T1 to T2 for advanced analysis"
    if current_tier == "T2":
        return AnalystProfile.TIER_T3, "Escalation from T2 to T3 for expert resolution"
    if current_tier == "T3":
        return AnalystProfile.TIER_MANAGER, "Expert escalation to SOC Management"
        
    return AnalystProfile.TIER_T2, "General operational escalation"


def escalate_incident(incident, reason, triggered_by=None, sla_hours=0, automate=True):
    if automate and not getattr(settings, "SOC_AUTOMATION_ENABLED", True):
        return ""
    from_tier = ""
    primary = incident.coordination_entries.filter(is_active=True, is_primary=True).first()
    if primary and hasattr(primary.user, "analyst_profile"):
        from_tier = primary.user.analyst_profile.tier
    to_tier, default_reason = _escalation_target(incident, current_user=triggered_by)
    final_reason = reason or default_reason

    IncidentEscalationLog.objects.create(
        incident=incident,
        from_tier=from_tier,
        to_tier=to_tier,
        reason=final_reason,
        sla_hours=sla_hours,
        triggered_by=triggered_by,
        triggered_by_automation=automate,
    )
    incident.status = get_or_create_status("Escalated")
    incident.save(update_fields=["status"])
    return to_tier


def run_sla_escalation_checks():
    if not getattr(settings, "SOC_AUTOMATION_ENABLED", True):
        return 0
    now = timezone.now()
    incidents = IncidentCoordination.objects.filter(is_active=True).select_related("incident")
    escalated = 0
    for coord in incidents:
        incident = coord.incident
        severity = (getattr(incident.severity, "name", "") or "").lower()
        if severity == "critical":
            threshold_hours = 1
        elif severity == "high":
            threshold_hours = 4
        else:
            threshold_hours = 8
        if coord.last_activity_at and coord.last_activity_at < now - timedelta(hours=threshold_hours):
            escalate_incident(
                incident=incident,
                reason=f"SLA inactivity breach: no active update for {threshold_hours}h",
                triggered_by=None,
                sla_hours=threshold_hours,
                automate=True,
            )
            escalated += 1
    return escalated
