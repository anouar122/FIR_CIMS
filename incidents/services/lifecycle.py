from incidents.models import IncidentStatus


CANONICAL_LIFECYCLE = (
    "Open",
    "Assigned",
    "In Progress",
    "Escalated",
    "Resolved",
    "Closed",
)

ALLOWED_TRANSITIONS = {
    "Open": {"Assigned", "In Progress", "Escalated"},
    "Assigned": {"In Progress", "Escalated", "Resolved"},
    "In Progress": {"Escalated", "Resolved"},
    "Escalated": {"In Progress", "Resolved", "Closed"},
    "Resolved": {"Closed", "In Progress"},
    "Closed": set(),
}


def status_to_stage(status):
    if not status:
        return "Open"

    name = (status.name or "").strip().lower()
    if name in {"open", "opened", "new"}:
        return "Open"
    if name in {"assigned"}:
        return "Assigned"
    if name in {"in progress", "investigating", "working"}:
        return "In Progress"
    if name in {"escalated"}:
        return "Escalated"
    if name in {"resolved", "mitigated"}:
        return "Resolved"
    if name in {"closed"} or status.flag == "final":
        return "Closed"
    return "In Progress"


def validate_transition(from_status, to_status):
    from_stage = status_to_stage(from_status)
    to_stage = status_to_stage(to_status)
    if from_stage == to_stage:
        return True
    return to_stage in ALLOWED_TRANSITIONS.get(from_stage, set())


def get_or_create_status(status_name, fallback_flag=None):
    status = IncidentStatus.objects.filter(name__iexact=status_name).first()
    if status:
        return status
    if fallback_flag:
        status = IncidentStatus.objects.filter(flag=fallback_flag).first()
        if status:
            return status
    return IncidentStatus.objects.first()
