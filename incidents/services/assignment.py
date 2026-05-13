from django.contrib.auth.models import User
from django.db.models import Count, Q
from django.utils import timezone
from django.conf import settings

from incidents.models import (
    AnalystProfile,
    IncidentAssignmentDecision,
    IncidentCoordination,
    UserPresence,
)
from incidents.services.lifecycle import get_or_create_status, status_to_stage


SEVERITY_SCORE = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
}


def _tier_rank(profile):
    mapping = {
        AnalystProfile.TIER_T1: 1,
        AnalystProfile.TIER_T2: 2,
        AnalystProfile.TIER_T3: 3,
        AnalystProfile.TIER_MANAGER: 4,
    }
    return mapping.get(profile.tier, 1)


def _incident_required_tier(incident):
    severity_name = (getattr(incident.severity, "name", "") or "").lower()
    if severity_name == "critical":
        return 4
    if severity_name == "high":
        return 2
    return 1


def _specialization_score(profile, incident):
    category_name = (getattr(incident.category, "name", "") or "").lower()
    subject = (incident.subject or "").lower()
    tags = profile.specializations()
    if not tags:
        return 0
    score = 0
    for tag in tags:
        if tag in category_name:
            score += 2
        if tag in subject:
            score += 1
    return score


def rank_candidates(incident):
    profiles = (
        AnalystProfile.objects.filter(is_available=True, user__is_active=True)
        .select_related("user")
        .order_by("user__username")
    )
    if not profiles.exists():
        return []

    active_counts = dict(
        IncidentCoordination.objects.filter(is_active=True)
        .values("user")
        .annotate(c=Count("id"))
        .values_list("user", "c")
    )
    presence_map = {
        p.user_id: p
        for p in UserPresence.objects.filter(user_id__in=[p.user_id for p in profiles])
    }
    required_tier = _incident_required_tier(incident)
    severity_name = (getattr(incident.severity, "name", "") or "").lower()
    severity_weight = SEVERITY_SCORE.get(severity_name, 2)
    ranked = []
    for profile in profiles:
        load = active_counts.get(profile.user_id, 0)
        capacity = max(1, profile.max_active_incidents)
        load_ratio = load / capacity
        tier_bonus = 2 if _tier_rank(profile) >= required_tier else -3
        specialization_bonus = _specialization_score(profile, incident)
        presence = presence_map.get(profile.user_id)
        online_bonus = 1 if presence and presence.last_seen_at else 0
        score = (
            10
            - (load_ratio * 6)
            + (severity_weight * 0.3)
            + tier_bonus
            + specialization_bonus
            + online_bonus
        )
        ranked.append(
            {
                "user": profile.user,
                "profile": profile,
                "score": round(score, 3),
                "load": load,
                "capacity": capacity,
                "tier_bonus": tier_bonus,
                "specialization_bonus": specialization_bonus,
            }
        )
    ranked.sort(key=lambda r: (-r["score"], r["load"], r["user"].username))
    return ranked


def assign_incident(incident, triggered_by=None, automate=True):
    if automate and not getattr(settings, "SOC_AUTOMATION_ENABLED", True):
        return None
    ranked = rank_candidates(incident)
    if not ranked:
        return None

    selected = ranked[0]
    entry, _ = IncidentCoordination.objects.get_or_create(
        incident=incident, user=selected["user"]
    )
    entry.is_active = True
    entry.released_at = None
    entry.assigned_at = timezone.now()
    entry.assigned_by_automation = automate
    entry.assignment_reason = (
        f"score={selected['score']} load={selected['load']}/{selected['capacity']} "
        f"tier_bonus={selected['tier_bonus']} specialization_bonus={selected['specialization_bonus']}"
    )
    if not incident.coordination_entries.filter(is_active=True, is_primary=True).exists():
        entry.is_primary = True
    entry.save()
    if status_to_stage(incident.status) == "Open":
        assigned_status = get_or_create_status("Assigned")
        if assigned_status:
            incident.status = assigned_status
            incident.save(update_fields=["status"])

    IncidentAssignmentDecision.objects.create(
        incident=incident,
        analyst=selected["user"],
        triggered_by=triggered_by,
        score=selected["score"],
        reason=entry.assignment_reason,
        created_by_automation=automate,
    )
    return selected
