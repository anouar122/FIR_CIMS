# -*- coding: utf-8 -*-
from django.contrib.auth.forms import PasswordChangeForm
from django.contrib.auth.models import User
from django.contrib.sessions.models import Session

from incidents.models import (
    Incident,
    Comments,
    IncidentCoordination,
    IncidentHandoff,
    IncidentTeamMessage,
    UserPresence,
    Playbook,
    PlaybookStep,
    PlaybookExecution,
    AnalystShift,
    model_status_changed,
)
from incidents.models import Label, LabelGroup, Log, IncidentStatus, TimelineEvent
from incidents.models import Attribute, IncidentTemplate, Profile
from incidents.forms import IncidentForm, CommentForm

from incidents.authorization.decorator import authorization_required
from fir.config.base import INSTALLED_APPS
import importlib
import datetime

from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import user_passes_test
from fir.decorators import fir_auth_required

from django.http import HttpResponse, HttpResponseRedirect, JsonResponse
from django.shortcuts import get_object_or_404, render, redirect, resolve_url
from django.template import RequestContext
from django.template import Template

from django.core.exceptions import ObjectDoesNotExist, PermissionDenied
from django.urls.exceptions import NoReverseMatch
from django.forms.models import model_to_dict, modelform_factory
from django.utils.translation import gettext_lazy as _
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils import timezone
from django.conf import settings
from django.contrib import messages

import copy
from fir_artifacts import artifacts as libartifacts
from incidents.services.assignment import assign_incident
from incidents.services.escalation import escalate_incident
from incidents.services.lifecycle import validate_transition

APP_HOOKS = {}
COORDINATION_IDLE_MINUTES = 30

for app in INSTALLED_APPS:
    if app.startswith("fir_"):
        app_name = app[4:]
        try:
            h = importlib.import_module("{}.hooks".format(app))
            APP_HOOKS[app_name] = h.hooks
        except ImportError:
            pass


# helper =========================================================

def is_incident_handler(user):
    return user.has_perm("incidents.handle_incidents", obj=Incident)

def is_incident_reporter(user):
    return user.has_perm("incidents.handle_incidents", obj=Incident) or user.has_perm(
        "incidents.report_events", obj=Incident
    )

def is_incident_viewer(user):
    return user.has_perm("incidents.view_incidents", obj=Incident) or user.has_perm(
        "incidents.report_events", obj=Incident
    )


def can_view_audit_log(user):
    if not user.is_authenticated:
        return False
    if user.is_staff:
        return True
    return user.groups.filter(name__in=["SOC_T3_Manager", "SOC_Manager"]).exists()

comment_permissions = ["incidents.handle_incidents"]
if getattr(settings, "INCIDENT_VIEWER_CAN_COMMENT", False):
    comment_permissions.append("incidents.view_incidents")


# login / logout =================================================

def user_login(request):
    if request.method == "POST":
        username = request.POST["username"]
        password = request.POST["password"]
        redirect_to = request.POST.get("next", request.GET.get("next", ""))

        if not url_has_allowed_host_and_scheme(
            url=redirect_to, allowed_hosts=request.get_host()
        ):
            redirect_to = resolve_url(settings.LOGIN_REDIRECT_URL)
        try:
            redirect_to = redirect(redirect_to)
        except NoReverseMatch:
            redirect_to = redirect(resolve_url(settings.LOGIN_REDIRECT_URL))

        user = authenticate(username=username, password=password, request=request)
        if user is not None:
            if not request.POST.get("remember", None):
                request.session.set_expiry(0)
            try:
                Profile.objects.get(user=user)
            except ObjectDoesNotExist:
                profile = Profile()
                profile.user = user
                profile.hide_closed = False
                profile.incident_number = 50
                profile.save()

            if user.is_active:
                login(request, user)
                init_session(request)
                return redirect_to
            else:
                return HttpResponse("Account disabled")
        else:
            return render(request, "incidents/login.html", {"error": "error"})
    else:
        return render(request, "incidents/login.html")


def user_logout(request):
    logout(request)
    request.session.flush()
    if settings.LOGOUT_REDIRECT_URL is not None:
        return redirect(settings.LOGOUT_REDIRECT_URL)
    return redirect("/login/")


def init_session(request):
    request.session["incident_templates"] = list(
        IncidentTemplate.objects.exclude(name="default").values("name")
    )
    request.session["has_incident_templates"] = (
        len(request.session["incident_templates"]) > 0
    )
    request.session["can_report_event"] = request.user.has_perm(
        "incidents.handle_incidents", obj=Incident
    ) or request.user.has_perm("incidents.report_events", obj=Incident)


# incidents =======================================================

@fir_auth_required
@authorization_required("incidents.view_incidents", Incident, view_arg="incident_id")
def followup(request, incident_id, authorization_target=None):
    if authorization_target is None:
        i = get_object_or_404(
            Incident.authorization.for_user(
                request.user, ["incidents.view_incidents", "incidents.handle_incidents"]
            ),
            pk=incident_id,
        )
    else:
        i = authorization_target

    # Save comment directly, ensuring required fields are always set.
    if request.method == "POST":
        comment_text = request.POST.get('comment', '').strip()
        action_id = request.POST.get('action', None)

        if comment_text:
            comment = Comments()
            comment.incident = i
            comment.opened_by = request.user
            comment.comment = comment_text

            default_action = Label.objects.filter(group__name="action").first()
            if default_action is None:
                action_group, _ = LabelGroup.objects.get_or_create(name="action")
                default_action, _ = Label.objects.get_or_create(
                    name="Info", defaults={"group": action_group}
                )

            # action_id cannot be null for the Comments model.
            # Some forms send a label ID, others send a label name.
            if action_id:
                try:
                    if str(action_id).isdigit():
                        comment.action = Label.objects.get(pk=int(action_id))
                    else:
                        comment.action = Label.objects.get(
                            group__name="action", name=action_id
                        )
                except (Label.DoesNotExist, ValueError, TypeError):
                    comment.action = default_action
            else:
                comment.action = default_action

            comment.save()
            for target_status in IncidentStatus.objects.all():
                if comment.action == target_status.associated_action:
                    if validate_transition(i.status, target_status):
                        previous_status = i.status
                        i.status = target_status
                        i.save(update_fields=["status"])
                        if previous_status != target_status:
                            model_status_changed.send(
                                sender=Incident,
                                instance=i,
                                previous_status=previous_status,
                            )
                    else:
                        messages.error(
                            request,
                            "Action was saved as comment but status transition is not allowed by lifecycle policy.",
                        )
                    break
            if comment.action and comment.action.name.lower() == "escalated":
                # Respectful escalation: Use the actual comment as the reason
                escalate_reason = comment.comment or "Manual escalation via incident follow-up"
                escalate_incident(
                    incident=i,
                    reason=escalate_reason,
                    triggered_by=request.user,
                    automate=False,
                )
            IncidentCoordination.objects.filter(
                incident=i, user=request.user, is_active=True
            ).update(last_activity_at=timezone.now())

        return redirect(f"/incidents/{incident_id}/#comments")

    comments = i.comments_set.all().order_by("date")
    return render(
        request,
        "incidents/followup.html",
        {
            "incident": i,
            "comments": comments,
            "incident_show_id": getattr(settings, "INCIDENT_SHOW_ID", False),
        },
    )


@fir_auth_required
@user_passes_test(is_incident_viewer)
def incident_display(request, is_incident=False, is_search=False):
    query_string = request.GET.get("q", "").strip()
    if is_search and not query_string:
        return redirect("incidents:index")
    params = {
        "incident_view": is_incident,
        "query_string": query_string,
        "incident_show_id": getattr(settings, "INCIDENT_SHOW_ID", False),
        "incident_id_prefix": getattr(settings, "INCIDENT_ID_PREFIX", ""),
        "final_status": IncidentStatus.objects.filter(flag="final"),
    }
    return render(request, "events/index-all.html", params)


@fir_auth_required
@authorization_required("incidents.view_incidents", Incident, view_arg="incident_id")
def details(request, incident_id, authorization_target=None):
    if authorization_target is None:
        i = get_object_or_404(
            Incident.authorization.for_user(
                request.user, ["incidents.view_incidents", "incidents.handle_incidents"]
            ),
            pk=incident_id,
        )
    else:
        i = authorization_target

    form = CommentForm()
    if not request.user.has_perm("incidents.handle_incidents", obj=i):
        form.fields["action"].queryset = Label.objects.filter(
            group__name="action"
        ).exclude(name__in=["Closed", "Opened", "Blocked"])

    artifacts, artifacts_count, correlated_count = libartifacts.all_for_object(
        i, user=request.user
    )

    valid_attributes = i.category.validattribute_set.all()
    attributes = i.attribute_set.all()
    comments = i.comments_set.all().order_by("date")
    active_workers = i.coordination_entries.filter(is_active=True).select_related("user")
    inactive_workers = i.coordination_entries.filter(is_active=False).select_related("user")[:10]
    my_coordination = i.coordination_entries.filter(user=request.user).first()
    current_primary = active_workers.filter(is_primary=True).first()
    stale_before = timezone.now() - datetime.timedelta(minutes=COORDINATION_IDLE_MINUTES)
    stale_active_workers = active_workers.filter(last_activity_at__lt=stale_before)
    idle_soc_users = (
        User.objects.filter(groups__name__startswith="SOC_")
        .exclude(incident_work__is_active=True)
        .distinct()
        .order_by("username")
    )
    team_messages = i.team_messages.select_related("user")[:50]
    handoffs = i.handoffs.select_related("from_user", "to_user")[:30]
    handoff_targets = (
        User.objects.filter(groups__name__startswith="SOC_")
        .exclude(id=request.user.id)
        .distinct()
        .order_by("username")
    )

    # Playbook Context (SOAR Enhancement)
    playbook = None
    playbook_steps = []
    if i.category and hasattr(i.category, 'playbook'):
        playbook = i.category.playbook
        steps = playbook.steps.all()
        executions = {e.step_id: e for e in i.playbook_executions.all()}
        for s in steps:
            playbook_steps.append({
                "step": s,
                "execution": executions.get(s.id)
            })

    # SOC Tier-based Engagement Permission
    # Real SOC rule: a lower-tier analyst cannot self-assign on an incident
    # that is actively owned by a higher-tier analyst, unless it is unassigned.
    def _get_tier_rank(user):
        if user.is_superuser or user.is_staff:
            return 4
        profile = getattr(user, 'analyst_profile', None)
        if not profile:
            return 0
        return {"T1": 1, "T2": 2, "T3": 3, "MANAGER": 4}.get(profile.tier, 0)

    my_tier_rank = _get_tier_rank(request.user)
    # Find the highest tier of the currently active workforce
    highest_active_tier = 0
    for worker in active_workers:
        if worker.user != request.user:
            highest_active_tier = max(highest_active_tier, _get_tier_rank(worker.user))
    # A user CAN engage if:
    #  - there's nobody actively working it yet, OR
    #  - they are already engaged, OR
    #  - their tier rank >= the highest active analyst tier
    can_engage = (
        not active_workers.exists()
        or (my_coordination and my_coordination.is_active)
        or my_tier_rank >= highest_active_tier
    )
    can_take_lead = my_tier_rank >= highest_active_tier or request.user.is_superuser

    return render(
        request,
        "incidents/details.html",
        {
            "incident": i,
            "event": i,
            "comment_form": form,
            "correlated_count": correlated_count,
            "artifacts_count": artifacts_count,
            "artifacts": artifacts,
            "attributes": attributes,
            "valid_attributes": valid_attributes,
            "comments": comments,
            "active_workers": active_workers,
            "inactive_workers": inactive_workers,
            "my_coordination": my_coordination,
            "current_primary": current_primary,
            "stale_active_workers": stale_active_workers,
            "idle_soc_users": idle_soc_users,
            "team_messages": team_messages,
            "handoffs": handoffs,
            "handoff_targets": handoff_targets,
            "playbook": playbook,
            "playbook_steps": playbook_steps,
            "coordination_idle_minutes": COORDINATION_IDLE_MINUTES,
            "incident_show_id": getattr(settings, "INCIDENT_SHOW_ID", False),
            "status": IncidentStatus.objects.all(),
            "can_engage": can_engage,
            "can_take_lead": can_take_lead,
        }
    )

@fir_auth_required
@authorization_required("incidents.view_incidents", Incident, view_arg="incident_id")
def get_comments_json(request, incident_id, authorization_target=None):
    if authorization_target is None:
        i = get_object_or_404(
            Incident.authorization.for_user(
                request.user, ["incidents.view_incidents", "incidents.handle_incidents"]
            ),
            pk=incident_id,
        )
    else:
        i = authorization_target

    comments = i.comments_set.all().order_by("date")
    data = []
    for c in comments:
        data.append({
            "id": c.id,
            "user": c.opened_by.username,
            "comment": c.comment,
            "date": c.date.strftime("%b %d, %H:%M"),
            "action": c.action.name if c.action else None
        })
    return JsonResponse({"comments": data})

@fir_auth_required
def incident_correlation_graph(request, incident_id):
    """API endpoint to fetch graph data for a specific incident."""
    incident = get_object_or_404(Incident, pk=incident_id)
    from incidents.services.correlation_engine import CorrelationEngine
    engine = CorrelationEngine()
    data = engine.get_correlation_graph_data(incident)
    return JsonResponse(data)


@fir_auth_required
@authorization_required("incidents.handle_incidents", Incident, view_arg="incident_id")
def set_coordination_status(request, incident_id, authorization_target=None):
    if request.method != "POST":
        return redirect("incidents:details", incident_id=incident_id)
    incident = authorization_target
    action = request.POST.get("coordination_action", "claim")
    force_primary = request.POST.get("force_primary", "") == "1"
    handoff_note = request.POST.get("handoff_note", "").strip()

    entry, _ = IncidentCoordination.objects.get_or_create(
        incident=incident, user=request.user
    )
    if action == "release":
        entry.is_active = False
        was_primary = entry.is_primary
        entry.is_primary = False
        entry.released_at = timezone.now()
        if handoff_note:
            entry.handoff_note = handoff_note
        entry.save()
        if was_primary:
            replacement = incident.coordination_entries.filter(is_active=True).exclude(
                user=request.user
            ).order_by("claimed_at").first()
            if replacement:
                replacement.is_primary = True
                replacement.save(update_fields=["is_primary", "last_activity_at"])
        messages.success(request, "You are no longer marked as actively working this incident.")
    else:
        # --- REAL SOC ENGAGEMENT GATE ---
        # A lower-tier analyst CANNOT self-assign to an incident
        # where a higher-tier analyst is actively working.
        from incidents.models import AnalystProfile

        def get_tier_val(user):
            if user.is_superuser or user.is_staff: return 4
            profile = getattr(user, 'analyst_profile', None)
            if not profile: return 0
            return {"T1": 1, "T2": 2, "T3": 3, "Manager": 4, "MANAGER": 4}.get(profile.tier, 0)

        my_tier = get_tier_val(request.user)
        # Find highest-tier currently active worker (excluding self)
        highest_active = 0
        for w in incident.coordination_entries.filter(is_active=True).exclude(user=request.user).select_related('user'):
            highest_active = max(highest_active, get_tier_val(w.user))

        if highest_active > 0 and my_tier < highest_active:
            messages.error(
                request,
                f"Access Denied: You cannot engage on this incident — a Tier-{highest_active} analyst is already active. "
                f"Request a handoff or wait until the incident is escalated to your tier."
            )
            return redirect("incidents:details", incident_id=incident.id)

        entry.is_active = True
        entry.released_at = None
        entry.last_activity_at = timezone.now()
        current_primary = incident.coordination_entries.filter(
            is_active=True, is_primary=True
        ).exclude(user=request.user).first()
        if force_primary and current_primary:
            lead_tier = get_tier_val(current_primary.user)
            idle_threshold = timezone.now() - timezone.timedelta(minutes=30)
            is_lead_idle = current_primary.last_activity_at < idle_threshold if current_primary.last_activity_at else True
            if my_tier < lead_tier and not is_lead_idle:
                messages.error(request, f"Access Denied: You cannot take lead from {current_primary.user.username} (Higher Tier). Request a handoff or wait for idleness.")
                return redirect("incidents:details", incident_id=incident.id)
            current_primary.is_primary = False
            current_primary.save(update_fields=["is_primary", "last_activity_at"])
        if force_primary or not current_primary:
            entry.is_primary = True
        elif not entry.is_primary:
            entry.is_primary = False
        if handoff_note:
            entry.handoff_note = handoff_note
        entry.save()
        messages.success(request, "You are now marked as actively working this incident.")

    return redirect("incidents:details", incident_id=incident_id)


@fir_auth_required
@authorization_required("incidents.view_incidents", Incident, view_arg="incident_id")
def post_team_message(request, incident_id, authorization_target=None):
    if request.method != "POST":
        return redirect("incidents:details", incident_id=incident_id)
    incident = authorization_target
    message_text = request.POST.get("team_message", "").strip()
    if not message_text:
        messages.error(request, "Message cannot be empty.")
        return redirect("incidents:details", incident_id=incident_id)

    IncidentTeamMessage.objects.create(
        incident=incident,
        user=request.user,
        message=message_text,
    )
    IncidentCoordination.objects.filter(
        incident=incident, user=request.user, is_active=True
    ).update(last_activity_at=timezone.now())
    messages.success(request, "Team message posted.")
    return redirect("incidents:details", incident_id=incident_id)


@fir_auth_required
@authorization_required("incidents.handle_incidents", Incident, view_arg="incident_id")
def create_handoff(request, incident_id, authorization_target=None):
    if request.method != "POST":
        return redirect("incidents:details", incident_id=incident_id)
    incident = authorization_target
    to_user_id = request.POST.get("to_user")
    note = request.POST.get("handoff_request_note", "").strip()

    if not to_user_id or not str(to_user_id).isdigit():
        messages.error(request, "Select a valid recipient for handoff.")
        return redirect("incidents:details", incident_id=incident_id)
    if not note:
        messages.error(request, "Handoff note is required.")
        return redirect("incidents:details", incident_id=incident_id)

    to_user = get_object_or_404(User, pk=int(to_user_id))
    
    from incidents.services.handover_service import HandoverService
    service = HandoverService()
    service.request_handoff(incident, request.user, to_user, note)
    
    messages.success(request, f"AI-Assisted Handoff request sent to {to_user.username}. Continuity summary generated.")
    return redirect("incidents:details", incident_id=incident_id)


@fir_auth_required
@authorization_required("incidents.view_incidents", Incident, view_arg="incident_id")
def update_handoff_status(request, incident_id, handoff_id, authorization_target=None):
    if request.method != "POST":
        return redirect("incidents:details", incident_id=incident_id)
    incident = authorization_target
    handoff = get_object_or_404(IncidentHandoff, pk=handoff_id, incident=incident)
    new_status = request.POST.get("status", "").strip()
    allowed = {
        IncidentHandoff.STATUS_ACCEPTED,
        IncidentHandoff.STATUS_REJECTED,
        IncidentHandoff.STATUS_COMPLETED,
    }
    if new_status not in allowed:
        messages.error(request, "Invalid handoff status.")
        return redirect("incidents:details", incident_id=incident_id)
    if request.user != handoff.to_user and request.user != handoff.from_user and not request.user.groups.filter(name="SOC_T3_Manager").exists():
        messages.error(request, "You cannot update this handoff.")
        return redirect("incidents:details", incident_id=incident_id)

    handoff.status = new_status
    if new_status in {IncidentHandoff.STATUS_ACCEPTED, IncidentHandoff.STATUS_COMPLETED}:
        handoff.resolved_at = timezone.now()
    else:
        handoff.resolved_at = timezone.now()
    handoff.save()

    if new_status == IncidentHandoff.STATUS_ACCEPTED:
        target_entry, _ = IncidentCoordination.objects.get_or_create(
            incident=incident, user=handoff.to_user
        )
        target_entry.is_active = True
        target_entry.released_at = None
        target_entry.last_activity_at = timezone.now()
        target_entry.save()
    messages.success(request, "Handoff status updated.")
    return redirect("incidents:details", incident_id=incident_id)


from incidents.services.smart_matching import suggest_best_analyst

@fir_auth_required
@user_passes_test(is_incident_viewer)
def coordination_dashboard(request):
    stale_before = timezone.now() - datetime.timedelta(minutes=COORDINATION_IDLE_MINUTES)
    allowed_thresholds = [5, 10, 15, 30]
    try:
        online_threshold_minutes = int(request.GET.get("online_threshold", 5))
    except (TypeError, ValueError):
        online_threshold_minutes = 5
    if online_threshold_minutes not in allowed_thresholds:
        online_threshold_minutes = 5
    online_before = timezone.now() - datetime.timedelta(minutes=online_threshold_minutes)
    
    # Get unassigned incidents to suggest matches
    unassigned_incidents = Incident.objects.filter(coordination_entries__isnull=True).order_by('-date')[:10]

    active_entries = (
        IncidentCoordination.objects.filter(is_active=True)
        .select_related("incident", "user")
        .order_by("incident_id", "claimed_at")
    )

    incident_rows = []
    by_incident = {}
    for entry in active_entries:
        by_incident.setdefault(entry.incident_id, {"incident": entry.incident, "workers": []})
        by_incident[entry.incident_id]["workers"].append(entry)
    
    # Add active incidents
    for _, data in by_incident.items():
        workers = data["workers"]
        primary = next((w for w in workers if w.is_primary), None)
        stale_workers = [w for w in workers if w.last_activity_at < stale_before]
        incident_rows.append(
            {
                "incident": data["incident"],
                "workers": workers,
                "primary": primary,
                "stale_workers": stale_workers,
                "best_match": suggest_best_analyst(data["incident"])
            }
        )
    
    # Also add unassigned ones to the rows
    for inc in unassigned_incidents:
        if inc.id not in by_incident:
             incident_rows.append({
                "incident": inc,
                "workers": [],
                "primary": None,
                "stale_workers": [],
                "best_match": suggest_best_analyst(inc)
             })

    idle_soc_users = (
        User.objects.filter(groups__name__startswith="SOC_")
        .exclude(incident_work__is_active=True)
        .distinct()
        .order_by("username")
    )

    active_sessions = Session.objects.filter(expire_date__gt=timezone.now())
    logged_in_user_ids = set()
    for session in active_sessions:
        uid = session.get_decoded().get("_auth_user_id")
        if uid:
            logged_in_user_ids.add(int(uid))

    soc_users = (
        User.objects.filter(groups__name__startswith="SOC_")
        .prefetch_related("groups")
        .distinct()
        .order_by("username")
    )
    presence_map = {
        p.user_id: p
        for p in UserPresence.objects.filter(user__in=soc_users)
    }
    active_count_map = {
        user.id: user.incident_work.filter(is_active=True).count()
        for user in soc_users
    }
    soc_roster = []
    for user in soc_users:
        presence = presence_map.get(user.id)
        last_seen_at = getattr(presence, "last_seen_at", None)
        is_online = bool(last_seen_at and last_seen_at >= online_before)
        role_names = list(user.groups.values_list("name", flat=True))
        tier = "Other"
        if any("SOC_T1" in g for g in role_names):
            tier = "T1"
        elif any("SOC_T2" in g for g in role_names):
            tier = "T2"
        elif any("SOC_T3" in g for g in role_names):
            tier = "T3"
        soc_roster.append(
            {
                "user": user,
                "groups": role_names,
                "tier": tier,
                "is_logged_in": user.id in logged_in_user_ids,
                "is_online": is_online,
                "last_seen_at": last_seen_at,
                "last_login": user.last_login,
                "last_page": getattr(presence, "last_page", ""),
                "active_incidents_count": active_count_map.get(user.id, 0),
            }
        )
    
    # Safe Tier Detection for Current User
    current_profile = getattr(request.user, 'analyst_profile', None)
    current_user_tier = current_profile.tier if current_profile else "Guest"

    # Management Metrics (C2)
    now = timezone.now()
    mtta_list = []
    total_capacity = sum(u.analyst_profile.max_active_incidents for u in soc_users if hasattr(u, 'analyst_profile'))
    total_load = sum(u.analyst_profile.current_workload for u in soc_users if hasattr(u, 'analyst_profile'))
    
    # Calculate MTTA for incidents opened in the last 24h
    recent_incidents = Incident.objects.filter(date__gte=now - datetime.timedelta(hours=24))
    for inc in recent_incidents:
        if inc.acknowledged_at:
            mtta_list.append((inc.acknowledged_at - inc.date).total_seconds() / 60.0)
    
    avg_mtta = sum(mtta_list) / len(mtta_list) if mtta_list else 0
    capacity_percent = (total_load / total_capacity * 100) if total_capacity > 0 else 0

    return render(
        request,
        "incidents/coordination_dashboard.html",
        {
            "incident_rows": incident_rows,
            "idle_soc_users": idle_soc_users,
            "soc_roster": soc_roster,
            "coordination_idle_minutes": COORDINATION_IDLE_MINUTES,
            "online_threshold_minutes": online_threshold_minutes,
            "online_threshold_options": allowed_thresholds,
            "current_user_tier": current_user_tier,
            "avg_mtta": round(avg_mtta, 1),
            "capacity_percent": round(capacity_percent, 1),
            "total_load": total_load,
            "total_capacity": total_capacity,
            "gold_count": Incident.objects.filter(mttr_tier='GOLD').count(),
            "silver_count": Incident.objects.filter(mttr_tier='SILVER').count(),
            "bronze_count": Incident.objects.filter(mttr_tier='BRONZE').count(),
        },
    )


@fir_auth_required
@user_passes_test(is_incident_reporter)
def new_event(request):
    if request.method == "POST":
        form = IncidentForm(request.POST, for_user=request.user)
        if form.is_valid():
            i = form.save(commit=False)
            if not form.cleaned_data["is_major"]:
                i.is_major = form.cleaned_data["category"].is_major
            if i.is_major:
                i.is_incident = True
            i.opened_by = request.user
            i.save()
            form.save_m2m()
            assign_incident(i, triggered_by=request.user, automate=True)
            i.refresh_main_business_lines()
            i.done_creating()
            if i.is_incident:
                return redirect("incidents:details", incident_id=i.id)
            else:
                return redirect("events:details", incident_id=i.id)
    else:
        template = request.GET.get("template", "default")
        try:
            template = IncidentTemplate.objects.get(name=template)
            data = model_to_dict(template)
            data["description"] = Template(data["description"]).render(
                RequestContext(request)
            )
        except ObjectDoesNotExist:
            data = {}
        form = IncidentForm(initial=data, for_user=request.user)

    return render(request, "events/new.html", {"form": form, "mode": "new"})


@fir_auth_required
@authorization_required("incidents.handle_incidents", Incident, view_arg="incident_id")
def edit_incident(request, incident_id, authorization_target=None):
    if authorization_target is None:
        i = get_object_or_404(
            Incident.authorization.for_user(request.user, "incidents.handle_incidents"),
            pk=incident_id,
        )
    else:
        i = authorization_target
    starred = i.is_starred

    if request.method == "POST":
        previous_incident = copy.copy(i)
        form = IncidentForm(request.POST, instance=i, for_user=request.user)
        if form.is_valid():
            proposed_status = form.cleaned_data.get("status")
            if proposed_status and not validate_transition(i.status, proposed_status):
                form.add_error(
                    "status",
                    _(
                        "Invalid lifecycle transition. Allowed flow is Open -> Assigned -> In Progress -> Escalated -> Resolved -> Closed."
                    ),
                )
                return render(request, "events/new.html", {"i": i, "form": form, "mode": "edit"})
            Comments.create_diff_comment(previous_incident, form.cleaned_data, request.user)
            form.save()
            if previous_incident.status != form.cleaned_data["status"]:
                model_status_changed.send(
                    sender=Incident,
                    instance=i,
                    previous_status=previous_incident.status,
                )
            i.refresh_main_business_lines()
            i.is_starred = starred
            i.save()
            i.done_updating()
            if i.is_incident:
                return redirect("incidents:details", incident_id=i.id)
            else:
                return redirect("events:details", incident_id=i.id)
    else:
        form = IncidentForm(instance=i, for_user=request.user)

    return render(request, "events/new.html", {"i": i, "form": form, "mode": "edit"})


@fir_auth_required
@authorization_required("incidents.handle_incidents", Incident, view_arg="incident_id")
def delete_incident(request, incident_id, authorization_target=None):
    if request.method == "POST":
        if authorization_target is None:
            i = get_object_or_404(
                Incident.authorization.for_user(request.user, "incidents.handle_incidents"),
                pk=incident_id,
            )
        else:
            i = authorization_target
        msg = "Incident '%s' deleted." % i.subject
        i.delete()
        return HttpResponse(msg)
    else:
        return redirect("incidents:index")


@fir_auth_required
@user_passes_test(is_incident_viewer)
def event_index(request):
    return index(request, False)


@fir_auth_required
@user_passes_test(is_incident_viewer)
def dashboard_main(request):
    params = {
        "is_dashboard": True,
        "incident_show_id": getattr(settings, "INCIDENT_SHOW_ID", False),
        "incident_id_prefix": getattr(settings, "INCIDENT_ID_PREFIX", ""),
        "initial_status": IncidentStatus.objects.get(flag="initial"),
        "final_status": IncidentStatus.objects.filter(flag="final"),
        "status": IncidentStatus.objects.all(),
    }
    return render(request, "dashboard/index.html", params)


@fir_auth_required
def user_profile(request):
    user_fields = []
    if settings.USER_SELF_SERVICE.get("CHANGE_EMAIL", True):
        user_fields.append("email")
    if settings.USER_SELF_SERVICE.get("CHANGE_NAMES", True):
        user_fields.extend(("first_name", "last_name"))
    if len(user_fields):
        user_form = modelform_factory(User, fields=user_fields)
    else:
        user_form = False
    if settings.USER_SELF_SERVICE.get("CHANGE_PROFILE", True):
        profile_form = modelform_factory(Profile, exclude=("user",))
    else:
        profile_form = False
    if request.method == "POST":
        post_data = request.POST.dict()
        if user_form:
            user_data = {field: post_data[field] for field in user_fields if field in post_data}
            user_form = user_form(user_data, instance=request.user)
            if user_form.is_valid():
                user_form.save()
        if profile_form:
            profile_data = {
                field: post_data[field]
                for field in profile_form.base_fields.keys()
                if field in post_data
            }
            profile_form = profile_form(profile_data, instance=request.user.profile)
            if profile_form.is_valid():
                profile_form.save()
    else:
        if user_form:
            user_form = user_form(instance=request.user)
        if profile_form:
            profile_form = profile_form(instance=request.user.profile)
    if settings.USER_SELF_SERVICE.get("CHANGE_PASSWORD", True):
        password_form = PasswordChangeForm(request.user)
    else:
        password_form = False

    oidc_enabled = (
        "fir_auth_oidc.backend.ClaimMappingOIDCAuthenticationBackend"
        in settings.AUTHENTICATION_BACKENDS
    )
    return render(
        request,
        "user/profile.html",
        {
            "user_form": user_form,
            "profile_form": profile_form,
            "password_form": password_form,
            "oidc_enabled": oidc_enabled,
        },
    )


# ============================================================================
# MASTER THESIS ENHANCEMENT
# ============================================================================

from django.contrib.auth.decorators import login_required
from incidents.models import EnhancedEvidence
from incidents.forms_evidence import EnhancedEvidenceForm


@login_required
def upload_evidence(request, incident_id):
    incident = get_object_or_404(Incident, pk=incident_id)
    if not incident.has_perm(request.user, "incidents.handle_incidents"):
        messages.error(request, "You don't have permission to upload evidence.")
        return redirect('incidents:details', incident_id=incident_id)
    if request.method == 'POST':
        form = EnhancedEvidenceForm(request.POST, request.FILES)
        if form.is_valid():
            evidence = form.save(commit=False)
            evidence.incident = incident
            evidence.uploaded_by = request.user
            evidence.save()
            messages.success(request, f'✅ Evidence "{evidence.filename}" uploaded successfully! Hash: {evidence.file_hash[:16]}...')
            return redirect('incidents:details', incident_id=incident_id)
        else:
            messages.error(request, 'Error uploading evidence. Please check the form.')
    return redirect('incidents:details', incident_id=incident_id)


@login_required
def verify_evidence(request, evidence_id):
    evidence = get_object_or_404(EnhancedEvidence, pk=evidence_id)
    incident = evidence.incident
    if not incident.has_perm(request.user, "incidents.handle_incidents"):
        messages.error(request, "You don't have permission to verify evidence.")
        return redirect('incidents:details', incident_id=incident.id)
    if evidence.verify_integrity(request.user):
        messages.success(request, f'✅ Evidence "{evidence.filename}" integrity verified successfully!')
    else:
        messages.error(request, f'❌ Evidence "{evidence.filename}" INTEGRITY CHECK FAILED!')
    return redirect('incidents:details', incident_id=incident.id)


@login_required
def delete_evidence(request, evidence_id):
    evidence = get_object_or_404(EnhancedEvidence, pk=evidence_id)
    incident = evidence.incident
    if not incident.has_perm(request.user, "incidents.handle_incidents"):
        messages.error(request, "You don't have permission to delete evidence.")
        return redirect('incidents:details', incident_id=incident.id)
    filename = evidence.filename
    evidence.delete()
    messages.success(request, f'Evidence "{filename}" deleted successfully.')
    return redirect('incidents:details', incident_id=incident.id)


@login_required
def timeline_view(request, incident_id):
    incident = get_object_or_404(Incident, pk=incident_id)
    try:
        if not incident.has_perm(request.user, "incidents.view_incidents"):
            messages.error(request, "You don't have permission to view this incident.")
            return redirect('incidents:dashboard')
    except:
        pass
    timeline_events = incident.timeline_events.all().order_by('timestamp')
    context = {'incident': incident, 'timeline_events': timeline_events}
    return render(request, 'incidents/timeline.html', context)


@login_required
@user_passes_test(is_incident_viewer)
def analytics_dashboard(request):
    from django.db.models import Count
    from django.utils import timezone
    from datetime import timedelta
    import json

    total_incidents = Incident.objects.count()
    open_status = IncidentStatus.objects.filter(flag='initial').first()
    closed_status = IncidentStatus.objects.filter(flag='final')
    open_incidents = Incident.objects.filter(status=open_status).count() if open_status else 0
    closed_incidents = Incident.objects.filter(status__in=closed_status).count()

    category_stats = Incident.objects.values('category__name').annotate(count=Count('id')).order_by('-count')
    category_labels = json.dumps([item['category__name'] for item in category_stats])
    category_data = json.dumps([item['count'] for item in category_stats])

    severity_stats = Incident.objects.values('severity__name').annotate(count=Count('id')).order_by('-count')
    severity_labels = json.dumps([item['severity__name'] or 'N/A' for item in severity_stats])
    severity_data = json.dumps([item['count'] for item in severity_stats])

    status_stats = Incident.objects.values('status__name').annotate(count=Count('id')).order_by('-count')
    status_labels = json.dumps([item['status__name'] for item in status_stats])
    status_data = json.dumps([item['count'] for item in status_stats])

    thirty_days_ago = timezone.now() - timedelta(days=30)
    timeline_data_raw = {}
    for i in range(30):
        date = (thirty_days_ago + timedelta(days=i)).date()
        count = Incident.objects.filter(date__date=date).count()
        timeline_data_raw[date.strftime('%Y-%m-%d')] = count

    timeline_labels = json.dumps(list(timeline_data_raw.keys()))
    timeline_data = json.dumps(list(timeline_data_raw.values()))
    recent_incidents = Incident.objects.order_by('-date')[:10]

    context = {
        'stats': {
            'total_incidents': total_incidents,
            'open_incidents': open_incidents,
            'closed_incidents': closed_incidents,
            'avg_resolution_time': "N/A",
        },
        'category_labels': category_labels,
        'category_data': category_data,
        'severity_labels': severity_labels,
        'severity_data': severity_data,
        'status_labels': status_labels,
        'status_data': status_data,
        'timeline_labels': timeline_labels,
        'timeline_data': timeline_data,
        'recent_incidents': recent_incidents,
    }
    return render(request, 'incidents/analytics.html', context)


@login_required
@user_passes_test(can_view_audit_log)
def audit_log(request):
    logs = Log.objects.all().order_by('-when')
    action_filter = request.GET.get('action', '')
    if action_filter:
        logs = logs.filter(what__icontains=action_filter)
    user_filter = request.GET.get('user', '')
    if user_filter:
        logs = logs.filter(who_id=user_filter)
    from_date = request.GET.get('from_date', '')
    to_date = request.GET.get('to_date', '')
    if from_date:
        logs = logs.filter(when__date__gte=from_date)
    if to_date:
        logs = logs.filter(when__date__lte=to_date)
    logs = logs[:100]
    context = {'logs': logs, 'all_users': User.objects.all()}
    return render(request, 'incidents/audit_log.html', context)

@fir_auth_required
def generate_audit_report(request):
    days = int(request.GET.get('days', 30))
    start_date = timezone.now() - datetime.timedelta(days=days)
    logs = Log.objects.filter(when__gte=start_date).order_by('-when')
    incidents = Incident.objects.filter(date__gte=start_date)
    total_actions = logs.count()
    users_involved = logs.values('who').distinct().count()
    gold_count = incidents.filter(mttr_tier='GOLD').count()
    silver_count = incidents.filter(mttr_tier='SILVER').count()
    violations = incidents.filter(mttr_tier='VIOLATION').count()
    action_stats = {
        "Evidence": logs.filter(what__icontains="evidence").count(),
        "Incidents": logs.filter(what__icontains="incident").count(),
        "Assignments": logs.filter(what__icontains="acknowledge").count(),
        "Security/Access": logs.filter(what__icontains="login").count()
    }
    context = {
        "logs": logs[:100], 
        "total_actions": total_actions,
        "users_involved": users_involved,
        "gold_count": gold_count,
        "silver_count": silver_count,
        "violations": violations,
        "action_stats": action_stats,
        "days": days,
        "generated_at": timezone.now()
    }
    return render(request, "incidents/audit_report.html", context)

@fir_auth_required
def toggle_playbook_step(request, incident_id, step_id):
    incident = get_object_or_404(Incident, pk=incident_id)
    step = get_object_or_404(PlaybookStep, pk=step_id)
    execution, created = PlaybookExecution.objects.get_or_create(incident=incident, step=step)
    execution.is_completed = not execution.is_completed
    if execution.is_completed:
        execution.completed_at = timezone.now()
        execution.completed_by = request.user
    else:
        execution.completed_at = None
        execution.completed_by = None
    execution.save()
    return JsonResponse({
        "status": "success",
        "is_completed": execution.is_completed,
        "completed_by": execution.completed_by.username if execution.completed_by else None,
        "completed_at": execution.completed_at.strftime("%Y-%m-%d %H:%M") if execution.completed_at else None
    })

@fir_auth_required
def save_playbook_note(request, incident_id, step_id):
    if request.method != "POST":
        return JsonResponse({"status": "error"}, status=400)
    incident = get_object_or_404(Incident, pk=incident_id)
    step = get_object_or_404(PlaybookStep, pk=step_id)
    notes = request.POST.get("notes", "")
    execution, created = PlaybookExecution.objects.get_or_create(incident=incident, step=step)
    execution.notes = notes
    execution.save()
    return JsonResponse({"status": "success"})

@fir_auth_required
def execute_playbook_action(request, incident_id, step_id):
    incident = get_object_or_404(Incident, pk=incident_id)
    step = get_object_or_404(PlaybookStep, pk=step_id)
    
    if not step.action_key:
        return JsonResponse({"status": "error", "message": "This step has no associated automated action"}, status=400)
    
    from incidents.services.wazuh_soar import WazuhSOAR
    soar = WazuhSOAR()
    result = soar.execute_action(step.action_key, incident)
    
    if result.get("status") == "success":
        # Automatically mark the step as completed if successful
        execution, created = PlaybookExecution.objects.get_or_create(incident=incident, step=step)
        execution.is_completed = True
        execution.completed_at = timezone.now()
        execution.completed_by = request.user
        execution.notes += f"\n[AUTO] Executed {step.action_key}: {result.get('message', 'Success')}"
        execution.save()
        
        # Log to timeline
        TimelineEvent.objects.create(
            incident=incident,
            event_type='containment',
            title=f'SOAR Action Executed: {step.action_key}',
            description=f"Automated action triggered from playbook: {result.get('message')}",
            timestamp=timezone.now()
        )
        
    return JsonResponse(result)


@login_required
def export_incident_pdf(request, incident_id):
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib import colors
    from reportlab.lib.units import cm
    import io

    incident = get_object_or_404(Incident, pk=incident_id)
    try:
        if not incident.has_perm(request.user, "incidents.view_incidents"):
            messages.error(request, "You don't have permission.")
            return redirect('incidents:dashboard')
    except:
        pass

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, topMargin=2*cm, bottomMargin=2*cm)
    story = []
    styles = getSampleStyleSheet()

    story.append(Paragraph(f"<b>Incident Report #{incident.id}</b>", styles['Title']))
    story.append(Spacer(1, 0.5*cm))
    story.append(Paragraph(f"<b>Subject:</b> {incident.subject}", styles['Normal']))
    story.append(Paragraph(f"<b>Category:</b> {incident.category}", styles['Normal']))
    story.append(Paragraph(f"<b>Status:</b> {incident.status}", styles['Normal']))
    story.append(Paragraph(f"<b>Severity:</b> {incident.severity or 'Not set'}", styles['Normal']))
    story.append(Paragraph(f"<b>Date:</b> {incident.date.strftime('%Y-%m-%d %H:%M')}", styles['Normal']))
    story.append(Paragraph(f"<b>Opened by:</b> {incident.opened_by.username}", styles['Normal']))
    story.append(Spacer(1, 0.5*cm))
    story.append(Paragraph("<b>Description:</b>", styles['Heading2']))
    story.append(Paragraph(incident.description, styles['Normal']))
    story.append(Spacer(1, 0.5*cm))

    evidence_list = incident.enhanced_evidence.all()
    if evidence_list:
        story.append(Paragraph("<b>Evidence Files:</b>", styles['Heading2']))
        story.append(Spacer(1, 0.3*cm))
        evidence_data = [['Filename', 'Category', 'SHA-256 Hash', 'Uploaded', 'Verified']]
        for ev in evidence_list:
            evidence_data.append([
                ev.filename[:25] + '...' if len(ev.filename) > 25 else ev.filename,
                ev.get_category_display(),
                ev.file_hash[:16] + '...',
                ev.uploaded_at.strftime('%Y-%m-%d'),
                'Yes' if ev.verified else 'No'
            ])
        evidence_table = Table(evidence_data, colWidths=[4*cm, 3*cm, 4*cm, 2.5*cm, 2*cm])
        evidence_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#28a745')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f0f0f0')]),
        ]))
        story.append(evidence_table)
        story.append(Spacer(1, 0.5*cm))

    timeline_events = incident.timeline_events.all()[:10]
    if timeline_events:
        story.append(Paragraph("<b>Recent Timeline Events:</b>", styles['Heading2']))
        story.append(Spacer(1, 0.3*cm))
        timeline_data = [['Timestamp', 'Type', 'Title']]
        for event in timeline_events:
            timeline_data.append([
                event.timestamp.strftime('%Y-%m-%d %H:%M'),
                event.get_event_type_display(),
                event.title[:40] + '...' if len(event.title) > 40 else event.title
            ])
        timeline_table = Table(timeline_data, colWidths=[4*cm, 3.5*cm, 8*cm])
        timeline_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#17a2b8')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f0f0f0')]),
        ]))
        story.append(timeline_table)

    story.append(Spacer(1, 1*cm))
    story.append(Paragraph(
        f"<i>Report generated on {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')} by {request.user.username}</i>",
        styles['Normal']
    ))

    doc.build(story)
    buffer.seek(0)
    response = HttpResponse(buffer, content_type='application/pdf')
    response['Content-Disposition'] = f'attachment; filename="incident_{incident.id}_report.pdf"'
    return response


@login_required
def user_guide(request):
    return render(request, 'incidents/user_guide.html')


@login_required
@user_passes_test(is_incident_handler)
def mitre_mapping(request, incident_id):
    from incidents.forms_mitre import MITREMappingForm

    incident = get_object_or_404(Incident, id=incident_id)
    try:
        if not incident.has_perm(request.user, 'handle'):
            messages.error(request, "You don't have permission to edit this incident.")
            return redirect('incidents:details', incident_id=incident_id)
    except:
        pass

    if request.method == 'POST':
        form = MITREMappingForm(request.POST)
        if form.is_valid():
            tactics = form.cleaned_data.get('mitre_tactics', [])
            techniques = form.cleaned_data.get('mitre_techniques', [])
            custom = form.cleaned_data.get('custom_techniques', '')
            all_techniques = list(techniques)
            if custom:
                custom_list = [t.strip() for t in custom.split(',') if t.strip()]
                all_techniques.extend(custom_list)
            incident.mitre_tactics = ', '.join(tactics) if tactics else ''
            incident.mitre_techniques = ', '.join(all_techniques) if all_techniques else ''
            incident.save()
            Log.objects.create(
                who=request.user,
                what=f"MITRE ATT&CK mapping updated: {len(tactics)} tactics, {len(all_techniques)} techniques",
                incident=incident
            )
            TimelineEvent.objects.create(
                incident=incident,
                event_type='investigation',
                title='MITRE ATT&CK Mapping Updated',
                description=f"Mapped to {len(tactics)} tactics and {len(all_techniques)} techniques",
                timestamp=datetime.datetime.now()
            )
            messages.success(request, f"✅ MITRE ATT&CK mapping updated successfully!")
            return redirect('incidents:details', incident_id=incident_id)
    else:
        initial_data = {}
        if incident.mitre_tactics:
            initial_data['mitre_tactics'] = incident.mitre_tactics.split(', ')
        if incident.mitre_techniques:
            from incidents.forms_mitre import COMMON_TECHNIQUES
            techniques_list = incident.mitre_techniques.split(', ')
            common_ids = [t[0] for t in COMMON_TECHNIQUES]
            initial_data['mitre_techniques'] = [t for t in techniques_list if t in common_ids]
            custom_techs = [t for t in techniques_list if t not in common_ids]
            if custom_techs:
                initial_data['custom_techniques'] = ', '.join(custom_techs)
        form = MITREMappingForm(initial=initial_data)
    
    return render(request, 'incidents/mitre_mapping.html', {'form': form, 'incident': incident})
from django.http import JsonResponse
from incidents.models import TierChatMessage
import re

# ─── Tier resolution helper ────────────────────────────────────────────────
def _resolve_user_tier(user):
    """Always returns the authoritative tier string for a user, regardless of what the browser says."""
    profile = getattr(user, 'analyst_profile', None)
    if profile:
        return profile.tier
    if user.is_superuser or user.is_staff:
        return "MANAGER"
    # Fall back to group names
    groups = [g.name for g in user.groups.all()]
    if any("SOC_T3" in g or "SOC_Niveau_3" in g for g in groups): return "T3"
    if any("SOC_T2" in g or "SOC_Niveau_2" in g for g in groups): return "T2"
    if any("SOC_T1" in g or "SOC_Niveau_1" in g for g in groups): return "T1"
    if any("SOC_Manager" in g for g in groups): return "MANAGER"
    return None  # truly no profile

def _get_allowed_channels(user_tier, is_super):
    """Return list of channels user can READ."""
    allowed = set()
    if user_tier:
        allowed.add(user_tier)
    allowed.add("GLOBAL")
    if user_tier in ("T1", "T2") or is_super: allowed.add("T1_T2")
    if user_tier in ("T2", "T3") or is_super: allowed.add("T2_T3")
    if is_super or user_tier == "MANAGER": allowed.add("MANAGER")
    return allowed

@fir_auth_required
def chat_init(request):
    """
    Bootstrap endpoint: tells the chat widget the user's REAL tier + accessible channels.
    Called by the JS widget on load — decouples chat from the server-rendered template tier.
    """
    user_tier = _resolve_user_tier(request.user)
    is_super = request.user.is_superuser or request.user.is_staff

    if not user_tier:
        return JsonResponse({"error": "No SOC profile found. Contact your SOC manager."}, status=403)

    can_broadcast = is_super or user_tier == "MANAGER"

    channels = [{"id": user_tier, "label": "My Tier", "can_send": True}]
    if user_tier in ("T1", "T2") or is_super:
        channels.append({"id": "T1_T2", "label": "T1↔T2 Bridge", "can_send": True})
    if user_tier in ("T2", "T3") or is_super:
        channels.append({"id": "T2_T3", "label": "T2↔T3 Bridge", "can_send": True})
    channels.append({"id": "GLOBAL", "label": "📢 Global", "can_send": can_broadcast})

    return JsonResponse({
        "tier": user_tier,
        "username": request.user.username,
        "channels": channels,
    })

@fir_auth_required
def get_tier_messages(request):
    # Always resolve tier from DB — never trust the browser-supplied value for auth
    user_tier = _resolve_user_tier(request.user)
    if not user_tier:
        return JsonResponse({"error": "No SOC profile. Contact your manager."}, status=403)

    is_super = request.user.is_superuser or request.user.is_staff
    target_tier = request.GET.get('tier', user_tier)

    # Permission Matrix (read access)
    allowed_channels = _get_allowed_channels(user_tier, is_super)
    if target_tier not in allowed_channels:
        return JsonResponse({"error": "Unauthorized channel access"}, status=403)

    msgs = TierChatMessage.objects.filter(tier=target_tier).order_by('-created_at')[:60]
    data = []
    for m in reversed(list(msgs)):
        raw = m.message
        msg_html = re.sub(r'#(\d+)', r'<a href="/incidents/incident/\1/details/" class="chat-inc-link">#\1</a>', raw)
        sender_tier = _resolve_user_tier(m.user)
        data.append({
            "user": m.user.username,
            "message": msg_html,
            "raw_message": raw,
            "tier": sender_tier,
            "time": m.created_at.strftime("%H:%M"),
            "is_me": m.user == request.user,
        })

    return JsonResponse({"messages": data, "my_tier": user_tier})

@fir_auth_required
def send_tier_message(request):
    if request.method != "POST":
        return JsonResponse({"error": "POST required"}, status=400)

    # Always resolve from DB
    user_tier = _resolve_user_tier(request.user)
    if not user_tier:
        return JsonResponse({"error": "No SOC profile. Contact your manager."}, status=403)

    message = request.POST.get('message', '').strip()
    if not message:
        return JsonResponse({"error": "Empty message"}, status=400)
    if len(message) > 2000:
        return JsonResponse({"error": "Message too long (max 2000 chars)"}, status=400)

    target_tier = request.POST.get('tier', user_tier)
    is_super = request.user.is_superuser or request.user.is_staff

    # Send permission matrix
    can_send = False
    if is_super or user_tier == 'MANAGER':
        can_send = True
    elif target_tier == user_tier:
        can_send = True
    elif target_tier == 'T1_T2' and user_tier in ('T1', 'T2'):
        can_send = True
    elif target_tier == 'T2_T3' and user_tier in ('T2', 'T3'):
        can_send = True
    # GLOBAL broadcast: MANAGER and superuser only
    elif target_tier == 'GLOBAL':
        can_send = is_super or user_tier == 'MANAGER'

    if not can_send:
        return JsonResponse({"error": f"You ({user_tier}) cannot post to the '{target_tier}' channel"}, status=403)

    TierChatMessage.objects.create(user=request.user, tier=target_tier, message=message)
    return JsonResponse({"status": "ok", "tier": user_tier})

@fir_auth_required
def acknowledge_incident(request, incident_id):
    incident = get_object_or_404(Incident, pk=incident_id)
    if not incident.acknowledged_at:
        incident.acknowledged_at = timezone.now()
        incident.save()
        Log.log("Incident Acknowledged", request.user, incident=incident, content=f"Incident #{incident.id} acknowledged by {request.user.username}")
    return redirect('incidents:details', incident_id=incident_id)

@fir_auth_required
def start_shift(request):
    if request.method == "POST":
        from incidents.models import AnalystShift
        AnalystShift.objects.create(user=request.user, status=AnalystShift.STATUS_ACTIVE)
        messages.success(request, "Shift started. You are now On-Duty.")
    return redirect(request.META.get('HTTP_REFERER', 'incidents:coordination-dashboard'))

@fir_auth_required
def end_shift(request):
    if request.method == "POST":
        from incidents.models import AnalystShift
        shift = AnalystShift.objects.filter(user=request.user, ended_at__isnull=True).first()
        if shift:
            shift.status = AnalystShift.STATUS_OFF_DUTY
            shift.ended_at = timezone.now()
            shift.save()
            
            # Check for active incidents
            active_coords = IncidentCoordination.objects.filter(user=request.user, is_active=True)
            if active_coords.exists():
                messages.warning(request, f"Shift ended, but you still have {active_coords.count()} active incidents. Please handover your cases.")
            else:
                messages.success(request, "Shift ended. Great work today!")
        else:
            messages.info(request, "No active shift found to end.")
                
    return redirect(request.META.get('HTTP_REFERER', 'incidents:coordination-dashboard'))

@fir_auth_required
def shift_audit(request):
    from incidents.views import _resolve_user_tier
    from incidents.models import AnalystShift, IncidentHandoff
    user_tier = _resolve_user_tier(request.user)
    if user_tier not in ('MANAGER', 'T3') and not request.user.is_superuser:
        raise PermissionDenied("Only managers can view shift audit logs.")
        
    shifts = AnalystShift.objects.select_related('user').all()[:100]
    handoffs = IncidentHandoff.objects.select_related('from_user', 'to_user', 'incident').all()[:100]
    
    return render(request, "incidents/shift_audit.html", {
        "shifts": shifts,
        "handoffs": handoffs,
    })
@fir_auth_required
def get_notifications_json(request):
    from incidents.models import SOCNotification
    notifs = SOCNotification.objects.filter(user=request.user).order_by("-created_at")[:10]
    unread_count = SOCNotification.objects.filter(user=request.user, is_read=False).count()
    
    data = []
    for n in notifs:
        data.append({
            "message": n.message,
            "link": n.link,
            "created_at": n.created_at.strftime("%Y-%m-%d %H:%M"),
            "is_read": n.is_read
        })
    return JsonResponse({"notifications": data, "unread_count": unread_count})
