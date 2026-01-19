# -*- coding: utf-8 -*-
from django.contrib.auth.forms import PasswordChangeForm
from django.contrib.auth.models import User

from incidents.models import Incident, Comments, model_status_changed
from incidents.models import Label, Log, IncidentStatus, TimelineEvent
from incidents.models import Attribute, IncidentTemplate, Profile
from incidents.forms import IncidentForm, CommentForm

from incidents.authorization.decorator import authorization_required
from fir.config.base import INSTALLED_APPS
import importlib
import datetime


from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import user_passes_test
from fir.decorators import fir_auth_required

from django.http import HttpResponse, HttpResponseRedirect
from django.shortcuts import get_object_or_404, render, redirect, resolve_url
from django.template import RequestContext
from django.template import Template

from django.core.exceptions import ObjectDoesNotExist, PermissionDenied
from django.urls.exceptions import NoReverseMatch
from django.forms.models import model_to_dict, modelform_factory
from django.utils.translation import gettext_lazy as _
from django.utils.http import url_has_allowed_host_and_scheme
from django.conf import settings
from django.contrib import messages

import copy
from fir_artifacts import artifacts as libartifacts

APP_HOOKS = {}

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


comment_permissions = [
    "incidents.handle_incidents",
]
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
    # Put all the incident templates in the session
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
    """
    Display incident details with enhanced evidence management
    MODIFIED FOR MASTER THESIS - Added Enhanced Evidence support
    """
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

    # MASTER THESIS ENHANCEMENT - Use new template with Enhanced Evidence
    return render(
        request,
        "incidents/details.html",  # ← CHANGÉ ICI
        {
            "incident": i,  # ← CHANGÉ : "event" devient "incident"
            "event": i,  # ← GARDÉ pour compatibilité
            "comment_form": form,
            "correlated_count": correlated_count,
            "artifacts_count": artifacts_count,
            "artifacts": artifacts,
            "attributes": attributes,
            "valid_attributes": valid_attributes,
            "comments": comments,
            "incident_show_id": getattr(settings, "INCIDENT_SHOW_ID", False),
            "status": IncidentStatus.objects.all(),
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
            Comments.create_diff_comment(
                previous_incident, form.cleaned_data, request.user
            )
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
                Incident.authorization.for_user(
                    request.user, "incidents.handle_incidents"
                ),
                pk=incident_id,
            )
        else:
            i = authorization_target
        msg = "Incident '%s' deleted." % i.subject
        i.delete()
        return HttpResponse(msg)
    else:
        return redirect("incidents:index")


# events ====================================================================


@fir_auth_required
@user_passes_test(is_incident_viewer)
def event_index(request):
    return index(request, False)


# Dashboard =======================================================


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


# User profile ============================================================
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
            user_data = {
                field: post_data[field] for field in user_fields if field in post_data
            }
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
# MASTER THESIS ENHANCEMENT - Enhanced Evidence Views
# ============================================================================

from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect
from django.contrib import messages
from incidents.models import EnhancedEvidence
from incidents.forms_evidence import EnhancedEvidenceForm


@login_required
def upload_evidence(request, incident_id):
    """
    Upload evidence for an incident with automatic hash calculation
    """
    incident = get_object_or_404(Incident, pk=incident_id)
    
    # Check permissions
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
            
            messages.success(
                request, 
                f'✅ Evidence "{evidence.filename}" uploaded successfully! '
                f'Hash: {evidence.file_hash[:16]}...'
            )
            return redirect('incidents:details', incident_id=incident_id)
        else:
            messages.error(request, 'Error uploading evidence. Please check the form.')
    
    return redirect('incidents:details', incident_id=incident_id)


@login_required
def verify_evidence(request, evidence_id):
    """
    Verify integrity of evidence by recalculating hash
    """
    evidence = get_object_or_404(EnhancedEvidence, pk=evidence_id)
    incident = evidence.incident
    
    # Check permissions
    if not incident.has_perm(request.user, "incidents.handle_incidents"):
        messages.error(request, "You don't have permission to verify evidence.")
        return redirect('incidents:details', incident_id=incident.id)
    
    if evidence.verify_integrity(request.user):
        messages.success(
            request,
            f'✅ Evidence "{evidence.filename}" integrity verified successfully!'
        )
    else:
        messages.error(
            request,
            f'❌ Evidence "{evidence.filename}" INTEGRITY CHECK FAILED! File may be corrupted.'
        )
    
    return redirect('incidents:details', incident_id=incident.id)


@login_required
def delete_evidence(request, evidence_id):
    """
    Delete evidence
    """
    evidence = get_object_or_404(EnhancedEvidence, pk=evidence_id)
    incident = evidence.incident
    
    # Check permissions
    if not incident.has_perm(request.user, "incidents.handle_incidents"):
        messages.error(request, "You don't have permission to delete evidence.")
        return redirect('incidents:details', incident_id=incident.id)
    
    filename = evidence.filename
    evidence.delete()
    
    messages.success(request, f'Evidence "{filename}" deleted successfully.')
    return redirect('incidents:details', incident_id=incident.id)
@login_required
def timeline_view(request, incident_id):
    """
    Display interactive timeline for an incident
    Master Thesis Enhancement - Timeline Visualization
    """
    incident = get_object_or_404(Incident, pk=incident_id)
    
    # Check permissions
    try:
        if not incident.has_perm(request.user, "incidents.view_incidents"):
            messages.error(request, "You don't have permission to view this incident.")
            return redirect('incidents:dashboard')
    except:
        pass
    
    # Get timeline events
    timeline_events = incident.timeline_events.all().order_by('timestamp')
    
    context = {
        'incident': incident,
        'timeline_events': timeline_events,
    }
    
    return render(request, 'incidents/timeline.html', context)
@login_required
@user_passes_test(is_incident_viewer)
def analytics_dashboard(request):
    """
    Analytics Dashboard with statistics and charts
    Master Thesis Enhancement - Contribution #3
    """
    from django.db.models import Count, Q, Avg
    from django.utils import timezone
    from datetime import timedelta
    import json
    
    # Total incidents
    total_incidents = Incident.objects.count()
    
    # Open vs Closed
    open_status = IncidentStatus.objects.filter(flag='initial').first()
    closed_status = IncidentStatus.objects.filter(flag='final')
    
    open_incidents = Incident.objects.filter(status=open_status).count() if open_status else 0
    closed_incidents = Incident.objects.filter(status__in=closed_status).count()
    
    # Average resolution time (placeholder - would need closing date field)
    avg_resolution_time = "N/A"
    
    # Incidents by category
    category_stats = Incident.objects.values('category__name').annotate(count=Count('id')).order_by('-count')
    category_labels = json.dumps([item['category__name'] for item in category_stats])
    category_data = json.dumps([item['count'] for item in category_stats])
    
    # Incidents by severity
    severity_stats = Incident.objects.values('severity__name').annotate(count=Count('id')).order_by('-count')
    severity_labels = json.dumps([item['severity__name'] or 'N/A' for item in severity_stats])
    severity_data = json.dumps([item['count'] for item in severity_stats])
    
    # Incidents by status
    status_stats = Incident.objects.values('status__name').annotate(count=Count('id')).order_by('-count')
    status_labels = json.dumps([item['status__name'] for item in status_stats])
    status_data = json.dumps([item['count'] for item in status_stats])
    
    # Timeline (last 30 days)
    thirty_days_ago = timezone.now() - timedelta(days=30)
    timeline_data_raw = {}
    for i in range(30):
        date = (thirty_days_ago + timedelta(days=i)).date()
        count = Incident.objects.filter(date__date=date).count()
        timeline_data_raw[date.strftime('%Y-%m-%d')] = count
    
    timeline_labels = json.dumps(list(timeline_data_raw.keys()))
    timeline_data = json.dumps(list(timeline_data_raw.values()))
    
    # Recent incidents
    recent_incidents = Incident.objects.order_by('-date')[:10]
    
    context = {
        'stats': {
            'total_incidents': total_incidents,
            'open_incidents': open_incidents,
            'closed_incidents': closed_incidents,
            'avg_resolution_time': avg_resolution_time,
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
@user_passes_test(is_incident_viewer)
def audit_log(request):
    """
    Display audit log with chain of custody
    Master Thesis Enhancement - Audit Trail
    """
    from django.contrib.auth.models import User
    
    # Get all logs
    logs = Log.objects.all().order_by('-when')
    
    # Filter by action
    action_filter = request.GET.get('action', '')
    if action_filter:
        logs = logs.filter(what__icontains=action_filter)
    
    # Filter by user
    user_filter = request.GET.get('user', '')
    if user_filter:
        logs = logs.filter(who_id=user_filter)
    
    # Filter by date range
    from_date = request.GET.get('from_date', '')
    to_date = request.GET.get('to_date', '')
    if from_date:
        logs = logs.filter(when__date__gte=from_date)
    if to_date:
        logs = logs.filter(when__date__lte=to_date)
    
    # Limit to recent 100 logs
    logs = logs[:100]
    
    context = {
        'logs': logs,
        'all_users': User.objects.all(),
    }
    
    return render(request, 'incidents/audit_log.html', context)
@login_required
def export_incident_pdf(request, incident_id):
    """
    Export incident report as professional PDF
    Master Thesis Enhancement - Professional Reporting
    """
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib import colors
    from reportlab.lib.units import cm
    from django.http import HttpResponse
    import io
    
    incident = get_object_or_404(Incident, pk=incident_id)
    
    # Create PDF in memory
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4)
    story = []
    styles = getSampleStyleSheet()
    
    # Title
    title = Paragraph(f"<b>Incident Report #{incident.id}</b>", styles['Title'])
    story.append(title)
    story.append(Spacer(1, 0.5*cm))
    
    # Incident Info
    story.append(Paragraph(f"<b>Subject:</b> {incident.subject}", styles['Normal']))
    story.append(Paragraph(f"<b>Category:</b> {incident.category}", styles['Normal']))
    story.append(Paragraph(f"<b>Status:</b> {incident.status}", styles['Normal']))
    story.append(Paragraph(f"<b>Date:</b> {incident.date.strftime('%Y-%m-%d %H:%M')}", styles['Normal']))
    story.append(Spacer(1, 0.5*cm))
    
    # Description
    story.append(Paragraph("<b>Description:</b>", styles['Heading2']))
    story.append(Paragraph(incident.description, styles['Normal']))
    story.append(Spacer(1, 0.5*cm))
    
    # Evidence
    evidence_list = incident.enhanced_evidence.all()
    if evidence_list:
        story.append(Paragraph("<b>Evidence Files:</b>", styles['Heading2']))
        evidence_data = [['Filename', 'Category', 'SHA-256 Hash', 'Uploaded']]
        for ev in evidence_list:
            evidence_data.append([
                ev.filename[:30],
                ev.get_category_display(),
                ev.file_hash[:16] + '...',
                ev.uploaded_at.strftime('%Y-%m-%d')
            ])
        
        evidence_table = Table(evidence_data)
        evidence_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
        ]))
        story.append(evidence_table)
    
    # Build PDF
    doc.build(story)
    
    # Return as download
    buffer.seek(0)
    response = HttpResponse(buffer, content_type='application/pdf')
    response['Content-Disposition'] = f'attachment; filename="incident_{incident.id}_report.pdf"'
    return response

@login_required
def export_incident_pdf(request, incident_id):
    """
    Export incident report as professional PDF
    Master Thesis Enhancement - Professional Reporting
    """
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.lib import colors
    from reportlab.lib.units import cm
    from django.http import HttpResponse
    import io
    
    incident = get_object_or_404(Incident, pk=incident_id)
    
    # Check permissions
    try:
        if not incident.has_perm(request.user, "incidents.view_incidents"):
            messages.error(request, "You don't have permission to view this incident.")
            return redirect('incidents:dashboard')
    except:
        pass
    
    # Create PDF in memory
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, topMargin=2*cm, bottomMargin=2*cm)
    story = []
    styles = getSampleStyleSheet()
    
    # Title
    title = Paragraph(f"<b>Incident Report #{incident.id}</b>", styles['Title'])
    story.append(title)
    story.append(Spacer(1, 0.5*cm))
    
    # Incident Info
    story.append(Paragraph(f"<b>Subject:</b> {incident.subject}", styles['Normal']))
    story.append(Paragraph(f"<b>Category:</b> {incident.category}", styles['Normal']))
    story.append(Paragraph(f"<b>Status:</b> {incident.status}", styles['Normal']))
    story.append(Paragraph(f"<b>Severity:</b> {incident.severity or 'Not set'}", styles['Normal']))
    story.append(Paragraph(f"<b>Date:</b> {incident.date.strftime('%Y-%m-%d %H:%M')}", styles['Normal']))
    story.append(Paragraph(f"<b>Opened by:</b> {incident.opened_by.username}", styles['Normal']))
    story.append(Spacer(1, 0.5*cm))
    
    # Description
    story.append(Paragraph("<b>Description:</b>", styles['Heading2']))
    story.append(Paragraph(incident.description, styles['Normal']))
    story.append(Spacer(1, 0.5*cm))
    
    # Evidence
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
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f0f0f0')]),
        ]))
        story.append(evidence_table)
        story.append(Spacer(1, 0.5*cm))
    
    # Timeline Events
    timeline_events = incident.timeline_events.all()[:10]  # Last 10 events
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
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f0f0f0')]),
        ]))
        story.append(timeline_table)
    
    # Footer
    story.append(Spacer(1, 1*cm))
    story.append(Paragraph(
        f"<i>Report generated on {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')} by {request.user.username}</i>",
        styles['Normal']
    ))
    
    # Build PDF
    doc.build(story)
    
    # Return as download
    buffer.seek(0)
    response = HttpResponse(buffer, content_type='application/pdf')
    response['Content-Disposition'] = f'attachment; filename="incident_{incident.id}_report.pdf"'
    return response

@login_required
def user_guide(request):
    """
    Display user guide and documentation
    Master Thesis Enhancement - User Documentation
    """
    return render(request, 'incidents/user_guide.html')
@login_required
@user_passes_test(is_incident_handler)
def mitre_mapping(request, incident_id):
    """
    Map incident to MITRE ATT&CK framework
    Master Thesis Enhancement - Threat Intelligence
    """
    from incidents.forms_mitre import MITREMappingForm
    
    incident = get_object_or_404(Incident, id=incident_id)
    
    # Check permissions
    if not incident.has_perm(request.user, 'handle'):
        messages.error(request, "You don't have permission to edit this incident.")
        return redirect('incidents:details', incident_id=incident_id)
    
    if request.method == 'POST':
        form = MITREMappingForm(request.POST)
        if form.is_valid():
            # Get selected tactics and techniques
            tactics = form.cleaned_data.get('mitre_tactics', [])
            techniques = form.cleaned_data.get('mitre_techniques', [])
            custom = form.cleaned_data.get('custom_techniques', '')
            
            # Combine techniques
            all_techniques = list(techniques)
            if custom:
                custom_list = [t.strip() for t in custom.split(',') if t.strip()]
                all_techniques.extend(custom_list)
            
            # Save to incident
            incident.mitre_tactics = ', '.join(tactics) if tactics else ''
            incident.mitre_techniques = ', '.join(all_techniques) if all_techniques else ''
            incident.save()
            
            # Log the action
            Log.objects.create(
                who=request.user,
                what=f"MITRE ATT&CK mapping updated: {len(tactics)} tactics, {len(all_techniques)} techniques",
                incident=incident
            )
            
            # Create timeline event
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
        # Pre-populate form with existing data
        initial_data = {}
        if incident.mitre_tactics:
            initial_data['mitre_tactics'] = incident.mitre_tactics.split(', ')
        if incident.mitre_techniques:
            techniques_list = incident.mitre_techniques.split(', ')
            from incidents.forms_mitre import COMMON_TECHNIQUES
            common_ids = [t[0] for t in COMMON_TECHNIQUES]
            initial_data['mitre_techniques'] = [t for t in techniques_list if t in common_ids]
            custom_techs = [t for t in techniques_list if t not in common_ids]
            if custom_techs:
                initial_data['custom_techniques'] = ', '.join(custom_techs)
        
        form = MITREMappingForm(initial=initial_data)
    
    context = {
        'incident': incident,
        'form': form,
    }
    
    return render(request, 'incidents/mitre_mapping.html', context)