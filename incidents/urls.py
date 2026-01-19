from django.urls import re_path , path

from incidents import views

app_name = "incidents"

urlpatterns = [
    re_path(r"^$", views.incident_display, {"is_incident": True}, name="index"),
    re_path(r"^(?P<incident_id>\d+)/$", views.details, name="details"),
    re_path(r"^(?P<incident_id>\d+)/followup/$", views.followup, name="followup"),
    re_path(r"^(?P<incident_id>\d+)/edit/$", views.edit_incident, name="edit"),
    re_path(r"^(?P<incident_id>\d+)/delete/$", views.delete_incident, name="delete"),
    # Enhanced Evidence URLs - Master Thesis
    path('incidents/<int:incident_id>/evidence/upload/', 
         views.upload_evidence, 
         name='upload-evidence'),
    path('evidence/<int:evidence_id>/verify/', 
         views.verify_evidence, 
         name='verify-evidence'),
    path('evidence/<int:evidence_id>/delete/', 
         views.delete_evidence, 
         name='delete-evidence'),
         # Timeline view - Master Thesis Enhancement
    path('incidents/<int:incident_id>/timeline/', 
         views.timeline_view, 
         name='timeline'),
         # Analytics Dashboard - Master Thesis Enhancement
    path('analytics/', 
         views.analytics_dashboard, 
         name='analytics'),
         # Audit Log - Master Thesis Enhancement
    path('audit-log/', 
         views.audit_log, 
         name='audit-log'),
         # Export Incident PDF - Master Thesis
    path('incidents/<int:incident_id>/export-pdf/', 
         views.export_incident_pdf, 
         name='export-incident-pdf'),
         # User Guide - Master Thesis Enhancement
    path('help/', 
         views.user_guide, 
         name='user-guide'),
         # MITRE ATT&CK Mapping - Master Thesis Enhancement
    path('incident/<int:incident_id>/mitre/', 
         views.mitre_mapping, 
         name='mitre-mapping'),
]
