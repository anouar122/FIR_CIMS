from django.urls import re_path , path

from incidents import views

app_name = "incidents"

urlpatterns = [
    re_path(r"^$", views.incident_display, {"is_incident": True}, name="index"),
    re_path(r"^(?P<incident_id>\d+)/$", views.details, name="details"),
    re_path(r"^(?P<incident_id>\d+)/followup/$", views.followup, name="followup"),
    path('<int:incident_id>/comments/json/', views.get_comments_json, name='comments-json'),
    re_path(
        r"^(?P<incident_id>\d+)/coordination/$",
        views.set_coordination_status,
        name="coordination",
    ),
    re_path(
        r"^(?P<incident_id>\d+)/coordination/message/$",
        views.post_team_message,
        name="coordination-message",
    ),
    re_path(
        r"^(?P<incident_id>\d+)/coordination/handoff/$",
        views.create_handoff,
        name="coordination-handoff",
    ),
    re_path(
        r"^(?P<incident_id>\d+)/coordination/handoff/(?P<handoff_id>\d+)/status/$",
        views.update_handoff_status,
        name="coordination-handoff-status",
    ),
    path("coordination/dashboard/", views.coordination_dashboard, name="coordination-dashboard"),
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
    path('audit-log/', views.audit_log, name='audit-log'),
    path('audit-report/', views.generate_audit_report, name='audit-report'),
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
    # Tier Chat APIs
    path('incident/<int:incident_id>/acknowledge/', views.acknowledge_incident, name='acknowledge-incident'),
    path('chat/get/', views.get_tier_messages, name='chat-get'),
    path('chat/send/', views.send_tier_message, name='chat-send'),
    path('chat/init/', views.chat_init, name='chat-init'),
    path('incident/<int:incident_id>/playbook/toggle/<int:step_id>/', views.toggle_playbook_step, name='playbook-toggle'),
    path('incident/<int:incident_id>/playbook/note/<int:step_id>/', views.save_playbook_note, name='playbook-note'),
    path('incident/<int:incident_id>/playbook/execute/<int:step_id>/', views.execute_playbook_action, name='playbook-execute'),
    path('incident/<int:incident_id>/correlation/data/', views.incident_correlation_graph, name='correlation-graph-data'),
    # Shift Management
    path('shift/start/', views.start_shift, name='start-shift'),
    path('shift/end/', views.end_shift, name='end-shift'),
    path('shift/audit/', views.shift_audit, name='shift-audit'),
    path('notifications/json/', views.get_notifications_json, name='notifications-json'),
]
