# -*- coding: utf-8 -*-
import datetime
import logging

from colorfield.fields import ColorField
from django.db.models.signals import post_save, post_delete, pre_save
from django.core.validators import RegexValidator
from django.core.exceptions import ValidationError
from django.dispatch import Signal, receiver
from django.db import models
from django.contrib.auth.models import User
from django.utils.translation import gettext_lazy as _
from django.utils import timezone
from django.conf import settings

from treebeard.mp_tree import MP_Node
from crum import get_current_user

from fir_artifacts import artifacts
from fir_artifacts.models import Artifact, File
from fir_plugins.models import link_to
from incidents.authorization import tree_authorization, AuthorizationModelMixin


CONFIDENTIALITY_LEVEL = (
    (0, "C0"),
    (1, "C1"),
    (2, "C2"),
    (3, "C3"),
)

LIGHT_MODE_CHOICES = (("light", "light"), ("dark", "dark"))

# Special Model class that handles signals


model_created = Signal()
model_updated = Signal()
model_status_changed = Signal()


class FIRModel:
    def done_creating(self):
        model_created.send(sender=self.__class__, instance=self)

    def done_updating(self):
        model_updated.send(sender=self.__class__, instance=self)


# Profile ====================================================================


class Profile(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)
    incident_number = models.IntegerField(default=50)
    hide_closed = models.BooleanField(default=False)
    light_mode = models.CharField(
        max_length=10, choices=LIGHT_MODE_CHOICES, default="light"
    )

    def __str__(self):
        return "Profile for user '{}'".format(self.user)


class UserPresence(models.Model):
    user = models.OneToOneField(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="presence"
    )
    last_seen_at = models.DateTimeField(null=True, blank=True)
    last_page = models.CharField(max_length=255, blank=True, default="")
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("user presence")
        verbose_name_plural = _("user presence")

    def __str__(self):
        return f"Presence for {self.user}"


# Audit trail ================================================================


class Log(models.Model):
    who = models.ForeignKey(
        User, on_delete=models.DO_NOTHING, null=True, blank=True, db_constraint=False
    )
    what = models.CharField(max_length=100)
    when = models.DateTimeField(auto_now_add=True)
    incident = models.ForeignKey(
        "Incident",
        on_delete=models.DO_NOTHING,
        null=True,
        blank=True,
        db_constraint=False,
    )
    comment = models.ForeignKey(
        "Comments",
        on_delete=models.DO_NOTHING,
        null=True,
        blank=True,
        db_constraint=False,
    )
    content = models.TextField(null=True, blank=True)
    inst_type = None

    def __str__(self):
        if self.inst_type == Incident:
            incident_id = self.incident.id
            if getattr(settings, "INCIDENT_SHOW_ID", False):
                incident_id = getattr(settings, "INCIDENT_ID_PREFIX", "") + str(
                    self.incident.id
                )
            return "[%s] %s: %s (%s)" % (self.when, self.what, incident_id, self.who)
        elif self.inst_type == Comments:
            incident_id = self.comment.incident.id
            if getattr(settings, "INCIDENT_SHOW_ID", False):
                incident_id = getattr(settings, "INCIDENT_ID_PREFIX", "") + str(
                    self.comment.incident.id
                )
            inc_str = "event"
            if self.comment.incident.is_incident:
                inc_str = "incident"

            return "[%s] %s on %s %s (%s)" % (
                self.when,
                self.what,
                inc_str,
                incident_id,
                self.who,
            )
        else:
            return "[%s] %s (%s)" % (self.when, self.what, self.who)

    def save(self, *args, **kwargs):
        super().save(*args, **kwargs)
        logging.getLogger("FIR").info(str(self).split("] ", 1)[1])

    @staticmethod
    def log(what, user=None, incident=None, comment=None, inst_type=None, content=None):
        log = Log()
        log.what = what
        if user is None:
            user = get_current_user()
        log.who = user
        log.incident = incident
        log.comment = comment
        log.inst_type = inst_type
        log.content = content
        log.save()


class LabelGroup(models.Model):
    name = models.CharField(max_length=50)

    def __str__(self):
        return self.name


class Label(models.Model):
    name = models.CharField(max_length=50)
    group = models.ForeignKey(LabelGroup, on_delete=models.CASCADE)

    def __str__(self):
        return "%s" % (self.name)


class BusinessLine(MP_Node, AuthorizationModelMixin):
    name = models.CharField(max_length=100)

    def __str__(self):
        parents = list(self.get_ancestors())
        parents.append(self)
        return " > ".join([bl.name for bl in parents])

    class Meta:
        verbose_name = _("business line")

    def get_incident_count(self, query):
        incident_count = self.incident_set.filter(query).distinct().count()
        incident_count += (
            Incident.objects.filter(query)
            .filter(concerned_business_lines__in=self.get_descendants())
            .distinct()
            .count()
        )
        return incident_count


class AccessControlEntry(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, verbose_name=_("user")
    )
    business_line = models.ForeignKey(
        BusinessLine,
        on_delete=models.CASCADE,
        verbose_name=_("business line"),
        related_name="acl",
    )
    role = models.ForeignKey(
        "auth.Group", on_delete=models.CASCADE, verbose_name=_("role")
    )

    def __str__(self):
        return _("{} is {} on {}").format(self.user, self.role, self.business_line)

    class Meta:
        verbose_name = _("access control entry")
        verbose_name_plural = _("access control entries")


class BaleCategory(models.Model):
    name = models.CharField(max_length=200)
    description = models.TextField(blank=True, null=True)
    category_number = models.IntegerField()
    parent_category = models.ForeignKey(
        "BaleCategory", on_delete=models.CASCADE, null=True, blank=True
    )

    class Meta:
        verbose_name_plural = "Bale categories"

    def __str__(self):
        if self.parent_category:
            return "(%s > %s) %s" % (
                self.parent_category.category_number,
                self.category_number,
                self.name,
            )
        else:
            return "(%s) %s" % (self.category_number, self.name)


class IncidentCategory(models.Model):
    name = models.CharField(max_length=100)
    bale_subcategory = models.ForeignKey(BaleCategory, on_delete=models.CASCADE)
    is_major = models.BooleanField(default=False)

    class Meta:
        verbose_name_plural = "Incident categories"

    def __str__(self):
        return self.name


# Playbooks (SOAR) ===========================================================

class Playbook(models.Model):
    name = models.CharField(max_length=100)
    category = models.OneToOneField("IncidentCategory", on_delete=models.CASCADE, related_name="playbook")
    description = models.TextField(blank=True)

    def __str__(self):
        return self.name

class PlaybookStep(models.Model):
    playbook = models.ForeignKey(Playbook, on_delete=models.CASCADE, related_name="steps")
    order = models.IntegerField(default=0)
    title = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    action_key = models.CharField(max_length=50, blank=True, null=True, help_text="Mapping to SOAR active response (e.g. isolate_host)")

    class Meta:
        ordering = ['order']

    def __str__(self):
        return f"{self.playbook.name} - Step {self.order}: {self.title}"

class PlaybookExecution(models.Model):
    incident = models.ForeignKey("Incident", on_delete=models.CASCADE, related_name="playbook_executions")
    step = models.ForeignKey(PlaybookStep, on_delete=models.CASCADE)
    is_completed = models.BooleanField(default=False)
    completed_at = models.DateTimeField(null=True, blank=True)
    completed_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True)
    notes = models.TextField(blank=True)

    class Meta:
        unique_together = ('incident', 'step')


# Core models ================================================================


def datetimenow():
    return datetime.datetime.now().replace(second=0, microsecond=0)


class IncidentStatus(models.Model):
    name = models.CharField(
        max_length=50,
        validators=[RegexValidator('"', inverse_match=True)],
    )
    icon = models.CharField(
        max_length=50,
        validators=[RegexValidator("^[-_A-Za-z0-9]*$")],
    )
    associated_action = models.ForeignKey(
        Label,
        on_delete=models.SET_NULL,
        limit_choices_to={"group__name": "action"},
        related_name="status_action_label",
        blank=True,
        null=True,
    )
    flag = models.CharField(
        max_length=50,
        choices=(
            ("initial", "Initial status"),
            ("final", "Final status"),
        ),
        null=True,
        blank=True,
    )

    def __str__(self):
        return self.name

    def save(self, *args, **kwargs):
        if self.flag == "initial":
            if (
                IncidentStatus.objects.exclude(pk=self.pk)
                .filter(flag="initial")
                .exists()
            ):
                raise ValidationError(_("There can only be one initial status."))
        super().save(*args, **kwargs)

    class Meta:
        verbose_name_plural = _("Incident statuses")


def get_initial_status():
    return IncidentStatus.objects.get(flag="initial")

# ============================================================================
# MASTER THESIS ENHANCEMENT - Enhanced Evidence Management
# Student: Anouar
# Supervisor: Donatas Vitkus
# Date: January 2026
# ============================================================================

class EnhancedEvidence(models.Model):
    """
    Enhanced evidence management with automatic SHA-256 hash calculation,
    chain of custody tracking, and integrity verification.
    """
    
    # Link to incident
    incident = models.ForeignKey(
        'Incident',
        on_delete=models.CASCADE,
        related_name='enhanced_evidence',
        help_text="Incident this evidence belongs to"
    )
    
    # File information
    file = models.FileField(
        upload_to='evidence/%Y/%m/%d/',
        help_text="Evidence file"
    )
    filename = models.CharField(
        max_length=255,
        help_text="Original filename"
    )
    
    # Hash and integrity
    file_hash = models.CharField(
        max_length=64,
        blank=True,
        null=True,
        help_text="SHA-256 hash for integrity verification"
    )
    file_size = models.BigIntegerField(
        null=True,
        blank=True,
        help_text="File size in bytes"
    )
    file_type = models.CharField(
        max_length=100,
        blank=True,
        null=True,
        help_text="MIME type"
    )
    
    # Evidence categorization
    CATEGORY_CHOICES = [
        ('network', 'Network Evidence (pcap, logs)'),
        ('disk', 'Disk Evidence (files, images)'),
        ('memory', 'Memory Dump'),
        ('log', 'Log File'),
        ('email', 'Email Evidence'),
        ('screenshot', 'Screenshot'),
        ('other', 'Other'),
    ]
    category = models.CharField(
        max_length=20,
        choices=CATEGORY_CHOICES,
        default='other',
        help_text="Type of evidence"
    )
    
    description = models.TextField(
        blank=True,
        help_text="Evidence description"
    )
    
    threat_score = models.IntegerField(default=0, help_text="Automated threat score (e.g. from VirusTotal)")
    intel_context = models.JSONField(null=True, blank=True, help_text="Enrichment data payload")
    
    # Chain of custody
    uploaded_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='uploaded_evidence',
        help_text="User who uploaded"
    )
    uploaded_at = models.DateTimeField(
        auto_now_add=True,
        help_text="Upload timestamp"
    )
    
    # Integrity verification
    verified = models.BooleanField(
        default=False,
        help_text="Integrity verified?"
    )
    verified_at = models.DateTimeField(
        null=True,
        blank=True
    )
    verified_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='verified_evidence'
    )
    
    class Meta:
        ordering = ['-uploaded_at']
        verbose_name = 'Enhanced Evidence'
        verbose_name_plural = 'Enhanced Evidence'
    
    def __str__(self):
        return f"{self.filename} ({self.get_category_display()})"
    
    def calculate_hash(self):
        import hashlib

        if not self.file:
            return None

        hash_sha256 = hashlib.sha256()

        self.file.seek(0)
        for chunk in self.file.chunks():
            hash_sha256.update(chunk)
        self.file.seek(0)

        return hash_sha256.hexdigest()

    
    def verify_integrity(self, user=None):
        """Verify file integrity by recalculating hash"""
        if not self.file_hash:
            return False
        
        current_hash = self.calculate_hash()
        
        if current_hash == self.file_hash:
            self.verified = True
            self.verified_at = datetime.datetime.now()
            if user:
                self.verified_by = user
            self.save()
            
            # Log verification success
            if user:
                Log.log(
                    f"Evidence {self.filename} integrity verified",
                    user,
                    incident=self.incident
                )
            
            return True
        else:
            # Log integrity failure
            if user:
                Log.log(
                    f"🚨 CRITICAL: Evidence {self.filename} INTEGRITY CHECK FAILED!",
                    user,
                    incident=self.incident
                )
        
        # ============================================================================
        # MASTER THESIS ENHANCEMENT - INTELLIGENT SOC ALERTING
        # Send critical alert for integrity failure (ISO 27037:2012)
        # ============================================================================
        try:
            from incidents.notifications import send_critical_alert
            send_critical_alert(
                alert_type='INTEGRITY_FAILURE',
                incident=self.incident,
                evidence=self,
                expected_hash=self.file_hash,
                current_hash=current_hash
            )
        except Exception as e:
            import logging
            logging.error(f"Failed to send integrity failure alert: {e}")
        
        return False
    
    def save(self, *args, **kwargs):
        """Auto-calculate hash on save"""
        # Set filename if not set
        if self.file and not self.filename:
            import os
            self.filename = os.path.basename(self.file.name)
        
        # Calculate hash if file exists and hash not set
        if self.file and not self.file_hash:
            self.file_hash = self.calculate_hash()
        
        # Set file size and type
        if self.file:
            self.file_size = self.file.size
            import mimetypes
            mime_type = mimetypes.guess_type(self.file.name)[0]
            self.file_type = mime_type or 'application/octet-stream'
        
        # Set uploaded_by if not set (from current user)
        if not self.uploaded_by and not self.pk:
            try:
                current_user = get_current_user()
                if current_user and current_user.is_authenticated:
                    self.uploaded_by = current_user
            except:
                pass
        
        super().save(*args, **kwargs)


class TimelineEvent(models.Model):
    """
    Timeline events for incidents with structured event types.
    """
    
    incident = models.ForeignKey(
        'Incident',
        on_delete=models.CASCADE,
        related_name='timeline_events'
    )
    
    EVENT_TYPE_CHOICES = [
        ('detection', 'Detection'),
        ('investigation', 'Investigation'),
        ('containment', 'Containment'),
        ('eradication', 'Eradication'),
        ('recovery', 'Recovery'),
        ('note', 'Note'),
        ('evidence_added', 'Evidence Added'),
        ('status_change', 'Status Change'),
    ]
    
    event_type = models.CharField(
        max_length=20,
        choices=EVENT_TYPE_CHOICES,
        default='note'
    )
    
    title = models.CharField(
        max_length=200,
        help_text="Event title"
    )
    
    description = models.TextField(
        help_text="Event description"
    )
    
    timestamp = models.DateTimeField(
        default=datetimenow,
        help_text="When event occurred"
    )
    
    created_by = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        related_name='created_timeline_events'
    )
    
    created_at = models.DateTimeField(
        auto_now_add=True
    )
    
    class Meta:
        ordering = ['timestamp']
        verbose_name = 'Timeline Event'
        verbose_name_plural = 'Timeline Events'
    
    def __str__(self):
        return f"{self.timestamp.strftime('%Y-%m-%d %H:%M')} - {self.title}"


# ============================================================================
# Auto-generate timeline events (Signals)
# ============================================================================

@receiver(post_save, sender=EnhancedEvidence)
def create_timeline_event_on_evidence(sender, instance, created, **kwargs):
    """Automatically create timeline event when evidence is uploaded"""
    if created:
        TimelineEvent.objects.create(
            incident=instance.incident,
            event_type='evidence_added',
            title=f'Evidence Added: {instance.filename}',
            description=f'Evidence uploaded: {instance.filename} ({instance.get_category_display()})',
            timestamp=instance.uploaded_at,
            created_by=instance.uploaded_by
        )



# ============================================================================
# END OF MASTER THESIS ENHANCEMENTS
# ============================================================================
@tree_authorization(
    fields=[
        "concerned_business_lines",
    ],
    tree_model="incidents.BusinessLine",
    owner_field="opened_by",
    owner_permission=settings.INCIDENT_CREATOR_PERMISSION,
)
@link_to(File)
@link_to(Artifact)
class Incident(FIRModel, models.Model):
    date = models.DateTimeField(default=datetimenow, blank=True)
    is_starred = models.BooleanField(default=False)
    subject = models.CharField(max_length=256)
    description = models.TextField()
    category = models.ForeignKey(IncidentCategory, on_delete=models.CASCADE)
    concerned_business_lines = models.ManyToManyField(BusinessLine, blank=True)
    main_business_lines = models.ManyToManyField(
        BusinessLine, related_name="incidents_affecting_main", blank=True
    )
    detection = models.ForeignKey(
        Label,
        on_delete=models.CASCADE,
        limit_choices_to={"group__name": "detection"},
        related_name="detection_label",
    )
    severity = models.ForeignKey(
        "SeverityChoice", null=True, blank=True, on_delete=models.SET_NULL
    )
    is_incident = models.BooleanField(default=False)
    is_major = models.BooleanField(default=False)
    actor = models.ForeignKey(
        Label,
        on_delete=models.CASCADE,
        limit_choices_to={"group__name": "actor"},
        related_name="actor_label",
        blank=True,
        null=True,
    )
    plan = models.ForeignKey(
        Label,
        on_delete=models.CASCADE,
        limit_choices_to={"group__name": "plan"},
        related_name="plan_label",
        blank=True,
        null=True,
    )
    status = models.ForeignKey(
        "IncidentStatus",
        on_delete=models.CASCADE,
        default=get_initial_status,
        null=False,
        blank=False,
    )
    opened_by = models.ForeignKey(User, on_delete=models.CASCADE)
    confidentiality = models.IntegerField(choices=CONFIDENTIALITY_LEVEL, default="1")
    
    # SLA & Performance Tracking
    acknowledged_at = models.DateTimeField(null=True, blank=True)
    first_response_at = models.DateTimeField(null=True, blank=True)
    resolved_at = models.DateTimeField(null=True, blank=True)
    assignment_reasoning = models.TextField(blank=True, default="")
    
    # Performance Tiers
    MTTR_TIERS = (
        ('GOLD', 'Gold (< 4h)'),
        ('SILVER', 'Silver (< 12h)'),
        ('BRONZE', 'Bronze (< 24h)'),
        ('VIOLATION', 'SLA Violation (> 24h)'),
    )
    mttr_tier = models.CharField(max_length=20, choices=MTTR_TIERS, null=True, blank=True)
    sla_status = models.CharField(max_length=20, default='PENDING')
    
    # ============================================================================
    # MASTER THESIS ENHANCEMENT - MITRE ATT&CK Mapping
    # Student: Anouar
    # Supervisor: Donatas Vitkus
    # Date: January 2026
    # ============================================================================
    mitre_tactics = models.CharField(
        max_length=500,
        blank=True,
        null=True,
        help_text="MITRE ATT&CK Tactics (comma-separated)",
        verbose_name="MITRE Tactics"
    )
    mitre_techniques = models.TextField(
        blank=True,
        null=True,
        help_text="MITRE ATT&CK Techniques (comma-separated IDs like T1566, T1059)",
        verbose_name="MITRE Techniques"
    )
    # ============================================================================

    def __str__(self):
        return self.subject

    def close_timeout(self, username="cert"):
        previous_status = self.status
        self.status = IncidentStatus.objects.filter(flag="final").first()
        self.save()
        model_status_changed.send(
            sender=Incident, instance=self, previous_status=previous_status
        )

        c = Comments()
        c.comment = "Incident closed (timeout)"
        c.date = datetime.datetime.now()
        c.action = IncidentStatus.objects.filter(flag="final").first().associated_action
        c.incident = self
        c.opened_by = User.objects.get(username=username)
        c.save()

    def get_business_lines_names(self):
        return ", ".join([b.name for b in self.concerned_business_lines.all()])

    def refresh_main_business_lines(self):
        mainbls = set()
        for bl in self.concerned_business_lines.all():
            mainbls.add(bl.get_root())
        self.main_business_lines.set(list(mainbls))

    def refresh_artifacts(self, data=""):
        if data == "":
            coms = self.comments_set.all()

            data = self.description
            for c in coms:
                data += "\n" + c.comment

        found_artifacts = artifacts.find(data)

        artifact_list = []
        for key in found_artifacts:
            for a in found_artifacts[key]:
                artifact_list.append((key, a))

        db_artifacts = Artifact.objects.filter(value__in=[a[1] for a in artifact_list])

        exist = []

        for a in db_artifacts:
            exist.append((a.type, a.value))
            if self not in a.incidents.all():
                a.incidents.add(self)

        new_artifacts = list(set(artifact_list) - set(exist))
        all_artifacts = list(set(artifact_list))

        for a in new_artifacts:
            new = Artifact(type=a[0], value=a[1])
            new.save()
            new.incidents.add(self)

        for a in all_artifacts:
            artifacts.after_save(a[0], a[1], self)

    class Meta:
        permissions = (
            ("handle_incidents", "Can handle incidents"),
            ("report_events", "Can report events"),
            ("view_incidents", "Can view incidents"),
            ("view_statistics", "Can view statistics"),
        )


class Comments(models.Model):
    date = models.DateTimeField(default=datetime.datetime.now, blank=True)
    comment = models.TextField()
    action = models.ForeignKey(
        Label,
        on_delete=models.CASCADE,
        limit_choices_to={"group__name": "action"},
        related_name="action_label",
    )
    incident = models.ForeignKey(Incident, on_delete=models.CASCADE)
    opened_by = models.ForeignKey(User, on_delete=models.CASCADE)

    class Meta:
        verbose_name_plural = "comments"

    def __str__(self):
        return "Comment for incident %s" % self.incident.id

    @classmethod
    def create_diff_comment(cls, incident, data, user):
        if isinstance(data, Incident):
            new = getattr(data, "status", None)
        else:
            new = data.get("status", None)
        old = getattr(incident, "status", None)

        if new is not None and new != old:
            Comments.objects.create(
                comment="Status changed to '%s'" % new,
                action=Label.objects.get(name="Info"),
                incident=incident,
                opened_by=user,
            )



@receiver(post_save, sender=Comments)
def update_incident_status_from_comment(sender, instance, created, **kwargs):
    """Update incident status if the comment has a status-associated action"""
    if created and instance.action:
        status = IncidentStatus.objects.filter(associated_action=instance.action).first()
        if status and instance.incident.status != status:
            previous_status = instance.incident.status
            instance.incident.status = status
            instance.incident.save(update_fields=['status'])
            
            # Send signal for status change (useful for notifications)
            try:
                from incidents.signals import model_status_changed
                model_status_changed.send(
                    sender=Incident,
                    instance=instance.incident,
                    previous_status=previous_status,
                )
            except ImportError:
                pass


class IncidentCoordination(models.Model):
    incident = models.ForeignKey(
        "Incident", on_delete=models.CASCADE, related_name="coordination_entries"
    )
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="incident_work"
    )
    is_active = models.BooleanField(default=True)
    is_primary = models.BooleanField(default=False)
    claimed_at = models.DateTimeField(auto_now_add=True)
    last_activity_at = models.DateTimeField(auto_now=True)
    released_at = models.DateTimeField(null=True, blank=True)
    handoff_note = models.TextField(blank=True, default="")
    assigned_at = models.DateTimeField(null=True, blank=True)
    assignment_reason = models.TextField(blank=True, default="")
    assigned_by_automation = models.BooleanField(default=False)

    class Meta:
        unique_together = ("incident", "user")
        verbose_name = _("incident coordination")
        verbose_name_plural = _("incident coordination")

    def __str__(self):
        state = "active" if self.is_active else "inactive"
        return f"{self.user} on incident {self.incident_id} ({state})"


class IncidentTeamMessage(models.Model):
    incident = models.ForeignKey(
        "Incident", on_delete=models.CASCADE, related_name="team_messages"
    )
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="team_messages"
    )
    message = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("-created_at",)
        verbose_name = _("incident team message")
        verbose_name_plural = _("incident team messages")

    def __str__(self):
        return f"Team message by {self.user} on incident {self.incident_id}"


class IncidentHandoff(models.Model):
    STATUS_PENDING = "pending"
    STATUS_ACCEPTED = "accepted"
    STATUS_REJECTED = "rejected"
    STATUS_COMPLETED = "completed"
    STATUS_CHOICES = (
        (STATUS_PENDING, _("Pending")),
        (STATUS_ACCEPTED, _("Accepted")),
        (STATUS_REJECTED, _("Rejected")),
        (STATUS_COMPLETED, _("Completed")),
    )

    incident = models.ForeignKey(
        "Incident", on_delete=models.CASCADE, related_name="handoffs"
    )
    from_user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="handoffs_sent"
    )
    to_user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="handoffs_received"
    )
    note = models.TextField()
    ai_summary = models.TextField(blank=True, default="", help_text="AI-generated summary of the incident status at handover")
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default=STATUS_PENDING)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    resolved_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ("-created_at",)
        verbose_name = _("incident handoff")
        verbose_name_plural = _("incident handoffs")

    def __str__(self):
        return f"Handoff #{self.pk} for incident {self.incident_id}"


class AnalystShift(models.Model):
    STATUS_ACTIVE = "active"
    STATUS_AWAY = "away"
    STATUS_OFF_DUTY = "off-duty"
    STATUS_CHOICES = (
        (STATUS_ACTIVE, "Active Duty"),
        (STATUS_AWAY, "Away / Break"),
        (STATUS_OFF_DUTY, "Off-Duty"),
    )

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="shifts"
    )
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default=STATUS_OFF_DUTY)
    started_at = models.DateTimeField(auto_now_add=True)
    ended_at = models.DateTimeField(null=True, blank=True)
    handover_completed = models.BooleanField(default=False)

    class Meta:
        ordering = ("-started_at",)
        verbose_name = _("analyst shift")
        verbose_name_plural = _("analyst shifts")

    def __str__(self):
        return f"Shift for {self.user.username} ({self.status}) starting {self.started_at}"


class AnalystProfile(models.Model):
    TIER_T1 = "T1"
    TIER_T2 = "T2"
    TIER_T3 = "T3"
    TIER_MANAGER = "MANAGER"
    TIER_CHOICES = (
        (TIER_T1, "Tier 1"),
        (TIER_T2, "Tier 2"),
        (TIER_T3, "Tier 3"),
        (TIER_MANAGER, "SOC Manager"),
    )

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="analyst_profile"
    )
    tier = models.CharField(max_length=20, choices=TIER_CHOICES, default=TIER_T1)
    specialization_tags = models.CharField(max_length=255, blank=True, default="")
    max_active_incidents = models.PositiveIntegerField(default=5) # Default workload limit
    current_workload = models.PositiveIntegerField(default=0) # Tracks active assignments
    is_available = models.BooleanField(default=True)

    class Meta:
        verbose_name = _("analyst profile")
        verbose_name_plural = _("analyst profiles")

    def __str__(self):
        return f"{self.user} ({self.tier})"

    def specializations(self):
        return {
            s.strip().lower()
            for s in self.specialization_tags.split(",")
            if s.strip()
        }


class SOCNotification(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="soc_notifications"
    )
    message = models.TextField()
    category = models.CharField(max_length=50, default="info") # e.g., handoff, shift, sla
    link = models.CharField(max_length=255, blank=True, null=True)
    is_read = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("-created_at",)
        verbose_name = _("SOC notification")
        verbose_name_plural = _("SOC notifications")

    def __str__(self):
        return f"Notification for {self.user.username}: {self.message[:30]}"


class IncidentAssignmentDecision(models.Model):
    incident = models.ForeignKey(
        "Incident", on_delete=models.CASCADE, related_name="assignment_decisions"
    )
    analyst = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="assignment_decisions",
    )
    triggered_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="assignment_triggers",
    )
    score = models.FloatField(default=0)
    reason = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    created_by_automation = models.BooleanField(default=False)

    class Meta:
        ordering = ("-created_at",)
        verbose_name = _("incident assignment decision")
        verbose_name_plural = _("incident assignment decisions")

    def __str__(self):
        return f"Assignment decision for incident {self.incident_id}"


class IncidentEscalationLog(models.Model):
    incident = models.ForeignKey(
        "Incident", on_delete=models.CASCADE, related_name="escalation_logs"
    )
    from_tier = models.CharField(max_length=20, blank=True, default="")
    to_tier = models.CharField(max_length=20)
    reason = models.CharField(max_length=255)
    sla_hours = models.PositiveIntegerField(default=0)
    triggered_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="escalation_actions",
    )
    triggered_by_automation = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("-created_at",)
        verbose_name = _("incident escalation log")
        verbose_name_plural = _("incident escalation logs")

    def __str__(self):
        return f"Escalation for incident {self.incident_id} to {self.to_tier}"


class IncidentAutomationState(models.Model):
    source = models.CharField(max_length=50, unique=True)
    last_run_at = models.DateTimeField(null=True, blank=True)
    last_cursor = models.CharField(max_length=255, blank=True, default="")
    status = models.CharField(max_length=30, default="idle")
    details = models.TextField(blank=True, default="")
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _("incident automation state")
        verbose_name_plural = _("incident automation states")

    def __str__(self):
        return f"{self.source}: {self.status}"


class Attribute(models.Model):
    name = models.CharField(max_length=50)
    value = models.CharField(max_length=200)
    incident = models.ForeignKey(Incident, on_delete=models.CASCADE)

    def __str__(self):
        return "%s: %s" % (self.name, self.value)


class ValidAttribute(models.Model):
    name = models.CharField(max_length=50)
    unit = models.CharField(max_length=50, null=True, blank=True)
    description = models.CharField(max_length=500, null=True, blank=True)
    categories = models.ManyToManyField(IncidentCategory)

    def __str__(self):
        return self.name


class SeverityChoice(models.Model):
    name = models.CharField(
        max_length=50,
        validators=[RegexValidator("[a-zA-Z0-9]+")],
    )
    color = ColorField(default="#777")

    def __str__(self):
        return self.name


# Templating =================================================================


class IncidentTemplate(models.Model):
    name = models.CharField(max_length=100)
    subject = models.CharField(max_length=256, null=True, blank=True)
    description = models.TextField(null=True, blank=True)
    category = models.ForeignKey(
        IncidentCategory, on_delete=models.CASCADE, null=True, blank=True
    )
    concerned_business_lines = models.ManyToManyField(BusinessLine, blank=True)
    detection = models.ForeignKey(
        Label,
        on_delete=models.CASCADE,
        limit_choices_to={"group__name": "detection"},
        null=True,
        blank=True,
    )
    severity = models.ForeignKey(
        "SeverityChoice", null=True, blank=True, on_delete=models.SET_NULL
    )
    is_incident = models.BooleanField(default=False)
    actor = models.ForeignKey(
        Label,
        on_delete=models.CASCADE,
        limit_choices_to={"group__name": "actor"},
        related_name="+",
        blank=True,
        null=True,
    )
    plan = models.ForeignKey(
        Label,
        on_delete=models.CASCADE,
        limit_choices_to={"group__name": "plan"},
        related_name="+",
        blank=True,
        null=True,
    )

    def __str__(self):
        return self.name


#
# Signal receivers
#


@receiver(model_created, sender=Incident)
@receiver(model_updated, sender=Incident)
def refresh_incident(sender, instance, **kwargs):
    instance.refresh_artifacts(instance.description)


# Automatically create comments


@receiver(post_save, sender=Incident)
def comment_new_incident(sender, instance, created, **kwargs):
    if created:
        status = IncidentStatus.objects.get(flag="initial")

        Comments.objects.create(
            comment="Incident opened",
            action=status.associated_action,
            incident=instance,
            opened_by=instance.opened_by,
            date=instance.date,
        )


# Automatically log actions


@receiver(post_save, sender=Incident)
def log_new_incident(sender, instance, created, **kwargs):
    obj = "Event"
    action = "edited"
    if instance.is_incident:
        obj = "Incident"
    if created:
        action = "created"
    Log.log(
        f"{obj} {action}",
        get_current_user(),
        incident=instance,
        inst_type=type(instance),
        content=f"Subject: {instance.subject} | Category: {instance.category.name} | Severity: {instance.severity}"
    )


@receiver(post_delete, sender=Incident)
def log_delete_incident(sender, instance, *args, **kwargs):
    obj = "event"
    if instance.is_incident:
        obj = "incident"
    Log.log(
        f"{obj} deleted",
        get_current_user(),
        incident=instance,
        inst_type=type(instance),
        content=f"Deleted {obj}: {instance.subject} (ID: {instance.id})"
    )


@receiver(post_save, sender=Comments)
def log_new_comment(sender, instance, created, **kwargs):
    action = "edited"
    if created:
        action = "created"
    Log.log(
        f"Comment {instance.id} {action}",
        get_current_user(),
        comment=instance,
        inst_type=type(instance),
        content=f"Comment on Incident #{instance.incident.id}: {instance.comment[:100]}..."
    )


@receiver(post_delete, sender=Comments)
def log_delete_comment(sender, instance, *args, **kwargs):
    Log.log(
        f"Comment {instance.id} deleted",
        get_current_user(),
        comment=instance,
        inst_type=type(instance),
        content=f"Deleted comment from Incident #{instance.incident.id}"
    )


@receiver(post_save, sender=IncidentCoordination)
def log_assignment(sender, instance, created, **kwargs):
    if created or instance.is_active:
        action = "assigned" if created else "re-activated"
        Log.log(
            f"Analyst {action}",
            get_current_user(),
            incident=instance.incident,
            content=f"Analyst {instance.user.username} {action} to Incident #{instance.incident.id} (Primary: {instance.is_primary})"
        )


@receiver(post_save, sender=IncidentAssignmentDecision)
def log_assignment_decision(sender, instance, created, **kwargs):
    if created:
        Log.log(
            "Auto-assignment decision",
            instance.triggered_by or get_current_user(),
            incident=instance.incident,
            content=f"Decision: {instance.analyst.username} assigned with score {instance.score}. Reason: {instance.reason}"
        )


@receiver(post_save, sender=IncidentEscalationLog)
def log_escalation(sender, instance, created, **kwargs):
    if created:
        Log.log(
            "Incident Escalated",
            instance.triggered_by or get_current_user(),
            incident=instance.incident,
            content=f"Escalated from {instance.from_tier or 'N/A'} to {instance.to_tier}. Reason: {instance.reason}"
        )


@receiver(post_save, sender=EnhancedEvidence)
def log_evidence_upload(sender, instance, created, **kwargs):
    if created:
        Log.log(
            "Evidence uploaded",
            instance.uploaded_by or get_current_user(),
            incident=instance.incident,
            content=f"File: {instance.filename} ({instance.file_size} bytes) | Hash: {instance.file_hash}"
        )


# ============================================================================
# MASTER THESIS - Auto-generate Timeline Events
# ============================================================================

@receiver(post_save, sender=Incident)
def create_timeline_event_on_incident_creation(sender, instance, created, **kwargs):
    """Automatically create timeline event when incident is created"""
    if created:
        TimelineEvent.objects.create(
            incident=instance,
            event_type='detection',
            title='Incident Detected',
            description=f'Incident created: {instance.subject}',
            timestamp=instance.date,
            created_by=instance.opened_by
        )


@receiver(post_save, sender=Comments)
def create_timeline_event_on_new_comment(sender, instance, created, **kwargs):
    """Automatically create timeline event when comment is added"""
    if created:
        # Determine event type based on comment action
        event_type = 'note'
        
        try:
            action_name = instance.action.name.lower()
            
            if 'contain' in action_name:
                event_type = 'containment'
            elif 'investigat' in action_name:
                event_type = 'investigation'
            elif 'eradicat' in action_name:
                event_type = 'eradication'
            elif 'recover' in action_name:
                event_type = 'recovery'
        except:
            pass
        
        TimelineEvent.objects.create(
            incident=instance.incident,
            event_type=event_type,
            title=f'{instance.action.name}',
            description=instance.comment[:200],  # Limit to 200 chars
            timestamp=instance.date,
            created_by=instance.opened_by
        )

class TierChatMessage(models.Model):
    TIER_CHOICES = [
        ("T1", "Tier 1 Channel"),
        ("T2", "Tier 2 Channel"),
        ("T3", "Tier 3 Channel"),
        ("MANAGER", "Management Channel"),
        ("T1_T2", "T1-T2 Bridge"),
        ("T2_T3", "T2-T3 Bridge"),
        ("GLOBAL", "Global Broadcast"),
    ]
    
    tier = models.CharField(max_length=10, choices=TIER_CHOICES)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, 
        on_delete=models.CASCADE, 
        related_name="tier_messages"
    )
    message = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("created_at",)
        verbose_name = _("tier chat message")
        verbose_name_plural = _("tier chat messages")

    def __str__(self):
        return f"[{self.tier}] {self.user.username}: {self.message[:30]}"


# Workload Signals
@receiver(post_save, sender=IncidentCoordination)
def update_workload(sender, instance, **kwargs):
    p=getattr(instance.user, 'analyst_profile', None)
    if p: p.current_workload = IncidentCoordination.objects.filter(user=instance.user, is_active=True).count(); p.save()
# ============================================================================
# PERFORMANCE & SLA CALCULATION
# ============================================================================

@receiver(pre_save, sender=Incident)
def calculate_mttr_on_close(sender, instance, **kwargs):
    """Calculate MTTR Tier when incident status is set to final"""
    if not instance.pk:
        return
        
    try:
        old_instance = Incident.objects.get(pk=instance.pk)
        # If transitioning to a final status
        if instance.status and instance.status.flag == 'final' and old_instance.status.flag != 'final':
            instance.resolved_at = timezone.now()
            
            # Calculate duration in hours
            duration = (instance.resolved_at - instance.date).total_seconds() / 3600.0
            
            if duration <= 4:
                instance.mttr_tier = 'GOLD'
            elif duration <= 12:
                instance.mttr_tier = 'SILVER'
            elif duration <= 24:
                instance.mttr_tier = 'BRONZE'
            else:
                instance.mttr_tier = 'VIOLATION'
                
            instance.sla_status = 'COMPLETED'
    except:
        pass

@receiver(post_save, sender=Artifact)
def auto_enrich_artifact(sender, instance, created, **kwargs):
    if created:
        from incidents.services.intel_hub import IntelligenceHub
        hub = IntelligenceHub()
        hub.enrich_artifact(instance)
