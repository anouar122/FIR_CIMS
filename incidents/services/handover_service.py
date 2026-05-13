import logging
from django.utils import timezone
from django.db.models import Q
from django.contrib.auth.models import User
from incidents.models import Incident, IncidentCoordination, IncidentHandoff, Comments, Label, SOCNotification
from incidents.services.llm_triage import LLMTriageService

logger = logging.getLogger(__name__)

class HandoverService:
    def __init__(self):
        self.ai = LLMTriageService()

    def request_handoff(self, incident, from_user, to_user, note):
        """
        Creates a formal handoff request and triggers AI summary generation.
        """
        # 1. Create the handoff object
        handoff = IncidentHandoff.objects.create(
            incident=incident,
            from_user=from_user,
            to_user=to_user,
            note=note
        )

        # 2. Trigger AI to summarize the work so far (Async or Sync for now)
        comments = incident.comments_set.all().order_by("-date")
        ai_summary = self.ai.generate_handover_summary(incident, list(comments))
        
        handoff.ai_summary = ai_summary
        handoff.save(update_fields=['ai_summary'])

        # 3. Log a comment in the worklog
        info_label = Label.objects.filter(group__name="action", name="Info").first()
        Comments.objects.create(
            incident=incident,
            opened_by=from_user,
            comment=f"🚨 HANDOFF REQUESTED to {to_user.username}.\n\n{ai_summary}",
            action=info_label
        )

        # 4. Create Notifications
        # To Recipient
        SOCNotification.objects.create(
            user=to_user,
            message=f"Incoming Handover for Incident #{incident.id} from {from_user.username}",
            category="handoff",
            link=f"/incidents/{incident.id}/"
        )

        # To Managers
        managers = User.objects.filter(Q(groups__name="SOC_MANAGER") | Q(is_superuser=True)).distinct()
        for manager in managers:
            if manager != to_user and manager != from_user:
                SOCNotification.objects.create(
                    user=manager,
                    message=f"Handoff Request: {from_user.username} ➔ {to_user.username} (Incident #{incident.id})",
                    category="handoff_audit",
                    link=f"/incidents/{incident.id}/"
                )
        
        return handoff

    def accept_handoff(self, handoff_id, user):
        """
        Finalizes the handoff, updating active coordination.
        """
        handoff = IncidentHandoff.objects.get(pk=handoff_id)
        if handoff.to_user != user:
            raise PermissionError("Only the target recipient can accept this handoff.")

        handoff.status = IncidentHandoff.STATUS_ACCEPTED
        handoff.resolved_at = timezone.now()
        handoff.save()

        # Update Coordination
        # 1. Deactivate from_user
        IncidentCoordination.objects.filter(
            incident=handoff.incident, 
            user=handoff.from_user
        ).update(is_active=False, released_at=timezone.now(), is_primary=False)

        # 2. Activate to_user
        coord, _ = IncidentCoordination.objects.get_or_create(
            incident=handoff.incident,
            user=handoff.to_user
        )
        coord.is_active = True
        coord.is_primary = True # New owner becomes lead
        coord.released_at = None
        coord.save()

        return True

    def bulk_handover_all_active(self, from_user, to_user, note="Shift change handover"):
        """
        Hands over all active incidents from one user to another.
        """
        active_coords = IncidentCoordination.objects.filter(user=from_user, is_active=True)
        handoffs = []
        for coord in active_coords:
            h = self.request_handoff(coord.incident, from_user, to_user, note)
            handoffs.append(h)
        return handoffs
