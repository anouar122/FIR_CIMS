from django.contrib.auth.models import User
from django.test import TestCase

from incidents.models import (
    AnalystProfile,
    BaleCategory,
    Incident,
    IncidentCategory,
    IncidentEscalationLog,
    IncidentStatus,
    Label,
    LabelGroup,
    SeverityChoice,
    IncidentCoordination,
)
from incidents.services.assignment import assign_incident
from incidents.services.escalation import escalate_incident
from incidents.services.lifecycle import validate_transition


class SocAutomationTests(TestCase):
    def setUp(self):
        action_group = LabelGroup.objects.create(name="action")
        detection_group = LabelGroup.objects.create(name="detection")
        info_action = Label.objects.create(name="Info", group=action_group)
        self.siem_detection = Label.objects.create(name="SIEM", group=detection_group)

        IncidentStatus.objects.create(name="Open", icon="open", flag="initial", associated_action=info_action)
        IncidentStatus.objects.create(name="Assigned", icon="assigned", associated_action=info_action)
        IncidentStatus.objects.create(name="In Progress", icon="inprogress", associated_action=info_action)
        IncidentStatus.objects.create(name="Escalated", icon="escalated", associated_action=info_action)
        IncidentStatus.objects.create(name="Resolved", icon="resolved", associated_action=info_action)
        IncidentStatus.objects.create(name="Closed", icon="closed", flag="final", associated_action=info_action)

        self.severity = SeverityChoice.objects.create(name="High", color="#ff0000")
        bale = BaleCategory.objects.create(
            name="Cyber", description="Cyber", category_number=1
        )
        self.category = IncidentCategory.objects.create(
            name="Malware", bale_subcategory=bale, is_major=True
        )
        self.reporter = User.objects.create_user(username="reporter", password="x")

    def _new_incident(self):
        return Incident.objects.create(
            subject="Malware host compromise",
            description="Investigate suspicious process tree",
            category=self.category,
            detection=self.siem_detection,
            severity=self.severity,
            is_incident=True,
            opened_by=self.reporter,
            status=IncidentStatus.objects.get(name="Open"),
        )

    def test_lifecycle_transition_rules(self):
        self.assertTrue(
            validate_transition(
                IncidentStatus.objects.get(name="Open"),
                IncidentStatus.objects.get(name="Assigned"),
            )
        )
        self.assertFalse(
            validate_transition(
                IncidentStatus.objects.get(name="Closed"),
                IncidentStatus.objects.get(name="In Progress"),
            )
        )

    def test_assignment_prefers_lower_workload(self):
        incident = self._new_incident()
        t1a = User.objects.create_user(username="t1a")
        t1b = User.objects.create_user(username="t1b")
        AnalystProfile.objects.create(user=t1a, tier=AnalystProfile.TIER_T1, max_active_incidents=10)
        AnalystProfile.objects.create(user=t1b, tier=AnalystProfile.TIER_T1, max_active_incidents=10)

        # Give t1a extra load so t1b should be selected.
        old_incident = self._new_incident()
        old_incident.subject = "Old workload incident"
        old_incident.save()
        IncidentCoordination.objects.create(
            incident=old_incident,
            user=t1a,
            is_active=True,
            is_primary=True,
        )

        result = assign_incident(incident, triggered_by=self.reporter, automate=True)
        self.assertIsNotNone(result)
        self.assertEqual(result["user"], t1b)

    def test_escalation_creates_history(self):
        incident = self._new_incident()
        escalate_incident(incident, reason="SLA breach", triggered_by=self.reporter, automate=False)
        self.assertTrue(
            IncidentEscalationLog.objects.filter(incident=incident, reason="SLA breach").exists()
        )
