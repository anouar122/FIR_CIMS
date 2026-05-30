# for token Generation
import io
from axes.signals import user_locked_out
from copy import deepcopy

from django.apps import apps
from django.conf import settings
from django.db.models import Q, OuterRef, Subquery
from django.db.models.signals import post_save
from django.dispatch import receiver
from django.shortcuts import get_object_or_404
from django.core.exceptions import ValidationError
from django.contrib.auth import update_session_auth_hash
from django.contrib.auth.models import User
from django.contrib.auth.password_validation import validate_password
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from rest_framework.decorators import action
from rest_framework.permissions import IsAuthenticated, IsAdminUser, AllowAny
from rest_framework.exceptions import PermissionDenied
from rest_framework.authtoken.models import Token
from rest_framework.mixins import (
    ListModelMixin,
    RetrieveModelMixin,
    CreateModelMixin,
    UpdateModelMixin,
    DestroyModelMixin,
)
from rest_framework import viewsets, status
from rest_framework.renderers import JSONRenderer, AdminRenderer
from rest_framework.response import Response
from rest_framework.filters import OrderingFilter

from django_filters.rest_framework import DjangoFilterBackend

from fir_api.serializers import (
    UserSerializer,
    IncidentSerializer,
    CommentsSerializer,
    LabelSerializer,
    AttributeSerializer,
    BusinessLineSerializer,
    CategorySerializer,
    ValidAttributeSerializer,
    SeveritySerializer,
    StatusSerializer,
    IncidentEscalationLogSerializer,
    IncidentAssignmentDecisionSerializer,
    IncidentAutomationStateSerializer,
)
from fir_api.filters import (
    IncidentFilter,
    LabelFilter,
    AttributeFilter,
    BLFilter,
    CommentFilter,
    CategoryFilter,
    ValidAttributeFilter,
    SeverityFilter,
    StatusFilter,
)
from fir_api.permissions import (
    CanWriteIncident,
    CanViewIncident,
    CanWriteComment,
    CanViewComment,
    IsAdminUserOrReadOnly,
)
from incidents.models import (
    Incident,
    Comments,
    Label,
    Log,
    Attribute,
    BusinessLine,
    IncidentCategory,
    ValidAttribute,
    SeverityChoice,
    IncidentStatus,
    IncidentEscalationLog,
    IncidentAssignmentDecision,
    IncidentAutomationState,
    TimelineEvent,
)
from incidents.integrations.wazuh.poller import run_wazuh_poll
from incidents.services.assignment import assign_incident, rank_candidates
from incidents.services.escalation import escalate_incident
from incidents.services.lifecycle import validate_transition
from incidents.services.wazuh_soar import WazuhSOAR

import logging
logger = logging.getLogger(__name__)


class UserViewSet(viewsets.ModelViewSet):
    """
    API endpoints that allow users to be viewed or edited.
    Unless disabled by admins, users can change their own password by making
    POST requests to /api/users/change_password
    """

    queryset = User.objects.all().order_by("-date_joined")
    serializer_class = UserSerializer
    permission_classes = [IsAuthenticated, IsAdminUser]
    renderer_classes = [JSONRenderer, AdminRenderer]

    @action(detail=False, permission_classes=[IsAuthenticated], methods=["POST"])
    def change_password(self, request):
        if not settings.USER_SELF_SERVICE.get("CHANGE_PASSWORD", True):
            return Response(
                data={"Error": "Password change is disabled."},
                status=status.HTTP_403_FORBIDDEN,
            )

        password = request.data.get("old_password", "")
        new_password = request.data.get("new_password1", "")
        new_password2 = request.data.get("new_password2", "")

        if not request.user.check_password(raw_password=password):
            return Response(
                data={"Error": _("Current password is invalid.")},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if new_password != new_password2:
            return Response(
                data={"Error": _("New password does not match its confirmation.")},
                status=status.HTTP_400_BAD_REQUEST,
            )
        try:
            validate_password(new_password, request.user)
        except ValidationError:
            return Response(
                data={"Error": _("New password is too weak.")},
                status=status.HTTP_400_BAD_REQUEST,
            )
        request.user.set_password(new_password)
        request.user.save()
        Log.log("Password updated", request.user)
        update_session_auth_hash(request, request.user)
        return Response({"status": _("Password changed.")})


class IncidentViewSet(
    viewsets.GenericViewSet,
    ListModelMixin,
    CreateModelMixin,
    RetrieveModelMixin,
    UpdateModelMixin,
):
    """
    API endpoints for viewing, creating and editing incidents
    """

    serializer_class = IncidentSerializer
    permission_classes = [IsAuthenticated, CanViewIncident | CanWriteIncident]
    filter_backends = [DjangoFilterBackend, OrderingFilter]
    ordering_fields = [
        "id",
        "date",
        "status",
        "subject",
        "concerned_business_lines",
        "last_comment_date",
        "category",
        "severity",
        "confidentiality",
        "actor",
        "detection",
        "opened_by",
    ]
    filterset_class = IncidentFilter

    def get_queryset(self):
        last_comment_action = Subquery(
            Comments.objects.filter(
                incident_id=OuterRef("id"),
            )
            .order_by("-date")
            .values("action__name")[:1]
        )

        last_comment_date = Subquery(
            Comments.objects.filter(
                incident_id=OuterRef("id"),
            )
            .order_by("-date")
            .values("date")[:1]
        )

        queryset = (
            Incident.authorization.for_user(
                self.request.user, "incidents.view_incidents"
            )
            .annotate(last_comment_date=last_comment_date)
            .annotate(last_comment_action=last_comment_action)
            .order_by("-id")
        )

        return queryset

    def get_businesslines(self, businesslines):
        """
        ::

                Gets businessline objects based on a list
                of businesslines

                Args:
                    businesslines (_type_): _description_

                Returns:
                    QuerySet: A QuerySet with BusinessLine objects as per filter
        """
        bl_filter = Q()
        for bline in businesslines:
            if " > " in bline:
                bline = bline.split(" > ")[-1]
            bl_filter = bl_filter | Q(name=bline)
        bls = BusinessLine.authorization.for_user(
            self.request.user, permission=["incidents.report_events"]
        ).filter(bl_filter)
        return bls

    def perform_create(self, serializer):
        opened_by = self.request.user
        serializer.is_valid(raise_exception=True)
        if type(self.request.data).__name__ == "dict":
            bls = self.request.data.get("concerned_business_lines", [])
        else:
            bls = self.request.data.getlist("concerned_business_lines", [])
        concerned_business_lines = []
        if bls:
            concerned_business_lines = self.get_businesslines(businesslines=bls)
        if bls and not concerned_business_lines:
            raise PermissionDenied(
                {
                    "message": "You don't have write permission on the business lines associated with this incident."
                }
            )
        if not (bls or opened_by.has_perm("incidents.handle_incidents")):
            raise PermissionDenied(
                {
                    "message": "Incidents without business line can only be created by global incident handlers."
                }
            )
        serializer.is_valid(raise_exception=True)
        instance = serializer.save(
            opened_by=opened_by,
            concerned_business_lines=concerned_business_lines,
        )
        assign_incident(instance, triggered_by=self.request.user, automate=True)
        instance.refresh_main_business_lines()
        instance.done_creating()

    def perform_update(self, serializer):
        serializer.is_valid(raise_exception=True)
        self.check_object_permissions(self.request, serializer.instance)
        current_incident = self.get_object()
        proposed_status = serializer.validated_data.get("status")
        if proposed_status and not validate_transition(current_incident.status, proposed_status):
            raise ValidationError(
                {
                    "status": "Invalid lifecycle transition. Allowed flow is Open -> Assigned -> In Progress -> Escalated -> Resolved -> Closed."
                }
            )
        Comments.create_diff_comment(
            current_incident, serializer.validated_data, self.request.user
        )
        if type(self.request.data).__name__ == "dict":
            bls = self.request.data.get("concerned_business_lines", [])
        else:
            bls = self.request.data.getlist("concerned_business_lines", [])
        extra_dataset = {}
        if bls:
            extra_dataset["concerned_business_lines"] = self.get_businesslines(
                businesslines=bls
            )
        if bls and not extra_dataset["concerned_business_lines"]:
            raise PermissionDenied(
                {
                    "message": "You don't have write permission on the business lines associated with this incident."
                }
            )
        if not (bls or self.request.user.has_perm("incidents.handle_incidents")):
            raise PermissionDenied(
                {
                    "message": "Incidents without business line can only be created by global incident handlers."
                }
            )

        instance = serializer.save(**extra_dataset)
        instance.refresh_main_business_lines()
        if "description" in serializer.validated_data:
            instance.refresh_artifacts(serializer.validated_data["description"])

    @action(detail=True, methods=["POST"])
    def validate_transition(self, request, pk=None):
        incident = self.get_object()
        to_status_name = request.data.get("to_status")
        to_status = IncidentStatus.objects.filter(name__iexact=to_status_name).first()
        if not to_status:
            return Response(
                {"valid": False, "message": f"Unknown status '{to_status_name}'"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        valid = validate_transition(incident.status, to_status)
        return Response(
            {
                "valid": valid,
                "from_status": incident.status.name,
                "to_status": to_status.name,
            }
        )


class CommentViewSet(viewsets.ModelViewSet):
    """
    API endpoint that allows creation of, viewing, and closing of comments
    """

    serializer_class = CommentsSerializer
    permission_classes = [IsAuthenticated, CanViewComment | CanWriteComment]
    filter_backends = [DjangoFilterBackend, OrderingFilter]
    ordering_fields = ["id", "date"]
    filterset_class = CommentFilter

    def get_queryset(self):
        incidents_allowed = Incident.authorization.for_user(
            self.request.user, "incidents.view_incidents"
        )
        queryset = Comments.objects.filter(incident__in=incidents_allowed).order_by(
            "id", "date"
        )
        return queryset

    def perform_create(self, serializer):
        incident_object = Incident.objects.get(pk=self.request.data.get("incident"))
        self.check_object_permissions(self.request, incident_object)
        serializer.save(opened_by=self.request.user)
        serializer.validated_data["incident"].refresh_artifacts(
            serializer.validated_data["comment"]
        )

        bls = incident_object.concerned_business_lines.all()
        if (
            self.request.user.has_perm("incidents.handle_incidents")
            or any(
                self.request.user.has_perm("incidents.handle_incidents", bl)
                for bl in bls
            )
            or self.request.user.has_perm("incidents.report_events")
            or any(
                self.request.user.has_perm("incidents.report_events", bl) for bl in bls
            )
        ):
            for status in IncidentStatus.objects.all():
                if serializer.validated_data["action"] == status.associated_action:
                    incident_object_old = deepcopy(incident_object)
                    if not validate_transition(incident_object.status, status):
                        raise ValidationError(
                            {
                                "status": "Invalid lifecycle transition for action-driven status change."
                            }
                        )
                    incident_object.status = status
                    incident_object.save()
                    Comments.create_diff_comment(
                        incident_object_old, incident_object, self.request.user
                    )
                    break
        if serializer.validated_data["action"].name.lower() == "escalated":
            escalate_incident(
                incident=incident_object,
                reason="Manual escalation via API comment action",
                triggered_by=self.request.user,
                sla_hours=0,
                automate=False,
            )

    def perform_update(self, serializer):
        self.check_object_permissions(self.request, serializer.instance.incident)
        serializer.save()
        serializer.validated_data["incident"].refresh_artifacts(
            serializer.validated_data["comment"]
        )

    def perform_destroy(self, instance):
        self.check_object_permissions(self.request, instance.incident)
        return super().perform_destroy(instance)


class LabelViewSet(ListModelMixin, viewsets.GenericViewSet):
    """
    API endpoint for viewing labels
    """

    serializer_class = LabelSerializer
    permission_classes = [IsAuthenticated, IsAdminUserOrReadOnly]
    filter_backends = [DjangoFilterBackend]
    filterset_class = LabelFilter

    def get_queryset(self):
        return Label.objects.all().order_by("id")


class AttributeViewSet(viewsets.ModelViewSet):
    """
    API endpoints for listing, creating or editing incident attributes.
    Before adding an attribute to an incident, you have to register the said attribute in ValidAttributes (see endpoints /validattributes)
    """

    serializer_class = AttributeSerializer
    permission_classes = [IsAuthenticated, CanViewIncident | CanWriteIncident]
    filter_backends = [DjangoFilterBackend, OrderingFilter]
    ordering_fields = ["id", "name", "value", "incident"]
    filterset_class = AttributeFilter

    def get_queryset(self):
        incidents_allowed = Incident.authorization.for_user(
            self.request.user, "incidents.view_incidents"
        )
        queryset = Attribute.objects.filter(incident__in=incidents_allowed).order_by(
            "incident", "id"
        )
        return queryset

    def create(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        self.perform_create(serializer)
        response_serializer = self.get_serializer(self.created_instance)
        return Response(response_serializer.data, status=status.HTTP_201_CREATED)

    def perform_create(self, serializer):
        incident_object_id = self.request.data.get("incident")
        incident_object = Incident.objects.get(pk=incident_object_id)
        self.check_object_permissions(self.request, incident_object)
        get_object_or_404(ValidAttribute, name=self.request.data.get("name"))
        # See if there is already an attribute in this incident with that name
        try:
            existing_attribute = Attribute.objects.get(
                name=self.request.data.get("name"), incident=incident_object
            )
            # If the value is an integer we just add to it
            try:
                new_value = int(existing_attribute.value) + int(
                    self.request.data.get("value")
                )
                existing_attribute.value = str(new_value)
            # If not an integer we overwrite
            except ValueError:
                existing_attribute.value = self.request.data.get("value")
            existing_attribute.save()
            self.created_instance = existing_attribute
        except Attribute.DoesNotExist:
            serializer.save()
            self.created_instance = serializer.instance

    def perform_update(self, serializer):
        self.check_object_permissions(self.request, serializer.instance.incident)
        serializer.save()

    def perform_destroy(self, instance):
        self.check_object_permissions(self.request, instance.incident)
        return super().perform_destroy(instance)


class ValidAttributeViewSet(viewsets.ModelViewSet):
    """
    API endpoints for listing, creating or editing valid (possible) attributes.
    """

    queryset = ValidAttribute.objects.all().order_by("id")
    serializer_class = ValidAttributeSerializer
    permission_classes = [IsAuthenticated, IsAdminUserOrReadOnly]
    filter_backends = [DjangoFilterBackend, OrderingFilter]
    ordering_fields = ["id", "name", "unit", "description", "categories"]
    filterset_class = ValidAttributeFilter


class BusinessLinesViewSet(viewsets.ReadOnlyModelViewSet):
    """
    API endpoint for listing Business Lines.
    """

    serializer_class = BusinessLineSerializer
    permission_classes = [IsAuthenticated]
    filter_backends = [DjangoFilterBackend, OrderingFilter]
    ordering_fields = ["id", "name"]
    filterset_class = BLFilter

    def get_queryset(self):
        queryset = BusinessLine.authorization.for_user(
            self.request.user, ["incidents.handle_incidents", "incidents.report_events"]
        ).order_by("id")
        return queryset


class CategoryViewSet(viewsets.ModelViewSet):
    """
    API endpoint for listing Incident Categories.
    """

    queryset = IncidentCategory.objects.all().order_by("id")
    serializer_class = CategorySerializer
    permission_classes = [IsAuthenticated, IsAdminUserOrReadOnly]
    filterset_class = CategoryFilter
    filter_backends = [DjangoFilterBackend, OrderingFilter]


class SeverityViewSet(viewsets.ModelViewSet):
    """
    API endpoint for listing Incident Severities.
    """

    queryset = SeverityChoice.objects.all().order_by("name")
    serializer_class = SeveritySerializer
    permission_classes = [IsAuthenticated, IsAdminUserOrReadOnly]
    filterset_class = SeverityFilter
    filter_backends = [DjangoFilterBackend, OrderingFilter]


class StatusViewSet(viewsets.ModelViewSet):
    """
    API endpoint for listing Incident Statuses.
    """

    queryset = IncidentStatus.objects.all().order_by("name")
    serializer_class = StatusSerializer
    permission_classes = [IsAuthenticated, IsAdminUserOrReadOnly]
    filterset_class = StatusFilter
    filter_backends = [DjangoFilterBackend, OrderingFilter]


class AssignmentViewSet(viewsets.GenericViewSet, ListModelMixin):
    serializer_class = IncidentAssignmentDecisionSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        return IncidentAssignmentDecision.objects.all()

    @action(detail=False, methods=["POST"])
    def recommend(self, request):
        incident = get_object_or_404(Incident, pk=request.data.get("incident"))
        ranked = rank_candidates(incident)
        payload = [
            {
                "username": r["user"].username,
                "score": r["score"],
                "load": r["load"],
                "capacity": r["capacity"],
            }
            for r in ranked[:5]
        ]
        return Response({"incident": incident.id, "recommendations": payload})

    @action(detail=False, methods=["POST"])
    def execute(self, request):
        incident = get_object_or_404(Incident, pk=request.data.get("incident"))
        result = assign_incident(incident, triggered_by=request.user, automate=False)
        if not result:
            return Response({"detail": "No available analyst"}, status=status.HTTP_409_CONFLICT)
        return Response(
            {
                "incident": incident.id,
                "assigned_to": result["user"].username,
                "score": result["score"],
            }
        )


class EscalationViewSet(viewsets.GenericViewSet, ListModelMixin):
    serializer_class = IncidentEscalationLogSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        return IncidentEscalationLog.objects.all()

    @action(detail=False, methods=["POST"])
    def execute(self, request):
        incident = get_object_or_404(Incident, pk=request.data.get("incident"))
        reason = request.data.get("reason", "Manual escalation via API")
        to_tier = escalate_incident(
            incident=incident,
            reason=reason,
            triggered_by=request.user,
            automate=False,
        )
        return Response({"incident": incident.id, "escalated_to": to_tier})


class AutomationStateViewSet(viewsets.ReadOnlyModelViewSet):
    serializer_class = IncidentAutomationStateSerializer
    permission_classes = [IsAuthenticated]
    queryset = IncidentAutomationState.objects.all().order_by("source")

    def get_permissions(self):
        """
        Allow unauthenticated access to the webhook endpoint.
        """
        if self.action == 'wazuh_webhook':
            return [AllowAny()]
        return super().get_permissions()

    @action(detail=False, methods=["POST"])
    def poll_wazuh(self, request):
        result = run_wazuh_poll(limit=int(request.data.get("limit", 50)))
        return Response(result)

    @action(detail=False, methods=["POST"], permission_classes=[IsAuthenticated])
    def execute_instruction(self, request):
        incident_id = request.data.get("incident")
        instruction = request.data.get("instruction", "")
        if not incident_id:
            return Response(
                {"status": "error", "message": "Incident ID is required."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if not instruction:
            return Response(
                {"status": "error", "message": "Instruction text is required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        incident = get_object_or_404(Incident, pk=incident_id)
        soar = WazuhSOAR()
        action_key = soar.parse_instruction(instruction)

        if not action_key:
            return Response(
                {
                    "status": "error",
                    "message": "Could not parse instruction. Please use 'EXECUTE: BLOCK_IP', 'EXECUTE: ISOLATE_HOST', or 'EXECUTE: KILL_PROCESS'.",
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        result = soar.execute_action(action_key, incident)

        if result.get("status") == "success":
            TimelineEvent.objects.create(
                incident=incident,
                event_type="containment",
                title=f"Wazuh SOAR Instruction Executed: {action_key}",
                description=f"Instruction '{instruction}' executed with response: {result.get('message')}",
                timestamp=timezone.now(),
            )

        return Response(result)

    @action(detail=False, methods=["POST"], permission_classes=[AllowAny])
    def wazuh_webhook(self, request):
        """
        Receive Wazuh alerts via webhook (push mode).
        Expects JSON payload with 'alerts' array or single alert object.
        """
        try:
            data = request.data
            alerts = data.get('alerts', [])
            
            # If native Wazuh webhook sends the alert directly as the JSON payload instead of wrapping it in an 'alerts' list
            if not alerts and 'rule' in data:
                alerts = [data]
                
            if not alerts:
                return Response({"error": "No alerts provided. Ensure payload contains 'alerts' array or a 'rule' object."}, status=status.HTTP_400_BAD_REQUEST)

            # Get or create a service user for webhook processing
            service_user, _ = User.objects.get_or_create(
                username='wazuh_webhook_service',
                defaults={
                    'email': 'webhook@fir.local',
                    'first_name': 'Wazuh',
                    'last_name': 'Webhook'
                }
            )
            # Ensure crum current user is set so Log.log picks the service user
            try:
                from crum import set_current_user

                set_current_user(service_user)
            except Exception:
                pass

            created_count = 0
            for alert in alerts:
                # Use the same mapper as the poller
                from incidents.integrations.wazuh.mapper import normalize_alert, resolve_reference_objects
                normalized = normalize_alert(alert)
                external_id = normalized["external_id"]

                # Avoid duplicates (Disabled for better demo experience)
                # if Incident.objects.filter(subject=normalized["subject"]).exists():
                #     continue

                category, severity, detection = resolve_reference_objects(normalized)
                incident = Incident.objects.create(
                    subject=normalized["subject"],
                    description=normalized["description"],
                    category=category,
                    detection=detection,
                    severity=severity,
                    is_incident=normalized["is_incident"],
                    opened_by=service_user,
                    status=IncidentStatus.objects.filter(flag="initial").first(),
                )
                incident.refresh_artifacts()

                # Automatic Intelligence Enrichment
                from incidents.services.intel_hub import IntelligenceHub
                hub = IntelligenceHub()
                for artifact in incident.artifacts.all():
                    hub.enrich_artifact(artifact)

                # --- AI TRIAGE INTEGRATION ---
                from incidents.services.llm_triage import LLMTriageService
                llm = LLMTriageService()
                ai_report = llm.generate_report(alert)
                
                # Append AI report to the beginning of the incident description
                incident.description = f"{ai_report}\n\n---\n**Raw Wazuh Alert / Details:**\n{incident.description}"
                incident.save()

                # Parse AI Verdict for False Positive Detection
                verdict = llm.parse_verdict(ai_report)
                is_false_positive = (
                    verdict.get("classification") == "False Positive"
                    and verdict.get("confidence", 0) >= 75
                )

                if is_false_positive:
                    # Add system comment explaining the auto-mitigation decision
                    from incidents.models import Comments, Label, LabelGroup
                    action_group, _ = LabelGroup.objects.get_or_create(name="action")
                    system_label, _ = Label.objects.get_or_create(
                        name="Info",
                        defaults={"group": action_group}
                    )
                    Comments.objects.create(
                        incident=incident,
                        opened_by=service_user,
                        comment=(
                            f"🤖 **AI Auto-Mitigation Engine (False Positive Suppression)**\n\n"
                            f"The AI triage engine classified this alert as a **False Positive** "
                            f"with **{verdict.get('confidence')}%** confidence.\n\n"
                            f"**Justification:** {verdict.get('justification') or 'Matched routine system compliance/administration baseline.'}\n\n"
                            f"The incident has been automatically resolved and closed to prevent alert fatigue on the active SOC dashboard."
                        ),
                        action=system_label
                    )

                    # Auto-mitigate false positive alert: Close it immediately AFTER saving the comment
                    # (This prevents the Comments post_save signal from reverting the status back to Open)
                    closed_status = IncidentStatus.objects.filter(name__iexact="Closed").first()
                    if not closed_status:
                        closed_status = IncidentStatus.objects.filter(flag="final").first()
                    if closed_status:
                        incident.status = closed_status
                        incident.save()
                else:
                    assign_incident(incident, triggered_by=service_user, automate=True)
                    
                    # Auto-execute Playbook SOAR actions
                    if incident.category and hasattr(incident.category, 'playbook'):
                        playbook = incident.category.playbook
                        if playbook:
                            from incidents.services.wazuh_soar import WazuhSOAR
                            from incidents.models import PlaybookExecution
                            from django.utils import timezone
                            soar = WazuhSOAR()
                            
                            for step in playbook.steps.all():
                                if step.action_key:
                                    result = soar.execute_action(step.action_key, incident)
                                    status_msg = result.get('status', 'unknown')
                                    notes = result.get('message', 'SOAR execution triggered automatically')
                                    
                                    PlaybookExecution.objects.update_or_create(
                                        incident=incident,
                                        step=step,
                                        defaults={
                                            "is_completed": True,
                                            "completed_by": service_user,
                                            "completed_at": timezone.now(),
                                            "notes": f"Auto-remediation [{status_msg}]: {notes}"
                                        }
                                    )

                created_count += 1

            return Response({"created": created_count, "total_received": len(alerts)})

        except Exception as e:
            logger.error(f"Wazuh webhook error: {e}")
            return Response({"error": str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
        finally:
            # Clear current user
            try:
                from crum import set_current_user

                set_current_user(None)
            except Exception:
                pass


# Token Generation ===========================================================


@receiver(post_save, sender=settings.AUTH_USER_MODEL)
def create_auth_token(sender, instance=None, created=False, **kwargs):
    if created:
        Token.objects.create(user=instance)


@receiver(user_locked_out)
def raise_permission_denied(*args, **kwargs):
    raise PermissionDenied(_("Too many failed login attempts"))
