import os
import django
import sys

# Setup Django environment
sys.path.append(os.getcwd())
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "fir.settings")
django.setup()

from django.contrib.auth.models import User
from incidents.models import Incident, AnalystShift, IncidentHandoff, IncidentCoordination
from incidents.services.handover_service import HandoverService
from django.utils import timezone

def test_handover_flow():
    print("Starting SOC Shift Handover Test...")
    
    # 1. Setup users
    admin = User.objects.filter(is_superuser=True).first()
    if not admin:
        print("No admin user found.")
        return

    # Create dummy analysts
    analyst_a, _ = User.objects.get_or_create(username="analyst_alpha")
    analyst_b, _ = User.objects.get_or_create(username="analyst_beta")

    print(f"Analysts ready: {analyst_a.username} and {analyst_b.username}")

    # 2. Analyst A starts shift
    shift = AnalystShift.objects.create(user=analyst_a, status=AnalystShift.STATUS_ACTIVE)
    print(f"Analyst Alpha started shift at {shift.started_at}")

    # 3. Analyst A has an incident
    from incidents.models import IncidentCategory, IncidentStatus, Label
    category = IncidentCategory.objects.first()
    status = IncidentStatus.objects.first()
    detection = Label.objects.filter(group__name="detection").first()
    
    incident = Incident.objects.create(
        subject="Suspicious Brute Force on Web01",
        description="Multiple failed login attempts from IP 192.168.1.50. Checked firewall logs, traffic is still active.",
        opened_by=analyst_a,
        category=category,
        status=status,
        detection=detection,
        date=timezone.now()
    )
    IncidentCoordination.objects.create(incident=incident, user=analyst_a, is_active=True, is_primary=True)
    print(f"Incident #{incident.id} created and assigned to Alpha.")

    # 4. Trigger Handoff
    print("Requesting AI-Assisted Handoff to Beta...")
    service = HandoverService()
    handoff = service.request_handoff(
        incident=incident,
        from_user=analyst_a,
        to_user=analyst_b,
        note="Leaving for the day. Please monitor the firewall block."
    )

    print(f"Handoff Request #{handoff.id} created successfully.")

    # 5. Beta accepts handoff
    print("Analyst Beta accepting handoff...")
    service.accept_handoff(handoff.id, analyst_b)
    
    # 6. Verify assignment switch
    coord_a = IncidentCoordination.objects.get(incident=incident, user=analyst_a)
    coord_b = IncidentCoordination.objects.get(incident=incident, user=analyst_b)

    if not coord_a.is_active and coord_b.is_active and coord_b.is_primary:
        print("SUCCESS: Incident ownership transferred correctly!")
    else:
        print("FAILURE: Ownership transfer failed.")

    # 7. Verify Notifications
    from incidents.models import SOCNotification
    notifs_beta = SOCNotification.objects.filter(user=analyst_b, category="handoff")
    if notifs_beta.exists():
        print(f"SUCCESS: Notification sent to recipient Beta: {notifs_beta.first().message}")
    
    # Check if admin (manager) got a notification
    notifs_admin = SOCNotification.objects.filter(user=admin, category="handoff_audit")
    if notifs_admin.exists():
        print(f"SUCCESS: Notification sent to Manager (Admin): {notifs_admin.first().message}")

    # 8. Analyst A ends shift
    shift.status = AnalystShift.STATUS_OFF_DUTY
    shift.ended_at = timezone.now()
    shift.save()
    print(f"Analyst Alpha ended shift.")

    print("\nTest Completed Successfully.")

if __name__ == "__main__":
    test_handover_flow()
