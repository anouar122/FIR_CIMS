# load_initial_data.py
import os
import django

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'fir.settings')
django.setup()

from incidents.models import (
    LabelGroup, Label, IncidentStatus, BusinessLine, 
    BaleCategory, IncidentCategory, SeverityChoice
)

print("Creating Label Groups...")
detection_group, _ = LabelGroup.objects.get_or_create(name='detection')
action_group, _ = LabelGroup.objects.get_or_create(name='action')
actor_group, _ = LabelGroup.objects.get_or_create(name='actor')
plan_group, _ = LabelGroup.objects.get_or_create(name='plan')

print("Creating Labels...")
Label.objects.get_or_create(name='SIEM', group=detection_group)
Label.objects.get_or_create(name='User Report', group=detection_group)
Label.objects.get_or_create(name='Investigation', group=action_group)
info_label, _ = Label.objects.get_or_create(name='Info', group=action_group)
Label.objects.get_or_create(name='Containment', group=action_group)

print("Creating Incident Statuses...")
IncidentStatus.objects.get_or_create(
    name='Open',
    defaults={
        'icon': 'circle',
        'flag': 'initial',
        'associated_action': info_label
    }
)
IncidentStatus.objects.get_or_create(
    name='Investigating',
    defaults={
        'icon': 'search',
        'associated_action': info_label
    }
)
IncidentStatus.objects.get_or_create(
    name='Closed',
    defaults={
        'icon': 'check',
        'flag': 'final',
        'associated_action': info_label
    }
)

print("Creating Business Lines...")
BusinessLine.add_root(name='IT Department')

print("Creating Bale Category...")
bale_cat, _ = BaleCategory.objects.get_or_create(
    name='Security Incident',
    category_number=1
)

print("Creating Incident Categories...")
IncidentCategory.objects.get_or_create(
    name='Phishing',
    defaults={'bale_subcategory': bale_cat}
)
IncidentCategory.objects.get_or_create(
    name='Malware',
    defaults={'bale_subcategory': bale_cat}
)
IncidentCategory.objects.get_or_create(
    name='Intrusion',
    defaults={'bale_subcategory': bale_cat}
)

print("Creating Severity Choices...")
SeverityChoice.objects.get_or_create(name='Low', defaults={'color': '#28a745'})
SeverityChoice.objects.get_or_create(name='Medium', defaults={'color': '#ffc107'})
SeverityChoice.objects.get_or_create(name='High', defaults={'color': '#fd7e14'})
SeverityChoice.objects.get_or_create(name='Critical', defaults={'color': '#dc3545'})

print("✅ Initial data loaded successfully!")