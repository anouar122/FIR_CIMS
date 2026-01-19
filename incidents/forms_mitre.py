"""
MITRE ATT&CK Mapping Form
Master Thesis Enhancement - Threat Intelligence Integration
"""
from django import forms
from incidents.models import Incident

# MITRE ATT&CK Tactics (14 tactics)
MITRE_TACTICS = [
    ('', '-- Select Tactic --'),
    ('TA0001', 'TA0001 - Initial Access'),
    ('TA0002', 'TA0002 - Execution'),
    ('TA0003', 'TA0003 - Persistence'),
    ('TA0004', 'TA0004 - Privilege Escalation'),
    ('TA0005', 'TA0005 - Defense Evasion'),
    ('TA0006', 'TA0006 - Credential Access'),
    ('TA0007', 'TA0007 - Discovery'),
    ('TA0008', 'TA0008 - Lateral Movement'),
    ('TA0009', 'TA0009 - Collection'),
    ('TA0010', 'TA0010 - Exfiltration'),
    ('TA0011', 'TA0011 - Command and Control'),
    ('TA0040', 'TA0040 - Impact'),
    ('TA0042', 'TA0042 - Resource Development'),
    ('TA0043', 'TA0043 - Reconnaissance'),
]

# Common MITRE Techniques (top 20)
COMMON_TECHNIQUES = [
    ('T1566', 'T1566 - Phishing'),
    ('T1059', 'T1059 - Command and Scripting Interpreter'),
    ('T1053', 'T1053 - Scheduled Task/Job'),
    ('T1078', 'T1078 - Valid Accounts'),
    ('T1027', 'T1027 - Obfuscated Files or Information'),
    ('T1003', 'T1003 - OS Credential Dumping'),
    ('T1082', 'T1082 - System Information Discovery'),
    ('T1021', 'T1021 - Remote Services'),
    ('T1005', 'T1005 - Data from Local System'),
    ('T1041', 'T1041 - Exfiltration Over C2 Channel'),
    ('T1071', 'T1071 - Application Layer Protocol'),
    ('T1486', 'T1486 - Data Encrypted for Impact'),
    ('T1190', 'T1190 - Exploit Public-Facing Application'),
    ('T1204', 'T1204 - User Execution'),
    ('T1547', 'T1547 - Boot or Logon Autostart Execution'),
    ('T1055', 'T1055 - Process Injection'),
    ('T1562', 'T1562 - Impair Defenses'),
    ('T1110', 'T1110 - Brute Force'),
    ('T1087', 'T1087 - Account Discovery'),
    ('T1570', 'T1570 - Lateral Tool Transfer'),
]

class MITREMappingForm(forms.Form):
    """Form for mapping incidents to MITRE ATT&CK framework"""
    
    mitre_tactics = forms.MultipleChoiceField(
        choices=MITRE_TACTICS[1:],  # Skip empty option
        required=False,
        widget=forms.CheckboxSelectMultiple(attrs={
            'class': 'form-check-input'
        }),
        label="MITRE ATT&CK Tactics",
        help_text="Select all tactics observed in this incident"
    )
    
    mitre_techniques = forms.MultipleChoiceField(
        choices=COMMON_TECHNIQUES,
        required=False,
        widget=forms.CheckboxSelectMultiple(attrs={
            'class': 'form-check-input'
        }),
        label="MITRE ATT&CK Techniques",
        help_text="Select all techniques observed in this incident"
    )
    
    custom_techniques = forms.CharField(
        required=False,
        widget=forms.TextInput(attrs={
            'class': 'form-control',
            'placeholder': 'T1234, T5678 (comma-separated)'
        }),
        label="Additional Techniques",
        help_text="Enter additional technique IDs not listed above"
    )   