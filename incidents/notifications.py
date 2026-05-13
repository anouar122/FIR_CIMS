"""
Intelligent SOC Alerting System
Master Thesis Enhancement - Anouar Lahrour
Supervisor: Donatas Vitkus
Vilnius Tech - 2026

This module implements smart notifications based on:
1. Security events (integrity failures, high-risk incidents)
2. Analytics patterns (activity spikes, anomalies)
3. SLA violations (stale critical incidents)
4. Compliance monitoring (suspicious audit activities)
"""

from django.core.mail import send_mail
from django.conf import settings
from django.utils import timezone
from datetime import timedelta
import logging

logger = logging.getLogger(__name__)


# ============================================================================
# ALERT CONFIGURATION
# ============================================================================

# High-risk MITRE ATT&CK techniques requiring immediate escalation
HIGH_RISK_TECHNIQUES = {
    'T1486': 'Data Encrypted for Impact (Ransomware)',
    'T1003': 'OS Credential Dumping',
    'T1041': 'Exfiltration Over C2 Channel',
    'T1059': 'Command and Scripting Interpreter',
    'T1566': 'Phishing',
    'T1190': 'Exploit Public-Facing Application',
    'T1133': 'External Remote Services',
    'T1078': 'Valid Accounts',
}


# ============================================================================
# 1. CRITICAL SECURITY ALERTS
# ============================================================================

def send_critical_alert(alert_type, incident, evidence=None, **kwargs):
    """
    Send critical security alert requiring immediate action.
    
    Academic Justification:
    Critical alerts for integrity failures align with ISO 27037:2012 
    requirements for immediate investigation of evidence compromission.
    
    Args:
        alert_type: Type of critical alert ('INTEGRITY_FAILURE', etc.)
        incident: Related Incident object
        evidence: Related Evidence object (if applicable)
        **kwargs: Additional context data
    """
    
    if alert_type == 'INTEGRITY_FAILURE':
        subject = f'🚨 CRITICAL ALERT - Evidence Integrity Verification Failed'
        
        message = f'''
PRIORITY: CRITICAL
INCIDENT: #{incident.id} - {incident.subject}
EVIDENCE: {evidence.filename if evidence else 'N/A'}

⚠️ POSSIBLE EVIDENCE COMPROMISSION DETECTED

Expected Hash: {kwargs.get('expected_hash', 'N/A')}
Current Hash:  {kwargs.get('current_hash', 'N/A')}

🚨 IMMEDIATE ACTION REQUIRED:
1. Isolate the evidence file immediately
2. Check system access logs
3. Document in audit trail
4. Investigate possible chain of custody breach

According to ISO 27037:2012, this situation requires immediate investigation
to preserve legal admissibility of evidence.

Details: {settings.BASE_URL}/incidents/{incident.id}/
Audit Log: {settings.BASE_URL}/audit-log/

-- 
FIR Intelligent Alerting System
Vilnius Tech - Master Thesis Project
'''
        
        try:
            send_mail(
                subject,
                message,
                settings.DEFAULT_FROM_EMAIL,
                settings.SOC_CRITICAL_ALERTS,
                fail_silently=False,
            )
            logger.info(f"Critical alert sent for incident #{incident.id}: {alert_type}")
        except Exception as e:
            logger.error(f"Failed to send critical alert: {e}")


def send_high_priority_alert(incident, high_risk_techniques):
    """
    Alert for high-severity incident with critical MITRE ATT&CK techniques.
    
    Academic Justification:
    Combining severity with high-risk MITRE techniques enables early detection
    of major incidents (NIST SP 800-61 Phase 2).
    
    Args:
        incident: Incident object
        high_risk_techniques: List of high-risk technique IDs detected
    """
    
    risk_descriptions = '\n'.join([
        f'  - {tid}: {HIGH_RISK_TECHNIQUES.get(tid, "High-risk technique")}'
        for tid in high_risk_techniques
    ])
    
    subject = f'🔴 HIGH PRIORITY ALERT - {incident.severity} Incident with Critical MITRE Techniques'
    
    message = f'''
PRIORITY: HIGH
INCIDENT: #{incident.id} - {incident.subject}
SEVERITY: {incident.severity}
CATEGORY: {incident.category}

🎯 MITRE ATT&CK MAPPING:
Tactics: {incident.mitre_tactics or 'Not mapped'}
Techniques: {incident.mitre_techniques or 'Not mapped'}

⚠️ HIGH-RISK TECHNIQUES DETECTED:
{risk_descriptions}

📊 IMMEDIATE RECOMMENDATIONS:
1. Escalate to SOC Manager
2. Verify recent backup status
3. Isolate potentially affected systems
4. Activate appropriate response playbook
5. Consider forensics team notification

According to NIST SP 800-61, these techniques require prioritized and
coordinated response to limit potential impact.

Details: {settings.BASE_URL}/incidents/{incident.id}/
MITRE Mapping: {settings.BASE_URL}/incidents/{incident.id}/mitre/

-- 
FIR Intelligent Alerting System
Vilnius Tech - Master Thesis Project
'''
    
    try:
        send_mail(
            subject,
            message,
            settings.DEFAULT_FROM_EMAIL,
            settings.SOC_HIGH_PRIORITY_ALERTS,
            fail_silently=False,
        )
        logger.info(f"High-priority alert sent for incident #{incident.id}")
    except Exception as e:
        logger.error(f"Failed to send high-priority alert: {e}")


# ============================================================================
# 2. ANALYTICS & PATTERN ALERTS
# ============================================================================

def send_analytics_alert(alert_type, **kwargs):
    """
    Send analytics-based alert for unusual patterns.
    
    Academic Justification:
    Pattern-based alerting enables early detection of coordinated attacks
    or detection system issues (Zimmerman, 2014).
    
    Args:
        alert_type: 'ACTIVITY_SPIKE', 'ANOMALY_DETECTED', etc.
        **kwargs: Metrics and context
    """
    
    if alert_type == 'ACTIVITY_SPIKE':
        count = kwargs.get('count', 0)
        threshold = kwargs.get('threshold', 10)
        timeframe = kwargs.get('timeframe', '1 hour')
        
        increase_pct = int((count / threshold - 1) * 100) if threshold > 0 else 0
        
        subject = f'⚠️ ANALYTICS ALERT - Activity Spike Detected ({count} incidents)'
        
        message = f'''
PRIORITY: MEDIUM
TYPE: Unusual Activity Pattern

📊 STATISTICS:
- {count} incidents created in last {timeframe}
- Alert threshold: {threshold} incidents/{timeframe}
- Increase: +{increase_pct}%

⚠️ ANALYSIS REQUIRED:
1. Check if coordinated attack campaign
2. Correlate with external threat intelligence
3. Verify SIEM detection rules
4. Identify potential false positives

This abnormal activity may indicate:
- Active phishing campaign
- Automated attack in progress
- Detection system issue (false positives)

Analytics Dashboard: {settings.BASE_URL}/analytics/
Incident List: {settings.BASE_URL}/incidents/

-- 
FIR Intelligent Alerting System
Vilnius Tech - Master Thesis Project
'''
        
        try:
            send_mail(
                subject,
                message,
                settings.DEFAULT_FROM_EMAIL,
                settings.SOC_ANALYTICS_ALERTS,
                fail_silently=False,
            )
            logger.info(f"Analytics alert sent: {alert_type} ({count} incidents)")
        except Exception as e:
            logger.error(f"Failed to send analytics alert: {e}")


# ============================================================================
# 3. SLA & COMPLIANCE ALERTS
# ============================================================================

def send_sla_alert(incident, last_activity, threshold_hours):
    """
    Alert for critical incident without recent activity (SLA violation risk).
    
    Academic Justification:
    Critical incidents require continuous attention per NIST SP 800-61.
    Lack of activity may indicate resource shortage or forgotten incident.
    
    Args:
        incident: Incident object
        last_activity: Datetime of last activity
        threshold_hours: SLA threshold in hours
    """
    
    time_since = timezone.now() - last_activity
    hours_inactive = int(time_since.total_seconds() / 3600)
    
    subject = f'⏰ SLA ALERT - Critical Incident Inactive ({hours_inactive}h)'
    
    message = f'''
PRIORITY: MEDIUM
INCIDENT: #{incident.id} - {incident.subject}
SEVERITY: {incident.severity}

⚠️ SLA STATUS:
- Opened: {incident.date.strftime('%Y-%m-%d %H:%M')}
- Last activity: {last_activity.strftime('%Y-%m-%d %H:%M')}
- Time inactive: {hours_inactive} hours
- SLA requirement: Activity every {threshold_hours} hours

📊 DETAILS:
- Current status: {incident.status}
- Assigned to: {incident.opened_by.username}
- Category: {incident.category}

🔔 ACTION REQUIRED:
- Verify current investigation status
- Add status update/progress note
- Escalate if blocked or insufficient resources
- Document reason for delay if applicable

Critical incidents require continuous attention per NIST SP 800-61
to ensure resolution within SLA timelines.

Details: {settings.BASE_URL}/incidents/{incident.id}/

-- 
FIR Intelligent Alerting System
Vilnius Tech - Master Thesis Project
'''
    
    try:
        # Send to incident owner + SLA monitoring team
        recipients = [incident.opened_by.email] if incident.opened_by.email else []
        recipients.extend(settings.SOC_SLA_ALERTS)

        send_mail(
            subject,
            message,
            settings.DEFAULT_FROM_EMAIL,
            recipients,
            fail_silently=False,
        )
        logger.info(f"SLA alert sent for incident #{incident.id}")
    except Exception as e:
        logger.error(f"Failed to send SLA alert: {e}")