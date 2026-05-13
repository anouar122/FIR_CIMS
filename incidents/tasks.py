from celery import shared_task

from incidents.integrations.wazuh.poller import run_wazuh_poll
from incidents.services.escalation import run_sla_escalation_checks


@shared_task
def run_wazuh_poller_task():
    return run_wazuh_poll()


@shared_task
def run_sla_escalation_checks_task():
    escalated = run_sla_escalation_checks()
    return {"escalated": escalated}
