import os
import sys

sys.path.insert(0, r'c:/Users/anior/Desktop/FIR')
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'fir.settings')

import django
from django.conf import settings

django.setup()

from incidents.integrations.wazuh.client import WazuhClient
from incidents.services.wazuh_soar import WazuhSOAR

client = WazuhClient()
soar = WazuhSOAR()
print('client_ok', client.indexer_url, client.username, client.password)
print('soar_ok', soar.api_url, soar._simulation_mode, soar.parse_instruction('⚡ EXECUTE: BLOCK_IP'))
