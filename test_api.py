import urllib.request
import json
import sys

BASE_URL = 'http://127.0.0.1/api'

auth_data = json.dumps({'username': 'admin', 'password': 'admin1@2026'}).encode('utf-8')
req = urllib.request.Request(f'{BASE_URL}/token/', data=auth_data, headers={'Content-Type': 'application/json'})

try:
    with urllib.request.urlopen(req) as response:
        token = json.loads(response.read().decode())['token']
        print('Got Token:', token)
except Exception as e:
    print('Auth failed:', e)
    sys.exit(1)

headers = {'Authorization': f'Token {token}', 'Content-Type': 'application/json'}
poll_data = json.dumps({'limit': 10}).encode('utf-8')

print('\nTriggering poll...')
poll_req = urllib.request.Request(f'{BASE_URL}/automation/poll_wazuh/', data=poll_data, headers=headers)
try:
    with urllib.request.urlopen(poll_req) as response:
        print('Poll result:', response.read().decode())
except urllib.error.HTTPError as e:
    print('Poll failed with status:', e.code)
    print('Error content:', e.read().decode())

print('\nFetching incidents...')
inc_req = urllib.request.Request(f'{BASE_URL}/incidents/?ordering=-date&limit=3', headers=headers)
try:
    with urllib.request.urlopen(inc_req) as response:
        incidents = json.loads(response.read().decode())
        results = incidents.get('results', incidents)
        for inc in results:
            print(f"- ID: {inc.get('id')} | Status: {inc.get('status')} | Subject: {inc.get('subject')}")
except urllib.error.HTTPError as e:
    print('Incidents failed with status:', e.code)
    print('Error content:', e.read().decode())
