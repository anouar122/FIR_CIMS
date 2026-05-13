# This file contains development specific settings
# Base settings should go to settings/base.py
# Production settings should go to settings/production.py
from fir.config.base import *

# DEBUG to True to have helpful error pages
DEBUG = True
TEMPLATES[0]['OPTIONS']['debug'] = True

# Sqlite3 database backend
DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': os.path.join(BASE_DIR, 'db.sqlite3'),
    }
}

# Do not send real emails, print them to the console instead:

# List of callables that know how to import templates from various sources.
TEMPLATES[0]['OPTIONS']['loaders'] = (
    'django.template.loaders.filesystem.Loader',
    'django.template.loaders.app_directories.Loader',
)

# Dummy key for development
SECRET_KEY = 'DUMMY_KEY_FOR_DEVELOPMENT_DO_NOT_USE_IN_PRODUCTION'

# Default REDIS configuration when using fir_celery
REDIS_HOST = os.environ.get('REDIS_PORT_6379_TCP_ADDR', 'localhost')
REDIS_PORT = 6379
REDIS_DB = 0

try:
    from fir.config.dev import *
except ImportError:
    pass

# ============================================================================
# MASTER THESIS ENHANCEMENT - INTELLIGENT SOC ALERTING SYSTEM
# Student: Anouar Lahrour
# Supervisor: Donatas Vitkus
# Vilnius Tech - 2026
# ============================================================================

# Email Configuration (Console Backend - emails displayed in terminal)
DEFAULT_FROM_EMAIL = 'FIR SOC Alerts <fir-notifications@localhost>'
BASE_URL = 'http://127.0.0.1:8000'

# SOC Alert Distribution Lists
# For local testing, these are just placeholder emails
SOC_CRITICAL_ALERTS = [
    'soc-critical@localhost',
]

SOC_HIGH_PRIORITY_ALERTS = [
    'soc-high@localhost',
]

SOC_ANALYTICS_ALERTS = [
    'soc-analytics@localhost',
]

SOC_SLA_ALERTS = [
    'soc-sla@localhost',
]

SOC_SECURITY_ALERTS = [
    'soc-security@localhost',
] 

# ============================================================================
# EMAIL CONFIGURATION - Console Backend (for local testing)
# Emails will be displayed in terminal/console instead of being sent
# ============================================================================
EMAIL_BACKEND = 'django.core.mail.backends.console.EmailBackend'
DEFAULT_FROM_EMAIL = 'FIR SOC Alerts <fir-notifications@localhost>'
BASE_URL = 'http://127.0.0.1:8000'

# SOC Alert Recipients (for testing, just placeholder emails)
SOC_CRITICAL_ALERTS = ['soc-critical@localhost']
SOC_HIGH_PRIORITY_ALERTS = ['soc-high@localhost']
SOC_ANALYTICS_ALERTS = ['soc-analytics@localhost']
SOC_SLA_ALERTS = ['soc-sla@localhost']
SOC_SECURITY_ALERTS = ['soc-security@localhost']