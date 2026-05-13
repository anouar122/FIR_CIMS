import os
import django
import json

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'fir.settings')
django.setup()

from incidents.models import Incident
from incidents.services.correlation_engine import CorrelationEngine

def test_engine():
    incident = Incident.objects.last()
    if not incident:
        print("No incidents found")
        return
        
    print(f"Testing Engine for Incident #{incident.id}: {incident.subject}")
    engine = CorrelationEngine()
    data = engine.get_correlation_graph_data(incident)
    
    print("\nGRAPH DATA:")
    print(json.dumps(data, indent=2))
    
    print(f"\nNodes count: {len(data['nodes'])}")
    print(f"Edges count: {len(data['edges'])}")

if __name__ == "__main__":
    test_engine()
