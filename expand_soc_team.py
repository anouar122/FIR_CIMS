import os
import django

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'fir.settings')
django.setup()

from django.contrib.auth.models import User, Group
from incidents.models import AnalystProfile

def setup_soc_team():
    # Credentials
    password = "SecretPassword123"
    
    # Define Team structure
    team_data = [
        # T1
        {"user": "analyst_web", "tier": "T1", "specs": "Web,SQLi,XSS"},
        {"user": "analyst_net", "tier": "T1", "specs": "Network,BruteForce,DDoS"},
        
        # T2
        {"user": "expert_malware", "tier": "T2", "specs": "Malware,Ransomware,ReverseEngineering"},
        {"user": "expert_cloud", "tier": "T2", "specs": "Cloud,AWS,Azure,Identity"},
        
        # T3
        {"user": "lead_forensics", "tier": "T3", "specs": "Forensics,Memory,Legal"},
        
        # Management
        {"user": "soc_manager2", "tier": "MANAGER", "specs": "Management,Crisis,Strategy"},
    ]

    for member in team_data:
        # Create User
        user, created = User.objects.get_or_create(username=member["user"])
        if created:
            user.set_password(password)
            user.save()
            print(f"Created user: {member['user']}")
        
        # Assign Group
        group_name = f"SOC_{member['tier']}"
        if member['tier'] == "MANAGER":
             group_name = "SOC_Manager"
             
        group, _ = Group.objects.get_or_create(name=group_name)
        user.groups.add(group)
        
        # Create/Update Analyst Profile
        profile, _ = AnalystProfile.objects.get_or_create(user=user)
        profile.tier = member["tier"]
        profile.specialization_tags = member["specs"]
        profile.max_active_incidents = 5 if member["tier"] == "T1" else 3
        profile.save()
        
    print("SOC Team Expansion Complete.")

if __name__ == "__main__":
    setup_soc_team()
