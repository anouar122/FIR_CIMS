from django.contrib.auth.models import User
from incidents.models import Incident, AnalystProfile

def calculate_analyst_scores(incident):
    """
    Ranks online SOC analysts based on their skills, tier, and current workload.
    Returns a list of analysts with their scores and reasoning.
    """
    analysts = User.objects.filter(groups__name__startswith="SOC_").select_related('analyst_profile')
    results = []
    
    # Clean incident category for matching (lowercase and strip)
    inc_cat = str(incident.category or "").lower().strip()
    
    for user in analysts:
        profile = getattr(user, 'analyst_profile', None)
        if not profile:
            continue
            
        score = 100
        reasons = []
        
        # 1. Availability check
        if not profile.is_available:
            score -= 80
            reasons.append("Analyst marked as unavailable (-80)")
            
        # 2. Workload check
        load_penalty = profile.current_workload * 10
        score -= load_penalty
        if load_penalty > 0:
            reasons.append(f"Active workload penalty: {profile.current_workload} cases (-{load_penalty})")
        
        if profile.current_workload >= profile.max_active_incidents:
            score -= 50
            reasons.append("Workload capacity reached (-50)")

        # 3. Skill Matching
        if inc_cat:
            specs = [s.lower().strip() for s in profile.specialization_tags.split(',')]
            if inc_cat in specs:
                score += 100
                reasons.append(f"Direct skill match for '{inc_cat}' (+100)")
            else:
                # Partial matching for similar terms
                for spec in specs:
                    if spec in inc_cat or inc_cat in spec:
                        score += 30
                        reasons.append(f"Partial skill match: {spec} (+30)")
                        break
        
        # 4. Tier Alignment
        # If incident is critical, we prefer T2/T3
        is_critical = "critical" in str(incident.severity or "").lower()
        if is_critical:
            if profile.tier in ["T2", "T3"]:
                score += 50
                reasons.append(f"Seniority bonus for critical incident ({profile.tier}) (+50)")
        elif profile.tier == "T1":
            score += 20
            reasons.append("Ideal tier for standard event (T1) (+20)")

        # Final reasoning: only show the most significant factor for a cleaner UI
        top_reason = "Baseline match"
        if reasons:
            # Sort reasons by their absolute impact value to find the most significant one
            def impact_val(r):
                import re
                match = re.search(r'([+-]\d+)', r)
                return abs(int(match.group(1))) if match else 0
            
            reasons.sort(key=impact_val, reverse=True)
            top_reason = reasons[0]

        results.append({
            "user": user,
            "score": max(0, score),
            "reasoning": top_reason
        })
    
    # Sort by score descending
    return sorted(results, key=lambda x: x['score'], reverse=True)

def suggest_best_analyst(incident):
    scores = calculate_analyst_scores(incident)
    return scores[0] if scores else None
