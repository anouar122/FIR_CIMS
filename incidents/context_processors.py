def tier_processor(request):
    if not request.user.is_authenticated:
        return {}
    
    profile = getattr(request.user, 'analyst_profile', None)
    if profile:
        return {'current_user_tier': profile.tier}
    
    # Fallback to group check if profile missing
    if request.user.is_superuser or request.user.is_staff:
        return {'current_user_tier': "MANAGER"}
        
    role_names = [g.name for g in request.user.groups.all()]
    tier = "Guest"
    if any("SOC_T1" in g for g in role_names):
        tier = "T1"
    elif any("SOC_T2" in g for g in role_names):
        tier = "T2"
    elif any("SOC_T3" in g for g in role_names):
        tier = "T3"
    elif any("SOC_Manager" in g for g in role_names):
        tier = "MANAGER"
        
    from incidents.models import SOCNotification
    unread_count = SOCNotification.objects.filter(user=request.user, is_read=False).count()
    recent_notifications = SOCNotification.objects.filter(user=request.user).order_by("-created_at")[:5]
    
    # DEBUG
    # print(f"DEBUG: Notifications for {request.user}: unread={unread_count}")
        
    return {
        'current_user_tier': tier,
        'unread_notifications_count': unread_count,
        'recent_notifications': recent_notifications,
    }
