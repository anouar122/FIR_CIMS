from django.utils import timezone

from incidents.models import UserPresence


class UserPresenceMiddleware:
    """Track authenticated user's last seen time and current page."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        user = getattr(request, "user", None)
        if user and user.is_authenticated:
            UserPresence.objects.update_or_create(
                user=user,
                defaults={
                    "last_seen_at": timezone.now(),
                    "last_page": request.path[:255],
                },
            )
        return response
