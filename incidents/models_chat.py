from django.db import models
from django.conf import settings
from django.utils.translation import gettext_lazy as _

class TierChatMessage(models.Model):
    TIER_CHOICES = [
        ("T1", "Tier 1 Channel"),
        ("T2", "Tier 2 Channel"),
        ("T3", "Tier 3 Channel"),
        ("Manager", "Management Channel"),
    ]
    
    tier = models.CharField(max_length=10, choices=TIER_CHOICES)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="tier_messages")
    message = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("created_at",)
        verbose_name = _("tier chat message")
        verbose_name_plural = _("tier chat messages")

    def __str__(self):
        return f"[{self.tier}] {self.user.username}: {self.message[:30]}"
