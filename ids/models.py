from django.conf import settings
from django.db import models
from django.db.models.signals import post_save
from django.dispatch import receiver


class CapturedTraffic(models.Model):
    ATTACK_TYPE_CHOICES = [
        ("Normal", "Normal"),
        ("DDoS", "DDoS"),
        ("PortScan", "Port Scan"),
        ("BruteForce", "Brute Force"),
        ("WebAttack", "Web Attack"),
        ("Infiltration", "Infiltration"),
        ("Botnet", "Botnet"),
        ("Malware", "Malware"),
        ("Suspicious", "Suspicious"),
    ]

    SEVERITY_CHOICES = [
        ("Low", "Low"),
        ("Medium", "Medium"),
        ("High", "High"),
        ("Critical", "Critical"),
    ]

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, default=1)
    timestamp = models.DateTimeField(auto_now_add=True)
    src_ip = models.GenericIPAddressField()
    dst_ip = models.GenericIPAddressField()
    protocol = models.CharField(max_length=16)
    src_port = models.IntegerField()
    dst_port = models.IntegerField()
    length = models.IntegerField()
    rate = models.FloatField()
    label = models.CharField(max_length=32, choices=ATTACK_TYPE_CHOICES)
    confidence = models.FloatField()
    severity = models.CharField(max_length=16, choices=SEVERITY_CHOICES, default="Low")
    is_attack = models.BooleanField(default=False)
    notes = models.TextField(blank=True)

    def __str__(self):
        return f"{self.timestamp} {self.src_ip} -> {self.dst_ip}"

    class Meta:
        ordering = ["-timestamp"]


class DetectionLog(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, default=1)
    timestamp = models.DateTimeField(auto_now_add=True)
    traffic = models.ForeignKey(CapturedTraffic, on_delete=models.CASCADE)
    prediction = models.CharField(max_length=16)
    confidence = models.FloatField()
    note = models.CharField(max_length=255, blank=True)

    def __str__(self):
        return f"{self.timestamp} {self.prediction}"


class Alert(models.Model):
    LEVEL_CHOICES = [
        ("GREEN", "Normal"),
        ("YELLOW", "Suspicious"),
        ("RED", "Critical Attack"),
    ]

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, default=1)
    timestamp = models.DateTimeField(auto_now_add=True)
    level = models.CharField(max_length=16, choices=LEVEL_CHOICES)
    message = models.CharField(max_length=255)
    attack_type = models.CharField(max_length=32, blank=True)
    confidence = models.FloatField(default=0.0)
    is_active = models.BooleanField(default=True)
    acknowledged = models.BooleanField(default=False)
    traffic = models.ForeignKey(CapturedTraffic, on_delete=models.SET_NULL, null=True, blank=True)

    def __str__(self):
        return f"{self.timestamp} {self.level} - {self.attack_type}"

    class Meta:
        ordering = ["-timestamp"]


class SystemStatistics(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, default=1)
    timestamp = models.DateTimeField(auto_now_add=True)
    total_packets = models.IntegerField(default=0)
    normal_count = models.IntegerField(default=0)
    suspicious_count = models.IntegerField(default=0)
    attack_count = models.IntegerField(default=0)

    def __str__(self):
        return f"{self.timestamp} total={self.total_packets}"


class UserProfile(models.Model):
    ROLE_CHOICES = [
        ("admin", "Admin"),
        ("analyst", "Analyst"),
        ("viewer", "Viewer"),
    ]

    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    role = models.CharField(max_length=16, choices=ROLE_CHOICES, default="viewer")
    display_name = models.CharField(max_length=120, blank=True)
    organization = models.CharField(max_length=120, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"{self.user.username} ({self.role})"


class SavedConfiguration(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    name = models.CharField(max_length=120)
    config = models.JSONField(default=dict)
    is_active = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"{self.name} ({self.user.username})"


@receiver(post_save, sender=settings.AUTH_USER_MODEL)
def create_user_profile(sender, instance, created, **kwargs):
    if created:
        UserProfile.objects.create(user=instance)
