from django.contrib import admin
from .models import Alert, CapturedTraffic, DetectionLog, SavedConfiguration, SystemStatistics, UserProfile


class CapturedTrafficAdmin(admin.ModelAdmin):
    list_display = ('user', 'timestamp', 'src_ip', 'dst_ip', 'protocol', 'is_attack')
    list_filter = ('user', 'is_attack', 'timestamp')
    search_fields = ('src_ip', 'dst_ip', 'label')
    readonly_fields = ('user', 'timestamp')
    
    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if request.user.is_superuser:
            return qs
        return qs.filter(user=request.user)


class DetectionLogAdmin(admin.ModelAdmin):
    list_display = ('user', 'timestamp', 'prediction', 'confidence')
    list_filter = ('user', 'timestamp')
    readonly_fields = ('user', 'timestamp')
    
    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if request.user.is_superuser:
            return qs
        return qs.filter(user=request.user)


class AlertAdmin(admin.ModelAdmin):
    list_display = ('user', 'timestamp', 'level', 'message', 'attack_type', 'is_active')
    list_filter = ('user', 'level', 'is_active', 'timestamp')
    search_fields = ('message', 'attack_type')
    readonly_fields = ('user', 'timestamp')
    
    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if request.user.is_superuser:
            return qs
        return qs.filter(user=request.user)


class SystemStatisticsAdmin(admin.ModelAdmin):
    list_display = ('user', 'timestamp', 'total_packets', 'attack_count')
    list_filter = ('user', 'timestamp')
    readonly_fields = ('user', 'timestamp')
    
    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if request.user.is_superuser:
            return qs
        return qs.filter(user=request.user)


admin.site.register(CapturedTraffic, CapturedTrafficAdmin)
admin.site.register(DetectionLog, DetectionLogAdmin)
admin.site.register(Alert, AlertAdmin)
admin.site.register(SystemStatistics, SystemStatisticsAdmin)
admin.site.register(UserProfile)
admin.site.register(SavedConfiguration)
