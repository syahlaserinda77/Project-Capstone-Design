from django.contrib import admin
from .models import ScanResult, UserProfile, ScanHistory

@admin.register(ScanResult)
class ScanResultAdmin(admin.ModelAdmin):
    list_display = [
        'id', 'target', 'tool', 'scan_type', 
        'security_score', 'get_risk_level', 'user', 'created_at'
    ]
    list_filter = ['tool', 'scan_type', 'created_at', 'user']
    search_fields = ['target', 'user__username', 'user__email']
    readonly_fields = ['created_at', 'security_score']
    ordering = ['-created_at']
    
    def get_risk_level(self, obj):
        return obj.get_risk_level()
    get_risk_level.short_description = 'Risk Level'
    
    fieldsets = (
        ('Scan Info', {
            'fields': ('target', 'tool', 'scan_type', 'user', 'created_at')
        }),
        ('Results', {
            'fields': ('security_score', 'critical_count', 'high_count', 
                      'medium_count', 'low_count', 'info_count')
        }),
        ('Raw Data', {
            'fields': ('result', 'recommendation'),
            'classes': ('collapse',)
        })
    )

@admin.register(UserProfile)
class UserProfileAdmin(admin.ModelAdmin):
    list_display = [
        'user', 'get_email', 'total_scans', 'vulnerabilities_found', 
        'last_scan_date', 'is_verified', 'created_at'
    ]
    list_filter = ['is_verified', 'created_at', 'last_scan_date']
    search_fields = ['user__username', 'user__email', 'location']
    readonly_fields = ['created_at', 'updated_at']
    
    def get_email(self, obj):
        return obj.user.email
    get_email.short_description = 'Email'
    
    fieldsets = (
        ('User Info', {
            'fields': ('user', 'avatar', 'bio', 'location', 'birth_date', 'phone_number')
        }),
        ('Status', {
            'fields': ('is_verified', 'created_at', 'updated_at')
        }),
        ('Statistics', {
            'fields': ('total_scans', 'vulnerabilities_found', 'last_scan_date'),
            'classes': ('collapse',)
        })
    )

@admin.register(ScanHistory)
class ScanHistoryAdmin(admin.ModelAdmin):
    list_display = [
        'id', 'user', 'target', 'scan_type', 
        'vulnerabilities_count', 'is_completed', 'created_at'
    ]
    list_filter = ['scan_type', 'is_completed', 'created_at', 'user']
    search_fields = ['target', 'user__username', 'user__email']
    readonly_fields = ['created_at']
    ordering = ['-created_at']
    
    fieldsets = (
        ('Scan Info', {
            'fields': ('user', 'target', 'scan_type', 'created_at')
        }),
        ('Results', {
            'fields': ('vulnerabilities_count', 'is_completed', 'results')
        })
    )

# Customize Admin Site
admin.site.site_header = "Vulnerability Scanner Admin"
admin.site.site_title = "VulnScanner Admin"
admin.site.index_title = "Client & Scan Management"