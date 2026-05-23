from django.urls import path

from . import views

urlpatterns = [
    path("login/", views.login_view, name="login"),
    path("register/", views.register, name="register"),
    path("logout/", views.logout_view, name="logout"),
    path("profile/", views.profile, name="profile"),
    path("change-password/", views.change_password, name="change_password"),
    path("configs/", views.saved_configurations, name="configs"),
    path("configs/activate/<int:config_id>/", views.activate_configuration, name="activate_config"),
    path("", views.dashboard, name="dashboard"),
    path("logs/", views.detection_logs, name="logs"),
    path("analytics/", views.analytics, name="analytics"),
    path("architecture/", views.architecture, name="architecture"),
    path("api/traffic/", views.api_traffic, name="api_traffic"),
    path("api/stats/", views.api_stats, name="api_stats"),
    path("api/alerts/", views.api_alerts, name="api_alerts"),
    path("api/toggle-demo/", views.api_toggle_demo, name="api_toggle_demo"),
    path("api/simulate/", views.api_simulate_attack, name="api_simulate"),
    path("api/export-csv/", views.api_export_csv, name="api_export"),
    path("api/chart-data/", views.api_chart_data, name="api_chart"),
    path("api/threat-level/", views.api_threat_level, name="api_threat_level"),
    path("api/analytics/", views.api_advanced_analytics, name="api_advanced_analytics"),
    path("api/acknowledge-alert/", views.api_acknowledge_alert, name="api_acknowledge_alert"),
    path("api/export-json/", views.api_export_json, name="api_export_json"),
    path("api/model-status/", views.api_model_status, name="api_model_status"),
]
