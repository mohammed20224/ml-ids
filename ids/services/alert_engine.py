"""
Alert Engine Service
Handles alert generation, threat levels, and notifications
"""

import threading
from datetime import datetime, timedelta

from django.utils import timezone

from ..models import Alert, CapturedTraffic


class AlertEngine:
    """Intelligent Alert Generation and Management"""

    THREAT_LEVELS = {
        "LOW": {"color": "green", "emoji": "✓", "timeout": 60},
        "MEDIUM": {"color": "yellow", "emoji": "⚠", "timeout": 120},
        "HIGH": {"color": "orange", "emoji": "🔴", "timeout": 300},
        "CRITICAL": {"color": "red", "emoji": "⛔", "timeout": None},
    }

    ATTACK_DESCRIPTIONS = {
        "DDoS": "Distributed Denial of Service attack detected",
        "PortScan": "Port scanning activity detected",
        "BruteForce": "Brute force authentication attempt detected",
        "WebAttack": "Web application attack detected",
        "Malware": "Malware or suspicious activity detected",
        "Infiltration": "Network infiltration attempt detected",
        "Botnet": "Botnet activity detected",
        "Suspicious": "Suspicious network behavior detected",
        "Normal": "Normal network traffic",
    }

    def __init__(self):
        self._alert_lock = threading.Lock()
        self._active_alerts = {}

    def create_alert(self, traffic, prediction_label, confidence, severity):
        """Create alert based on detection result"""
        with self._alert_lock:
            threat_level = self._map_severity_to_threat(severity, confidence)

            if threat_level == "LOW":
                return None  # Don't create alerts for low severity

            message = self.ATTACK_DESCRIPTIONS.get(
                prediction_label, f"Potential {prediction_label} detected"
            )

            alert = Alert.objects.create(
                level=threat_level,
                message=message,
                attack_type=prediction_label,
                confidence=confidence,
                traffic=traffic,
                is_active=True,
                acknowledged=False,
            )

            # Auto-dismiss low alerts after timeout
            timeout = self.THREAT_LEVELS[threat_level].get("timeout")
            if timeout:
                self._schedule_alert_dismissal(alert, timeout)

            return alert

    def _map_severity_to_threat(self, severity, confidence):
        """Map severity and confidence to threat level"""
        if severity == "Critical":
            return "CRITICAL"
        elif severity == "High" and confidence > 0.75:
            return "HIGH"
        elif severity == "High":
            return "MEDIUM"
        elif severity == "Medium":
            return "MEDIUM"
        else:
            return "LOW"

    def _schedule_alert_dismissal(self, alert, timeout_seconds):
        """Schedule auto-dismissal of low-threat alerts"""

        def dismiss():
            import time

            time.sleep(timeout_seconds)
            try:
                alert.is_active = False
                alert.save()
            except:
                pass

        thread = threading.Thread(target=dismiss, daemon=True)
        thread.start()

    def acknowledge_alert(self, alert_id):
        """Mark alert as acknowledged"""
        try:
            alert = Alert.objects.get(id=alert_id)
            alert.acknowledged = True
            alert.save()
            return True
        except Alert.DoesNotExist:
            return False

    def get_active_alerts(self, limit=20):
        """Get active alerts"""
        return Alert.objects.filter(is_active=True).order_by("-timestamp")[:limit]

    def get_threat_summary(self):
        """Get threat summary statistics"""
        active = Alert.objects.filter(is_active=True)
        critical = active.filter(level="CRITICAL").count()
        high = active.filter(level="HIGH").count()
        medium = active.filter(level="MEDIUM").count()

        threat_level = "CRITICAL" if critical > 0 else "HIGH" if high > 0 else "MEDIUM" if medium > 0 else "LOW"

        return {
            "critical": critical,
            "high": high,
            "medium": medium,
            "threat_level": threat_level,
            "total_active": active.count(),
        }

    def cleanup_old_alerts(self, days=7):
        """Remove old dismissed alerts"""
        cutoff = timezone.now() - timedelta(days=days)
        Alert.objects.filter(is_active=False, timestamp__lt=cutoff).delete()


# Global instance
alert_engine = AlertEngine()
