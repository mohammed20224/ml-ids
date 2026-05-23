import os

from django.apps import AppConfig


class IdsConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "ids"

    def ready(self):
        if os.environ.get("RUN_MAIN") != "true":
            return

        from .services.capture import packet_capture

        if not packet_capture.is_capturing():
            packet_capture.start_capture()
