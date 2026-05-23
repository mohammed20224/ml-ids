from django.core.management.base import BaseCommand

from ids.services import demo


class Command(BaseCommand):
    help = "Generate demo traffic continuously."

    def handle(self, *args, **options):
        self.stdout.write(self.style.SUCCESS("Starting demo traffic generation..."))
        try:
            while True:
                demo.generate_once()
        except KeyboardInterrupt:
            self.stdout.write(self.style.WARNING("Demo traffic generation stopped."))
