"""Licencia de la instalación (ver core/licensing.py)."""
import uuid

from django.conf import settings
from django.db import models


class LicenseState(models.Model):
    """Fila única (pk=1): identificador de esta instalación y la licencia firmada que se ha subido."""
    installation_id = models.UUIDField(default=uuid.uuid4, editable=False)
    license_text = models.TextField(blank=True)
    uploaded_at = models.DateTimeField(null=True, blank=True)
    uploaded_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True, related_name='+')
