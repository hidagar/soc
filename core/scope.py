"""Customer scope is request-local. Root/background jobs explicitly have no scope.

Multiempresa: `customer_scope` lleva los clientes visibles (los de su empresa con «todos los clientes»). Las filas sin
cliente (avisos de la plataforma, bloqueos para todos los clientes) solo las ve quien opera la plataforma
(`platform_scope`); el resto de empresas no las ve. `None` sigue significando sin filtro (superusuario y trabajos).
"""
from contextvars import ContextVar
from django.db import models

customer_scope = ContextVar('soc_customer_scope', default=None)
actor_scope = ContextVar('soc_actor_scope', default=None)
platform_scope = ContextVar('soc_platform_scope', default=False)

class ScopedManager(models.Manager):
    def get_queryset(self):
        q = super().get_queryset()
        ids = customer_scope.get()
        if ids is None:
            return q
        lookup = getattr(self.model, 'customer_lookup', 'client_id')
        condition = models.Q(**{lookup + '__in': ids})
        if platform_scope.get() and lookup != 'pk':
            condition |= models.Q(**{lookup + '__isnull': True})
        return q.filter(condition)
