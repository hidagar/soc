# CLAUDE.md

Instrucciones de trabajo para quien desarrolla el Centro SOC: personas y asistentes de IA. Aquí solo hay reglas. Lo que se va a construir está en las [specs](docs/specs/README.md); cómo funciona lo construido, en la [documentación](docs/README.md).

**Skills del proyecto** (`.claude/skills/`, [detalle](docs/development.md#skills-de-claude-code)): `/nueva-spec` antes de programar, `/capturas` al cambiar una pantalla, `/entrega` al terminar y `/desplegado` cuando el responsable confirma un despliegue.

**Orden de prioridad:** las invariantes de [AGENTS.md](AGENTS.md) (incluido abajo) → el código y sus pruebas → este archivo y [CONTRIBUTING.md](CONTRIBUTING.md) → la documentación. Una divergencia se documenta, no se resuelve en silencio. Este archivo se cambia por pull request revisado.

@AGENTS.md

## Antes de empezar

- Leer el [traspaso](docs/handoff.md) y la guía del área afectada. Para ubicarse: [estructura](docs/architecture.md#estructura), [convenciones del código](docs/development.md#convenciones-del-código), [modelo de datos](docs/domain-model.md) y [mapa de módulos](docs/reference/modules.md).
- Funcionalidad nueva: primero su spec en `docs/specs/`, acordada con el responsable del producto.
- `git fetch` y crear la rama desde `origin/main` con el nombre `<área>/<tema>` en español.

## Al programar

- Reutilizar los [helpers comunes](docs/development.md#helpers-comunes) y el patrón de archivos existente; no crear pantallas ni helpers paralelos.
- Toda vista cumple la [lista de comprobación](docs/development.md#vistas): permiso, ámbito, empresa, MFA, POST con auditoría y licencia.
- «Sin dato», «no comprobado» y «desconocido» nunca se muestran como 0, «limpio» o «correcto».
- Nada de respuestas crudas de servicios externos en la base, los registros ni la pantalla.
- Interfaz y documentación en español; marca siempre con `{% brand %}` o `branding.get()`.
- Ninguna dependencia nueva sin necesidad de la tarea; si se añade, fijada en `requirements.txt`.
- No editar migraciones aplicadas ni archivos de `docs/reference/` (se generan).

## Antes de pedir revisión

```sh
SOC_PORTAL_DEBUG=1 SOC_PORTAL_MFA_REQUIRED=0 python manage.py test core.test_<tema>   # dirigidas
SOC_PORTAL_DEBUG=1 SOC_PORTAL_MFA_REQUIRED=0 python manage.py test --parallel 4       # batería completa
SOC_PORTAL_DEBUG=1 python manage.py makemigrations --check --dry-run
python docs/tools/generate_reference.py && python docs/tools/generate_reference.py --check
python docs/tools/check_docs.py
ruff check --select F,E9,B --ignore B904,B905,B007 $(ls core/*.py | grep -v "core/models.py\|core/test_")
```

- Las pruebas cubren lo que pide [pruebas › funcionalidad nueva](docs/testing.md#funcionalidad-nueva), no salen a Internet y fallan sin el cambio.
- Pantallas nuevas o cambiadas: capturas a 1366 y 390 px, sin desbordamiento horizontal (no se suben).
- En el mismo pull request: fila en el [registro de cambios](docs/changelog.md), [pendientes](docs/pending.md) actualizados y la documentación del área ([qué actualizar](CONTRIBUTING.md#documentación-de-cada-entrega)).

## Entregar

- Pull request con **Qué cambia**, **Pruebas**, **Límites** y **Despliegue**, y CI en verde ([detalle](CONTRIBUTING.md#commits-y-pull-requests)).
- No se despliega ni se avanza `main` sin la confirmación del responsable de producción ([despliegue y `main`](CONTRIBUTING.md#despliegue-y-main)).
- Informar con claridad de qué está implementado, probado, desplegado o validado en real, sin mezclarlo.

## Asistentes de IA

- Siguen estas mismas reglas y su trabajo se revisa como el de una persona.
- Nunca se pegan en el chat secretos, claves, `portal.env`, registros ni datos de clientes.
- No ejecutan nada en producción ni acciones con efecto fuera del repositorio (envíos, firewalls, avanzar `main`) sin una orden expresa.
- Al terminar, informan de los cambios, las pruebas con su resultado, los límites y lo pendiente.
