# CLAUDE.md · Reglas del equipo de desarrollo del Centro SOC

Guía común para quien desarrolla el Centro SOC de ib-red empresas: personas y asistentes de IA (Claude Code y otros). Resume cómo está organizado el proyecto y cómo se trabaja en él, a partir de lo construido hasta la versión de diciembre de 2026.

**Orden de prioridad ante una duda:**
1. Las invariantes de [AGENTS.md](AGENTS.md), que se incluye a continuación. No se negocian.
2. El código y sus pruebas.
3. Este archivo y [CONTRIBUTING.md](CONTRIBUTING.md).
4. La documentación narrativa de [docs/](docs/README.md).

Si encuentras una divergencia, documéntala; no la resuelvas en silencio. Este archivo se cambia por pull request revisado, como el código.

La línea siguiente hace que Claude Code cargue también AGENTS.md; quien lea en GitHub puede abrirlo con el enlace de arriba.

@AGENTS.md

## 1. El proyecto en una página

- **Qué es:** una aplicación Django para operar un SOC gestionado. Integra firewalls de clientes, Wazuh, equipos con agente, inteligencia de amenazas, incidencias, informes, avisos y el portal del cliente. Es **multiempresa** (varias empresas sobre una instalación) y se vende con **licencia** por módulos.
- **Stack:**
  - Python 3.12 o posterior (CI usa 3.14) y Django;
  - plantillas Django, CSS y JavaScript de navegador, sin Node, sin SPA y sin compilación;
  - SQLite en producción, PostgreSQL soportado y probado en CI;
  - trabajos en segundo plano lanzados por systemd.
- **Producción:** una VM. Despliega solo el usuario, con `deploy/update.sh`. **No hay despliegue automático**: un merge no instala nada.
- **Idioma:** interfaz, documentación, mensajes de commit y pull requests, en español. Los identificadores de código pueden ir en inglés; los comentarios y docstrings, en español.

## 2. Estructura del repositorio

| Ruta | Contenido |
|---|---|
| `AGENTS.md`, `CLAUDE.md`, `CONTRIBUTING.md` | Reglas del proyecto: invariantes, forma de trabajar y entrega. |
| `socportal/` | Proyecto Django: `settings.py` (todo por variables de entorno), `urls.py`, `wsgi.py` y redacción de registros. |
| `core/` | La aplicación entera: lógica, modelos, vistas, trabajos, comandos, plantillas de etiquetas y pruebas. |
| `core/migrations/` | Migraciones numeradas (`NNNN_nombre.py`). Nunca se edita una ya aplicada. |
| `core/management/commands/` | Comandos de `manage.py`: trabajos (`run_soc_job`), licencias, versiones, demostración, restauración… |
| `templates/` | Páginas del SOC, páginas del portal (`customer_*.html`), correos (`*_email.html` y `.txt`) y `partials/`. |
| `static/` | `css/`, `js/`, `brand/` (logos) y `maps/`. |
| `deploy/` | Instalador, `update.sh`, unidades systemd, Nginx, scripts de Wazuh y relay. Se comprueban con shellcheck. |
| `docs/` | Documentación ([índice](docs/README.md)). `docs/reference/` se **genera**; no se edita a mano. |
| `docs/tools/` | `generate_reference.py` y `check_docs.py`. |
| `.github/workflows/ci.yml` | CI: pruebas con SQLite y PostgreSQL, concurrencia, migraciones, referencias, documentación, shellcheck y Playwright. |
| `requirements*.txt` | Dependencias fijadas: base, PostgreSQL y navegador. |

Nunca se sube al repositorio: `data/`, `.env`, `portal.env`, bases, claves, certificados, ZIP de relay, registros, `.coverage` ni datos reales de clientes.

## 3. Dónde va cada cosa

Una funcionalidad nueva sigue el patrón de las últimas entregas (por ejemplo, VirusTotal: `virustotal.py`, `virustotal_models.py`, `virustotal_views.py`, `test_virustotal.py`):

| Pieza | Dónde | Regla |
|---|---|---|
| Lógica | `core/<tema>.py` | Docstring de módulo en español: qué hace, qué no, qué sale hacia fuera y qué invariantes toca. Sin dependencias de `request` salvo en las vistas. |
| Modelos | `core/<tema>_models.py` | Importarlos en `core/models.py`, o Django no los registra. Con datos de un cliente: `objects = ScopedManager()` y `customer_lookup`. |
| Migración | `core/migrations/NNNN_<tema>.py` | Generada con `makemigrations` y revisada a mano: defaults, restricciones y efecto en los registros existentes. |
| Vistas | `core/<tema>_views.py` | Ver la sección 5. |
| Rutas | `core/urls.py` | Con `name=`; las del cliente, bajo `/cliente/`. |
| Plantillas | `templates/<pagina>.html`, `templates/customer_<pagina>.html`, `templates/partials/` | Heredan de `base.html` (SOC) o `customer_report_base.html` (cliente). |
| Trabajo periódico | `core/background_jobs.py` (`JOBS` y `execute`) | Intervalo y etiqueta en `JOBS`; la función `run()` vive en el módulo del tema. |
| Licencia | `core/licensing.py` (`MODULES`, `VIEW_MODULES`) | Toda página de un módulo contratable se asocia a su módulo. |
| Pruebas | `core/test_<tema>.py` | Ver la sección 8. |
| Documentación | `docs/` | Ver la sección 10. |

Consulta antes el [mapa de módulos](docs/reference/modules.md), el [modelo de datos](docs/domain-model.md) y las [rutas](docs/reference/routes.md): reutiliza lo que ya existe en lugar de crear una pantalla o un helper paralelo.

## 4. Reglas de código

**Estilo:**
- Seguir el estilo del archivo que se toca. No reformatear código ajeno al cambio.
- Lint sin errores antes del commit (la CI no lo ejecuta): `ruff check --select F,E9,B --ignore B904,B905,B007` sobre los módulos de `core/` (sin `models.py` ni `test_*`).
- Las importaciones de otros módulos de `core` dentro de funciones (vistas, trabajos) son el patrón habitual para evitar ciclos; respétalo.
- Ninguna dependencia nueva sin necesidad de la tarea. Si se añade, va fijada en `requirements.txt` y explicada en el pull request.

**Helpers comunes (úsalos, no los reimplementes):**

| Necesidad | Usar |
|---|---|
| Identificador numérico de un formulario o de la URL | `core/request_values.posted_id(request, name)`: devuelve 0 si está mal formado; nunca `int()` directo, que da un error 500. |
| Cifrar un secreto guardado en la base | `security.encrypt` / `decrypt`, o `chat_alerts.encrypt_target`. Una clave guardada no se vuelve a mostrar. |
| Registrar una acción sensible | `security.audit(action, obj, details, user)`. |
| Aviso de plataforma en «Salud del SOC» | `operations.set_issue(key, title, details=…, now=…)`, y cerrarlo con `OperationalIssue.objects.filter(key=…, active=True).update(active=False, resolved_at=now)`. |
| Escribir estado de un trabajo en SQLite | `WorkerState.reserve(nombre)` dentro de `transaction.atomic()` (invariante 7). |
| HTTP saliente | `urllib` con `build_opener(mail_delivery._NoRedirect())`, `timeout`, tamaño máximo de respuesta y TLS verificado. Errores traducidos a una excepción propia, sin volcar la respuesta. |
| Empresa del usuario | `core/tenancy.py`: `tenant_of`, `tenant_wide`, `platform_access`, `active_tenant`. |
| Marca | `branding.get()` en Python; `{% brand %}`, `{% brand_logo %}` y `{% soc_origin %}` en plantillas. |

**Datos y consultas:**
- Listas grandes en `__in`: por bloques de 1000 (`CHUNK`), por el límite de parámetros de SQLite.
- Un trabajo que lee de fuera tiene presupuesto de tiempo, es reanudable y no avanza un cursor ni da nada por completo con una lectura incompleta (invariante 5).
- Lo que se reintenta no duplica evidencias, contadores, avisos ni correos (invariante 6).
- Nunca guardes ni registres respuestas crudas de fabricantes o de servicios externos: solo el resumen que se usa.

**Dato ausente frente a dato negativo:** «sin dato», «no comprobado» y «desconocido» se muestran como tales, nunca como 0, «limpio», «correcto» o «sin riesgo» (invariante 4). Es un criterio de revisión de todas las entregas.

## 5. Vistas: lista de comprobación

Toda vista nueva o modificada cumple, de forma explícita:
1. `@login_required`, `@never_cache` y `@require_http_methods([...])`.
2. **Permiso** con `request.user.has_perm('core.<codename>')` (`manage_operations`, `manage_connections`, `change_incident`…), con un `HttpResponseForbidden` en español.
3. **Ámbito:**
   - datos de clientes, a través de `ScopedManager`;
   - lo de toda la empresa, con `tenant_wide`;
   - lo de toda la instalación, con `tenancy.platform_access`.

   Nunca `_base_manager` sin filtrar por la empresa del usuario.
4. **MFA reciente** (`security.mfa_fresh`) para claves, autorizaciones del cliente y acciones con efecto fuera del SOC.
5. **POST** para todo lo que cambia algo, con CSRF y auditoría. Sin ejecutores genéricos ni nombres de unidad libres (invariante 8).
6. **Portal del cliente:** solo la proyección publicable (invariante 3). Nada de notas internas, registros crudos, identificadores de agente, datos de otros clientes ni filas de la plataforma.
7. **Licencia:** la ruta está en `VIEW_MODULES` si pertenece a un módulo contratable.

Un enlace oculto no es una autorización. Prueba siempre al usuario sin permiso, al cliente ajeno y a la otra empresa.

## 6. Interfaz y textos

- **Español claro:** frases cortas y sin jerga en el portal. Toda cifra va con una frase que la explique, y cada término nuevo de cara al cliente entra en el glosario de «Ayuda».
- **Marca:** configurable y en minúsculas (`ib-red`). Nunca se escriben a mano el nombre, el logo, el correo ni el dominio.
- **Reglas de [interfaz](docs/frontend.md#reglas-de-experiencia-de-usuario):**
  - toda tabla ancha va en `.table-wrap` (y `stacked` en móvil) con `data-label`;
  - todo campo tiene `<label>` o `aria-label`;
  - controles de 42 px de alto como mínimo;
  - contraste de 4,5:1 como mínimo;
  - los mensajes usan `class="message {{ message.tags }}"`;
  - al cambiar CSS o JS, se sube el sufijo `?v=`.
- **Inicio del portal:** lo que pide una acción al cliente se añade a «Estado de vuestra seguridad» (`service_development.portal_attention`), no como tarjeta suelta.
- **Revisión visual:** cada pantalla nueva o cambiada se captura a 1366 y 390 px, sin desbordamiento horizontal. Las capturas no se suben al repositorio.

## 7. Datos, migraciones y propiedad

- Una migración por entrega y por tema, con nombre descriptivo en español. Nunca se edita una aplicada.
- La propiedad histórica no se deduce de la ficha actual (invariante 2): el cliente se fija al registrar la evidencia.
- Conservación: todo dato operativo nuevo con crecimiento tiene plazo de borrado documentado en [operación](docs/operations.md#conservación-de-datos).
- No se rotan claves de cifrado sin plan de recifrado y recuperación (invariante 10).

## 8. Pruebas

**Comandos** (en un entorno aislado; el ajuste de MFA es solo del proceso de pruebas):

```sh
SOC_PORTAL_DEBUG=1 SOC_PORTAL_MFA_REQUIRED=0 python manage.py test core.test_<tema>   # dirigidas
SOC_PORTAL_DEBUG=1 SOC_PORTAL_MFA_REQUIRED=0 python manage.py test --parallel 4       # batería completa
SOC_PORTAL_DEBUG=1 python manage.py makemigrations --check --dry-run
python docs/tools/generate_reference.py --check
python docs/tools/check_docs.py
```

Las pruebas de navegador, de SQLite de archivo y de PostgreSQL tienen sus propios requisitos: ver [pruebas](docs/testing.md).

**Qué cubre una funcionalidad nueva:**
- el caso normal y el **dato ausente** («sin dato», no 0);
- **aislamiento:** usuario sin permiso, cliente ajeno y otra empresa, en HTML, JSON, PDF y enlaces;
- **errores externos:** HTTP, conexión, respuesta incompleta, demasiado grande o malformada, y redirecciones;
- **repetición:** reintentar no duplica nada; una lectura parcial no avanza;
- la **proyección del cliente:** el portal no muestra nada interno.

**Reglas:**
- Ninguna prueba sale a Internet: servidores locales en `127.0.0.1` (con `NO_PROXY`) o `mock`.
- Los datos son ficticios y anonimizados: empresas tipo «Talleres Ejemplo» y dominios `example.test`.
- Comprueba que la prueba **falla sin el cambio**. Una prueba que pasa con el código antiguo no prueba nada.
- La batería completa pasa antes de pedir revisión. Si algo se omite o falla, se dice en el pull request con su salida.

## 9. Git, pull requests y despliegue

- **Rama base:** `main`, que refleja lo desplegado. Antes de crear una rama: `git fetch` y `git log origin/main`.
- **Nombre de la rama:** `<área>/<tema>` en español, por ejemplo `producto/epss`, `equipos/vulnerabilidades`, `interfaz/portal-movil` o `docs/claude-md`.
- **Commits:** título en español que describe el resultado («Barrido retrospectivo de indicadores y MISP como fuente (M2)») y cuerpo con el porqué. Nunca `--force` sobre una rama compartida.
- **Pull request:**
  - un tema por PR;
  - descripción con **Qué cambia**, **Pruebas** (resultados reales), **Límites** y **Despliegue** (migraciones y pasos manuales);
  - en el mismo PR, su fila en [changelog.md](docs/changelog.md) («En rama») y la actualización de [pending.md](docs/pending.md), separando lo del usuario de lo de código;
  - CI en verde: SQLite, PostgreSQL y Playwright.
- **Despliegue y `main`:**
  - el responsable de producción integra la rama y ejecuta `deploy/update.sh`;
  - solo tras su confirmación se avanza `main` por avance rápido (fast-forward) hasta lo desplegado y se marca la fila como «Desplegado (confirmado dd/mm)»;
  - una entrega de código no autoriza cambios en firewalls, envíos de correo, migraciones ni reinicios de producción.
- **Estados de una entrega**, que no se confunden: implementado → probado en el repositorio → desplegado → validado en una sede o con un cliente real.

## 10. Documentación

Cada entrega actualiza, en el mismo PR:
- [changelog.md](docs/changelog.md) y [pending.md](docs/pending.md) (siempre);
- [capacidades.md](docs/capacidades.md) si cambia lo que el producto hace;
- la guía del área: [operación](docs/operations.md), [integraciones](docs/integrations.md), [seguridad](docs/security.md) si algo sale hacia fuera o cambia un control, [arquitectura](docs/architecture.md) si hay un destino externo nuevo, y la [guía de uso](docs/user-guide.md) si lo ve el cliente;
- la [hoja de ruta](docs/roadmap.md) si se cierra o se abre una mejora (M1, M2…);
- las referencias generadas: `python docs/tools/generate_reference.py`.

**Estilo:** español llano, frases cortas, listas en lugar de párrafos largos, fechas `dd/mm/aaaa` y enlaces relativos con anclas válidas. Documenta los límites y lo que **no** se ha probado. Una cifra o una comprobación lleva su fecha.

## 11. Trabajo con asistentes de IA

- Un asistente sigue estas mismas reglas. Lee [AGENTS.md](AGENTS.md), el [traspaso](docs/handoff.md) y el área afectada antes de cambiar nada.
- Nunca se pegan en el chat secretos, claves, `portal.env`, registros ni datos de clientes. Las claves se configuran en el entorno o en el panel, no en la conversación.
- El asistente no ejecuta comandos en producción ni acciones con efecto fuera del repositorio (envíos, firewalls, avanzar `main`) sin la orden expresa del responsable.
- Lo que el asistente entrega se revisa como el código de una persona: diff, pruebas y documentación.
- Al terminar, el asistente informa de los cambios, las pruebas ejecutadas con su resultado, los límites y lo pendiente.

## 12. Vocabulario

| Término | Significado |
|---|---|
| Empresa (`Tenant`) | Quien opera un SOC sobre la instalación. La **plataforma** es la empresa que administra la instalación entera. |
| Cliente (`Client`) | Empresa atendida por el SOC. Tiene sedes, firewalls, equipos y portal. |
| Ámbito | Clientes que puede ver un usuario (`scope.py`). `None` significa sin filtro, no sin acceso. |
| Proyección del cliente | Lo que se publica explícitamente para el cliente (invariante 3). |
| Trabajo | Tarea periódica de `background_jobs.py`, lanzada por systemd. |
| Aviso de plataforma | `OperationalIssue` sin cliente, visible en «Salud del SOC» para la plataforma. |
| M1, M2… | Mejoras numeradas de la [hoja de ruta](docs/roadmap.md). |
