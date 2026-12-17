# Desarrollo local

## Requisitos y aislamiento

Python 3.12 o superior para desarrollo; la entrega Linux se comprobó con 3.14. Dependencias fijadas en `requirements.txt`. No se necesita Node ni un bundler para la interfaz actual. Algunos comandos solo funcionan en Linux/root y algunas pruebas necesitan Wazuh real.

Trabajar con una base vacía o fixtures anonimizadas. No copiar `portal.env`, bases ni secretos de producción para hacer funcionar el entorno. No usar el dominio real como destino de pruebas de envío.

## Linux / macOS: aplicación web

Desde la raíz del checkout que contiene `manage.py`:

```sh
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
mkdir -p data
export SOC_PORTAL_DEBUG=1
python manage.py migrate
python manage.py createsuperuser --username developer --email developer@example.test
python manage.py runserver 127.0.0.1:8000
```

Abrir `http://127.0.0.1:8000/login/`. Iniciar sesión con el correo. El primer acceso protegido pedirá configurar MFA si está habilitado. El modo DEBUG permite HTTP local; nunca publicarlo.

## PowerShell

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
New-Item -ItemType Directory -Force data | Out-Null
$env:SOC_PORTAL_DEBUG = "1"
python manage.py migrate
python manage.py createsuperuser --username developer --email developer@example.test
python manage.py runserver 127.0.0.1:8000
```

Si la política de ejecución impide activar el entorno, invocar su `python.exe` directamente; no hace falta cambiar la política global del equipo.

## Configuración local

Django no carga `.env` automáticamente: lee el entorno del proceso. [.env.example](../.env.example) describe una configuración de servidor que debe completarse con valores privados; no se debe importar sin revisar en un entorno de desarrollo.

Para probar conectores se necesitan claves de cifrado específicas de desarrollo y servicios simulados o equipos de laboratorio. Generar claves Fernet nuevas cuando proceda, guardarlas fuera de Git y no confundir la clave de cifrado local con la clave API del fabricante. No activar MailSettings ni importar destinatarios reales. `SOC_REPORT_EMAIL_BACKEND` por sí solo no anula el envío directo por la API de SendGrid.

## Comprobaciones rápidas

```sh
SOC_PORTAL_DEBUG=1 python manage.py check
SOC_PORTAL_DEBUG=1 python manage.py makemigrations --check --dry-run
SOC_PORTAL_DEBUG=1 SOC_PORTAL_MFA_REQUIRED=0 python manage.py test core.test_wazuh_delivery
python docs/tools/generate_reference.py --check
```

En PowerShell usar variables `$env:` y después invocar Python. Para la batería completa y los ensayos separados, ver [testing.md](testing.md).

## Trabajar con datos y migraciones

Crear `data/` antes de migrar; está excluido de Git. No cambiar una migración aplicada. Los nuevos modelos deben quedar importados por `core/models.py` para que Django los registre. Revisar `.clean()`, relaciones, ScopedManager y propiedad histórica además de generar el archivo de migración. Las señales de `core/apps.py` sincronizan roles tras migrar y capturan cambios de propiedad en operaciones de modelos.

No ejecutar los comandos de monitorización de producción para poblar una demo local: pueden llamar servicios, APIs, correo e indexador. Preparar fixtures con propósito explícito y usar mocks en pruebas.

## Convenciones del código

### Dónde va cada pieza

Una funcionalidad nueva sigue el patrón de las últimas entregas (por ejemplo, VirusTotal: `virustotal.py`, `virustotal_models.py`, `virustotal_views.py`, `test_virustotal.py`). La estructura general del repositorio está en [arquitectura](architecture.md#estructura).

| Pieza | Dónde | Regla |
|---|---|---|
| Lógica | `core/<tema>.py` | Docstring de módulo en español: qué hace, qué no, qué sale hacia fuera y qué invariantes toca. Sin dependencias de `request` salvo en las vistas. |
| Modelos | `core/<tema>_models.py` | Importarlos en `core/models.py`, o Django no los registra. Con datos de un cliente: `objects = ScopedManager()` y `customer_lookup`. |
| Migración | `core/migrations/NNNN_<tema>.py` | Generada con `makemigrations` y revisada a mano: defaults, restricciones y efecto en los registros existentes. |
| Vistas | `core/<tema>_views.py` | Ver «Vistas» más abajo. |
| Rutas | `core/urls.py` | Con `name=`; las del cliente, bajo `/cliente/`. |
| Plantillas | `templates/<pagina>.html`, `templates/customer_<pagina>.html`, `templates/partials/` | Heredan de `base.html` (SOC) o `customer_report_base.html` (cliente). Reglas en [interfaz](frontend.md#reglas-de-experiencia-de-usuario). |
| Trabajo periódico | `core/background_jobs.py` (`JOBS` y `execute`) | Intervalo y etiqueta en `JOBS`; la función `run()` vive en el módulo del tema. |
| Licencia | `core/licensing.py` (`MODULES`, `VIEW_MODULES`) | Toda página de un módulo contratable se asocia a su módulo. |
| Pruebas | `core/test_<tema>.py` | Ver [pruebas](testing.md#funcionalidad-nueva). |

Las importaciones de otros módulos de `core` dentro de funciones (vistas, trabajos) son el patrón habitual para evitar ciclos.

### Helpers comunes

| Necesidad | Usar |
|---|---|
| Identificador numérico de un formulario o de la URL | `core/request_values.posted_id(request, name)`: devuelve 0 si está mal formado; `int()` directo da un error 500. |
| Cifrar un secreto guardado en la base | `security.encrypt` / `decrypt`, o `chat_alerts.encrypt_target`. Una clave guardada no se vuelve a mostrar. |
| Registrar una acción sensible | `security.audit(action, obj, details, user)`. |
| Aviso de plataforma en «Salud del SOC» | `operations.set_issue(key, title, details=…, now=…)`; se cierra con `OperationalIssue.objects.filter(key=…, active=True).update(active=False, resolved_at=now)`. |
| Escribir estado de un trabajo en SQLite | `WorkerState.reserve(nombre)` dentro de `transaction.atomic()` (invariante 7). |
| HTTP saliente | `urllib` con `build_opener(mail_delivery._NoRedirect())`, `timeout`, tamaño máximo de respuesta y TLS verificado; errores traducidos a una excepción propia, sin volcar la respuesta. |
| Empresa del usuario | `core/tenancy.py`: `tenant_of`, `tenant_wide`, `platform_access`, `active_tenant`. |
| Marca | `branding.get()` en Python; `{% brand %}`, `{% brand_logo %}` y `{% soc_origin %}` en plantillas. |
| Listas grandes en `__in` | Por bloques de 1000 (`CHUNK`), por el límite de parámetros de SQLite. |

### Vistas

Toda vista nueva o modificada:
1. Lleva `@login_required`, `@never_cache` y `@require_http_methods([...])`.
2. Comprueba el permiso con `request.user.has_perm('core.<codename>')` y responde `HttpResponseForbidden` en español.
3. Delimita el ámbito: datos de clientes por `ScopedManager`; lo de toda la empresa, con `tenant_wide`; lo de toda la instalación, con `tenancy.platform_access`. Nunca `_base_manager` sin filtrar por la empresa del usuario.
4. Pide MFA reciente (`security.mfa_fresh`) para claves, autorizaciones del cliente y acciones con efecto fuera del SOC.
5. Usa POST, CSRF y auditoría para todo lo que cambia algo.
6. En el portal, solo la proyección publicable (invariante 3).
7. Si pertenece a un módulo contratable, figura en `VIEW_MODULES`.

## Skills de Claude Code

El repositorio trae cuatro skills en `.claude/skills/`, disponibles para todo el equipo al usar Claude Code en el checkout. Se invocan con `/nombre`; las tres primeras también las puede proponer Claude cuando la tarea encaja.

| Skill | Para qué | Qué hace |
|---|---|---|
| `/nueva-spec M12` | Antes de programar una funcionalidad | Lee la hoja de ruta, lo construido y el código relacionado, y rellena `docs/specs/<código>-<tema>.md` con la [plantilla](specs/plantilla.md): datos, seguridad, qué sale hacia fuera, invariantes, pruebas y decisiones abiertas. No toca código. |
| `/entrega core.test_tema` | Al terminar el código | `comprobar.sh` ejecuta todas las comprobaciones (pruebas, migraciones, referencias, enlaces y anclas, ruff, espacios) y `revisar_diff.py` señala patrones de riesgo (`_base_manager` en vistas, `int()` sobre el formulario, TLS sin verificar, vistas sin `login_required`, marca escrita a mano, migración aplicada modificada…). Después revisa la documentación de la entrega y abre el PR con sus cuatro apartados. |
| `/capturas soc:ruta,cliente:ruta` | Al crear o cambiar una pantalla | Con datos ficticios, captura las páginas a 1366 y 390 px como analista o como cliente y avisa de desbordamiento horizontal, errores de JavaScript o respuestas con error. El arnés temporal se borra solo y está en `.gitignore`. |
| `/desplegado 134` | Cuando el responsable confirma un despliegue | Comprueba el avance rápido, avanza `main` hasta lo desplegado y actualiza el registro de cambios, el traspaso, capacidades, pendientes y specs. Solo se ejecuta si se invoca a mano; no despliega ni toca el servidor. |

Los scripts de `/entrega` y `/capturas` también se pueden ejecutar sin Claude:

```sh
bash .claude/skills/entrega/comprobar.sh core.test_tema
bash .claude/skills/capturas/capturar.sh /tmp/capturas "soc:vulnerabilities,cliente:customer_vulnerabilities"
```

Una skill se cambia por pull request, como el código. Si una regla de una skill contradice AGENTS.md o CLAUDE.md, prevalecen estos.
