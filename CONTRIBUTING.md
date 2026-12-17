# Contribuir al Centro SOC

## Antes de modificar

1. Leer [AGENTS.md](AGENTS.md) (invariantes), [CLAUDE.md](CLAUDE.md) (estructura y reglas del equipo) y el [traspaso](docs/handoff.md).
2. Comprobar `git status`, rama y remoto; obtener los cambios remotos. Crear la rama a partir de la versión que realmente contiene el proyecto.
3. Reproducir el problema con datos anonimizados en desarrollo. Identificar el ámbito: permisos, eventos, conectores, comunicaciones, operación o interfaz.
4. Describir el criterio de aceptación y los efectos sobre datos existentes. Para una funcionalidad nueva, escribirlo en su [spec](docs/specs/README.md). No incorporar una funcionalidad futura como si estuviera desplegada.
5. Crear la rama desde `main` (que refleja lo desplegado) con el nombre `<área>/<tema>` en español: `producto/epss`, `equipos/vulnerabilidades`, `docs/claude-md`.

## Durante el cambio

- Seguir la estructura existente; no sustituir el framework ni añadir infraestructura sin una necesidad de la tarea.
- Cambios de esquema: modificar modelos, generar una migración nueva, revisar defaults/constraints e investigar su efecto sobre registros históricos. No editar migraciones ya aplicadas.
- Nuevos parsers: añadir muestra anonimizada, probar acciones, severidad, familia, propiedad y coherencia entre evidencia/informe/mapa/aviso.
- Nuevas vistas/JSON/descargas: comprobar usuario sin permiso, cliente ajeno, rol de consulta, MFA y objetos relacionados de otro cliente. Un enlace oculto no constituye autorización.
- Nuevos procesos: timeout, límite de respuesta, reintento, idempotencia, checkpoint durable, estado visible y datos sensibles redactados.
- Frontend: conservar navegación, marca, accesibilidad y comportamiento de movimiento reducido. No introducir datos técnicos en un flujo de cliente sin necesidad.

## Antes del commit

Ejecutar las pruebas relevantes de [testing.md](docs/testing.md); comprobar migraciones y `git diff --check`. Regenerar las referencias si procede. Revisar `git diff --cached` y la lista de archivos para excluir datos y secretos. El verificador de documentación no sustituye una revisión de seguridad.

## Entrega

Subir la rama sin `--force`. La descripción debe incluir motivo, cambios, pruebas con resultados reales, migraciones, reversión y límites. La integración continua (`.github/workflows/ci.yml`) ejecuta pruebas, migraciones `--check`, referencias, documentación y shellcheck en cada push y pull request; no hay despliegue continuo. No afirmar que una comprobación fue automática si se ejecutó manualmente o fuera de esa lista. Publicar código no implica desplegarlo. Mantener [handoff.md](docs/handoff.md) y la hoja de ruta al cerrar una entrega. Cada entrega añade su fila a [changelog.md](docs/changelog.md) y actualiza [pending.md](docs/pending.md) en el mismo pull request.

### Commits y pull requests

- **Commits:** título en español que describe el resultado («Barrido retrospectivo de indicadores y MISP como fuente (M2)») y cuerpo con el porqué.
- **Un tema por pull request.** Descripción con cuatro apartados: **Qué cambia**, **Pruebas** (con resultados reales), **Límites** y **Despliegue** (migraciones y pasos manuales).
- **CI en verde** antes de integrar: SQLite, PostgreSQL y Playwright. Ruff no está en la CI: se pasa antes del commit (`ruff check --select F,E9,B --ignore B904,B905,B007` sobre `core/`, sin `models.py` ni `test_*`).

### Documentación de cada entrega

En el mismo pull request:
- siempre, [changelog.md](docs/changelog.md) (fila «En rama») y [pending.md](docs/pending.md);
- [capacidades.md](docs/capacidades.md), si cambia lo que el producto hace;
- la guía del área: [operación](docs/operations.md), [integraciones](docs/integrations.md), [seguridad](docs/security.md) (algo sale hacia fuera o cambia un control), [arquitectura](docs/architecture.md) (destino externo nuevo) o [guía de uso](docs/user-guide.md) (lo ve el cliente);
- la [hoja de ruta](docs/roadmap.md) y la [spec](docs/specs/README.md), si se cierra o se abre una mejora;
- las referencias generadas: `python docs/tools/generate_reference.py`.

Estilo: español llano, frases cortas, listas, fechas `dd/mm/aaaa`, enlaces relativos con anclas válidas. Documentar los límites y lo que no se ha probado.

### Despliegue y `main`

- Despliega el responsable de producción: integra la rama y ejecuta `deploy/update.sh`.
- Solo tras su confirmación se avanza `main` por avance rápido hasta lo desplegado y la fila del registro pasa a «Desplegado (confirmado dd/mm)».
- Estados que no se confunden: implementado → probado en el repositorio → desplegado → validado en una sede o con un cliente real.
