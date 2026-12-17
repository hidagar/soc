---
name: entrega
description: Cierra una entrega del Centro SOC y abre su pull request. Ejecuta todas las comprobaciones, revisa el diff contra las invariantes y la lista de comprobación de vistas, comprueba la documentación de la entrega (registro de cambios, pendientes, capacidades, guía del área) y abre el PR con sus cuatro apartados. Usar cuando el código de una tarea esté terminado y haya que prepararlo para revisión.
argument-hint: "[etiquetas de pruebas dirigidas, p. ej. core.test_epss]"
---

# Entrega

Prepara para revisión la rama actual. Las pruebas dirigidas son **$ARGUMENTS** (si no se dieron, deducirlas de los archivos cambiados: `core/<tema>.py` → `core.test_<tema>`).

## 1. Situación

- `git fetch origin`, rama actual (no `main`) y `git status`. Si hay archivos sin seguimiento, decidir uno a uno: nunca subir `data/`, `.env`, bases, registros, capturas, `.coverage` ni arneses temporales (`core/test_zz_*`).
- Comprobar que la rama parte de `origin/main` o de una rama pendiente que se indique en el PR.
- Si la entrega tiene spec en `docs/specs/`, leerla: los criterios de aceptación son la lista que hay que cumplir.

## 2. Comprobaciones

Ejecutar desde la raíz:

```sh
bash .claude/skills/entrega/comprobar.sh $ARGUMENTS
```

Ejecuta las pruebas dirigidas, la batería completa, las migraciones, las referencias, los enlaces y las anclas de la documentación, ruff, `git diff --check` y la revisión automática del diff. Al final muestra un resumen con lo que falló.

- Si cambiaron rutas, modelos, trabajos o configuración y fallan las referencias: `python docs/tools/generate_reference.py` y repetir.
- Un fallo no se oculta ni se «arregla» relajando la prueba: se corrige la causa o se informa en el PR con su salida.

## 3. Revisión del diff

`revisar_diff.py` (incluido en las comprobaciones) señala patrones de riesgo. Cada aviso se revisa a mano y se corrige o se justifica. Además, leer el diff completo (`git diff origin/main...`) contra:

- **Vistas** ([lista de comprobación](../../../docs/development.md#vistas)): `login_required`, `never_cache`, métodos, permiso, ámbito y empresa, MFA reciente, POST con auditoría, licencia (`VIEW_MODULES`).
- **Invariantes de AGENTS.md:**
  - nada de otro cliente ni de otra empresa, tampoco por JSON, PDF o enlaces;
  - el portal solo recibe lo publicable;
  - «sin dato» nunca se muestra como 0 ni «correcto»;
  - una lectura incompleta no avanza nada;
  - repetir no duplica evidencias, contadores, avisos ni correos.
- **Pruebas:** cubren lo que pide [funcionalidad nueva](../../../docs/testing.md#funcionalidad-nueva), no salen a Internet y **fallan sin el cambio** (si hay duda, comprobarlo con `git stash` del código).
- **Pantallas:** si cambió alguna, capturas con `/capturas` a 1366 y 390 px.

## 4. Documentación de la entrega

Comprobar, y completar si falta ([qué actualizar](../../../CONTRIBUTING.md#documentación-de-cada-entrega)):
- `docs/changelog.md`: fila nueva arriba de la primera tabla con fecha, enlace al PR (número previsto, ver paso 5), resumen en negrita, migración y estado «En rama».
- `docs/pending.md`: quitar lo que se cierra; añadir lo que queda, separando lo del usuario y lo de código.
- `docs/capacidades.md`, la guía del área, `docs/security.md` y `docs/architecture.md` si algo sale hacia fuera, la guía de uso si lo ve el cliente, `docs/roadmap.md` y la spec.
- Cada cifra del texto (pruebas, puntos corregidos…) se comprueba contra la salida real, no de memoria.

## 5. Pull request

1. Número previsto: `gh api "repos/<owner>/<repo>/issues?state=all&per_page=1&sort=created&direction=desc" --jq '.[0].number'` + 1. Usarlo en el registro de cambios antes del commit.
2. Commit con título en español que describa el resultado y cuerpo con el porqué. `git push -u origin <rama>` (reintentar si falla la red; nunca `--force`).
3. Escribir el cuerpo en un archivo temporal con estos apartados:
   - **Qué cambia:** qué recibe el equipo y el cliente, migraciones, documentación.
   - **Pruebas:** pruebas nuevas y qué demuestran; resultado real de la batería («N pruebas OK, M omitidas») y del resto de comprobaciones; capturas hechas.
   - **Límites:** lo no probado (API real, sede real) y lo que no hace.
   - **Despliegue:** migraciones y pasos manuales; «ninguno» si es solo documentación.
4. Crear el PR con la API REST: `gh api repos/<owner>/<repo>/pulls -f title='…' -f head='<rama>' -f base=main -F body=@<archivo>`. Comprobar que el número coincide con el previsto; si no, corregir el registro de cambios.
5. Esperar la CI (SQLite, PostgreSQL y Playwright) consultando `gh api repos/<owner>/<repo>/commits/<sha>/check-runs`. Si algo falla, leer el registro, corregir y volver al paso 2.

## 6. Informe final

Qué cambia, pruebas con su resultado, límites y pendientes (usuario / código), y el enlace al PR. Dejar claro que está **en rama**: ni desplegado ni validado en real. Para registrar el despliegue cuando el responsable lo confirme, `/desplegado`.
