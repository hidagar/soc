---
name: desplegado
description: Registra que el responsable de producción ha desplegado una o varias ramas del Centro SOC, avanza main en GitHub por avance rápido hasta lo desplegado y actualiza el registro de cambios, el traspaso, capacidades y pendientes. Solo cuando el responsable lo confirma de forma expresa.
argument-hint: "[número de PR o rama desplegada, p. ej. 134 o producto/epss]"
disable-model-invocation: true
---

# Despliegue confirmado

El responsable confirma que **$ARGUMENTS** está desplegado en producción. Esta skill **no despliega nada**, no se conecta al servidor y no ejecuta `deploy/update.sh`: registra lo que ya se hizo y avanza `main` en GitHub para que refleje producción.

## Pasos

1. **Identificar la rama.**
   - `git fetch origin`.
   - Si el argumento es un número de PR: `gh api repos/<owner>/<repo>/pulls/<n> --jq '.head.ref + " " + .head.sha + " " + .state'` (owner y repo, del remoto `origin`; usar la API REST, no `gh pr view`).
   - Si no se dio argumento, preguntar qué rama o PR se desplegó. No suponerlo.
2. **Comprobar qué se instaló.**
   - `git log --oneline origin/main..origin/<rama>`: lo que entra en `main`. Si una rama se apoya en otra (PR apilados), se registran todos los PR que contiene.
   - Si la rama recibió commits después del despliegue, o hay cualquier duda, pedir al responsable la salida de `cat /srv/soc-portal/.deployed-commit` en el servidor y usar **ese** commit.
3. **Comprobar el avance rápido:** `git merge-base --is-ancestor origin/main <commit>`. Si falla, **parar**: `main` tiene commits que no están en lo desplegado. Explicarlo y no forzar nada.
4. **Avanzar `main`:** `git push origin <commit>:refs/heads/main`, con hasta 4 reintentos (esperas de 2, 4, 8 y 16 s) si falla la red. Nunca `--force`. Comprobar después con `git fetch origin && git rev-parse --short origin/main`.
5. **Actualizar los registros** (fecha de hoy, `dd/mm`), en la rama de la próxima entrega si hay una abierta; si no, en una rama nueva `docs/despliegue-<dd-mm>` con su PR:
   - `docs/changelog.md`: el estado de cada fila desplegada pasa de «En rama» o «En `main` (dd/mm), sin desplegar» a «Desplegado (confirmado dd/mm)»; la línea «`main` a dd/mm/aaaa: …» empieza por el commit nuevo con sus PR, y lo anterior queda detrás («Antes, …»).
   - `docs/handoff.md`: la línea «Ramas» con el commit de `main`, el PR y la última migración; la fecha de «Estado actual».
   - `docs/capacidades.md`: cada «En rama (#N)» o «En `main`, sin desplegar (#N)» pasa a su estado real: «En producción», «Desplegado, sin validar en real» o «Falta configurar». Si no está claro cuál, preguntar.
   - `docs/pending.md` y `docs/roadmap.md`: lo que figuraba «en rama (#N)» o «en `main` sin desplegar (#N)» pasa a «desplegado (#N)», conservando los pasos del usuario que sigan pendientes.
   - `docs/specs/README.md`: las specs entregadas en esos PR pasan a «Desplegada (dd/mm)».
6. **Siguiente despliegue:** si queda otra rama lista, darle al responsable el comando para el servidor, como root:

   ```sh
   cd /home/ibred/soc && runuser -u ibred -- git checkout main && runuser -u ibred -- git pull --ff-only origin main && runuser -u ibred -- git fetch origin && runuser -u ibred -- git merge --ff-only origin/<rama> && deploy/update.sh
   ```

   Indicar si la rama trae migraciones (`git diff --name-only origin/main..origin/<rama> -- core/migrations`) y los pasos manuales de su PR.
7. **Informar:** commit al que apunta `main`, PR registrados como desplegados, archivos de documentación cambiados y, si existe, el siguiente comando de despliegue.

## Reglas

- Solo con confirmación expresa del responsable, en este momento. Un PR aprobado o con la CI en verde no está desplegado.
- Una confirmación vale para lo que nombra: no avanzar `main` más allá de lo desplegado.
- No ejecutar nada en el servidor ni pedir secretos.
