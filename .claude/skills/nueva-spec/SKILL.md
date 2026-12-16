---
name: nueva-spec
description: Escribe la spec de una funcionalidad del Centro SOC antes de programarla, a partir de la hoja de ruta (M12, M13…) o de una petición nueva. Usar cuando se pida preparar, definir o especificar una mejora, o antes de empezar una funcionalidad que añada un modelo, una página, un trabajo o una conexión hacia fuera.
argument-hint: "[código de la hoja de ruta, p. ej. M12, o descripción breve]"
---

# Nueva spec

Prepara `docs/specs/<código>-<tema>.md` para **$ARGUMENTS**. Solo se escribe la spec: no se toca código, ni se crean migraciones, ni se abre una rama de desarrollo.

## Pasos

1. **Situar la petición.**
   - Si es un código (M12…), leer su fila en `docs/roadmap.md`: entrega, tamaño y **criterio para cerrarla**. El criterio pasa a la spec tal cual, como base de los criterios de aceptación.
   - Si es una petición nueva, asignarle código `S-<tema>` y anotarlo en «Decisiones abiertas» para que el responsable decida si entra en la hoja de ruta.
   - Leer `docs/specs/README.md` y comprobar que no existe ya una spec del tema.
2. **Leer lo que ya existe** antes de proponer nada:
   - `docs/capacidades.md` y `docs/pending.md`: qué hay hecho y qué se pidió antes sobre el tema;
   - la guía del área (`docs/operations.md`, `docs/integrations.md`…) y el código relacionado (`docs/reference/modules.md` para localizarlo);
   - la entrega más parecida ya hecha, como modelo de patrón (por ejemplo, VirusTotal o EPSS para una consulta externa; superficie externa para algo que necesita autorización del cliente).
3. **Copiar `docs/specs/plantilla.md`** a `docs/specs/<código-en-minúsculas>-<tema>.md` y rellenarla. En cada apartado, contestar de forma concreta las preguntas que siempre importan en este proyecto:
   - **Datos:** de quién es cada dato (cliente, empresa o plataforma), qué modelo lo guarda, si lleva `ScopedManager`, cuánto se conserva y qué pasa con los datos existentes.
   - **Seguridad:** permiso (`manage_operations`, `manage_connections`…), qué acciones piden MFA reciente, si es de la empresa (`tenant_wide`) o de toda la instalación (`platform_access`).
   - **Qué sale hacia fuera:** destino exacto, qué se envía y qué nunca; HTTPS verificado y sin redirecciones; límites de cupo o licencia del tercero.
   - **Invariantes de AGENTS.md afectadas**, una por una, y cómo se respetan. Revisar siempre la 3 (proyección del cliente), la 4 (sin dato no es «correcto»), la 5 (lectura incompleta) y la 6 (sin duplicados al repetir).
   - **Cómo se muestra lo que falta:** «sin dato», «no comprobado» o «desconocido», nunca 0 ni «limpio».
   - **Cliente:** si ve algo, qué exactamente y con qué texto en lenguaje llano; si es nada, decirlo.
   - **Pasos del usuario:** licencias, claves, accesos de red o pilotos que no se hacen desde el código.
   - **Pruebas previstas:** normal, dato ausente, aislamiento entre clientes y empresas, errores del tercero y repetición.
4. **Decisiones abiertas:** listar todo lo que no se puede decidir sin el responsable (alcance, umbrales, coste de un servicio, textos legales). Cada una con la opción recomendada y por qué.
5. **Registrar:** añadir la fila a la tabla de `docs/specs/README.md` con estado `Borrador`, y, si es una mejora de la hoja de ruta, enlazar la spec desde su fila en `docs/roadmap.md`.
6. **Informar:** resumen de la spec en cinco líneas, las decisiones abiertas como preguntas concretas y la ruta del archivo. La spec no pasa a `Acordada` hasta que el responsable responda.

## Reglas

- Español llano, frases cortas y listas. Fechas `dd/mm/aaaa`.
- Una spec dice **qué** y **por qué**, no cómo se programa: sin fragmentos de código. Los nombres de modelos o módulos solo como orientación.
- No inventar capacidades de terceros: si una API o licencia no se ha comprobado, ponerlo en «Decisiones abiertas» o «Dependencias».
- Tamaño razonable: si la spec no cabe en dos pantallas, proponer dividir la mejora en entregas.
