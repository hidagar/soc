# Specs: qué se va a construir

Una spec describe una funcionalidad **antes** de programarla: el problema, qué se entrega, cómo se sabe que está terminada y qué riesgos toca. Es el acuerdo entre quien la pide y quien la desarrolla. No describe el código, que se documenta en las guías de `docs/` al entregarlo.

## Cuándo se escribe

- Toda mejora de la [hoja de ruta](../roadmap.md) (M12, M13…) y toda funcionalidad que añada un modelo, una página, un trabajo o una conexión hacia fuera.
- No hace falta para correcciones, ajustes de textos o cambios pequeños: basta el pull request.

## Flujo

1. Copiar la [plantilla](plantilla.md) como `docs/specs/<código>-<tema>.md` (por ejemplo, `m12-dominios-parecidos.md`) y rellenarla.
2. Revisarla con el responsable del producto. Las decisiones abiertas se cierran antes de programar.
3. Desarrollar en una rama propia. El pull request enlaza la spec.
4. Al entregar, actualizar el estado de la spec y anotar lo que cambió respecto a lo previsto. El detalle técnico va a la guía del área (operación, integraciones, seguridad…), no a la spec.

## Estados

`Borrador` → `Acordada` → `En desarrollo (#PR)` → `Entregada (#PR)` → `Desplegada (dd/mm)`. Una spec descartada se marca `Descartada` con el motivo; no se borra.

## Specs

| Código | Spec | Estado |
|---|---|---|
| M22 | [Migración a Wazuh 5](m22-migracion-wazuh-5.md) | En desarrollo (#139 a #164): falta Windows en 22.5 y el actualizador de 5.0.x |
| M23 | [Portal y Wazuh en dos máquinas](m23-separacion-portal-wazuh.md) | Entregada (#151 a #164): falta el cambio en producción |

Las mejoras M1 a M11 se definieron en la tabla de la [hoja de ruta](../roadmap.md), antes de existir esta carpeta.
