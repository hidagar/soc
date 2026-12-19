# Estado y traspaso para continuar el desarrollo

**Fecha del registro: 20/10/2026.** Revalidar antes de operar producción.

> **Estado actual (19/12/2026):**
> - **Qué funciona hoy, por áreas y con su estado:** [qué hace hoy el Centro SOC](capacidades.md).
> - **Cada entrega** con su PR, migración y despliegue: [registro de cambios](changelog.md).
> - **Lo que falta**, con lo primero arriba y separado entre usuario y código: [trabajo pendiente](pending.md).
> - **Ramas:** `main` en GitHub está en `5ba7d77` (#165, migración 0118) desde el 19/12, con permiso del usuario. **Producción sigue en `c2e9714`** (#133, migración 0116; confirmado por el usuario el 10/12). Lo que va entre los dos está en `main` sin desplegar:
>   - las reglas del equipo y las skills (#135, #136);
>   - la evaluación de Wazuh 5 y el actualizador de 4.14 (#137, #138; el script se usó el 17/12 desde el checkout, sin desplegar el portal);
>   - la migración a Wazuh 5 (M22, #139 a #150) y la separación en dos máquinas (M23, #151 a #164), con la migración 0117;
>   - EPSS (M11, #165, que sustituye a #134), con la migración 0118.
>
>   Todo admite Wazuh 4: con `SOC_WAZUH_VERSION=4` lo de Wazuh 5 queda inactivo. El despliegue con `update.sh` aplica las dos migraciones y activa el trabajo EPSS, que sale por HTTPS a `api.first.org`. Hace falta antes del cambio, porque `trasladar_portal --exportar` se ejecuta en `socibred`.
> - **Cambio a Wazuh 5 en dos máquinas (M22 y M23):** todo el código está en `main`. Plan decidido el 19/12, en la [spec de M23](specs/m23-separacion-portal-wazuh.md#plan-del-cambio-s5-con-227):
>   - dos VM nuevas: Wazuh 5 en 172.20.10.20 y el portal en la .21, en una red aislada de Proxmox hasta la ventana;
>   - los datos del portal se trasladan, sin histórico de Wazuh 4;
>   - `socibred` queda parada para volver atrás.
>
>   Siguiente: los pasos del usuario y los ensayos de [pendientes](pending.md), y la [ventana del cambio](deployment.md#ventana-del-cambio).
> - **Desde el 29/11:**
>   - producto vendible: multiempresa (#112 a #114), instalador y primer arranque (#115), licencias (#116), demostración (#117), versiones firmadas (#118), panel central (#119) y datos regionales (#120);
>   - las diez mejoras del servicio de la [hoja de ruta](roadmap.md#actualización-mejoras-del-servicio-a-partir-del-análisis-de-arctic-wolf-30112026), M1 a M10 (#121 a #131).
>
>   Están entregadas en código y desplegadas. Casi todas necesitan un paso del usuario para funcionar (licencias de terceros, configuración, pilotos): está en pendientes. El asistente de IA (M6) está en pausa desde el 10/12.
> - **Revisión de código del 10/12:** hallazgos y correcciones en [seguridad](security.md#revisión-de-código-del-10122026); mejoras nuevas propuestas (M11 a M21) en la [hoja de ruta](roadmap.md#actualización-revisión-del-código-y-nuevas-mejoras-propuestas-10122026).
> - **Wazuh en producción:** 4.14.11 en gestor, indexador y panel, actualizado el 17/12 desde 4.14.8 con `deploy/wazuh/actualizar_4_14.sh`; paquetes retenidos y repositorio desactivado. Wazuh 5 no es compatible sin una migración: [evaluación](wazuh-5.md).
> - **Mantenimiento del 17/12** (comprobado por el usuario): Wazuh 4.14.8 → 4.14.11 con su motor HTTPS resincronizado; actualizaciones de Ubuntu y reinicio con el núcleo 7.0.0-48; CrowdSec 1.8.3; permiso de lectura de vulnerabilidades para `soc_reports_reader`; y CrowdSec sin compartir señales (decisión del 28/11), con la gestión de decisiones de la consola activa y las listas intactas (268 899 decisiones de listas y 83 576 de la comunitaria tras aplicarlo).
> - **Push desde el servidor:** el `git push origin main` del servidor no llega a GitHub desde #92. Hasta arreglarlo, `main` se avanza desde fuera, con permiso del usuario, hasta lo desplegado. Comprobar siempre `git log origin/main` antes de crear una rama.
> - **Desde el 23/11** el SOC vigila también los equipos de los clientes por el agente Wazuh: antivirus, vulnerabilidades, accesos fallidos, configuración segura, integridad de archivos y Linux. Añade además evidencias de cumplimiento NIS2/ENS. Casi todo está desplegado sin validar con un equipo real: las pruebas concretas están en pendientes.
>
> Este archivo conserva el contexto histórico del 20/10.

## Qué hay construido

Aplicación Django de gestión para equipos SOC y clientes: clientes/sedes/firewalls, onboarding guiado, credenciales cifradas, inventario, detecciones e incidentes, tareas, protección y cobertura, exposición, mapa, informes, invitaciones/MFA, SendGrid, auditoría, copias y dashboards Wazuh con acceso mediado por sesión.

La versión importada estaba en `codex/soc-platform-2026-10-20` (commit de importación `5162974`). `main` conservaba entonces únicamente el commit inicial. Comprobar el estado de ramas actual; no trabajar desde una base vacía por asumir otro flujo.

A 20/10/2026, `main` y `codex/soc-platform-2026-10-20` apuntan al mismo commit (`ea038d9`), que incluye la aplicación y la documentación. `main` es la rama base para nuevas ramas de trabajo.

La batería completa tenía 2 fallos en `core/test_grandstream_gcc.py`: las pruebas esperaban la ruta de menú anterior del GCC (`System Settings → System Diagnosis → Syslog`) y el formato `puerto / UDP`, mientras que la plantilla `grandstream_gcc_instructions.html` ya indicaba `Networking → Maintenance → System Diagnostics → Syslog` y `destino:puerto` con `Protocol: UDP`. Se actualizaron las pruebas a la plantilla; la ruta de menú sigue pendiente de confirmar en un GCC real.

`deploy/update.sh` actualiza una instalación existente desde el checkout con copia, migración, comprobación y reversión. Primera ejecución real el 20/10/2026 (commit `56dc235`, sin migraciones nuevas): login HTTP 200 y los 10 timers `soc-*` habilitados reactivados. Los intentos previos revelaron diferencias de la VM respecto a `install.sh`, ya contempladas en el script: `/etc/soc-portal/portal.env` solo legible por root y archivos de root en `staticfiles/`. Un intento interrumpido dejó el portal y los timers parados durante unos minutos.

Antes de ese despliegue, el código instalado coincidía con `main` salvo diferencias de fin de línea y cuatro archivos más antiguos en la VM (plantilla de instrucciones GCC, `deploy/relay/LEEME.md` y dos pruebas); no había cambios de la VM ausentes en Git. El checkout del servidor está en `/home/ibred/soc`. Las unidades instaladas en `/etc/systemd/system` difieren de `deploy/` en 12 archivos (pendiente de revisar si es solo formato o hay ajustes locales).

## Estado comprobado de la entrega anterior

| Área | Situación a la fecha indicada |
|---|---|
| Bloques 1 y 2 | Se registraron correcciones de permisos/publicación, integridad de consultas, propiedad histórica y contrato de interpretación v1. Ver pruebas del repositorio. |
| 3A | Bandeja HTTPS cifrada antes del 202; trabajos independientes; cursores por fuente y métricas operativas. |
| 3B servidor | Desplegado con migración `0046`, motor/DB Wazuh privados, confirmación nativa, create con ID estable y deduplicación en el portal. |
| Ensayos | Batería de 595 pruebas correcta antes del último ajuste de lector; 73 dirigidas después, ensayo concurrente SQLite y ensayo nativo de 260 mensajes/9 lotes/4 alertas. Ensayo systemd con restricciones de producción. No son cifras de capacidad garantizada. |
| Producción | Portal, manager e indexador principales y los dos servicios privados activos en la comprobación; 20 archivos cotejados; trabajo transport sin error; login HTTPS respondía. |
| Primer relay real | **Pendiente**. Cero canales HTTPS configurados en esa comprobación. El usuario descartó por ahora instalar un Linux reenviador en una sede. No reabrir esa instalación como si estuviera aceptada. |
| GitHub | Código subido a la rama de importación y hash remoto comprobado. No equivale a merge ni a despliegue automático. |

Las pruebas del laboratorio usaron base de pruebas e índices temporales separados; no se presentaron fixtures como amenazas reales de clientes.

## Próximo trabajo recomendado

**Bloque 4: base y despliegue preparados para crecimiento.** El código usa SQLite y rutas específicas de la VM. En curso: CI con GitHub Actions (SQLite y PostgreSQL) y base configurable con batería completa y ensayo de escritores concurrentes sobre PostgreSQL ([base de datos](database.md)); eso corrigió también un bloqueo `database is locked` de SQLite en auditoría. También existe `transfer_database` (traslado SQLite→PostgreSQL verificado por filas y huellas, ensayado con datos anonimizados). La versión instalada se ve en «Salud del SOC» y el receptor Syslog es configurable (`SOC_PORTAL_RECEIVER_IP`/`_PORT`). El login se limita también por IP (requiere que el Nginx real envíe `X-Real-IP`; pendiente de comprobar en la VM). `update.sh` copia y revierte también PostgreSQL. `install.sh` es parametrizable (`SOC_INSTALL_ADDRESS`/`_PORT`) e instala el commit de un checkout; la reconstrucción del portal se ensayó en un contenedor limpio. Pendientes: ensayo con una copia de la base real en staging, ensayo de restauración completa de la copia cifrada con PostgreSQL, configuración multiambiente y entrega reproducible.

Secuencia propuesta para quien continúe:

1. Inventariar versión de Python/Wazuh, servicios, esquema, volúmenes y dependencias de la instalación en un registro privado.
2. Preparar staging sin credenciales reales, notificaciones externas ni rutas a equipos de clientes.
3. Hacer configurable la base sin retirar soporte de reversión; revisar JSONField, índices condicionales, fechas y reservas de escritor.
4. Ensayar migración SQLite→PostgreSQL conservando IDs, conteos, relaciones, ámbitos históricos y secretos cifrados. Ajustar secuencias y transacciones; no basta con exportar/importar filas.
5. Adaptar backup/restore y ensayar regreso a una versión compatible. No reutilizar directamente el backup SQLite como respaldo PostgreSQL.
6. Versionar la entrega completa (código, esquema, reglas, servicios, objetos Wazuh y perfil privado), añadir CI y demostrar reconstrucción/rollback en VM aislada.

Cerrar cuando existan evidencias de migración, concurrencia, recuperación, aislamiento y reconstrucción. No cambiar la base de producción solo porque se haya añadido un driver.

**Bloque 5 (parcial):** historial completo de respuestas y revisiones de tareas del cliente (`CustomerTaskEntry`, migración `0048`), reapertura de la acción al reabrir la tarea y pendientes que no desaparecen por volumen. Faltan los SLA de acuse/investigación/resolución y el mantenimiento con motivo y caducidad.

**Bloque 6 (parcial):** versiones publicadas inmutables de los informes semanales (HTML y PDF, `ReportVersion`, migración `0049`) y rectificación que conserva ambas versiones. Faltan cobertura y fecha de corte explícitas, marca común en todas las comunicaciones y preferencias por destinatario.

**Bloque 8 (parcial):** rotación de la bóveda y de las claves de conectores sin perder secretos ni MFA (`SOC_PORTAL_VAULT_KEYS`, listas «nueva,anterior», `rotate_encryption_keys`). No se ha rotado ninguna clave real. Anclaje externo diario de la auditoría por correo, con comprobación automática y manual (`core/audit_anchor.py`, véase [seguridad](security.md)). Faltan rotación de SECRET_KEY/auditoría y recuperación completa de VM; el monitor exterior está implementado y pendiente de configurar su URL.

**Ensayo de actualización de la pila completa (20/10/2026, contenedor):** instalación limpia de `main` (`4351945`, migración 0046) con datos anonimizados (cliente, MFA, tarea respondida y revisada, informe ya enviado), `update.sh` hasta la última rama (0047–0049 aplicadas, historial sembrado desde la respuesta y revisión existentes, portal, tarea, informe y PDF con 200 bajo MFA, versión 1 congelada en el primer acceso) y `--rollback` a 0046 con los datos intactos. No sustituye el ensayo con una copia de la base real.

## Pendientes que siguen abiertos

- Piloto real del canal HTTPS y muestras reales por motor/red/versión, especialmente GCC y ClamAV. La API cloud accesible no acredita amenazas recibidas.
- Zenarmor oficina: exportación Syslog sujeta a licencia/capacidad real; la activación SOHO/Business se dejó pendiente.
- SendGrid: activación del webhook firmado de entrega pendiente por decisión del usuario. Aceptado por SendGrid no significa entregado.
- SLA y conversación/histórico de tareas, publicaciones HTML/PDF inmutables y rectificaciones, matrices de cobertura y pruebas completas de continuidad: bloques 5–8.
- CrowdSec: motor local instalado en la VM con lista comunitaria; reputación combinada listas + API CTI de pago (cupo diario y mensual), página propia y filtro de ruido de fondo. 7A/C2 fase 1 en revisión: listas de bloqueo por cliente con observación, freno de emergencia y plantilla OPNsense; piloto previsto: Conservas Roselló. Recomendador de listas de CrowdSec (Service API) medido con los ataques reales, con suscripción en cola y modo automático opcional. VictoriaLogs: piloto condicional, sin sustituir Wazuh ni dar por cerrada la ingesta.
- Rotación de SECRET_KEY (auditoría y firmas). El anclaje externo ya detecta que se borre el final de la cadena (desde el ancla del día anterior).

## Para retomar sin historia del chat

Leer AGENTS, arquitectura y seguridad; comprobar rama, migraciones y servicios reales; ejecutar pruebas del área; consultar los criterios del roadmap. Registrar hechos nuevos en este archivo. No buscar credenciales en el chat ni reconstruirlas a partir de ejemplos.
