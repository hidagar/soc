# Decisiones de diseño y deuda

Decisiones observables, no aprobación de cambios futuros.

| Decisión | Motivo / consecuencia |
|---|---|
| Django y templates | Portal único sin toolchain Node; las fronteras de dominio importan dentro de `core`. |
| Wazuh analizador | Portal interpreta/proyecta y opera; no duplica cada pantalla del fabricante. |
| Scope y propiedad temporal | Evita transferir histórico al dueño actual; públicos/workers autorizan explícitamente. |
| Reader separado de mTLS admin | Leer no concede aprovisionamiento de índices/roles. |
| Jobs systemd | Locks, límites y fallos independientes sin Celery/Redis; dispatcher correcto no acredita finalización. |
| Bandeja cifrada antes de 202 | Persistencia verificada antes de retirar lote local. |
| Motor nativo privado | Recibo por mensaje sin archivo global ni cambio de Filebeat; mantener proceso, DB y perfil adicionales. |
| ID/create estable y verificación | HTTP correcto puede no dejar documento; dedup de portal no equivale a correlación exactamente una vez. |
| Revisar v1 ambiguo | UDP pudo llegar; no inventar ACK antiguo. |
| Invitación | Usuario elige contraseña; enlace de un uso resistente a lectura por escáner. |
| Correo con enlace | Formato acordado con descarga web; firma no implica snapshot inmutable. |
| SQLite actual | Reservas/ensayos de concurrencia; PostgreSQL y su recuperación son bloque 4. |
| CrowdSec/VictoriaLogs condicionados | CTI/piloto pueden aportar contexto; no corrigen por sí solos ingesta/aislamiento ni están desplegados como 3B. |
| Multiempresa en una sola base (29/11) | Cada empresa ve solo sus clientes por el mismo ámbito de cliente; lo de toda la instalación queda para la plataforma. Más simple de operar que una base por empresa, a cambio de vigilar cada vista nueva (invariante 1). |
| Licencia que no detiene la vigilancia (30/11) | Un módulo fuera de licencia oculta sus páginas, pero las listas servidas, la vigilancia y los avisos configurados siguen: nunca se deja a un cliente sin protección por un vencimiento. |
| Integraciones: lo mínimo y sin redirecciones | Cada servicio externo recibe solo lo necesario, por HTTPS verificado y sin seguir redirecciones (`_NoRedirect` o conexión fijada a la IP comprobada): urllib reenviaría las cabeceras con la clave a la dirección nueva. VirusTotal lo seguía y se corrigió en la revisión del 10/12. |
| Acciones activas solo con autorización (09/12) | La superficie externa no conecta con nada del cliente sin su autorización registrada, de 12 meses como mucho y revocable. |
| Borradores, no acciones (09/12) | El asistente de IA, los planes y la guardia proponen o avisan; una persona decide. Ninguna acción automática sobre clientes ni equipos. IA en pausa por decisión del 10/12. |
| Clave de terceros por empresa (09–10/12) | MISP, VirusTotal y la aplicación de Microsoft 365 son de cada empresa: el uso y la licencia son suyos, no de la plataforma. |

## Deuda visible

- Migración de producción a PostgreSQL (el código y la CI ya lo soportan).
- Corpus real de eventos ampliado por fabricante.
- Rotación versionada de `SECRET_KEY` (la de los conectores ya tiene recifrado en `core/key_rotation.py`).
- Piloto de relay y recuperación de la VM con RPO y RTO medidos.
- Instalador ensayado en una VM limpia (instalación completa, demostración y `update.sh --paquete`).
- Rutas fijas y utilidades históricas en `deploy/`: no son herramientas genéricas.

Resuelto desde el 20/10: integración continua (SQLite, PostgreSQL y navegador), versiones firmadas, informes inmutables con rectificación, plazos de atención y conversaciones con el cliente, y anclaje externo de la auditoría.

Cambiar una decisión requiere plan de migración, pruebas, efectos operativos y actualización de [traspaso](handoff.md)/[roadmap](roadmap.md), sin reescribir la historia.
