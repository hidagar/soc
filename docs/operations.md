# Operación diaria y trabajos

## Qué revisar

Salud del SOC: servicios, último éxito/duración/reintentos de cada trabajo, cola/antigüedad, fuentes ambiguas y detección verificada. El programador correcto solo prueba que lanzó tareas. API, exportación, recepción y amenaza validada son controles separados.

Con el portal y Wazuh en dos máquinas ([M23](specs/m23-separacion-portal-wazuh.md), S.4), quien opera la plataforma ve la tarjeta «VM de Wazuh».
- **Contenido:** el último informe del servicio del SOC, con lo que aplicó (emisores, VPN, DNS, contenido, usuarios, SSO, clientes, paneles, snapshot), el estado de sus servicios (lista cerrada) y el espacio libre.
- **Informe viejo:** con más de 5 minutos, todo aparece como «Sin dato reciente», nunca como aplicado o activo.
- **Comprobaciones en el portal:** solo los suyos en la propia máquina. Los de Wazuh salen del informe: un aviso crítico por servicio sin activar (`platform:wazuh-vm:<unidad>`) y otro si queda menos del 15 % de espacio. Sin informe, avisa `platform:wazuh-node` y no se da nada por resuelto.

```sh
sudo systemctl is-active soc-portal wazuh-manager wazuh-indexer
sudo systemctl is-active soc-wazuh-https soc-wazuh-https-db soc-https-delivery.timer
sudo systemctl list-timers 'soc-*'
sudo journalctl -u soc-job@transport.service -n 50 --no-pager
```

Journal es información privada: redactar antes de adjuntarlo a un issue. No imprimir entorno ni reader para diagnosticar.

## Monitor exterior

Las comprobaciones de «Salud del SOC» y el correo de operaciones no pueden avisar si cae la VM entera. Para eso:

- **Latido saliente** (recomendado): crear un control en un servicio externo de latidos (p. ej. Healthchecks.io, periodo 5 minutos y gracia 10) y poner su URL en `SOC_PORTAL_HEARTBEAT_URL`. El trabajo `health` la llama cada 5 minutos si el SOC está sano y llama a `<URL>/fail` al momento si no. El servicio externo avisa por correo o móvil cuando la llamada falta o falla. No se envía ningún dato del SOC.
- **Consulta** `GET /healthz/`: sin sesión, responde `200 ok` o `503 revisar`, sin más detalle. Sirve para monitores que consultan (UptimeRobot, el monitor de la red); el proxy público debe dejar pasar esa ruta.

«Sano» significa que el trabajo `health` terminó hace menos de 5 minutos y no hay abierto ninguno de estos fallos: portal, Wazuh manager o indexador detenidos, disco por debajo del 15 %, monitor de avisos urgentes atrasado o **silencio de todos los equipos** (`platform:ingest-silence`, crítico, también por correo). Los avisos menores (IP real, ensayo de recuperación pendiente) no cambian el resultado.

El silencio global se compara con la misma franja horaria de los 7 días anteriores, porque la recepción solo cuenta alertas de Wazuh (varias reglas del SOC son de nivel 0) y de noche puede pasar una hora sin nada sin que falle nada. Se avisa si pasa una **hora completa sin ningún evento** que esos 7 días siempre tuvo al menos 10; antes, a los **30 minutos** si a esas horas siempre llegan más de 60 por hora; y siempre a las **24 horas**. Sin una semana de historia, a las 6 horas. Hasta la versión de octubre de 2026 el umbral era fijo de 30 minutos y podía dar avisos críticos falsos de madrugada.

## Resumen y portal

- «Requiere atención» incluye **Fallos de la plataforma del SOC** (copias, disco, servicios, recepción global, cadena de auditoría) para el personal con acceso global; antes solo contaba los problemas de equipos, y justo los más graves no aparecían.
- Gunicorn arranca con `deploy/gunicorn.conf.py`: 2 procesos con 8 hilos cada uno. Con procesos de un solo hilo, dos acciones lentas a la vez (UniFi, CrowdSec, OPNsense) dejaban sin atender la ingesta HTTPS y las descargas de las listas de bloqueo, que llegan a este mismo servicio (medido: el login esperaba 15 s con cuatro peticiones lentas en curso; ahora 0,14 s). Nginx sigue cortando la respuesta al navegador a los 30 s, pero la operación termina.

## Plazos de atención (SLA)

Administración → «Plazos de atención» (acceso a todos los clientes de la empresa y permiso de operaciones; cada empresa tiene sus plazos, su horario y sus objetivos generales, y una empresa nueva empieza con los plazos desactivados) fija, por gravedad, tres objetivos desde que el caso entra en el SOC: **acuse** (alguien lo asume, se le asigna responsable o pasa a investigación), **diagnóstico** (primer avance documentado: nota, acción, tarea para el cliente o comprobación de la guía) y **resolución**. Valores iniciales:

| Gravedad | Acuse | Diagnóstico | Resolución |
|---|---|---|---|
| Crítica | 15 min | 1 h | 1 d |
| Alta | 30 min | 4 h | 3 d |
| Media | 4 h | 1 d | 7 d |
| Baja | 1 d | 3 d | 30 d |

- Cada cliente puede tener plazos propios (un contrato con otros tiempos); lo que se deja en blanco usa el global.
- Vienen **desactivados**. Al activarlos solo cuentan los casos que entran desde ese momento: los abiertos antes no se marcan como vencidos.
- Reloj continuo (24x7). No se detiene mientras se espera al cliente; el horario laboral y la pausa por espera quedan para una fase posterior.
- Cada hito se guarda la primera vez que ocurre (`Incident.acknowledged_at`, `investigated_at`, `resolved_at`). Un caso resuelto cuenta el acuse y el diagnóstico como hechos al resolverse si no se registraron antes.
- **Escalado** (trabajo «Avisos operativos», cada minuto): al vencer un plazo se anota una vez en el historial del caso (`sla_breaches`) y en la auditoría, y se abre el aviso `sla:<caso>:<hito>` en «Salud del SOC». Con gravedad alta o crítica es crítico y llega por correo de operaciones a los 5 minutos. El aviso se cierra al cumplirse el hito; la constancia del vencimiento queda en el caso.
- Dónde se ve: indicador y cola «Plazo vencido o próximo» (queda menos de una cuarta parte del plazo) y columna «Plazo» en la bandeja; panel «Plazos de atención» en la ficha; fila «Incidencias con plazo de atención vencido» en el resumen.

El mantenimiento de un equipo exige motivo y dura como máximo 30 días; el motivo aparece en «Salud del SOC».

### Pausa por espera del cliente (incidencias)

Opcional, en «Plazos de atención» («Pausar la resolución mientras el cliente tenga una actuación pendiente de su parte»).

- Una incidencia **espera al cliente** mientras tiene una actuación publicada en su portal en estado «Pendiente» o «Requiere más información». Las actuaciones sin publicar no cuentan.
- Mientras espera, el plazo de **resolución** se detiene y se muestra «En pausa: esperando al cliente». El acuse y el diagnóstico no se pausan: son solo del SOC.
- Al responder el cliente (o resolverse el caso), la espera se suma y el plazo se alarga ese tiempo, en minutos de jornada si hay horario laboral.
- Lo anota `sla.sync_waiting`, que el trabajo de avisos ejecuta cada minuto: la precisión es de un minuto.
- Si un plazo de resolución ya estaba vencido, el aviso se retira mientras dura la pausa; el vencimiento registrado en el caso no se borra.

### Horario laboral

`core/business_hours.py`. Se configura en «Plazos de atención › Horario laboral»: días de la semana, inicio y fin de la jornada (hora local del portal) y festivos.

- Con él activado, un plazo de «8 h» son ocho horas de jornada. Ejemplo: enviado un viernes a las 17:00, con jornada de 8:00 a 18:00, vence el lunes a las 15:00.
- **Se aplica siempre** a las solicitudes normales de clientes.
- **Opcional:** a las solicitudes urgentes y sospechas de incidente, y a las incidencias de gravedad media y baja.
- **Nunca** a las incidencias de gravedad alta y crítica: cuentan las 24 horas.
- La espera del cliente se descuenta en minutos de jornada (`waited_work_minutes`).
- «Vence pronto» se calcula con el tiempo de jornada que queda.
- Cambiar el horario recalcula los plazos abiertos. Los vencimientos ya registrados no se borran, pero su aviso se retira si con el horario nuevo el plazo ya no está vencido.
- Límite: un solo horario para todos los clientes; no hay guardias ni jornadas partidas.
- La pausa de las incidencias descuenta la espera con el horario vigente cuando termina.

## Conservación de datos

El trabajo horario `housekeeping` borra, por bloques y con un minuto como máximo por ejecución, las detecciones sin incidencia y los contadores por hora más antiguos que «Retención de evidencias» (Copias y recuperación, 90 días por defecto) y los intentos de acceso de más de un día (`core/retention.py`; último resultado en `WorkerState` «retention»). Antes solo se hacía al final de una copia correcta: con copias fallidas la base crecía sin límite, y un borrado de golpe retenía el escritor de SQLite.

Además borra los registros operativos que crecían sin límite. Los plazos son constantes en `core/retention.py`; para cambiarlos hay que tocar ese archivo y esta tabla.

| Registro | Se borra | Motivo |
|---|---|---|
| Avisos por Teams y Telegram (`ChatNotice`) | terminados, con más de 365 días | Es el registro de envío; el aviso urgente se conserva por su lado. Los pendientes o en envío no se tocan. |
| Caídas de Internet (`ConnectivityEvent`) | más de 400 días | La línea de tiempo llega a 365 días y el informe mensual mira el mes anterior. |
| Solicitudes de clientes resueltas, con su conversación | resueltas hace más de 730 días | Las abiertas no se tocan; una incidencia enlazada se conserva. |
| Propuestas de política «Ya no aplica» | sin cambios en 180 días | Ya no se muestran a nadie. |
| Consultas de contexto de Q-Feeds (`ThreatIntelLookup`) | más de 90 días, salvo las que están en cola | Son una caché; se pueden repetir. |
| Vulnerabilidades de equipos corregidas (`EndpointVulnerability`) | 365 días desde que dejaron de aparecer | Las abiertas se conservan siempre. |
| Identificadores de intentos de acceso ya contados (`EndpointAccessEvent`) | más de 30 días | Evitan contar dos veces un intento al releer; la recuperación de accesos no mira más de 25 días atrás. |
| Fallos de acceso aislados (`EndpointAccessAlert` «Fallos aislados») | sin intentos en 7 días | No se muestran; solo sirven para formar una ráfaga. |
| Ráfagas de accesos fallidos revisadas sin incidencia | con el plazo de las evidencias | Las pendientes y las que tienen incidencia se conservan. |
| Cambios de archivos no sensibles (`EndpointFileChange`: programas del sistema, configuración, otros) | más de 30 días | Solo se muestran resumidos por equipo y día; la mayoría son actualizaciones. |
| Cambios de archivos sensibles revisados sin incidencia | con el plazo de las evidencias | Los pendientes y los que tienen incidencia se conservan. |

## Versión instalada

«Salud del SOC» muestra a quien tiene acceso global el commit instalado, su fecha y el motor de base. Lo registra `deploy/update.sh` en `/srv/soc-portal/.deployed-commit`; una instalación que no se haya actualizado con el script aparece como «sin registrar».

## Programación

`soc-monitor.timer` invoca dispatcher; `run_soc_job` toma lock por nombre. `JOBS` define 16 tareas separadas. `soc-job@.service` limita ejecución a 180 s y escritura a rutas permitidas; intervalos no garantizan latencia máxima. HTTPS añade timer de 5 s tras finalizar la unidad. Véase [referencia](reference/jobs.md).

Timers semanales y urgentes coexisten con dispatcher. Revisar unidad/overrides reales; no duplicar programación por intuición.

| Acción | Efectos |
|---|---|
| `monitor_soc --no-notify` | Programa trabajos root; omite notifications/invitations del dispatcher. No es modo global de solo lectura: otras tareas/timers escriben o envían según configuración. |
| `run_soc_job <job>` | Ejecuta tarea protegida con sus efectos. |
| `sync_wazuh_sources` | Cambia receptor/reglas y puede reiniciar Wazuh tras validar. Con Wazuh 5, escribe los emisores en rsyslog y lo reinicia tras validarlo con `rsyslogd -N1` ([entrada Syslog con Wazuh 5](ingestion.md#entrada-syslog-con-wazuh-5)). |
| `wazuh5_contenido` | Solo con Wazuh 5: `--comprobar` dice qué falta del contenido propio y sus detectores; `--aplicar` lo carga, promueve y crea los detectores (el gestor lo recoge en 6 minutos). Salud del SOC lo comprueba cada 30 minutos. |
| `weekly_soc_reports` | Refresca informes; con `--send`, envía activados. |
| `poll_urgent_alerts` | Escanea y envía pendientes. |
| `rebuild_customer_projection --client ID` | Reencola proyección derivada; no borra evidencia original. |
| `operate_soc vpn/changes/backup` | Red/sistema, firewall o copia; no diagnóstico de lectura. |

## Backlog HTTPS

Revisar recibos por equipo. `confirmed` v2: procesados y alertas verificadas; `forwarded` v1 sigue sin ACK. Fallos se retienen. Antes de repetir un v1 ambiguo, comprobar posible duplicado; los nuevos conservan UID. No vaciar tablas/colas para quitar una alerta operativa.

Al cambiar Wazuh/reglas, verificar y sincronizar perfil con servicios privados parados; conservar bandeja, DB y secretos. Seguir [3B](entrega-wazuh-https.md). No usar perfil de laboratorio como producción.

## Entrega

Registrar versión, migración y manifiesto; copia/reversión; distinguir generación y envío; comprobar login/MFA/scope/descargas, tareas y llegada real cuando exista equipo disponible. Registrar lo no validado. No cerrar ausencia de logs por un API correcto.

## Índice de seguridad del cliente

`core/security_score.py`. Es una cifra de 0 a 100 que resume lo que el SOC puede comprobar de la protección de un cliente. El trabajo `security_score` la calcula cada hora y guarda una foto por día (`SecurityScore`) para mostrar su evolución.

| Factor | Puntos | Cómo se mide |
|---|---|---|
| Exposición a Internet | 20 | Servicios publicados de riesgo alto (0) o medio (mitad) sin excepción documentada; control de exposición de los últimos 7 días |
| Protección en marcha | 10 | Motores en ejecución, sin detener ni en bypass |
| IPS en modo bloqueo | 10 | Suricata o el IPS de UniFi en modo IPS, frente a IDS |
| Firmware al día | 15 | OPNsense sin actualizaciones pendientes y catálogo comprobado en 7 días. Cualquier firewall con una vulnerabilidad publicada al cliente y sin resolver cuenta 0; con una pendiente de revisar por el SOC, «sin comprobar». Los que no son OPNsense cuentan como correctos si el catálogo de vulnerabilidades de su producto está al día y no tienen ninguna |
| Visibilidad del SOC | 15 | Registros recibidos sin silencio |
| Ataques que entran | 10 | Detecciones permitidas en 30 días: ninguna, hasta 10 (mitad) o más |
| Bloqueo proactivo del SOC | 10 | Lista de bloqueo publicada con regla activa |
| Actuaciones al día | 10 | Sin actuaciones visibles con la fecha acordada vencida |

**Cómo se calcula:**
- Los factores por firewall son la media de los firewalls activos del cliente.
- **Lo que no se puede comprobar cuenta la mitad** y se muestra como «Sin comprobar», con el paso para que el SOC pueda comprobarlo.
- **Niveles:** 85 o más, «Bien»; de 65 a 84, «Mejorable»; menos de 65, «Requiere atención».
- Los pesos están en `WEIGHTS` para ajustarlos.

**Qué ve el cliente:**
- En el portal: el resumen y la página «Índice de seguridad», con cada factor en texto claro (solo recuentos), los 3 pasos que más puntos darían y la evolución.
- En el informe mensual: la foto del último día del mes, comparada con la del mes anterior y congelada con la versión.
- Nunca ve IPs, títulos internos del control de exposición ni notas del SOC (invariante 3).

**Qué ve el SOC:** el índice en la ficha del cliente, que enlaza a «Ver como cliente».

**Límite:** no garantiza la ausencia de riesgos. Mide lo que el SOC comprueba.

## Empresas (multiempresa)

«Administración › Empresas» (plataforma, `manage_security`; `core/tenant_views.py`) lista las empresas con sus clientes, usuarios del SOC y cuentas de portal, y permite darlas de alta y desactivarlas (la plataforma no). Para empezar con una empresa nueva:
1. Crearla en «Empresas».
2. En «Usuarios y permisos», crear su administrador eligiendo esa empresa y marcando «Todos los clientes».
3. Ese administrador da de alta sus clientes (alta guiada) y su equipo, y solo ve lo suyo.

Reglas y límites de esta fase: [seguridad](security.md#multiempresa).

## Evidencias de cumplimiento (NIS2 y ENS)

`core/compliance.py`, modelo `ComplianceSnapshot` (migración 0098). En la ficha del cliente, «Cumplimiento» (permiso `manage_operations` y el cliente en el ámbito del usuario) muestra, para los últimos 30, 90 o 365 días, lo que el SOC puede acreditar con sus propios datos:

| Medida | Qué cuenta | NIS2 | ENS |
|---|---|---|---|
| Inventario de activos vigilados | firewalls activos y equipos con agente, por sistema | 21.2.i | op.exp.1 |
| Registro y vigilancia de la actividad | firewalls con registros en 24 h y equipos que informan en 72 h | 21.2.b, 21.2.f | op.exp.8, op.mon.3 |
| Detección de intrusiones en el perímetro | detecciones del periodo, bloqueadas y permitidas | 21.2.b | op.mon.1, mp.com.1 |
| Bloqueo preventivo | lista de bloqueo del SOC publicada y sus entradas | 21.2.e | mp.com.1 |
| Protección frente a código dañino | Windows protegidos, detecciones, contenidas y sin contener | 21.2.g | op.exp.6 |
| Vulnerabilidades y actualizaciones | críticas y altas abiertas, corregidas en el periodo, firewalls avisados | 21.2.e | op.exp.4 |
| Configuración segura | equipos evaluados, cumplimiento medio, por debajo del 50 % | 21.2.g | op.exp.2, op.exp.3 |
| Control de cambios | cambios sensibles, revisados y pendientes de más de 7 días | 21.2.e | op.exp.5, op.exp.3 |
| Control de acceso | equipos con registros de acceso, ráfagas, desde Internet, accesos tras fallos | 21.2.i, 21.2.j | op.acc.6 |
| Gestión de incidentes | incidencias **comunicadas** al cliente, resueltas, mediana hasta su atención | 21.2.b, 23 | op.exp.7, op.exp.9 |
| Medidas que dependen de la entidad | copias, políticas, formación, cifrado y MFA, proveedores, notificación a la autoridad | 21.2.a, c, d, g, h, j; 23 | org, op.cont, mp.per, mp.info.6 |

- **Estados:** «Evidencia disponible», «Evidencia parcial», «Requiere acción» (con qué hacer), «Sin datos» y «Fuera del alcance del SOC». Las referencias son orientativas; no es una certificación ni una auditoría.
- **Proyección (invariante 3):** solo cifras agregadas y textos publicables: sin IP, cuentas, rutas, identificadores ni nombres de equipo, y solo incidencias publicadas al cliente. El SOC ve lo mismo que verá el cliente.
- **Congelar:** «Congelar evidencia del periodo» guarda la proyección con su SHA-256 canónico. La página de cada evidencia muestra la huella e indica si sigue coincidiendo con el contenido guardado. Se publica y se retira del portal desde la misma página, sin borrarla, y cada paso queda en la auditoría (`compliance.snapshot`, `compliance.publish`, `compliance.withdraw`).
- **Cliente:** con alguna evidencia publicada, el portal muestra «Cumplimiento» con la lista y cada evidencia imprimible o en PDF desde el navegador. «Ver como cliente» incluye la lista.

## Plan de seguridad del cliente

`core/security_plan.py`, `core/plan_views.py`, modelos `SecurityPlan`, `PlanItem`, `PlanItemChange` y `PlanReview` (migración 0111), módulo de licencia `cumplimiento`. Es la mejora M3 de la [hoja de ruta](roadmap.md#actualización-mejoras-del-servicio-a-partir-del-análisis-de-arctic-wolf-30112026).

**Dónde:** «Plan de seguridad» en la ficha del cliente y en «Cumplimiento», y la lista «Clientes e infraestructura › Planes de seguridad» (filtros: revisión o mejoras vencidas, «Soy el analista» y clientes sin plan). Permiso `manage_operations` y el cliente en el ámbito del usuario.

**Datos del plan:**
- **Analista asignado:** alguien de la empresa del cliente, operador o administrador, con acceso a ese cliente. El cliente ve su nombre completo (o el de usuario si no tiene).
- **Objetivo:** un texto para el cliente.
- **Revisión:** cada mes, 3 meses, 6 meses o año, con la fecha de la próxima; vacía, se calcula desde hoy.
- **«Mostrar el plan en el portal del cliente»:** desmarcado por defecto, para preparar el plan antes de enseñarlo.

**Mejoras:**
- título, qué hay que hacer (lo ve el cliente) y nota interna;
- quién actúa (cliente, equipo SOC o proveedor) y responsable concreto;
- prioridad, fecha prevista y estado (pendiente, en curso, hecha, descartada);
- «Mostrar al cliente»;
- medida NIS2/ENS: una de las diez de las [evidencias de cumplimiento](#evidencias-de-cumplimiento-nis2-y-ens) o de las que dependen de la entidad (copias, políticas y riesgos, formación, cifrado y MFA, cadena de suministro, notificación), con sus referencias orientativas.

No se borran: se descartan. Cada alta y cada cambio queda en su historial (qué cambió, nota, quién y cuándo) y en la auditoría (`plan.item.create`, `plan.item.change`). «Sugerencias de las evidencias de cumplimiento» propone las medidas de los últimos 90 días con algo que hacer que aún no tienen una mejora abierta.

**Revisiones:** conclusiones para el cliente, nota interna y una foto de las mejoras que veía el cliente en ese momento (cuántas pendientes, en curso y hechas). Fijan la próxima revisión (la indicada o la que toca por la frecuencia) y no se editan (`plan.review`).

**Bandeja de trabajo:** apartado «Planes de seguridad» con los planes cuya revisión ha vencido y las mejoras a cargo del SOC fuera de plazo.

**Cliente** (invariante 3), con el plan marcado y el módulo en su empresa:
- página «Plan de seguridad»: analista, objetivo, mejoras visibles pendientes y hechas con su medida y referencias, y revisiones con sus conclusiones; sin notas internas, historial ni mejoras «solo SOC»;
- en el inicio del portal, «Completar una mejora de vuestro plan de seguridad» si alguna a su cargo pasó su fecha;
- en el informe mensual (HTML y PDF): mejoras hechas en el mes, pendientes, a su cargo y fuera de plazo, revisiones del mes, analista y próxima revisión.

«Ver como cliente» muestra exactamente lo mismo. El cliente no edita el plan: comenta o pide cambios desde «Solicitudes».

## Plan de respuesta a incidentes y notificación NIS2

`core/response_plan.py`, `core/response_views.py`, modelos `ResponsePlan`, `CrisisContact`, `CriticalAsset`, `ResponsePlanVersion`, `ResponseExercise` e `IncidentNotification` (migración 0112), módulo de licencia `cumplimiento`. Es la mejora M4 de la [hoja de ruta](roadmap.md#actualización-mejoras-del-servicio-a-partir-del-análisis-de-arctic-wolf-30112026).

**Dónde:** «Plan de respuesta» en la ficha del cliente (permiso `manage_operations`).

**Borrador del plan:**
- situación ante NIS2 (por determinar, esencial, importante o no sujeta);
- CSIRT o autoridad a la que notificar y cómo;
- cuándo se activa el plan, escalado y decisiones, comunicación y recuperación;
- revisión cada 6 meses o cada año;
- «Mostrar la versión vigente en el portal del cliente».

Además, los **contactos de crisis** (papel, empresa, teléfono, correo, disponibilidad y si puede decidir) y los **activos y servicios críticos** (impacto, tiempo máximo sin servicio y responsable). Se editan y se quitan del borrador sin tocar lo aprobado.

**Versiones:** «Aprobar versión» congela el borrador con su número, una nota de qué cambia y su SHA-256 canónico (`response.version`), y fija la próxima revisión. Las versiones no se editan. Cada una se imprime o se guarda en PDF desde el navegador como evidencia, con la huella y si sigue coincidiendo. La página avisa si el borrador tiene cambios sin aprobar.

**Ejercicios:** ejercicio de mesa, prueba técnica o lecciones de un incidente real, con escenario, participantes, resultado (lo ve el cliente si se marca) y nota interna. «Añadir una mejora al plan de seguridad» crea una mejora en el [plan de seguridad](#plan-de-seguridad-del-cliente) enlazada al ejercicio. La página avisa si el último ejercicio tiene más de un año.

**Notificación NIS2 de cada incidencia** («Notificación NIS2» en la ficha de la incidencia, permiso `change_incident`):
- si el incidente es significativo, por qué, y el momento en que se tuvo conocimiento (por defecto, la detección);
- cuándo se enviaron la alerta temprana, la notificación y el informe final, y la referencia de la autoridad;
- plazos del art. 23: alerta temprana en 24 horas, notificación en 72 horas e informe final un mes después de la notificación (o del plazo de 72 horas si aún no se ha enviado);
- no admite envíos de un incidente no significativo, fechas futuras, anteriores al conocimiento ni un informe final sin notificación;
- cada cambio queda en la auditoría (`incident.nis2`).

Quien notifica es la entidad; el SOC registra la decisión y las fechas y avisa de los plazos.

**Bandeja de trabajo:** «Notificación NIS2 y planes de respuesta» con:
- los plazos abiertos de incidentes significativos;
- las incidencias altas o críticas de los últimos 30 días de entidades esenciales o importantes que aún no tienen decisión;
- los planes cuya revisión ha vencido.

**Cliente** (invariante 3), con el plan marcado y al menos una versión aprobada:
- página «Plan de respuesta» con la versión vigente para imprimir, las anteriores, los contactos y los ejercicios marcados;
- «Notificaciones a la autoridad» de sus incidencias **publicadas** que son significativas, con el título que se le publicó, los plazos y la referencia;
- en el inicio del portal, «Notificar un incidente a la autoridad» mientras quede alguna parte pendiente.

El borrador sin aprobar, las notas internas y las incidencias no publicadas no se le muestran.

## Superficie de ataque externa

`core/surface.py`, `core/surface_views.py`, modelos `SurfaceSettings`, `SurfaceTarget`, `SurfaceAuthorization`, `SurfaceRun` y `SurfaceFinding` (migración 0113), trabajo `surface` y módulo de licencia `vulnerabilidades`. Es la mejora M5 de la [hoja de ruta](roadmap.md#actualización-mejoras-del-servicio-a-partir-del-análisis-de-arctic-wolf-30112026).

**Dónde:** «Superficie externa» en «Más acciones» de la ficha del cliente y la lista «Cobertura y salud › Superficie externa» (permiso `manage_operations`).

**Objetivos:** IP públicas sueltas (hasta 16) y dominios (hasta 10) por cliente, con una nota de qué es cada uno. No se admiten redes ni direcciones internas.

**Autorización** (sin ella no se revisa nada):
- **En el portal:** el cliente indica su nombre y cargo, marca la casilla y confirma con verificación en dos pasos reciente.
- **Por escrito:** el SOC registra quién autoriza, su cargo y el documento o correo donde consta.
- **Alcance y vigencia:** cubre la lista de direcciones de ese momento, durante 12 meses como mucho. Una dirección añadida después aparece «Sin autorizar: no se revisa» y el portal pide autorizarla.
- **Retirada:** el cliente (sin esperar al MFA, porque detener es seguro) o el SOC pueden retirarla, y desde ese momento esas direcciones no se revisan.

Todo queda en la auditoría (`surface.authorize`, `surface.revoke`).

**Qué se comprueba:**
- **IP:** conexión TCP a 21 puertos fijos (FTP, SSH, Telnet, SMTP, web, SMB, bases de datos, RDP, VNC, Redis, Elasticsearch, MongoDB, Winbox, VPN PPTP y paneles de administración), con 2 s de espera y 6 conexiones a la vez. No se leen versiones ni se prueban contraseñas o vulnerabilidades.
- **Dominios:** el certificado del HTTPS (válido y días hasta caducar: alta a 14 días o menos, media a 30 o menos), SPF (falta, varios, `+all`, `?all`) y DMARC (falta, `p=none`). Sin MX, la falta de SPF o DMARC es baja.
- **No se prueban los puertos de las IP a las que apunta un dominio:** pueden ser de un hosting compartido, no del cliente.

**Sin falsos «sin riesgo»** (invariante 4):
- Si ningún puerto de una IP responde, el DNS no contesta o el HTTPS no es accesible, la revisión lo dice («no comprobado») y no cuenta como correcto.
- Un hallazgo solo se da por corregido cuando la misma comprobación se completa y ya no aparece. Si vuelve, se reabre y pide revisión.
- Web (80, 443) y correo (25) se muestran aparte como «Servicios publicados».

**Frecuencia:** el trabajo `surface` corre cada 15 minutos y revisa un cliente por pasada:
- primero, una revisión a medias;
- después, la pedida con «Comprobar ahora»;
- por último, las programadas (cada semana o cada mes).

Cada pasada dura como mucho unos 100 s y una revisión larga continúa en la siguiente.

**Bandeja de trabajo:** los hallazgos altos y medios sin revisar.

**Cliente:** página «Desde Internet» del portal con sus direcciones y la autorización, lo que hay que corregir con qué hacer, los servicios publicados, qué se comprobó y qué no, y lo corregido en 90 días. En el inicio se le pide autorizar las direcciones pendientes.

## Asistente de IA local

`core/assistant.py`, `core/assistant_views.py`, modelos `AssistantSettings` y `AssistantDraft` (migración 0115), trabajo `assistant` y orden `asistente_probar`. Es la mejora M6 de la [hoja de ruta](roadmap.md#actualización-mejoras-del-servicio-a-partir-del-análisis-de-arctic-wolf-30112026), en su modo local: un modelo abierto con [Ollama](https://ollama.com) en una máquina vuestra, nunca en un proveedor de terceros. La VM del SOC no tiene GPU (09/12/2026), así que el modelo irá en otra máquina con GPU.

**Qué hace:** en la ficha de una incidencia (permiso `change_incident`), «Asistente de IA» pide uno de tres borradores:
- **Resumen del caso:** qué se detectó, qué se sabe, qué falta y en qué estado está.
- **Siguientes pasos:** de 3 a 6 propuestas numeradas, con su porqué y marcando las que necesitan aprobación del cliente.
- **Borrador para el cliente:** sin jerga ni datos internos, como mucho 12 líneas.

El borrador se edita en la misma página y la persona decide; **ninguna acción automática**:
- **Añadir al seguimiento** (resumen y pasos): queda firmado como «borrador del asistente de IA revisado por …».
- **Preparar la publicación (sin publicar)** (cliente): crea una publicación oculta y abre el editor de siempre. Publicarla sigue siendo un paso aparte (invariante 3).
- **Descartar.**

Cada petición y cada aceptación quedan en la auditoría (`assistant.request`, `assistant.accept`).

**Qué datos ve el modelo:**
- solo la incidencia pedida (un cliente): título, gravedad, estado, sede, equipo, descripción, recomendación, acciones, seguimiento y un resumen de las evidencias;
- para el borrador del cliente, solo lo publicable: sin seguimiento interno, descripción, notas ni IP;
- se tachan patrones de secretos (contraseñas, claves, tokens, certificados privados) y el contexto se corta a un tamaño máximo (12 000 caracteres por defecto).

Al modelo se le pide no inventar y no afirmar compromiso sin evidencia (invariante 4). Puede equivocarse: la página lo recuerda.

**En segundo plano:** en CPU un modelo de 7 u 8 B puede tardar minutos, así que la página solo deja el borrador en cola. El trabajo `assistant` (cada minuto) lo redacta con un tiempo máximo de 150 s. Hay un borrador por incidencia y tipo a la vez. Si se interrumpe, queda como fallido.

**Dónde corre el modelo** (por orden de preferencia):
1. **Otra máquina con GPU en la red interna o al otro lado de la VPN** (dirección privada, por ejemplo `http://10.x.x.x:11434`).
   - Configurar Ollama con `OLLAMA_HOST=0.0.0.0` y limitar el puerto 11434 en su firewall a la IP del SOC.
   - Sin más requisitos.
2. **Una máquina propia con GPU publicada en Internet** (marcar «Servidor propio publicado en Internet»).
   - Solo por HTTPS, con un certificado válido.
   - Detrás de un proxy (Nginx o Caddy) que exija `Authorization: Bearer <clave>`. Ollama no tiene autenticación propia: **nunca** se publica el 11434 directamente.
   - La clave se guarda cifrada y el certificado se verifica siempre.
   - Los datos de las incidencias viajan cifrados por Internet hasta esa máquina. Si es un servidor alquilado, el proveedor del alojamiento debe tener contrato de tratamiento de datos.
3. **La propia VM** (`http://127.0.0.1:11434`): solo útil sin GPU con un modelo pequeño y si la medición lo permite.

**Puesta en marcha** (en la máquina del modelo, como root; no lo hace `update.sh`):
1. Instalar Ollama con su instalador oficial y los controladores de la GPU.
2. Descargar el modelo: `ollama pull qwen2.5:7b` (buen español). Con más memoria de GPU se puede usar un modelo mayor.
3. En «Administración › Asistente de IA» (solo la plataforma, con MFA reciente): dirección, modelo, el modo externo y la clave si hace falta, y «Activar».
4. «Medir velocidad», o `manage.py asistente_probar`, cronometra una respuesta corta y guarda los tokens por segundo reales.

Orientativo, sin medir en el SOC: un modelo de 7 B cuantizado ocupa unos 5 GB y necesita esa memoria en la GPU. Por debajo de unos 5 tokens por segundo, un resumen tarda varios minutos.

## Conexión a Internet por sede

`core/connectivity.py`.

**Origen de los datos.** Se comprobó con los datos reales de noviembre de 2026:
- UniFi envía «Internet Down», «Multiple Internet Disconnections» y «Device Offline», pero no la recuperación de la conexión.
- OPNsense no envía al SOC las alarmas de su gateway.

Por eso se registran y se cuentan **las caídas notificadas**, sin duración ni porcentaje de disponibilidad.

**Recogida:** el trabajo `connectivity`, cada 15 minutos.
- Lee esos eventos del índice de Wazuh desde un cursor, repasando 30 minutos de margen. La primera vez recupera 35 días.
- Una consulta incompleta no avanza el cursor (invariante 5), y cada evento se guarda una sola vez (`ConnectivityEvent`).
- El evento se asigna al cliente propietario del origen en esa fecha (invariante 2) y al firewall que lo envió.

**Dónde se ve:**
- **Portal:** en el resumen, por sede y firewall, las caídas de los últimos 30 días y la última.
- **Informe mensual:** las caídas del mes por sede, congeladas con la versión. No se publica la lista de eventos.
- **SOC:** la columna «Internet (30 d)» en «Sedes y firewalls».

Los firewalls que no informan de caídas aparecen como «No informa», nunca como «Sin caídas».

**Siguiente paso:** obtener la duración consultando el estado de conexión de las consolas en la nube de UniFi, y añadir una regla de Wazuh para las alarmas de gateway de OPNsense si se envían.

## Avisos de vulnerabilidad dirigidos

`core/vulnerabilities.py`. Avisa solo a los clientes cuyo firewall tiene una versión afectada.

**Catálogo:** el trabajo `vulnerabilities` (cada hora) descarga de NVD las CVE de cada producto vigilado, como mucho una vez cada 20 horas por producto.
- Para cada CVE guarda los rangos de versiones afectadas, la gravedad CVSS y si CISA la marca como explotada activamente (KEV).
- A NVD solo se le envía el nombre del producto; nunca versiones, equipos ni datos de clientes.
- Una descarga incompleta no se guarda ni cuenta como actualizada. Si el catálogo tiene más de 3 días y falla, se abre un aviso en «Salud del SOC».
- `SOC_PORTAL_NVD_KEY` es opcional: sin ella, NVD permite 5 peticiones cada 30 segundos y la descarga va más despacio.

**Productos:**
- OPNsense: `a:opnsense:opnsense`, con la versión del inventario.
- Consolas UniFi: `o:ui:unifi_os` y el producto de su modelo (`UNIFI_MODELS`: UDM Pro, UDM SE, UCG Ultra…), con la versión de UniFi OS que da la nube.
- Otros fabricantes (Hillstone, Grandstream): NVD apenas tiene datos. El SOC puede indicar su producto en «Firewalls que no se pueden vigilar».

**Cruce:** compara la versión de cada firewall activo con los rangos.
- Solo cuentan las gravedades alta y crítica y las explotadas activamente (`DeviceExposure`).
- Si un formato de versión no se puede comparar con seguridad (por ejemplo, `5.5R10P2` frente a `5.5R10`), no se abre ni se cierra nada.
- Cuando el inventario muestra una versión corregida, se marca resuelta; si vuelve a una afectada, se reabre.
- Comprobado con NVD real (noviembre de 2026): OPNsense 25.7.3 queda afectado por 5 CVE corregidas en 26.1.4–26.1.8; una UDM Pro con 4.3.6, por 9 CVE, 3 de ellas explotadas activamente.

**Revisión del SOC:** «Cobertura y salud › Vulnerabilidades», agrupado por cliente.
- **Publicar las pendientes** (o una sola), con una nota para el cliente sobre qué hará el SOC y cuándo. Requiere `change_incident`.
- **Descartar**, con un motivo interno (falso positivo, servicio no activo). El cliente no lo ve.
- Mientras haya algo sin revisar, «Salud del SOC» muestra el aviso «Vulnerabilidades sin revisar», crítico si alguna se está explotando.

**Cliente:**
- Página del portal «Vulnerabilidades» (solo lo publicado: CVE, gravedad, versión corregida, firewalls con su versión, estado y la nota del SOC) y una tarjeta en el resumen mientras quede alguna pendiente.
- Si tiene activado «Avisos de vulnerabilidad» en «Servicios del cliente», recibe **un solo correo por cliente** con lo publicado en esa pasada. Va sin datos técnicos y enlaza al portal.
- El correo se envía desde el trabajo de avisos operativos. Un envío dudoso queda «por comprobar» y no se repite (invariante 6).

**Límites:**
- La versión del inventario puede ir con retraso respecto a la real.
- NVD puede tardar días en analizar una CVE nueva; sin rangos de versión no se puede cruzar.
- La UniFi Network Application no se vigila: la nube no da su versión.
- Una versión afectada no demuestra un ataque.

## Probabilidad de explotación (EPSS)

`core/epss.py` y el modelo `EpssScore`. Añade a cada CVE la probabilidad de que se intente explotar en los próximos 30 días, según EPSS de FIRST, para decidir qué actualizar primero.

**Qué se consulta:** el trabajo `epss` (cada hora) pide a `api.first.org` el EPSS de las CVE que se muestran: las de los firewalls con exposición y las abiertas de los equipos con agente.
- Solo se envían identificadores de CVE públicos, en bloques de 100, por HTTPS verificado y sin seguir redirecciones. Nunca equipos, versiones ni datos de clientes.
- Las CVE nuevas se consultan en la pasada siguiente. Una vez al día hay una ronda que vuelve a consultarlas todas, porque FIRST recalcula los valores a diario.
- Si la ronda no cabe en una pasada (unos 100 s) o FIRST no responde, sigue en la pasada siguiente. No cuenta como completa ni borra nada hasta terminar (invariante 5). Si lleva 20 h sin terminar, vuelve a empezar.
- Una CVE que FIRST no conoce (recién publicada, o rechazada) se guarda «sin EPSS» y se vuelve a preguntar en la ronda siguiente. Otros identificadores (GHSA, USN…) no tienen EPSS y no se muestran.
- Al terminar una ronda se quitan los valores de las CVE que ya no se vigilan.
- Una respuesta incompleta (`total` mayor que lo recibido), con valores fuera de 0–1 o con CVE que no se pidieron se descarta entera.

**Dónde se ve:**
- **SOC:** «Vulnerabilidades» y «Vulnerabilidades de equipos» muestran «EPSS 94 %», resaltado desde el 10 %, con la fecha y el percentil al pasar el ratón; «Sin EPSS» si FIRST no tiene dato. Debajo, la fecha de la última ronda completa.
- **Cliente:** en el portal, junto a la gravedad: «Probabilidad de explotación en 30 días: 94 % (alta)» o «sin dato», con una nota que explica qué es y qué no es. Solo en lo que ya se le muestra: las vulnerabilidades publicadas de sus firewalls y las actualizaciones pendientes de sus equipos.

**Orden:** dentro de la misma gravedad, primero lo más probable; las que no tienen dato van detrás, sin mostrarse como 0 % (no significa que sean poco probables). EPSS nunca cambia la gravedad publicada, la marca KEV de CISA ni lo que se avisa.

**Salud:** si no hay una ronda completa en tres días y la consulta falla, «Salud del SOC» abre el aviso de plataforma «No se actualiza la probabilidad de explotación (EPSS)». Se cierra solo con la siguiente ronda completa. Mientras tanto se siguen mostrando los últimos valores con su fecha.

**Límites:**
- EPSS es una estimación estadística sobre todo Internet, no sobre la red del cliente: no es la gravedad ni prueba que una vulnerabilidad afecte o se haya explotado allí (invariante 4).
- FIRST tarda unos días en puntuar una CVE nueva.
- Necesita salida HTTPS de la VM a `api.first.org`. Sin ella, todo queda «sin EPSS» y el resto de la página funciona igual.

## Solicitudes de clientes

`core/customer_requests.py`, con los modelos `CustomerRequest` y `CustomerRequestEntry`.

- **Estados:** recibida, en curso, esperando al cliente y resuelta.
- **Primera respuesta:** se guarda en `first_response_at`, para medir el tiempo de respuesta.
- **Avisos del trabajo `notifications`:**
  - `notify_soc` envía un correo interno al «Correo de operaciones» con las solicitudes nuevas o con un mensaje nuevo del cliente. Las marca antes de enviar: como mucho un correo por novedad.
  - `send_pending` envía al cliente un aviso de cada respuesta del SOC (`MailDispatch` de tipo `request`). Agrupa por solicitud, no incluye el texto y, si el envío es dudoso, no lo repite.
- **Lo que ve el cliente:** sus solicitudes y los mensajes del SOC dirigidos a él. Nunca ve las notas internas ni la incidencia enlazada (invariante 3).
- **Plazos** (`core/request_sla.py`, se configuran en «Plazos de atención»):
  - Dos objetivos por solicitud: primera respuesta y resolución. Valores por defecto: 8 h y 5 días; para las urgentes o las sospechas de incidente, 1 h y 1 día.
  - Se activan aparte de los plazos de las incidencias, y solo cuentan las solicitudes enviadas desde la activación.
  - El tiempo en «Esperando vuestra respuesta» no cuenta para la resolución.
  - Un plazo vencido se registra una sola vez: nota interna en la solicitud, auditoría y aviso operativo (`request-sla:…`), crítico si la solicitud es urgente. El aviso se retira al cumplirse.
  - Se ven en la lista, en la ficha de la solicitud, en la bandeja y en el resumen.
  - Opcional: mostrar al cliente en su portal hasta cuándo recibirá la primera respuesta. Es un compromiso; activarlo solo si es el plazo acordado.
  - Con el horario laboral activado, las solicitudes normales solo cuentan dentro de la jornada (ver «Horario laboral» en los plazos de atención).
- **Pendiente:** adjuntos.

## Políticas de firewall propuestas

`core/policy_proposals.py` (motor y verificación) y `core/policy_views.py` (páginas y avisos), con el modelo `PolicyProposal`. Fase 1: reducir la exposición y endurecer, con lo que el SOC ya ve.

**Qué propone el trabajo `policy_proposals`** (cada 6 horas, con 30 días de evidencia):

| Tipo | Cuándo | Confianza |
|---|---|---|
| Restringir un servicio publicado | El control de exposición ve una publicación o un permiso WAN abierto a cualquier origen, de riesgo alto o con ataques a ese puerto | Alta con ataques permitidos o 20 o más; media con algún ataque; baja sin ataques |
| Filtrar por país | Además, 20 o más ataques, al menos el 90 % de fuera de los países del cliente (`SOC_PORTAL_POLICY_HOME_COUNTRIES`, por defecto ES) y 3 o más países | Media |
| IPS en modo bloqueo | Suricata o el IPS de UniFi en modo detección según la última lectura | Alta con detecciones permitidas |
| Lista de salida C2 | Q-Feeds ve destinos de malware o control remoto y la lista de salida del SOC no está activa | Alta con conexiones permitidas |
| Lista de bloqueo del SOC | 10 o más orígenes atacan 3 veces o más y la lista no está activa | Alta desde 50 orígenes |

Cada propuesta lleva:
- la evidencia: ataques, permitidos, orígenes y países;
- el cambio con los pasos del fabricante (OPNsense o UniFi);
- lo que podría romper.

Una propuesta que nadie ha ofrecido y deja de cumplirse pasa a «Ya no aplica». Una rechazada o descartada se vuelve a proponer a los 90 días si sigue aplicando. Una verificada se reabre si la situación vuelve.

**Ciclo**, en «Cobertura y salud › Políticas propuestas»:
1. **Revisión del SOC** (`change_incident`):
   - **Ofrecer al cliente:** con un título, una explicación (se sugiere un texto con solo cifras) y una ventana. Lo que ve el cliente se congela en `customer_summary`: cifras, servicio y firewall, nunca IPs, reglas internas ni notas.
   - **Descartar:** con un motivo interno.
   - **Retirar:** quita la propuesta del portal mientras está pendiente.
2. **Cliente:** en «Cambios propuestos» del portal la aprueba o la rechaza, con un comentario opcional.
   - Exige MFA reciente (`customer_policy_decision` está en `FRESH_MFA_VIEWS`).
   - Queda registrado quién decidió y cuándo, también en la auditoría.
   - Una propuesta ya decidida no cambia.
3. **Aplicación** (`change_device`): el SOC aplica en la ventana y marca la propuesta como aplicada, con lo que cambió o el plan del control de cambios.
   - Las listas del SOC usan el control de cambios que ya existe.
   - **Restringir un servicio en OPNsense con API (fase 2, `core/policy_changes.py`):** «Preparar con el control de cambios» pide los orígenes autorizados y crea un borrador. Ver el apartado siguiente.
   - El filtro por país, el modo del IPS y cualquier cambio en UniFi se aplican a mano con los pasos de la propuesta.
4. **Verificación** (a partir de 7 días):
   - Servicio restringido: el control de exposición ya no lo ve abierto a cualquier origen y no entran ataques permitidos a ese puerto.
   - IPS: está en modo bloqueo.
   - Listas: están publicadas y hay una regla activa que las usa.
   - Si no se puede comprobar en 30 días, queda «Sin efecto comprobado» con el motivo.

**Restringir un servicio con el control de cambios** (plantilla `policy_restrict`):
- **Qué crea:** un alias `SOC_POL_<plan>` con las IPs o redes autorizadas (IPv4, de /16 o más pequeñas, 20 como mucho) y una regla de bloqueo en la interfaz externa para el destino y el puerto del servicio cuando el origen **no** está en el alias. Nace desactivada.
- **Qué no toca:** la publicación (NAT) ni ninguna regla del cliente. Retirar la regla devuelve el acceso como estaba.
- **Ciclo:** el de `change_control`: borrador, preparación, activación con `apply_changes` y MFA, punto de recuperación, comprobación del acceso de gestión y reversión automática si no se confirma en el plazo.
- **Protección ante una tabla vacía:** un alias vacío bloquearía a todo el mundo. Se exige al menos un origen y, antes de dar el borrador por preparado, se comprueba que la tabla cargada en el firewall tiene todas las entradas; si no, se retira lo creado.
- **Cuándo no se ofrece** (se indica el motivo y se aplica a mano): la publicación usa varias interfaces o un grupo, el destino no es una IP fija, el puerto es un alias, el protocolo no es TCP ni UDP, o el equipo no es un OPNsense con API.
- **Después:** cuando el plan queda activo y confirmado, la propuesta pasa sola a «Aplicada». La verificación comprueba que la regla sigue activa y que no entran ataques permitidos a ese puerto; si alguien la revierte, queda «Sin efecto comprobado». El motor no vuelve a proponer ese hallazgo mientras la regla esté activa.
- **Límites:** el control de exposición sigue mostrando la publicación abierta a cualquier origen, porque la regla NAT no cambia; conviene documentar la excepción ahí. Si un permiso anterior acepta antes el tráfico, la regla no tendría efecto: lo detecta la verificación. **No está validado en un OPNsense real**: las pruebas usan un firewall simulado.

**Avisos** (trabajo `notifications`):
- **Al cliente:** un correo por cliente con las propuestas ofrecidas, sin detalles y con enlace al portal (`MailDispatch` de tipo `policy`). Usa la opción y el destinatario de «Avisos de actuaciones».
- **Al equipo:** las decisiones de los clientes llegan al «Correo de operaciones», como mucho una vez por decisión.

**Límites:**
- Sin el tráfico legítimo del cliente no se proponen políticas de mínimo privilegio (fase 3).
- Las cifras son de eventos recibidos: un ataque no implica éxito, y una regla aplicada no garantiza el bloqueo; por eso se verifica.
- El filtro por país depende de la base GeoIP del firewall.

