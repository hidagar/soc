# M22 · Migración a Wazuh 5

**Estado:** En desarrollo (#139 a #164, en `main` el 19/12; falta Windows en 22.5 y el actualizador de 5.0.x). Acordada el 17/12/2026 (se aceptan las ocho recomendaciones de «Decisiones abiertas») · **Pide:** responsable del producto (17/12/2026) · **Desarrolla:** equipo del Centro SOC · **Fecha:** 17/12/2026

Punto de partida: la [evaluación de Wazuh 5](../wazuh-5.md) y la documentación oficial de migración leída el 17/12/2026 (fuentes al final). Producción está en Wazuh 4.14.11 desde ese día.

## Problema

El Centro SOC está construido sobre Wazuh 4. Wazuh 5.0, publicado el 15/12/2026, no se actualiza en el mismo servidor y cambia casi todo lo que usamos:
- **Ingesta:** el gestor ya no recibe Syslog.
- **Contenido:** los decodificadores y reglas XML no se cargan.
- **Detección:** se hace en el indexador con reglas tipo Sigma y no hay correlación.
- **Datos:** cambian los índices, los campos y las rutas.

Quedarse en 4.x indefinidamente no es una opción: Wazuh dejará de mantenerla, aunque aún no ha publicado la fecha. Hay que migrar sin perder la ingesta, las detecciones, los equipos de los clientes ni el histórico, y sin romper las invariantes de AGENTS.md.

## Qué cambia en Wazuh 5 que nos afecta

Según la documentación oficial (con lo que difiere entre fuentes marcado):
- **Instalación nueva:** el gestor va en `/var/wazuh-manager`, con la configuración en `/etc/wazuh-manager/wazuh-manager.conf`, y lo ejecuta el usuario `wazuh-manager`. Necesita un indexador 5.0: no puede usar el de 4.x.
- **Syslog:** el gestor rechaza `<remote><connection>syslog`. La alternativa oficial es rsyslog en el servidor, que escribe un archivo por equipo (`/var/log/remote/%FROMHOST-IP%.log`) o va al journal, más un **agente 5.x en el mismo servidor** que lo lee. La IP del equipo solo se conserva si rsyslog la registra (en el nombre del archivo).
- **Decodificadores:** son YAML (parser `logpar`, campos del esquema común) y se guardan en el indexador a través de su Content Manager (borrador → prueba → personalizado), no como archivos del gestor. No hay herramienta oficial de conversión.
- **Reglas:**
  - pasan a tipo Sigma, se evalúan en el indexador y crean «findings» en `wazuh-findings-v5-<categoría>`;
  - no se admiten `if_sid`, `frequency`, `timeframe` ni listas CDB, y la 5.0 no trae reglas de correlación;
  - el identificador de una regla pasa a ser un UUID;
  - el nivel pasa a ser una palabra: informational, low, medium, high o critical.
- **Datos:** eventos en `wazuh-events-v5-<categoría>`, con campos ECS (`source.ip`, `destination.port`, `event.action`, `event.original`, `wazuh.agent.id`, `wazuh.integration.name`…). Vulnerabilidades en `wazuh-states-vulnerabilities*`. Desaparecen `wazuh-alerts-4.x-*`, `rule.id`, `rule.groups` y `decoder.name`.
- **Agentes:**
  - 1517/tcp (HTTPS, alta con token); los 4.14 siguen por 1514/1515 en modo heredado;
  - un agente 5.0 solo se instala sobre un 4.14 o posterior;
  - Windows solo se analiza con agentes 5.0;
  - el inventario, la integridad de archivos, SCA y las vulnerabilidades no se migran.
- **Herramientas de migración:**
  - `wazuh-migrate.sh export/import` (documentación oficial): traslada agentes, claves, grupos, usuarios y paneles, y reindexa el histórico en `wazuh-legacy-4x-alerts-*` y `wazuh-legacy-4x-archives-*`;
  - la guía del gestor del repositorio de Wazuh describe otra herramienta, `wazuh-migrate-identity.py`, y dice que el histórico **no** se migra;
  - **a comprobar en el laboratorio.**
- **Vuelta atrás:** con un servidor nuevo, el 4.14 queda parado e intacto y se puede volver mientras los agentes sigan en 4.14. Un agente ya pasado a 5.0 no vuelve a 4.14.

## Qué tenemos que depende de Wazuh 4

Medido en el código el 17/12/2026:
- **22 archivos** leen índices y campos de 4.x (`rule.*`, `decoder.name`, `data.*`, `full_log`), sobre todo `operations.py`, `event_contract.py`, `urgent_alerts.py`, `reporting.py`, `wazuh_scoped.py` y `wazuh_tenant_objects.py`, más los paneles de `deploy/`.
- **16 archivos** usan rutas `/var/ossec` (servicios, copias, recuperación, instalador, scripts de Wazuh).
- **9 archivos de contenido propio** con 23 decodificadores y 16 reglas (OPNsense/Suricata, Zenarmor, UniFi, Hillstone, Defender y el JSON del motor HTTPS). Las 16 reglas usan `if_sid`.
- **Correlación de Wazuh** usada por los equipos: la regla 40112 (acceso correcto tras varios fallos) y la 60115 (cuenta bloqueada) en `endpoint_access.py`. En 5.0 no existe la correlación.
- **Motor HTTPS privado** (`wazuh_delivery.py`): una segunda instancia de `analysisd` con su archivo nativo como recibo (invariante 6). En 5.0 no está documentado cómo inyectar eventos en el motor por un socket local.
- **Equipos:** Defender (reglas 62100–62599), SCA, integridad, accesos y vulnerabilidades de agentes 4.x, y grupos con `agent.conf`.
- **Seguridad del indexador:** el lector del portal (`soc_reports_reader`), su rol y el de vulnerabilidades; la proyección por cliente (`wazuh-customer-*`); y los paneles con SSO detrás del proxy.

## Qué se entrega

**SOC:** el mismo servicio sobre Wazuh 5:
- los firewalls siguen entrando por Syslog con su identidad de origen;
- las detecciones, avisos urgentes, informes, mapa y equipos funcionan igual;
- el histórico de 4.x sigue consultable para los informes.

**Cliente:** nada visible. El portal muestra lo mismo; como mucho, cambian los nombres de algunas detecciones.

**Por entregas**, cada una con su PR, sus pruebas y sin romper producción en 4.14. Hasta el cambio, el código admite las dos versiones:

| Entrega | Qué incluye |
|---|---|
| **22.0 Laboratorio** | VM con Wazuh 5.0 y una copia anonimizada de la configuración y de muestras de registros. Responde a las decisiones abiertas y mide recursos. Sin cambios de código. |
| **22.1 Lectura con versiones** | Capa de lectura en `operations.normalize`/`event_contract` que entiende 4.x y 5.x (índices, campos, nivel, identificador de regla), con pruebas sobre documentos de ejemplo de las dos versiones. |
| **22.2 Contenido** | Decodificadores YAML y reglas Sigma de nuestras familias, con pruebas de `logtest` sobre las mismas muestras de hoy. |
| **22.3 Ingesta Syslog** | rsyslog con un archivo por IP de origen y agente 5.x en el servidor. La IP de origen sigue siendo la identidad (`SourceOwnership`, invariante 2). Instalador y scripts de despliegue. |
| **22.4 Motor HTTPS** | Rediseño del recibo nativo sin un segundo `analysisd` (opciones en «Decisiones abiertas»), conservando bandeja, UUID y verificación (invariante 6). |
| **22.5 Equipos** | Agentes 4.14 → 5.0, grupos y `agent.conf`, Defender, SCA, integridad, accesos y vulnerabilidades con los índices nuevos. Correlación de accesos (fallos y acceso correcto, bloqueo de cuenta) en el SOC. |
| **22.6 Operación** | Rutas, servicios, copias y recuperación, lector del indexador y roles, proyección por cliente, paneles y SSO, `actualizar_*.sh`. |
| **22.7 Cambio** | Migración de producción a una VM nueva con vuelta atrás ensayada, histórico 4.x accesible y retirada del canal heredado cuando no queden agentes 4.x. Decidido el 18/12/2026: se hace separando el portal y Wazuh en dos máquinas del clúster Proxmox (M23, [spec](m23-separacion-portal-wazuh.md)). |

**Fuera del alcance:** clústeres de varios nodos, nuevas detecciones que no existan hoy y un rediseño del portal.

## Criterios de aceptación

- [ ] Cada familia de firewall (OPNsense/Suricata, Zenarmor, UniFi, Hillstone) produce en 5.0 las mismas detecciones, con la misma acción (permitida, bloqueada o `unknown`), sobre las mismas muestras anonimizadas que en 4.14 (invariante 4).
- [ ] La identidad de cada fuente sigue siendo la IP de origen y nunca se deduce de la ficha actual del equipo (invariante 2). Un equipo que cambia de cliente no arrastra su histórico.
- [ ] Una lectura incompleta del indexador 5.0 no avanza cursores ni sustituye informes (invariante 5).
- [ ] El motor HTTPS conserva recibo, UUID y verificación del documento sin duplicar evidencias (invariante 6).
- [ ] La correlación de accesos (fallos seguidos de acceso correcto, bloqueo de cuenta) da los mismos avisos que hoy, ahora calculada en el SOC.
- [ ] El portal, los informes y el mapa de un cliente piloto son iguales antes y después del cambio. El histórico 4.x sigue en los informes del periodo.
- [ ] El lector del portal solo lee lo necesario (índices de eventos, findings y estados) y no hay credenciales en registros ni pantallas.
- [ ] Vuelta atrás ensayada en el laboratorio: volver a 4.14 en menos de una hora mientras los agentes sigan en 4.14.
- [ ] Sin dato se sigue mostrando «sin dato», nunca 0 ni «correcto».

## Resultados del laboratorio (22.0, 17/12/2026)

Wazuh 5.0.0 oficial (Docker, un nodo: indexador, gestor y panel) en un entorno aislado, sin datos de clientes. Las muestras son las de nuestras pruebas, con IP de documentación, pasadas por el motor con su API de prueba (`logtest`).

- **Datos:** eventos en `wazuh-events-v5-<categoría>` (seguridad, actividad de red, de sistema, de acceso…), findings en `wazuh-findings-v5-<categoría>` y estados en `wazuh-states-*` (vulnerabilidades, SCA, integridad, inventario).
- **Contenido estándar:** 135 integraciones, 510 decodificadores y 619 reglas. Las de **Suricata y pfSense vienen desactivadas** («user-managed») y hay que activarlas una a una por la API del Content Manager.
- **Suricata de OPNsense:** el decodificador estándar solo reconoce la línea si es **el JSON de EVE sin cabecera Syslog**. Con ella da `rule.name` (firma), `rule.id` (SID), `event.action` (`connection-denied` o `alert-triggered`) y origen y destino. Su regla estándar «Traffic blocked by IPS rule» da un finding de nivel `high` con etiquetas ATT&CK.
- **Filtro de OPNsense (filterlog):** el decodificador de pfSense lo reconoce si llega en **RFC 5424** (`filterlog 777 - -`), no en el formato clásico (`filterlog[777]:`). OPNsense puede enviarlo así, o rsyslog lo puede reescribir.
- **SSH (system-auth):** se decodifica sin activar nada (fallo, usuario, IP de origen).
- **UniFi, Hillstone y Zenarmor:** no hay integración estándar; llegan como Syslog genérico (`wazuh-core`, sin clasificar). Necesitan decodificadores propios (22.2).
- **Propiedad:** `wazuh.protocol.location` conserva la ruta del archivo (`/var/log/remote/<IP>.log`), así que la IP del emisor sigue disponible para atribuir (invariante 2).
- **Salida a Internet:** el gestor descarga del servicio en la nube de Wazuh (`api.cloud.wazuh.com`) la geolocalización y las vulnerabilidades. Hay que permitirlo en producción y documentarlo en [seguridad](../security.md).

**Recorrido completo** (archivos por IP como los deja rsyslog, agente 5.0 con token y CA, gestor e indexador):
- Suricata, el filtro y SSH se guardan en `wazuh-events-v5-security`, `-network-activity` y `-system-activity`, con `wazuh.protocol.location` = `/var/log/remote/<IP>.log` y el agente colector en `wazuh.agent`.
- Los detectores generan findings en `wazuh-findings-v5-<categoría>`. Un finding es el evento completo más `wazuh.rule`: UUID, nivel, título, etiquetas ATT&CK y cumplimiento (incluido **NIS2**).
- **Los eventos sin clasificar se descartan:** la política estándar trae `index_unclassified_events: false`, así que la línea de UniFi no se guardó. **Hasta tener los decodificadores propios (22.2), UniFi, Hillstone y Zenarmor se perderían en Wazuh 5.** El cambio de producción (22.7) no puede hacerse antes de 22.2.
- Campos útiles para consultar: `wazuh.protocol.location`, `wazuh.event.id` y `wazuh.integration.name` son `keyword`; `@timestamp` es `date_nanos`.

**Sigue pendiente en el laboratorio:** los eventos de Windows (Defender y accesos), la herramienta de migración y el histórico, y el SSO del panel.

**22.1, primera parte:** `core/wazuh5.py` traduce los eventos de Wazuh 5 de Suricata, del filtro y de SSH a la forma que ya interpreta el SOC. Probado con las salidas reales del motor (`core/fixtures/wazuh5/`): la misma alerta da la misma interpretación en las dos versiones.

**22.1, segunda parte:** `ingest_events` acepta documentos de Wazuh 5 y `reconcile_security` consulta `wazuh-events-v5-*` cuando `SOC_WAZUH_VERSION=5`, con el mismo cursor, la misma comprobación de respuesta completa (invariante 5) y la misma atribución (invariante 2). Probado con documentos guardados de verdad por el laboratorio. **22.1, tercera parte (lectores de alertas de firewall):**
- **Traductor estricto de consultas** (`wazuh5.translate`): solo traduce los campos con equivalente comprobado (`location` → ruta de rsyslog, `timestamp` → `@timestamp`, `id` → `wazuh.event.id`). Cualquier otro campo de Wazuh 4 es un error: consultar en Wazuh 5 un campo inexistente daría ceros que el informe presentaría como «sin detecciones».
- **Informe semanal:** las detecciones de seguridad y su acción salen de los eventos, las alertas con nivel de los findings, y el detalle pasa por la misma interpretación. Un cliente con familias que Wazuh 5 aún no interpreta (UniFi, Hillstone, Zenarmor, o ClamAV visto en sus equipos los últimos 30 días) no se recopila: falla solo ese cliente y se conserva su último informe (invariantes 4 y 5).
- **Avisos urgentes:** leen eventos y findings, y deduplican por `wazuh.event.id`: el evento y su finding dan un solo aviso (invariante 6).
- **Conexión a Internet:** solo la registra UniFi. Con Wazuh 5 y equipos UniFi, el trabajo da un error visible en lugar de «sin caídas»; sin UniFi no hay nada que leer.

Quedan para 22.6, como dice la tabla de entregas: la proyección por cliente, los paneles y la recuperación. Los equipos (`endpoints*`) son de 22.5.

**22.2, contenido propio (17/12/2026):** decodificadores y reglas tipo Sigma de UniFi, Hillstone y Zenarmor, generados por `core/wazuh5_content.py` en `deploy/wazuh5/contenido/` y probados en el laboratorio con el recorrido completo (rsyslog, agente 5.0, gestor, indexador y detector).
- **Decodificadores:** solo campos ECS. Lo del fabricante va a `rule.category`, `rule.name`, `rule.id`, `event.code`, `event.reason`, `event.severity`, `event.provider`, `log.level` y `tags`, y `core/wazuh5.py` lo devuelve a la forma de los decodificadores de Wazuh 4 (`data.unifi.*`, `data.hillstone.*`, el JSON de Zenarmor). La interpretación sigue siendo una sola (invariante 4).
- **Acción:** `event.type` (`denied`/`allowed`) sale del vocabulario de Wazuh 4 (`event_contract.ACTION_VALUES`); una acción fuera de él se queda sin `event.type`, es decir, desconocida. En Hillstone, IP, puerto y acción solo salen del registro Threat@FLOW completo, con el mismo patrón que el decodificador de Wazuh 4.
- **Raíz propia:** el espacio propio necesita su propio decodificador raíz. Solo acepta líneas de nuestras familias: si aceptara cualquiera, cada evento de Suricata o SSH se guardaría dos veces (visto en el laboratorio).
- **Reglas:** siete reglas (dos de UniFi, dos de Hillstone y tres de Zenarmor; en la primera redacción ponía ocho por un recuento erróneo), que equivalen a las reglas de Wazuh 4 de nivel 3 o más, **excluyentes** dentro de cada familia, como en Wazuh 4 (una alerta por evento): un evento da como mucho un finding y el informe no lo cuenta dos veces. Niveles según la tabla de `wazuh5.LEVELS` (3 → `informational`, 5 → `low`, 8 → `medium`). Los niveles 10 de Wazuh 4 pasan a `medium` y no a `high`, para no volver urgente lo que no lo era (urgente es nivel 12 o más). Los valores se comparan distinguiendo mayúsculas: se listan las grafías vistas.
- **Detector:** una regla del espacio propio **no se evalúa hasta que un detector incluye su integración**, y promoverla no lo crea. Un detector por integración, con `POST /_plugins/_security_analytics/detectors` (`detector_type` = título de la integración, índice `wazuh-events-v5-network-activity`, `custom_rules` con los identificadores de las reglas en el Content Manager). Con él, los findings llegan a `wazuh-findings-v5-network-activity` en uno o dos minutos.
- **Sincronización:** el gestor recoge los cambios del espacio propio cada **6 minutos**. Una línea que llega antes procesa con los decodificadores anteriores. La carga y la comprobación de que el contenido y los detectores están activos son de 22.6.
- **Resultado en el laboratorio:** cada familia se guarda una vez, con la acción de Wazuh 4. Los siete casos de las reglas (amenaza, aviso de administración, evento crítico, caída, Hillstone de evento y de red, Zenarmor sin etiquetas) dan el finding esperado o ninguno.
- **En el SOC:** el informe semanal, los avisos urgentes, la recuperación de alertas y la conexión a Internet leen ya estas familias. Solo queda fuera ClamAV: un cliente con ClamAV en sus equipos los últimos 30 días sigue sin informe con Wazuh 5.
- **Correlación:** la tabla de entregas la ponía en 22.2. Se pasa a 22.5 porque solo afecta a los equipos (reglas 40112 y 60115 de `endpoint_access.py`), que se leen en 22.5. Confirmado por el responsable del producto el 17/12.

**22.3, entrada Syslog (17/12/2026):** rsyslog en el mismo puerto UDP 5514, un archivo por IP de origen y el agente 5.x del servidor, aplicado por el trabajo root de siempre (`sync_wazuh_sources`). Detalle en la [guía de ingesta](../ingestion.md#entrada-syslog-con-wazuh-5). Probado en el laboratorio con rsyslog 8.2312 real (configuración de Ubuntu más la nuestra) y el recorrido completo:
- **Emisores y formato:** solo se escriben los emisores registrados. Cada familia (Suricata, filterlog en BSD y en RFC 5424, SSH, UniFi, Hillstone y Zenarmor en BSD y en RFC 5424) llega clasificada por su integración, con un EVE de unos 9 KB entero. Un salto de línea inyectado queda escapado.
- **Formatos que exigen los decodificadores estándar:** Suricata, el JSON de EVE sin cabecera. filterlog, la cabecera RFC 5424 **con prioridad** (`<134>1 …`); sin ella el evento se descarta como sin clasificar.
- **Agente parado:** con el valor por defecto, lo escrito mientras está parado se pierde, porque al arrancar lee los archivos conocidos desde el final. Con `only-future-events` en `no` lo recupera todo.
- **Rotación:** con el HUP de rsyslog, 300 de 300 líneas sin repetir, rotando en mitad de una ráfaga. Sin el HUP, rsyslog sigue escribiendo en el archivo rotado.
- **Archivo nuevo:** el agente lo descubre en su siguiente revisión, en torno a un minuto, y lo lee desde el principio.
- **Agente:** la lectura se añade como un bloque `<ossec_config>` más al final de su configuración, y el agente 5.0 lo acepta.
- **El canal HTTPS v1** sigue entrando por el mismo puerto con su identidad `127.80.x`, que pasa a ser el nombre de su archivo. El motor privado (v2) es de 22.4.

**22.4, motor HTTPS (17/12/2026):** el laboratorio confirma que la opción (a) es posible, pero más grande de lo previsto:
- **El identificador llega intacto.** El identificador del mensaje en el nombre de equipo de la cabecera llega a `host.hostname` y a `event.original`. Suricata acepta el JSON de EVE con una clave más (`soc_uid`).
- **Lo que no se clasifica se descarta** (`index_unclassified_events: false` en la política de cada espacio): un mensaje que nadie interpreta no deja rastro. El adaptador JSON de 4.x (`soc-json:`) es uno de ellos.
- **Un recibo propio lo resuelve.** Una raíz propia que acepte también las tramas HTTPS deja un documento de recibo en el espacio propio (`soc-base`, o la familia) para cada mensaje, sin tocar el resto de líneas (comprobado con logtest en el espacio de prueba).
- **Sin identificadores fijos:** Wazuh 5 indexa con identificadores propios, no con `create` e identificador estable. Un reenvío duplicaría documentos y cifras (invariante 6), así que cada mensaje se escribiría una sola vez y, si no se confirma, quedaría retenido para revisión.
- **`event.original` no se puede buscar** (`index: false`): la confirmación tendría que leer los documentos del archivo del canal y compararlos en el SOC.

**Decisión del responsable del producto (17/12/2026): opción (c), retirar el canal HTTPS con Wazuh 5.** Había 0 canales en producción y el piloto está aparcado. Con Wazuh 5:
- el receptor responde 503 y el reenviador conserva sus lotes;
- no se preparan, reabren ni verifican canales, aunque se pueden desactivar;
- el trabajo de entrega no hace nada y la bandeja se conserva;
- Salud del SOC no exige los servicios del motor privado y avisa de cada canal habilitado;
- el instalador del motor privado se niega a ejecutarse.

Con Wazuh 4 todo sigue igual. Si vuelve el piloto, el diseño de arriba (recibo propio, escritura única en `/var/log/remote/127.80.x.log`, confirmación leyendo los documentos del canal y retención sin reenvío automático) es el punto de partida.

**22.5, primera parte (17/12/2026): equipos Linux, configuración segura y vulnerabilidades.** Lo que guarda Wazuh 5.0.0 en el laboratorio (agente 5.0 de Amazon Linux 2023):
- **Fallo encontrado y corregido:** una línea de firewall leída del archivo de rsyslog lleva el identificador del agente del servidor (`001`), no el `000` del gestor de Wazuh 4. Sin la corrección, un emisor sin firewall registrado se habría tomado como un equipo de cliente. `wazuh5.to_legacy` la deja como en Wazuh 4: sin agente (invariante 2).
- **Accesos:** SSH, sudo y PAM del propio equipo llegan como `system-auth`, con usuario, origen y resultado, y la ruta del registro (`/var/log/secure`). La correlación ya la hace el SOC: ráfagas por origen, «repetidos» desde 5 fallos y acceso correcto en los 30 minutos siguientes. Las reglas 40112 y 60115 de Wazuh 4 solo eran un apoyo, y probado con 5 fallos y un acceso correcto da el mismo resultado sin ellas. La recuperación lee `wazuh-events-v5-*` (solo `system-auth` de los equipos, nunca las líneas de los firewalls).
- **Configuración segura (SCA):** Wazuh 5 no manda una alerta por comprobación; guarda el resultado vigente en `wazuh-states-sca-*` (`check.result` «Passed», «Failed» o «Not applicable»). El SOC lee ese estado de los equipos asignados como mucho cada 30 minutos (Wazuh evalúa cada 12 horas) y lo guarda con la misma función, así que el historial de cambios y las excepciones no cambian. El resumen se calcula del mismo estado y solo con una lectura completa (invariante 5). El estado es la configuración actual y cuenta para el cliente al que está asignado el equipo, nunca antes de la asignación (invariante 2).
- **Vulnerabilidades:** el índice `wazuh-states-vulnerabilities-*` tiene los mismos campos que en 4.14 salvo el agente, que pasa a `wazuh.agent.id`. El agente del laboratorio no tiene vulnerabilidades detectadas (con el catálogo de 433.143 cargado), así que se comprueba con el mapeo del índice, no con una fila real.
- **Pendiente (segunda parte):** los eventos de Windows (Defender, 4625, 4740, 4624), que necesitan un equipo Windows con agente 5.0 en el laboratorio (decidido el 17/12: se espera a tenerlo, en lugar de usar solo muestras de logtest), y los cambios de la integridad de archivos. Tras modificar archivos vigilados y analizar, Wazuh 5.0 no guardó eventos ni estados nuevos en el laboratorio. Hasta entonces, con Wazuh 5 esos dos flujos dan un aviso en Salud del SOC en lugar de «sin datos».
- **Tercera parte (19/12/2026, en rama con [M23](m23-separacion-portal-wazuh.md), S.2 segunda parte, [#161](https://github.com/hidagar/soc/pull/161)):** grupos, configuración centralizada y cliente declarado. Lo visto en el laboratorio de Wazuh 5.0:
  - **Etiquetas eliminadas:** un `agent.conf` con `<labels>` se acepta, pero el agente avisa de que las etiquetas se eliminaron en 5.0.0 y las ignora. En cambio, cada evento lleva los grupos del agente (`wazuh.agent.groups`). El cliente declarado sale del grupo `soc-CODIGO`: con varios grupos de clientes, ninguno. Como la etiqueta, solo propone, porque quien instala el agente elige su grupo (`WAZUH_AGENT_GROUP`, que el agente 5.0 sigue leyendo junto al token de alta).
  - **Configuración de los grupos:** la API la valida (rechaza elementos desconocidos y XML roto) y la guarda reindentada. Las plantillas de Defender e integridad de Wazuh 4 se aceptan sin cambios, y el agente la recibe en un par de minutos.
  - **RBAC de la API:** el comodín parcial `group:id:soc-*` se acepta al crear la política, pero no concede nada (403). Y Wazuh no deja crear una política igual a otra con otro nombre. El usuario del portal solo lee: `agent:read` y `group:read`. Los grupos los crea la cuenta de administración desde un proceso root.
  - **Sin índice de agentes:** el estado y la versión de cada agente solo están en la API, no en el indexador.
  - **Pendiente:** la actualización de los agentes de los clientes de 4.14 a 5.0 (Salud del SOC dice cuántos quedan), y el alta con token de un equipo real.

**22.6, primera parte (17/12/2026): contenido propio, detectores y lector.** Lo que en 22.2 se cargaba con un script del laboratorio pasa al SOC:
- **`core/wazuh5_loader.py` y `manage.py wazuh5_contenido --comprobar|--aplicar`** (root, certificado de administración del indexador; nunca desde una vista):
  - compara el espacio propio, el que procesa los eventos, con el repositorio: integraciones, decodificadores, reglas, raíz de la política y un detector activo por integración con todas sus reglas;
  - solo escribe lo que difiere: en el borrador, luego la raíz, después promueve borrador → prueba → propio y crea o actualiza los detectores;
  - un rechazo del Content Manager detiene la carga antes de promover.
- **Probado en el laboratorio:**
  - sin nada que hacer, no cambia nada;
  - un detector borrado se detecta y se vuelve a crear;
  - una regla nueva se aplica, se promueve y se revierte sin diferencias.
- **Salud del SOC** lo comprueba cada 30 minutos con Wazuh 5 y abre un aviso crítico con lo que falta y cómo aplicarlo. Si no puede leerlo, también avisa.
- **Lector del indexador:** su rol lee además `wazuh-events-v5-*`, `wazuh-findings-v5-*` y `wazuh-states-sca-*` (comprobado en el laboratorio). No lee el catálogo de contenido ni el inventario.

**22.6, segunda parte (17/12/2026): lectura continua, servicios y copia.**
- **Hueco encontrado:** con Wazuh 4, el trabajo que lee `alerts.json` cada minuto ingiere **todos** los eventos, no solo los de seguridad: los «logs recibidos» de cada equipo, los agentes de los equipos, el asistente y la VPN. En 22.1 solo se adaptó la recuperación de seguridad.
- **Solución:** con Wazuh 5, `read_indexed_receipts` lee `wazuh-events-v5-*` con un cursor propio en la misma transacción que la ingesta (invariantes 5 y 7) y añade a cada evento su finding, para que la evidencia lleve el nivel de su regla y no se cuente dos veces. Deja un margen de 5 minutos: los detectores de Wazuh crean los findings uno o dos minutos después del evento.
- **Probado contra el laboratorio:** 974 eventos en dos páginas, con los findings, la ventana cerrada y una segunda lectura vacía. Las líneas de firewall no crearon equipos.
- **Salud del SOC** comprueba también rsyslog y el agente del servidor.
- **La copia incluye** la configuración del gestor 5.x (`/etc/wazuh-manager`), su API (`/var/wazuh-manager/api/configuration`, con `rbac.db` aparte), la entrada Syslog (rsyslog y la rotación). `/var/ossec/etc` pasa a ser el agente del servidor.
- **El instalador** reconoce también un gestor de Wazuh 5 para instalar los temporizadores.
- **Sigue en 22.6:** el snapshot del indexador y su prueba de restauración, que hoy exigen índices `wazuh-alerts-*` y harían fallar la copia con Wazuh 5 (necesita un repositorio de snapshots en el laboratorio); proyección por cliente; paneles y SSO; scripts de actualización.

**22.6, tercera parte (17/12/2026): snapshot del indexador.** El snapshot exigía índices `wazuh-alerts-*`, así que con Wazuh 5 la copia habría fallado.
- **Qué copia:** los índices de respaldo de los data streams de eventos y findings (`.ds-wazuh-events-v5-*`, `.ds-wazuh-findings-v5-*`), además de los objetos guardados y la proyección por cliente.
- **Qué no copia:** estados, catálogo, métricas ni eventos sin procesar. Los estados los reconstruyen los agentes y el contenido lo reaplica `wazuh5_contenido`.
- **Ensayo de restauración:** la familia de un índice de respaldo es la de su generación.
- **Probado en el laboratorio** (repositorio de snapshots como en producción): `native_snapshot` copió 17 índices y `test_indexer_restore` restauró con prefijo los 17 (2872 documentos), sin restos ni data streams nuevos.
- **Margen de disco:** con el disco del laboratorio al 81 % la prueba quedó «pospuesta», como debe. Para ensayarla se subió el límite solo en esa ejecución.
- **Pendiente para los paneles:** el perfil de la copia exige los archivos del SSO del panel y `wazuh-install-files.tar` de Wazuh 4. Con Wazuh 5 hay que revisarlos junto con los paneles.
- **Sigue en 22.6:** proyección por cliente, paneles y SSO, scripts de actualización.

**22.6, cuarta parte (17/12/2026): proyección por cliente.** La proyección no lee Wazuh: publica las evidencias del SOC en su propio índice (`soc-customer-N-events`), con rol, DLS y tenant por cliente. Probado en el laboratorio de Wazuh 5.0.0, en el indexador:
- **Rol y tenant:** se crean y se verifican como en `sync_client`.
- **Lectura del cliente:** un usuario con ese rol solo lee sus documentos; uno de otro cliente inyectado en su índice queda oculto por el DLS. Borrar le da 403.
- **Lo que se le deniega:** eventos, findings y estados de Wazuh, el índice de otro cliente, el comodín `soc-customer-*` y `*`. El comodín solo responde 200 si el único índice que coincide es el suyo, igual que en Wazuh 4.
- **Rol reservado:** Wazuh 5 asigna a todos los usuarios (`*`) el rol `wazuh_ai_assistant`, que solo deja leer y escribir las sesiones propias del asistente de IA. Con él, la verificación de aislamiento habría fallado siempre. Ahora se tolera solo si su definición en el indexador es exactamente esa; si alguien lo amplía, el aislamiento deja de darse por bueno.
- **Índices crudos:** con Wazuh 5 la verificación comprueba que se deniegan eventos, findings y estados, en lugar de `wazuh-alerts-*`, que no existe.
- **Publicación y verificación** usan la dirección configurable del indexador (`SOC_INDEXER_ADMIN_URL`).
- **Encontrado, para la siguiente parte:**
  - la autenticación por proxy y la multitenencia, de las que dependen el SSO y los tenants de los clientes, no están en el repositorio: en producción se configuraron a mano, y Wazuh 5 las trae desactivadas;
  - los paneles internos del SOC (`sync_wazuh_dashboards.py`, `soc_dashboard_design.py`) usan campos de Wazuh 4 y mezclan eventos y niveles, que en Wazuh 5 están en índices distintos: hay que rediseñarlos, no solo cambiar nombres.

**22.6, quinta parte (17/12/2026): SSO del panel.** Lo que en producción se configuró a mano queda en el repositorio y probado en el laboratorio:
- **`manage.py wazuh5_sso --comprobar|--aplicar`** (`core/wazuh5_sso.py`):
  - por la API: el rol `soc_portal_scoped` (marca sin datos) y las asignaciones de este y de `soc_portal_reader` al usuario global del SSO (sin quitar el usuario lector);
  - el dominio por proxy con nuestras cabeceras, XFF solo para `127.0.0.1` y la multitenencia, con `securityadmin.sh` y el certificado de administración, verificando el nombre del indexador (sin `-nhnv`, invariante 9). Wazuh 5 no deja cambiar la configuración de seguridad por la API: responde 403 incluso con ese certificado.
- **Instancia SSO del panel** (`deploy/wazuh5/sso`): configuración y unidad de systemd. Escucha en `127.0.0.1:5602/wazuh` con `auth.type: proxy`, multitenencia y verificación TLS completa hacia el indexador. Usa el almacén de claves del panel.
- **Laboratorio:**
  - la instancia SSO arrancó desde la imagen del panel de Wazuh 5.0.0 con esa configuración;
  - `verify_isolation` del cliente 990 pasó completa: datos propios, denegaciones, solo su panel en su espacio, espacio global denegado y escrituras denegadas;
  - unas cabeceras de identidad sin proxy interno recibieron 401.
- **Sin probar:** la unidad de systemd (el laboratorio es de contenedores) y el inicio de sesión desde un navegador a través de Nginx y del portal.
- **Sigue en 22.6:** los paneles internos del SOC rediseñados para eventos y findings, los componentes que exige el perfil de la copia (`wazuh-install-files.tar`) y los scripts de actualización.

**22.6, sexta parte (17/12/2026): paneles internos del SOC y cierre de 22.6.**
- **Paneles internos** (`deploy/soc_dashboard_design.py`, `deploy/sync_wazuh_dashboards.py`): con `SOC_WAZUH_VERSION=5` cada visualización apunta a su patrón, porque los eventos y las detecciones con su nivel están en índices distintos.
  - **Eventos** (`wazuh-events-v5*`): recibidos, bloqueos (`event.type: denied`), fuentes y orígenes.
  - **Findings** (`wazuh-findings-v5*`): detecciones de nivel medio o superior (el umbral 8 de Wazuh 4), críticas (alto o crítico), tendencia, reparto por nivel, tablas, mapa y búsqueda.
  - **Ámbito:** el archivo de rsyslog de cada emisor.
  - **Patrones:** los trae el panel de Wazuh 5, y la sincronización comprueba los dos.
  - **Con Wazuh 4,** la salida es byte a byte la de antes (huella en la prueba).
- **Probado en el laboratorio:** los 30 objetos se cargaron en el panel, todos los campos que agregan existen y son agregables, y cada consulta de datos dio lo mismo que un recuento independiente en el indexador.
- **Pasan a 22.7** (19/12: la instalación y la comprobación de `wazuh-install-files.tar` están en rama con [M23](m23-separacion-portal-wazuh.md), S.5b; el actualizador espera a una 5.0.x posterior), sobre la instalación de paquetes de la VM nueva: el script de actualización dentro de Wazuh 5 y la comprobación de `wazuh-install-files.tar`, que exige el perfil de la copia y de la que la sincronización de paneles saca la credencial de administración. El laboratorio es de contenedores y aún no hay una 5.0.x posterior a la 5.0.0 para ensayar una actualización.
- **Hallazgo de seguridad (resuelto en rama el 18/12/2026 con el SSO con JWT firmado por el portal, [M23](m23-separacion-portal-wazuh.md), S.6, [#160](https://github.com/hidagar/soc/pull/160): la autenticación por proxy queda desactivada con Wazuh 5):** con la autenticación por proxy, el indexador acepta usuario y roles en cabeceras de cualquier conexión que llegue de un proxy interno (en producción, `127.0.0.1`). Comprobado en el laboratorio: pedir el rol de origen `admin` da `all_access`, porque la asignación por defecto lo permite (también por nombre de usuario `admin`). Así, cualquier proceso de la máquina que llegue al indexador, incluido el portal si lo comprometieran, podría actuar como administrador. Por lo que se ve en el código, el diseño de Wazuh 4 es el mismo, aunque su configuración manual de producción no está en el repositorio.
  - **Opciones:**
    - (a) limitar con nftables qué usuarios del sistema pueden conectar a `127.0.0.1:9200` y `:5602`, como ya se hace con las identidades `127.80.x`;
    - (b) cambiar el SSO a JWT firmado por el portal, que el indexador valida, para que una cabecera no baste;
    - (c) quitar `admin` de la asignación de `all_access` por rol de origen y por nombre de usuario, y dejar el acceso de administración solo al certificado.
  - Recomendado: (b), o como mínimo (a) más (c), antes del cambio de producción.

## Datos

- **Modelos del portal:** sin cambios previstos. Las evidencias guardan la versión de origen si hace falta distinguirla en informes, y eso se decide en 22.1.
- **Índices:** eventos y findings 5.x nuevos; histórico 4.x en solo lectura (`wazuh-legacy-4x-*` o el indexador viejo, según 22.0). La proyección por cliente (`wazuh-customer-*`) se rehace con los campos nuevos.
- **Conservación:** la de hoy. El histórico 4.x se conserva el plazo de retención actual (pendiente de confirmar), y después se retira.

## Seguridad y aislamiento

- **Ámbito:** sin cambios en el portal. El indexador 5.0 tiene su propio plugin de seguridad (`wazuh-indexer-security`): rehacer el lector y los roles con el mínimo de permisos.
- **Qué sale hacia fuera:** Wazuh 5 consulta su CTI para vulnerabilidades y contenido. Documentar destino y datos en [seguridad](../security.md) antes del cambio.
- **Invariantes:** 1 (ámbito), 2 (propiedad histórica), 4 (interpretación), 5 (lecturas incompletas), 6 (recibos) y 9 (TLS sin excepciones nuevas) se verifican en cada entrega con pruebas propias.
- **Puertos nuevos:** 1517/tcp para agentes 5.0; 514 o 5514 al rsyslog en lugar del gestor. Revisar las reglas del firewall de la VM y las VPN de las sedes.

## Dependencias y pasos del usuario

- Una **VM de laboratorio** (orientativo: 4 vCPU, 8–16 GB y 150 GB) y, para el cambio, la **VM nueva** de producción (Ubuntu 24.04 o 26.04).
- Muestras **anonimizadas** de registros de cada familia de firewall y de equipos Windows y Linux.
- Un **cliente piloto** para el cambio y una ventana de mantenimiento.
- Decidir las **opciones abiertas** de abajo.

## Pruebas previstas

- Documentos de ejemplo 4.x y 5.x en las pruebas de lectura, con el mismo resultado normalizado.
- `logtest` de 5.0 en el laboratorio para cada decodificador, guardando la salida esperada en el repositorio.
- Pruebas de aislamiento entre clientes y empresas con los índices nuevos.
- Repetición del motor HTTPS y de la ingesta sin duplicados, y lectura parcial sin avance.
- Ensayo completo de cambio y vuelta atrás en el laboratorio, con tiempos medidos.

## Decisiones abiertas

**Decididas el 17/12/2026:** el responsable del producto acepta las ocho recomendaciones marcadas abajo. Lo que dependa del laboratorio (histórico, motor HTTPS) se confirma en 22.0 antes de programarlo.


1. **¿Cuándo?** Recomendado: laboratorio y entregas 22.1–22.6 ya, y el **cambio de producción con la 5.0.2 o posterior**, cuando Wazuh publique hasta cuándo mantiene la 4.14. La 5.0.0 tiene dos días y la propia documentación ya diverge entre versiones.
2. **¿Servidor nuevo o el mismo?** Recomendado: **VM nueva**. Permite volver al 4.14 intacto, y es lo que recomienda Wazuh.
3. **Ingesta Syslog:** rsyslog y agente en el mismo servidor (recomendado, el mínimo cambio para las sedes), o un colector aparte.
4. **Motor HTTPS:**
   - (a) escribir cada mensaje verificado en un archivo que lee el agente 5.x local y confirmar con la búsqueda del evento en el indexador por su UUID (recomendado, si 22.0 confirma que el UUID llega intacto);
   - (b) investigar una API del motor 5.0;
   - (c) retirar la ruta HTTPS, cuyo piloto no ha empezado.
5. **Correlación de accesos:** en el SOC, en Python y con pruebas (recomendado: no depende del indexador ni de sus límites), o con monitores de alertas del indexador.
6. **Histórico 4.x:** reindexado con `wazuh-migrate.sh` si 22.0 confirma que funciona, o el indexador 4.14 en solo lectura durante el plazo de retención.
7. **Código con dos versiones:** cuánto tiempo admitir 4.x después del cambio, por las instalaciones de otros clientes del producto (recomendado: hasta que Wazuh deje de mantener la 4.14).
8. **Agentes de los clientes:** plazo para pasar todos a 5.0 y si se hace en remoto desde el gestor (recomendado, con los equipos propios primero).

## Tamaño orientativo

Grande: entre **10 y 12 semanas** de desarrollo para una persona, más el laboratorio y el cambio. La mayor parte es 22.1–22.3 (lectura, contenido e ingesta). Se revisa con los datos de 22.0.

## Fuentes

Documentación oficial de Wazuh, consultada el 17/12/2026:
- [Notas de la versión 5.0.0](https://documentation.wazuh.com/current/release-notes/release-5-0-0.html).
- [Guía de migración](https://documentation.wazuh.com/current/migration-guide/index.html): [preparación](https://documentation.wazuh.com/current/migration-guide/preparing-for-the-migration.html), [migración](https://documentation.wazuh.com/current/migration-guide/migrating-wazuh.html), [agentes](https://documentation.wazuh.com/current/migration-guide/connecting-and-upgrading-the-wazuh-agents.html) y [tareas posteriores](https://documentation.wazuh.com/current/migration-guide/post-migration-tasks.html).
- Guías del repositorio de Wazuh: [gestor](https://github.com/wazuh/wazuh/blob/main/docs/guide/migration/manager-4x-to-5x.md), [entrada Syslog](https://github.com/wazuh/wazuh/blob/main/docs/guide/migration/syslog-input-4x-to-5x.md), [reglas](https://github.com/wazuh/wazuh/blob/main/docs/guide/migration/rules-4x-to-5x.md), [decodificadores XML](https://github.com/wazuh/wazuh/blob/main/docs/guide/migration/xml-decoders-migration.md), [motor](https://github.com/wazuh/wazuh/blob/main/docs/guide/migration/engine-introduction.md), [sin Filebeat](https://github.com/wazuh/wazuh/blob/main/docs/guide/migration/filebeat-to-indexer-connector.md) y [vulnerabilidades](https://github.com/wazuh/wazuh/blob/main/docs/guide/migration/vulnerability-detection-cti-feeds.md).

Parte de estas páginas solo se pudo leer resumida: lo que se usa para decidir se comprueba en el laboratorio (22.0).
