# Integraciones y alta de equipos

## Flujo de alta

Cliente seleccionado → sede → equipo/perfil → método → instrucciones/configuración → recepción → validación de detección. La sede queda asociada al cliente del contexto; no aceptar otro cliente manipulando POST. OPNsense + Zenarmor es un perfil adicional, no otro fabricante.

El asistente propone primero el método automático (API, luego SSH) cuando el fabricante lo admite; «Manual» queda para envíos ya configurados o sin credenciales. Al terminar la conexión API/SSH/UniFi en su pantalla se vuelve solo al paso 4.

**Destino ya existente hacia el SOC** (`provisioning.py`): si el firewall ya tiene un destino Syslog creado a mano hacia cualquier dirección del SOC (`available_destinations()`, también por nombre DNS) y el mismo puerto, se reutiliza en lugar de crear otro o dar error. En OPNsense se conserva su descripción, aplicaciones y niveles y solo se corrige `enabled` y `udp4`; en UniFi se respeta la dirección del SOC elegida. Con dos o más destinos manuales hacia el SOC se pide dejar uno (cada evento llegaría repetido); si conviven el del panel y uno manual, se avisa sin bloquear. Los destinos hacia otros servidores no se tocan.

API/SSH son opcionales cuando basta Syslog guiado. Inventario intenta descubrir modelo, firmware, serie y versión/edición Zenarmor con datos allowlisted. Desconocido no borra un hecho conocido: mostrar origen, fecha y pendiente. No exigir datos que el conector puede descubrir.

## Capacidades implementadas

| Equipo / motor | Gestión e inventario | Exportación / evidencia | Límites |
|---|---|---|---|
| OPNsense | API key/secret + CA; SSH con huella | Provisioning de destino Syslog; recepción separada | Permisos, ruta, certificado con SAN correcto; algunas lecturas SSH requieren privilegios. |
| Suricata | Descubrimiento de configuración/cobertura | Syslog EVE / JSON y reglas nativas; validación | Una casilla habilitada no acredita IPS; comprobar red/interfaz/acción real. |
| Zenarmor | Configuración/capacidad por API, asociado a OPNsense | Syslog con licencia/capacidad; decoder/rules propios | No eludir suscripción ni raspar DB de informes como reemplazo no contrastado. Revisar bypass/redes. |
| UniFi | Site Manager/Cloud Connector, selección de consola/site | Activity Logging gestionado y verificado por lectura; CEF | No equivale a todos los Flows/CyberSecure. Tratar conflictos con otro SIEM sin sobrescribirlo. |
| Hillstone | Login REST StoneOS e inventario acotado; SSH separado | Syslog y decoder/rules de amenazas | Perfil limitado por firmware; no asumir escritura API ni todas las versiones. Log-Only no es bloqueo. |
| GCC / GDMS | OAuth por región, selección remota/MAC, inventario | Syslog guiado y comprobación de recepción | No hay escritura documentada de Syslog implementada en el cliente cloud. Proxy web no es API estable. Amenaza real pendiente. |
| ClamAV | Cobertura cuando hay datos | Contemplado por contrato | Corpus v1 sin muestra real; no afirmar validación completa. |

## Reputación CrowdSec (solo lectura)

Contexto de reputación de IPs externas (hoja de ruta 4A/C1), en `core/reputation.py`. El trabajo protegido `reputation` (cada 15 minutos) consulta y guarda la caché `IpReputation`; la web solo lee la caché. Dos fuentes, cada una activa si tiene clave y combinables (modo `lapi+cti`):

| Fuente | Coste | Consulta | Caché | Qué IPs |
|---|---|---|---|---|
| Listas del motor local | Gratuito | `GET <SOC_PORTAL_CROWDSEC_LAPI_URL>/v1/decisions?ip=<ip>` con la cabecera `X-Api-Key` (clave de bouncer). La IP no sale de la VM. | 6 horas; hasta 500 IPs por ejecución | Todas las candidatas |
| API CTI | De pago | `GET https://cti.api.crowdsec.net/v2/smoke/<ip>` con `x-api-key` | 3 días; `SOC_PORTAL_CROWDSEC_DAILY_LIMIT` al día y, si se declara, `SOC_PORTAL_CROWDSEC_MONTHLY_LIMIT` al mes | Las prioritarias dentro del cupo |

Cada fuente guarda sus campos con su propia fecha y caducidad (`listed`, `list_*`, `lists_*_at` y `cti_found`, reputación, `cti_*_at`); actualizar una no borra la otra. En cada ejecución se consultan primero las listas y después la CTI, que ordena así: tráfico permitido, IPs que ya figuran en una lista, nivel más alto y repetición. Un problema de una fuente (cupo, clave, motor caído) no detiene la otra; el error, también «… en pausa hasta las HH:MM» mientras dure una pausa, se muestra en «Salud del SOC» y en la página «Reputación CrowdSec», que también muestra el consumo del cupo CTI del día y del mes. Para un plan mensual, fijar `SOC_PORTAL_CROWDSEC_MONTHLY_LIMIT` al cupo contratado y `SOC_PORTAL_CROWDSEC_DAILY_LIMIT` a ese cupo entre 31 (por ejemplo, 5000 y 160), para repartirlo durante el mes.

- **Qué IPs se consultan (ambas fuentes):** solo orígenes **públicos** de evidencias de los últimos 7 días cuyo destino es una red interna o una IP pública de un cliente. Nunca IPs internas, IPs de clientes o del SOC (orígenes Syslog, propiedad de fuentes, transporte HTTPS, IP pública Syslog) ni destinos de conexiones salientes. Orden: tráfico permitido, nivel más alto y repetición.
- **Listas:** el motor recibe la lista comunitaria (origen `CAPI`) y hasta tres listas de la consola del plan gratuito (origen `lists`). Una IP figura si tiene alguna decisión vigente, también por rango; se muestra «En lista de bloqueo» con las listas de origen, los escenarios y el rango. Sin decisiones se muestra «No figura en las listas», que **no** significa que sea benigna. 401/403 (clave) pausa seis horas; motor caído o puerto cerrado se anota en «Salud del SOC» y se reintenta en la siguiente ejecución. La URL debe ser HTTP hacia el propio equipo o HTTPS: la clave no viaja en claro por la red.
- **API CTI:** la API responde 429 a consultas casi seguidas (comprobado en la VM), así que cada ejecución envía un lote pequeño (`SOC_PORTAL_CROWDSEC_CTI_PER_RUN`, 2 por defecto y como máximo 8, lo que cabe con margen en los 180 s que systemd concede al trabajo) separado 15 s; cada 15 minutos da capacidad de sobra para el cupo diario. El consumo se guarda **antes** de cada consulta: si el trabajo se corta a medias, el cupo no se subestima. Una IP cuya consulta falla no se reintenta hasta el día siguiente, para que una sola dirección no agote el cupo. Un 429 (límite de ritmo o cupo) pausa lo que indique `Retry-After` o, si no lo indica, 15 min, 1 h y después 6 h mientras se repita; una consulta correcta reinicia la escala. 401/403 (clave) pausa seis horas; 404 se guarda como «sin datos». Se guardan reputación, confianza, ruido de fondo, puntuaciones generales, comportamientos, clasificaciones, posibles falsos positivos, ASN, país y fechas de la comunidad.
- **En ambas:** un fallo de una IP no detiene el resto; la clave nunca se guarda ni se muestra; solo se guarda el resumen mostrado, con la fecha del dato; se purga a los 90 días.
- **Dónde se ve:** «Investigar IP» y «Detecciones prioritarias», solo personal del SOC. No se muestra a clientes ni se usa en informes. La etiqueta muestra la reputación CTI si existe y la lista como complemento. En «Detecciones prioritarias», un aviso cuenta los grupos de tráfico **permitido** cuyo origen está en una lista o tiene reputación CTI maliciosa o sospechosa, y el filtro «Reputación CrowdSec» muestra esos orígenes, solo los permitidos, o **oculta el ruido de fondo** (CTI con ruido de fondo alto o posible falso positivo). El filtro actúa sobre los 500 grupos de mayor prioridad y no cambia prioridad, motivos ni orden.
- **Página «Reputación CrowdSec»** (Detección e investigación, `core/reputation_views.py`): modo y estado del trabajo; recuento por origen de las listas del motor (comunitaria, consola, detección local, manual) con sus principales motivos, que el trabajo calcula cada hora leyendo `/v1/decisions?origins=` por bloques, con memoria acotada y un máximo de 64 MiB por origen; y las IPs de origen en lista del periodo con listas, motivo, rango, clientes, detecciones y permitidas. Las detecciones se filtran con el ámbito de cliente del usuario; la web solo lee la caché y el estado, nunca consulta al motor.
- **Qué no hace:** no crea incidencias, no cambia acción, prioridad ni motivos de una detección y no bloquea nada. Estar en una lista o «ruido de fondo» alto no prueba un ataque dirigido al cliente.

## Listas de bloqueo del SOC (7A/C2, fase 1)

El SOC hace de puente entre CrowdSec y los firewalls de cada cliente (`core/blocklist.py`, «Detección e investigación → Listas de bloqueo», permiso `manage_operations`). Se activa cliente a cliente; empezar con un piloto.

1. **Qué entra en la lista:** IPs que han atacado a **algún cliente del SOC** en los últimos 7 días y que CrowdSec tiene en una lista (dato de menos de 24 h) o la CTI califica de **maliciosas** (dato vigente). «Sospechosa» no basta.
   - **Nunca entran:** el ruido de fondo y los posibles falsos positivos según la CTI, las direcciones no públicas, las IPs de clientes y del SOC (las mismas que protege la reputación, incluidas las direcciones de gestión de los equipos) ni las **excepciones del cliente** (IPs o CIDR, una por línea). Las excepciones y las IPs protegidas se vuelven a aplicar **al servir** la lista: una excepción nueva surte efecto en la siguiente descarga del firewall, sin esperar al recálculo.
   - **Orden y tope:** primero las que atacaron a este cliente, luego las que atacaron a más clientes (protección preventiva) y luego las de más detecciones, con un máximo configurable (2000 por defecto).
   - El trabajo `blocklists` la recalcula cada 15 minutos. Con excepciones no válidas conserva la última lista buena y lo avisa. Si un operador cambia los ajustes mientras se recalcula, el recálculo no los pisa: se descarta y se repite en la siguiente ejecución.
   - **Caducidad:** si la lista no se ha recalculado en 24 horas, la URL sirve una lista vacía (los datos ya no cumplen el criterio de frescura) y la página lo avisa.
2. **Observación:** sin tocar el firewall, la página calcula qué habría bloqueado con las detecciones reales del cliente: IPs, detecciones y, sobre todo, cuántas fueron **permitidas** (tráfico malicioso que hoy entra).
3. **Publicación:** `GET /feeds/bloqueo/<cliente>/<token>/` devuelve una IP por línea (`text/plain`). Funciona sin sesión, porque la llama el firewall. El token es propio del cliente, se guarda cifrado y como hash, y se rota desde la página (permiso `manage_connections` y MFA reciente). Un token incorrecto da 404. Tras rotarlo, la URL **anterior** sirve una lista vacía en lugar de 404 (OPNsense conserva el último contenido si la descarga falla, y el bloqueo quedaría fuera del alcance del freno de emergencia); la página avisa mientras algún firewall siga usándola y si la regla está activa pero el firewall no ha descargado la lista en 2 horas. La URL usa `SOC_PUBLIC_ORIGIN`: el firewall debe poder alcanzarla por HTTPS.
4. **Freno de emergencia:** «vaciar la lista» hace que la URL sirva una lista vacía y el firewall deja de bloquear en su siguiente descarga (aprox. 1 h). Para no retrasar una emergencia, detener no exige repetir el MFA; reanudar sí. Revertir la regla desde el control de cambios la retira del todo.
5. **Bloqueo en OPNsense (plantilla «Bloqueo CrowdSec del SOC»):** desde la página del cliente, con `manage_connections`, se crea un plan en «Plantillas y cambios» con:
   - un alias `SOC_CROWDSEC_<plan>` de tipo URL table que descarga la lista (aprox. cada 15 minutos desde la plantilla 1.1; antes, cada hora);
   - una regla `block` de entrada en WAN, IPv4 e IPv6, con registro, creada **desactivada**.

   Activarla sigue el flujo existente: aprobación con MFA y nombre del equipo, savepoint, verificación del acceso de gestión y confirmación, o reversión automática. El plan no guarda el token. Revertir con borrado elimina primero la regla y después el alias, y nunca reutiliza un alias con el mismo nombre que no sea suyo.

6. **Bloqueos manuales del analista (fase 2):** en la lista de cada cliente, una IP o red pública (como máximo /24 en IPv4 y /48 en IPv6) con motivo y caducidad de 1 a 90 días.
   - **Alcance:** solo ese cliente, o todos los clientes con la lista activada (exige acceso global; se ven en la página general).
   - **Prioridad:** entran primero y no cuentan para el máximo de entradas, aunque la IP aún no haya atacado.
   - **Límites:** las excepciones del cliente y las IPs protegidas siguen mandando; si chocan, no se crea el bloqueo y se explica por qué.
   - **Permisos:** crear exige MFA reciente; retirar no, como el freno de emergencia. Ambas acciones se auditan (`blocklist.manual_add` / `manual_revoke`) y la lista se recalcula al momento.
   - **Caducidad:** un bloqueo caducado deja de servirse aunque la lista aún no se haya recalculado.
7. **Atacantes detectados por el propio SOC (fase 2, opcional por cliente):** decisiones `ban` del motor CrowdSec de la VM del SOC con origen `crowdsec`, leídas en cada recálculo con `SOC_PORTAL_CROWDSEC_LAPI_KEY`.
   - **Orden:** entran tras los manuales y antes de la lista automática, aunque no hayan atacado a ese cliente: protección preventiva.
   - **Exclusiones:** solo IPs públicas y redes acotadas, con las mismas excepciones.
   - **Motor caído:** se usa la última lectura correcta durante una hora y después no se incluyen (estado seguro). La página lo avisa.

8. **Eficacia en el firewall:** el trabajo protegido `blocklist_efficacy` (cada hora) lee por API, de cada regla «Bloqueo CrowdSec del SOC» activa en un OPNsense:
   - los contadores de la regla (`/api/firewall/filter_util/rule_stats`, OPNsense 23.7 o posterior);
   - cuántas IPs de la tabla tiene cargadas el firewall (`/api/firewall/alias_util/list/<alias>`).

   La página del cliente muestra los paquetes bloqueados hoy, en 7 días y desde la primera medición, y las IPs cargadas frente a las publicadas. La página general añade la columna de 7 días.
   - **Reinicios:** los contadores de pf vuelven a cero al recargar reglas o reiniciar; se acumula por diferencias y se cuenta el reinicio.
   - **Fallos:** un fallo de la API conserva lo medido y muestra un texto fijo, sin la respuesta del proveedor.
   - **Tabla vacía:** si la regla está activa pero la tabla está vacía, la página lo avisa (el firewall no está descargando la lista).
   - **Lectura:** son paquetes bloqueados, no ataques; una conexión rechazada puede ser varios paquetes.

9. **Lista de salida (C2):** opción por cliente, desactivada por defecto. Publica destinos a los que los equipos del cliente no deben conectarse, en `GET /feeds/bloqueo/<cliente>/<token>/salida/`. Usa el mismo token y el mismo freno de emergencia que la lista de entrada.
   - **Fuentes:**
     - bloqueos manuales con dirección «Salida» o «Entrada y salida»;
     - si se activa «Incluir destinos C2», destinos de detecciones **salientes** de la familia malware/control remoto de los últimos 7 días que se repiten en al menos 2 días o en 2 clientes. Un destino visto una sola vez puede ser un falso positivo de firma.
   - **Exclusiones:** las mismas que la lista de entrada. Por privacidad, estos destinos **no** se consultan en CrowdSec (ni CTI ni motor).
   - **Plantilla «Bloqueo de salida (C2) del SOC»:** alias `SOC_C2_<plan>` de tipo URL table y regla `block` en WAN con dirección `out` y destino el alias, creada desactivada. Sigue el mismo control de cambios y se mide igual que la de entrada. Antes de activarla, revisar que ningún destino sea un servicio compartido legítimo (CDN, nube) y completar las excepciones.

10. **Lo que ve el cliente:** con la lista publicada (no detenida) y una regla activa, el portal (Firewalls) y el informe semanal muestran «Bloqueo proactivo del SOC». Solo se publican cifras agregadas (`blocklist_efficacy.client_protection`): número de IPs en la lista de entrada y de salida, firewalls con la regla y paquetes bloqueados en el periodo (últimos 7 días en el portal, la semana del informe en el informe, que queda congelado con su versión). Nunca IPs, motivos, bloqueos manuales ni errores. Sin medición todavía, se dice que está empezando; con el freno de emergencia echado no se muestra nada.
11. **Desde la investigación:** «Investigar IP» ofrece, para una IP pública y a quien tiene `manage_operations`, «Bloquear en la lista de <cliente>» para cada cliente afectado. Abre el formulario de bloqueo manual con la IP ya escrita; el motivo, la caducidad y el MFA siguen siendo obligatorios.

12. **UniFi (Network 9/10):** UniFi no descarga listas por URL. El SOC escribe las IPs en una lista de UniFi a través del conector de Site Manager (API oficial de Network, `core/unifi_blocklist.py`), con la clave UniFi del equipo.
    - **Crear lista y política desde el SOC (recomendado):** «Crear lista y política de bloqueo en <consola>» hace en un paso:
      - da de alta por API la lista IPv4 `SOC Bloqueo entrada` (o `SOC Bloqueo salida C2`), en formato `{type, value}` (comprobado en Network 10, consola de BCM);
      - la llena con las IPs del SOC;
      - crea las políticas `BLOCK` **desactivadas**: entrada de External→Internal y External→Gateway, con la lista en el origen; salida de Internal→External, con la lista en el destino. El `ipProtocolScope` se copia de una política del operador (si no hay, IPv4) y el registro va activado.

      Si la lista o las políticas ya existen con ese nombre, se reutilizan. «Activar la política de bloqueo» (MFA reciente) las activa y lo verifica leyendo; «Desactivar» deja de bloquear al momento, sin MFA. «Retirar políticas, vaciar y dejar de gestionar» borra solo las políticas del SOC y deja la lista con `192.0.2.1`. Todo requiere `manage_connections` y queda auditado. Solo se modifican o retiran políticas «SOC…» cuyo identificador guardó el SOC; si alguien las renombra en UniFi, dejan de tocarse. **Antes de activar, revisar el orden**: UniFi aplica la primera política que coincide, y una que permita ese tráfico y esté antes (p. ej. de un reenvío de puertos) dejaría pasar a las IPs de la lista. «Poner las del SOC las primeras» (MFA reciente) lo resuelve por API (`PUT …/firewall/policies/ordering` por cruce de zonas): adelanta solo las políticas del SOC, deja las demás en su orden, envía la lista completa del cruce (UniFi rechaza una parcial), comprueba que el conjunto no cambia y verifica leyendo. No activa nada. Si el cruce tiene políticas antiguas migradas del firewall anterior de UniFi, la API las lista sin identificador y no permite reordenarlo: el panel no toca nada y pide arrastrar la política del SOC en UniFi; `unifi_bloqueo_comprobar` indica la posición y cuántas hay.
    - **O a mano en UniFi:** una lista de IPs IPv4 (*traffic matching list*) cuyo nombre empiece por `SOC`, con una IP de prueba, y la política de bloqueo que la use (entrada: de External hacia Internal/Gateway; salida C2: de Internal hacia External). En ese caso el SOC solo escribe la lista y no toca esas políticas.
    - **Comprobación de solo lectura** (en el servidor, con la clave cifrada de la consola): `manage.py unifi_bloqueo_comprobar [--equipo NOMBRE]`, cargando el entorno como `deploy/update.sh`. Muestra vinculación, zonas, listas «SOC…» con su número de entradas, políticas del SOC o que usan su lista (estado, acción, zonas, orden) avisa si hay políticas ALLOW del mismo flujo evaluadas antes, indica la posición en el orden oficial (o «ya es la primera») y avisa si el estado activado/desactivado que guarda el panel no coincide con UniFi (cambio hecho fuera del panel). Solo hace GET y no imprime IPs, claves ni respuestas de UniFi.
    - **En el SOC:** en la lista del cliente, «Buscar listas SOC…» muestra solo listas IPv4 «SOC…» (nombre y número de entradas, nunca IPs). «Gestionar desde el SOC» la vincula a la lista de entrada o de salida. Requiere `manage_connections` y MFA reciente.
    - **Escritura:** el formato de cada entrada se aprende de la propia lista. Se escribe con el trabajo de listas (cada 15 minutos) solo cuando cambia el contenido, y se vuelve a leer para verificarla. Solo IPv4, hasta 4000 entradas. Rutas permitidas: leer sitios, listas, zonas y políticas; crear una lista «SOC…» de IPv4 o una política «SOC…» de bloqueo desactivada; leer o sustituir una lista concreta; y leer, modificar o borrar una política concreta (el código exige que sea «SOC…» y creada por el SOC). Nada más.
    - **Vacía o detenida:** el freno de emergencia y «Vaciar y dejar de gestionar» escriben al momento una única dirección de documentación (`192.0.2.1`). Una lista renombrada o cambiada de tipo deja de modificarse y se avisa.
    - **Actualización automática:** el trabajo protegido «Listas de bloqueo del SOC» (cada 15 minutos, lanzado por `soc-monitor` como `soc-job@blocklists`) recalcula las listas y escribe en cada consola solo si cambian. Si una consola lleva más de una hora sin poder actualizarse, se abre un aviso en «Salud del SOC» (`platform:unifi-blocklist:<n>`), que se cierra solo al volver a funcionar.
    - **Eficacia (indicio):** UniFi no da contadores por política. Desde que el panel activa las políticas (`policies_enabled_at`), el trabajo horario `blocklist_efficacy` (y `unifi_bloqueo_comprobar`, en el momento) cuenta las detecciones de ese equipo cuyo origen (destino, en salida) está en la lista actual, y la ficha muestra la última medida: si llegan «permitidas», ese tráfico pasó y hay que revisar orden y estado en UniFi. Sin detecciones es un indicio, no una prueba de bloqueo. Si se activaron fuera del panel, no hay fecha: pulsar «Activar» en el panel para empezar a medir.
    - **Lo que ve el cliente:** el portal y el informe muestran la consola como protegida solo con las políticas del SOC activas, y sin cifras de paquetes (UniFi no ofrece contadores por regla).

Para otros fabricantes no hay plantilla: se puede configurar a mano una tabla de IPs por URL con la misma dirección. Pendiente de fases siguientes: UniFi y Hillstone, y la eficacia por IP (qué atacantes concretos cortó) a partir de los registros de la regla. Antes de usar las listas de CrowdSec para proteger redes de terceros, revisar sus condiciones de uso para proveedores de servicios.

**Atacantes repetidos** (opción por cliente, desactivada por defecto): entra en la lista una IP pública que ha atacado a ese cliente al menos 5 veces en 2 días distintos de los últimos 7, aunque CrowdSec no la conozca. Motivo «Ataques repetidos a este cliente». Solo cuenta lo que llega de su propio firewall; se descartan ruido de fondo y posibles falsos positivos de la CTI, excepciones del cliente e IPs de clientes y del SOC. Si la IP ya está por CrowdSec, se añade el motivo.

## Ataques a varios clientes (`core/campaigns.py`)

«Detección e investigación → Ataques a varios clientes» lista las IPs públicas que han atacado a 3 o más clientes en 24 h, 3 días o 7 días: clientes afectados con sus detecciones y permitidas, reputación CrowdSec y si ya hay un bloqueo común. El «Resumen» avisa de las de las últimas 24 h sin bloqueo común.

- Se calcula con el gestor con ámbito: un operador con clientes asignados solo ve las IPs que atacan a varios de *sus* clientes y nunca el nombre de otros.
- Se excluyen orígenes no públicos y las IPs de clientes y del SOC (`protected_addresses`).
- «Bloquear en todos» crea un `ManualBlock` común (entrada, 1/7/30 días, motivo automático) con `add_manual`, así que valen sus frenos: acceso global, permiso de operaciones, MFA reciente, auditoría, excepciones de cada cliente e IPs protegidas. Solo acepta IPs que figuren en la vista en ese momento. Lo reciben los clientes con la lista de bloqueo activada en su próxima descarga.
- Atacar a varios clientes no acredita un compromiso: es un criterio de bloqueo preventivo, no de infección.

## Listas de CrowdSec guiadas por los ataques reales (Service API)

`core/crowdsec_catalog.py` y la página «Detección e investigación → Listas de CrowdSec» (permiso `manage_operations`; altas y bajas con `manage_connections` y MFA reciente). El trabajo protegido `crowdsec_lists` (cada 5 minutos) usa `SOC_PORTAL_CROWDSEC_SERVICE_KEY` contra `https://admin.api.crowdsec.net/v1` con la cabecera `x-api-key`.

1. **Catálogo diario:** `GET /blocklists?include_filter=all` (paginado) y, con `subscribed_only=true`, las listas que ya tiene la organización. Las Service API Keys no ofrecen permiso sobre motores (`GET /engines` da 403, comprobado con una clave real con todos los permisos de la consola), así que por defecto se suscribe la **organización** (`entity_type: org`), equivalente con un único motor; si la clave puede ver motores o se fija `SOC_PORTAL_CROWDSEC_ENGINE_ID`, se suscribe ese motor. La baja retira las suscripciones que liste `GET …/subscribers`.
2. **Evaluación con los ataques reales, sin descargas:** CrowdSec no deja descargar listas no suscritas (403) y las suscritas devolvieron 204 en la VM, así que cada hora se mide en local con datos ya obtenidos, contra los orígenes públicos de tráfico entrante de los clientes en 30 días:
   - **Listas suscritas — exacto (motor):** las decisiones del motor llevan como motivo el nombre de la lista (`crowdsec_wordpress`, `firehol_greensnow`…). Su aporte son los atacantes que solo cubre esa lista (ni la comunitaria ni otra).
   - **Resto — estimado (CTI):** la API CTI indica en `references` (`list:<nombre>`) en qué listas está cada IP consultada, también las no suscritas. Su aporte son los atacantes de la muestra que hoy no cubre ninguna lista. La página indica sobre cuántos atacantes consultados se estima; la muestra crece con las consultas CTI priorizadas.
   - **Puntuación:** aporte + 4 × atacantes con tráfico permitido + 0,5 × clientes, y 0 si CrowdSec declara más de un 1 % de falsos positivos.
   - No hay llamadas externas en la evaluación ni se envían IPs de clientes por esta vía.
3. **Recomendadas:** listas gratuitas o premium sin suscribir que aportan al menos 3 atacantes y tienen puntuación > 0. Las platino no se proponen.
4. **Suscripción:** «Suscribir» o «Dar de baja» deja la petición en cola. El trabajo la ejecuta (`POST /blocklists/{id}/subscribers` con `remediation: ban`, o `DELETE …/subscribers/{entidad}`) y lo audita con el usuario que la pidió. Cambia las suscripciones de toda la organización, así que exige además **acceso global** al SOC.
5. **Modo automático** (`SOC_PORTAL_CROWDSEC_AUTO_SUBSCRIBE=N`, 0 por defecto): el SOC suscribe por su cuenta las mejores recomendadas hasta N listas, marcadas «Suscrita por el SOC» y auditadas. Nunca da de baja por su cuenta.
   - Una lista dada de baja por el SOC o en la consola queda «Descartada por el SOC»: no se vuelve a recomendar ni a suscribir sola. Un alta manual la recupera.
   - Si CrowdSec rechaza el alta (403, fuera del plan), la lista queda «Sin acceso con el plan» y el modo automático pasa a la siguiente recomendada en lugar de reintentarla cada 5 minutos.

Las listas suscritas llegan al motor local (origen `lists`) y, desde ahí, a la reputación y a las listas de bloqueo de los clientes, que solo incluyen IPs que han atacado a algún cliente. Probado con una Service API simulada según su especificación OpenAPI. Comprobado en la VM: clave inválida → 403, catálogo y suscripciones con la clave real, nombres de lista en las decisiones del motor y en `references` de la CTI.

### Instalar el motor local (modo gratuito)

En la VM del portal (o en otra, con HTTPS), según la documentación oficial de CrowdSec:

```sh
curl -s https://install.crowdsec.net | sudo sh   # repositorio oficial de paquetes
sudo apt install crowdsec
sudo cscli console enroll <clave-de-inscripción>   # cuenta de la consola; aceptar en app.crowdsec.net
sudo systemctl restart crowdsec
sudo cscli bouncers add soc-portal                  # muestra la clave UNA vez
```

Guardar la clave como `SOC_PORTAL_CROWDSEC_LAPI_KEY=` en `/etc/soc-portal/portal.env` (nunca en el repositorio ni en el chat) y reiniciar `soc-portal`. Comprobar con `sudo cscli decisions list --origin CAPI | head` que llega la lista comunitaria (puede tardar hasta dos horas tras el primer arranque) y, en la consola, suscribir el motor a las listas gratuitas deseadas.

- **Lista completa o «Lite»:** CrowdSec entrega la lista comunitaria completa solo a motores que comparten señales de sus propias detecciones; si no comparten, reciben la versión reducida. Compartir señales envía a CrowdSec las IPs que el motor detecta atacando a la VM (con escenario y hora), no los eventos de los clientes. **Decisión del 28/11/2026: el motor del SOC no comparte señales.** Se aplica con `sudo deploy/configurar_crowdsec_privado.sh --aplicar`: escribe `api.server.online_client.sharing: false` en `/etc/crowdsec/config.yaml.local` (archivo de ajustes locales de CrowdSec, sin tocar `config.yaml`), comprueba la configuración con `crowdsec -t`, desactiva las opciones de la consola (`cscli console disable --all`: decisiones manuales, escenarios propios o modificados y contexto) y reinicia el motor. La lista comunitaria se sigue recibiendo en su versión reducida, y las listas suscritas en la consola. `--ver` muestra el estado.
- **Este motor no bloquea nada:** sin bouncer de firewall instalado, sus decisiones solo se consultan. Bloquear es la fase 7A/C2.
- Puerto: la API local escucha en `127.0.0.1:8080` por defecto. Si choca con otro servicio, cambiar `api.server.listen_uri` en `/etc/crowdsec/config.yaml` y ajustar `SOC_PORTAL_CROWDSEC_LAPI_URL`.

Comprobado contra un motor CrowdSec real: respuestas `null` sin decisiones, decisión de la lista comunitaria y por rango, 403 con clave inválida y puerto cerrado. La API CTI de pago solo se ha comprobado con clave inválida (403); el resto de su contrato está probado con respuestas simuladas.

## Inteligencia Q-Feeds (fase 1)

`core/threat_intel.py` y la página «Detección e investigación → Inteligencia Q-Feeds» (permiso `manage_operations`). Q-Feeds es una fuente de listas de IPs y dominios maliciosos (malware, botnets, C2), con plan gratuito (cada 24 h), Plus (4 h) y Premium (20 min). Esta fase es solo de **observación**: no bloquea nada ni distribuye listas a los firewalls.

1. **Descarga:** el trabajo protegido `threat_intel` (cada 15 minutos) usa `SOC_PORTAL_QFEEDS_KEY`.
   - Usa el mismo protocolo que el plugin oficial de OPNsense: lee el índice `GET https://api.qfeeds.com/licenses.php` con autenticación Basic (usuario `api_token`, contraseña la clave) y descarga en `GET /api.php?feed_type=<lista>&type=opnsense` solo las listas incluidas en la licencia cuya versión ha cambiado.
   - La clave va en la cabecera, nunca en la URL.
   - Listas por defecto: `malware_ip` y `malware_domains` (`SOC_PORTAL_QFEEDS_FEEDS`).
2. **Copia local:** `ThreatIndicator` (IP, red o dominio, con sus categorías) se lleva a la versión publicada en transacciones cortas: se borra lo que ya no está y se añade lo nuevo. Con 130.000 IPs, la primera carga tarda unos 7 s y cada actualización unos 3 s en SQLite.
   - **Se descartan:** IPs no públicas, redes más amplias que /16 en IPv4 o /32 en IPv6 y dominios no válidos. La página indica cuántos.
   - **Límites:** 64 MiB por lista y 500.000 indicadores.
3. **Vigencia:**
   - Una lista se usa mientras se haya comprobado en las últimas 36 horas.
   - Si no, deja de usarse (estado seguro) y se abre `platform:threat-intel` en «Salud del SOC». Ese aviso se abre también, al momento, si Q-Feeds rechaza la clave o la licencia.
   - Tras un 401, 403 o 429, el trabajo espera una hora antes de reintentar, como el plugin oficial. Si se cambia la clave, se reintenta en la pasada siguiente sin esperar (se compara una huella corta de la clave, que no permite recuperarla).
   - Un rechazo del índice se explica en la página: 401, clave no reconocida (copiada incompleta, con espacios o comillas, o revocada); 403, clave caducada o que no permite la IP del servidor del SOC (las claves de Q-Feeds pueden limitar las IP y los programas que las usan).
   - A los 7 días sin comprobar, o al retirar la clave, la copia se borra: son datos con licencia.
4. **Consulta local:** «Investigar IP» y el buscador de la página indican si una IP (o la red que la contiene) o un dominio figura en las listas, con sus categorías. No se envía nada a Q-Feeds; tampoco se usa su portal de consulta, que sí recibiría la IP.
5. **Coincidencias con los clientes (7 días):** `ThreatIntelMatch` guarda las IPs públicas de las detecciones que figuran en las listas, recalculadas en cada ejecución (hasta 2000). Las ven solo los operadores con ese cliente en su ámbito.
   - **Destinos salientes:** conexiones de equipos del cliente hacia IPs de las listas, con las IPs internas implicadas. Hasta ahora no se podían revisar, porque no se consultan a terceros (véase [seguridad](security.md#terceros-con-datos-de-ip)). Una conexión permitida hacia infraestructura de malware o C2 es motivo para revisar el equipo. No acredita una infección, y la interpretación del evento no cambia (invariante 4).
   - **Orígenes entrantes:** indica si el atacante también está en las listas de CrowdSec. Así se mide lo que Q-Feeds aporta antes de elegir plan.
   - **Excluidas:** las IPs de clientes y del SOC (`protected_addresses`).
6. **Límites:**
   - Solo se revisan las IPs que aparecen en las detecciones que recibe el SOC, no todo el tráfico.
   - Los dominios solo se consultan a mano: las evidencias no guardan nombres de dominio.
   - Q-Feeds no publica la caducidad por entrada ni una tasa de falsos positivos.
7. **Licencia:** el contrato de Q-Feeds limita el uso a fines internos y prohíbe redistribuir los datos a terceros, con una licencia por equipo que los use. Esta fase no sirve las listas a ningún firewall. Llevarlas a firewalls propios o de clientes (fases 2 y 3) requiere licencia por firewall y, para clientes, un acuerdo escrito con Q-Feeds. *Superado el 20/11/2026: acuerdo de redistribución equivalente al de CrowdSec (secciones siguientes).*

Comprobado con una clave real del plan gratuito el 05/11/2026:
- descarga correcta de las dos listas, unos 210.000 indicadores en total;
- coincidencias con detecciones reales de clientes.

El plan gratuito publica cada indicador solo con una marca de tiempo (`t`): no trae la lista de categorías (`m`) que usa el plugin. La página lo indica («Sin categoría en este plan»), y una IP en la lista solo significa que Q-Feeds la considera maliciosa.

## Q-Feeds, plan A: uso central con un plan de pago (20/11/2026)

Decisión del 20/11/2026: contratar un plan de pago de Q-Feeds para el SOC y usarlo **solo de forma central**. La VM del SOC descarga las listas y las cruza con lo que recibe de todos los clientes. El mismo día se acordó también con Q-Feeds la redistribución en las listas de bloqueo del SOC, como con CrowdSec: ver la sección siguiente.

**Lo que añade al código de la fase 1:**
1. **Revisión de las conexiones salientes.** Cada destino de las listas al que conecta un equipo de un cliente queda «por revisar», primero los que tuvieron tráfico permitido. Se revisa en «Inteligencia Q-Feeds» o en la bandeja de trabajo, y el menú muestra cuántos esperan (en rojo si alguno tuvo tráfico permitido). Solo lo ve quien tiene el permiso de operaciones, dentro de su ámbito de clientes. Hay dos decisiones:
   - **Sin riesgo:** con un motivo opcional (un CDN, un servicio legítimo…).
   - **Abrir incidencia:** crea una incidencia **interna** con el equipo, los equipos internos implicados, las listas, las categorías y los recuentos. Si la incidencia ya existe y sigue abierta, lleva a ella. Exige el permiso de abrir incidencias.

   La decisión se guarda en `ThreatIntelReview` (migración 0078), porque las coincidencias se recalculan enteras cada 15 minutos. El destino vuelve a la cola si aparece tráfico nuevo hacia él después de descartarlo o después de resolver la incidencia. Ambas decisiones quedan en la auditoría.
2. **Listas que ofrece la licencia.** La página muestra todas las listas del índice de Q-Feeds, incluidas o no, y si el SOC las descarga. Tras subir de plan se ve qué listas nuevas de IPs o dominios añadir a `SOC_PORTAL_QFEEDS_FEEDS`. Las de URL no se usan: las evidencias no guardan URL.
3. **Evolución diaria.** Una fila por día, con la ventana de 7 días: indicadores, indicadores con categoría, destinos salientes, destinos con tráfico permitido, destinos por revisar, orígenes en Q-Feeds y cuántos de ellos no están en CrowdSec, y clientes afectados. Se guardan 120 días. Sirve para comparar el plan gratuito con la prueba Premium y para decidir la renovación.

**Licencia:** el 20/11/2026 Q-Feeds confirmó al usuario que el uso central en el SOC para dar servicio a los clientes cabe en el plan normal (Plus o Premium); no hace falta Enterprise. Conservar esa confirmación fuera del repositorio, junto al contrato. Al cliente le llega lo que el SOC publique de una incidencia (invariante 3) y, si su lista de bloqueo lo incluye, las IPs de Q-Feeds vistas en las detecciones (sección siguiente); nunca las listas de Q-Feeds.

**Límites:**
- Coincidir con una lista no acredita una infección (invariante 4); la incidencia se abre con gravedad alta si hubo tráfico permitido y media si no.
- TAXII 2.1 no está integrado. La consulta de indicadores (IOC Lookup) se integró después, con límites: ver la sección siguiente.
- La comparación entre planes solo es válida con los mismos clientes y periodos parecidos.

## Q-Feeds en la lista de bloqueo y consulta de contexto (20/11/2026)

La [API de Q-Feeds](https://api.qfeeds.com/openapi/) se usa para tres cosas más. La telemetría (`telemetryapi.php`) **no** se integra: enviaría a Q-Feeds lo que bloquean los clientes.

### Licencia del SOC y cupo de consultas (plan A)
- El índice `licenses.php`, que ya se leía, aporta la caducidad de la licencia del SOC (`company_info.token_expiration`) y si incluye el acceso Premium.
- Con 30 días o menos para la caducidad se abre `platform:threat-intel-license` en «Salud del SOC»; si ya caducó, como crítico.
- Una vez al día se lee el cupo de la API IOC Lookup con `action=usage`, que no gasta consultas. Un 403 indica que la licencia no la incluye; ese rechazo no pausa la descarga de las listas.

### Consulta de contexto (IOC Lookup)
Si la licencia la incluye, en «Inteligencia Q-Feeds › Consultar un indicador» aparece «Ver contexto en Q-Feeds (gasta 1 consulta)». La consulta devuelve:
- veredicto, puntuación y número de fuentes;
- motivos, etiquetas y técnicas MITRE ATT&CK;
- país y ASN, fechas, indicadores relacionados y si está marcado como falso positivo.

**Límites:**
- Solo se pueden consultar indicadores que **ya figuran en las listas descargadas**: a Q-Feeds no se le revela ninguna IP ni destino nuevo de los clientes.
- La web solo encola (`ThreatIntelLookup`). El trabajo protegido `qfeeds_lookup` (cada minuto, hasta 10) la envía con la clave del SOC en la cabecera.
- Se guarda un resumen acotado, nunca la respuesta cruda ni las notas de sus analistas.
- La misma consulta no se repite en 7 días. Un 429 (cupo agotado o límite de peticiones) la deja en cola.

### Q-Feeds en la lista de bloqueo del SOC (como CrowdSec)
El acuerdo con Q-Feeds (20/11/2026) es equivalente al de CrowdSec: el SOC usa su licencia y reparte lo relevante a cada cliente en su propia lista de bloqueo. No hay licencias por firewall ni plugin de Q-Feeds en los equipos de los clientes. Un primer enfoque con licencias por firewall vendidas por ib-red (#73) se retiró el mismo día (migración 0080), sin datos en producción.

En «Listas de bloqueo › cliente › Configuración de la lista»:
- **«IPs en listas de Q-Feeds»**, junto a las de CrowdSec y con el mismo criterio: IPs que han atacado a algún cliente en los últimos 7 días y figuran en las listas vigentes de Q-Feeds (las coincidencias del plan A). Se descartan el ruido de fondo y los posibles falsos positivos de la CTI, igual que con CrowdSec. Viene marcada en las listas nuevas, como CrowdSec; en las que ya existían, hay que marcarla.
- **«Incluir destinos de Q-Feeds a los que han conectado equipos de clientes»**, en la lista de salida (C2), desmarcada por defecto. Excluye los destinos revisados «Sin riesgo» para cualquier cliente.

Se reparte por los mismos medios que el resto de la lista: URL para OPNsense (alias de tipo URL) y escritura en las listas de UniFi. Se aplican las mismas excepciones, IPs protegidas, máximo de entradas y freno de emergencia.

En **esta lista** solo entra lo ya visto en las detecciones; la lista entera de Q-Feeds, si se activa, va aparte, con su propia URL y regla (sección siguiente). Las entradas que solo vienen de Q-Feeds se marcan (`qfeeds_only`):
- si se desmarca la opción del cliente, dejan de servirse en la siguiente descarga, sin esperar al recálculo;
- si las listas de Q-Feeds dejan de estar vigentes (36 horas sin comprobar), desaparecen en el recálculo, porque ya no hay coincidencias.

**Revisión** (página de la lista del cliente, «Q-Feeds en esta lista»):
- cuántas entradas de entrada y de salida vienen solo de Q-Feeds;
- cuántas atacaron a este cliente o fueron contactadas por él, y con cuánto tráfico permitido;
- un filtro para ver solo esas entradas, y «Excluir» en cada una, que la añade a las excepciones del cliente con una nota y queda en la auditoría.

Para que un destino no entre en la lista de ningún cliente, se marca «Sin riesgo» en la revisión de Q-Feeds.

### API de Q-Feeds 1.2: mejoras de la integración (30/11/2026)
Revisada la [especificación](https://api.qfeeds.com/openapi/openapi.yaml) 1.2.0 frente a lo que usa el SOC:
- **Descargas según la programación de Q-Feeds.** Cada lista trae `next_update` (cuándo conviene volver a pedirla, según su publicación y los límites de la cuenta) y `frequency`. Antes de esa hora se conserva la copia aunque cambie `updated_at`, que según la especificación también refleja la última descarga de la cuenta: así no se repite la descarga en cada pasada. Si ninguna lista tiene publicación pendiente, tampoco se lee el índice, pero se lee al menos cada 6 horas para no superar las 36 horas de vigencia. La página muestra la frecuencia y la próxima comprobación.
- **Seguridad de la clave** (`security_settings` de `licenses.php`): la página indica si la clave admite cualquier IP (conviene limitarla a la IP pública del SOC), si limita los programas y si admite el del SOC (`ib-red-SOC/1`; si no, Q-Feeds lo rechazaría con 403) y su ventana de límite de peticiones.
- **Uso de la clave** (`info.php?term=1`, una vez al día): se comparan las peticiones que Q-Feeds registra con la clave en el último día con las que ha hecho el SOC en 48 horas (contadas por hora, 72 horas). Si Q-Feeds registra claramente más (margen de 10 o del 20 %), se abre «Clave de Q-Feeds usada fuera del SOC» en «Salud del SOC». Del historial solo se cuentan los rechazos; sus textos no se guardan.
- **Consultas de contexto en bloque** (`POST ioc_lookup.php?action=bulk`): las de una pasada (hasta 10) van en una sola petición; cada indicador sigue gastando una consulta del cupo. Si Q-Feeds no admite el bloque, se consultan una a una; con el límite de peticiones (429) se quedan en cola.
- **Más contexto por indicador:** si ya no lo reporta ninguna fuente (`expired`: el veredicto no cambia, pero la amenaza puede haber cesado), si figura en listas de advertencia (`warninglist_hits`: servicios conocidos, posible falso positivo) y hasta 5 indicadores relacionados por DNS (`linked_iocs`). Las notas de los analistas de Q-Feeds no se guardan.

No se usan, a propósito:
- `diff`: la especificación no define respecto a qué versión se calculan las diferencias, y una diferencia perdida dejaría la copia incompleta;
- las listas de URL (`malicious_urls`, antes `phishing_urls`): las evidencias no guardan URL, y bloquear sus dominios cortaría también sitios legítimos comprometidos;
- la telemetría: enviaría a Q-Feeds lo que bloquean los clientes.

### Q-Feeds para los clientes: lista preventiva, dominios, medición y activación masiva (23/11/2026)
`core/qfeeds_distribution.py` (migración 0087). Con el acuerdo equivalente al de CrowdSec, cada cliente puede recibir además dos listas propias. Las dos usan el token y el freno de emergencia de su lista del SOC y se sirven **vacías** si la lista está desactivada o detenida, si el cliente está inactivo o si las listas de Q-Feeds no están vigentes (36 horas). Se calculan al descargarlas: una excepción nueva vale en la siguiente descarga.

**Lista preventiva** («Publicar la lista preventiva de Q-Feeds», desmarcada por defecto, con su máximo: 50.000 por defecto, hasta 200.000):
- las IPs y redes de las listas vigentes de Q-Feeds **aunque aún no hayan atacado a ningún cliente**: primero las que ya atacaron a alguno y después las más recientes;
- nunca IPs de clientes o del SOC, las excepciones de **cualquier** cliente, los destinos revisados «Sin riesgo» ni redes más amplias que /24 (IPv4) o /48 (IPv6);
- URL `/feeds/bloqueo/<cliente>/<token>/qfeeds/`. En OPNsense por API, «Preparar bloqueo preventivo» crea con el control de cambios una tabla por URL propia (`SOC_QFEEDS_<plan>`) y una regla de entrada desactivada; hay otra plantilla para la salida. Activarla sigue el control de cambios (MFA, punto de restauración, confirmación);
- en UniFi, «Lista preventiva Q-Feeds» en «Bloqueo en UniFi»: lista y políticas propias (External→Internal y External→Gateway), con las 4.000 primeras IPv4. Desde el 28/11/2026 también «Lista preventiva Q-Feeds de salida»: otra lista con el mismo contenido y su política Internal→External, desactivada como las demás;
- si la lista supera el máximo de entradas de tablas de OPNsense (Firewall › Ajustes › Avanzado), el firewall no la carga entera: la página avisa cuando «IPs cargadas» queda por debajo del 90 % de lo publicado.

**Dominios para el DNS** («Publicar los dominios de Q-Feeds para el DNS», desmarcada por defecto):
- los dominios de las listas vigentes, uno por línea, para las listas de bloqueo de Unbound en OPNsense. URL `/feeds/bloqueo/<cliente>/<token>/dominios/`;
- excepciones propias del cliente («Dominios que nunca se bloquean»), que incluyen sus subdominios; si una excepción es un subdominio de un dominio de la lista, se retira también ese dominio (Unbound no puede desbloquear un subdominio de lo que bloquea). El dominio del portal del SOC nunca se publica;
- en OPNsense 25.7 o posterior con API, «Preparar bloqueo DNS» (plantilla `qfeeds_dns`, 27/11/2026) crea con el control de cambios una lista de bloqueo **propia** en Unbound (`add_dnsbl`, descripción `SOC PLAN <plan> dnsbl`, NXDOMAIN, copia de 1 hora), desactivada. Nunca modifica las listas del operador. Activarla exige aprobación con MFA; se aplica con `/api/unbound/service/dnsbl` y queda «esperando confirmación» 10 minutos: si no se confirma, se desactiva sola. El DNS no corta el acceso de gestión, así que no usa el punto de restauración del filtro. Revertir la retira y recarga Unbound;
- en versiones anteriores (la lista de bloqueo era un bloque común que el SOC no toca), sin API o en otros equipos que admitan listas de dominios por URL, se añade la URL **a mano** («Servicios › Unbound DNS › Listas de bloqueo»). El plan queda en «Configuración manual» con esa indicación;
- Unbound descarga la lista al aplicar si su copia ha caducado (15 minutos desde la plantilla 1.1). Cuando cambian los dominios, el trabajo «Propagación a los firewalls» le pide la recarga (ver «Propagación a los firewalls»).

**API de UniFi Network 11** (30/11/2026). Revisada la especificación 11.0.97 frente a la 10.1.84: no quita ningún endpoint; añade consultas de switching (LAG, MC-LAG, pilas) y el campo `reportFlowEnabled` en las políticas de cortafuegos (mostrar lo que coincide en «Insights › Flows»; si se omite, vale true). Las listas de tráfico, el filtro por dominios y las acciones no cambian, ni los campos de solo lectura (`id`, `index`, `metadata`) que el SOC quita al reescribir una política. El SOC no envía `reportFlowEnabled` al crear (sigue valiendo en las consolas 10) y al reescribir conserva el valor que tenga UniFi. `core/test_unifi_api_schema.py` valida todas las listas y políticas que escribe el SOC contra el esquema oficial de las dos versiones (subconjunto en `core/fixtures/unifi_network_api/`); para una versión nueva, se añade su subconjunto. La API sigue sin contadores ni lectura de flujos por política, así que la medición en UniFi no cambia.

**Dominios en UniFi** (28/11/2026). UniFi no tiene listas de dominios ni descarga listas por URL, pero la API oficial de Network 10.1 permite políticas de cortafuegos cuyo destino es una lista de dominios (`trafficFilter` `DOMAIN` con `domainFilter` `DOMAINS`, comprobado en su especificación OpenAPI 10.1.84). En «Bloqueo en UniFi», «Dominios Q-Feeds»:
- crea la política del SOC «SOC Bloqueo dominios Q-Feeds Internal→External», **desactivada**, con los 1.000 dominios más recientes de la lista del cliente (sin sus excepciones). No crea ninguna traffic matching list. Activarla, ponerla la primera y retirarla funcionan como en las listas de IPs;
- el trabajo de las listas UniFi (cada 15 minutos) reescribe los dominios solo si cambian y los verifica leyendo la política. Solo toca políticas «SOC…» cuyo identificador guardó;
- con la lista detenida o vacía deja un único dominio reservado que nunca resuelve (`soc-sin-dominios.invalid`), porque la API exige al menos uno;
- bloquea las conexiones a esos dominios, no la consulta DNS, y UniFi no da contadores: no se mide. Al cliente solo se le indica cuántos dominios se bloquean y en qué equipo.

No validado aún en una consola real: el tope de 1.000 dominios es prudente porque la API no fija un máximo.

**Medición del DNS** (28/11/2026). Cada hora, el trabajo «Eficacia de las reglas de bloqueo» lee las estadísticas de Unbound de cada lista DNS activa del SOC (`/api/unbound/overview/totals/5000`, OPNsense 25.7). Así se mide:
- solo cuentan los dominios cuya última política de bloqueo es la lista del SOC (`latest_policy_uuid`), no las listas del operador;
- Unbound guarda una ventana de varios días: se acumula por diferencias, y cuando la cifra baja porque el firewall descarta consultas antiguas no resta. La medida puede quedarse corta (también si hay más de 5.000 dominios bloqueados), pero nunca cuenta dos veces;
- requiere la recogida local de estadísticas de Unbound («Informes › Ajustes»); si está desactivada o la API falla, se conserva lo anterior y la página lo explica con un mensaje fijo.

Se muestra al SOC (consultas de hoy, 7 días y acumuladas y dominios más bloqueados, dato interno) y en «Q-Feeds en los clientes». Al cliente, en «Firewalls» y en los informes semanal y mensual, le llegan las consultas bloqueadas y los dominios de la lista, sin nombres de dominio. Una consulta bloqueada no prueba una infección (invariante 4).

**Medición por fuente.** Cada regla tiene sus contadores (trabajo «Eficacia de las reglas de bloqueo», cada hora), así que se distingue lo que cortó la lista del SOC (CrowdSec, detecciones propias y atacantes vistos en Q-Feeds) de lo que cortó la preventiva. Una IP que esté en las dos la cuenta la regla que va antes. Cada entrada de la lista del SOC guarda sus fuentes (`sources`: `crowdsec`, `qfeeds`, `soc`, `manual`); las calculadas antes se clasifican por sus motivos. Se muestra:
- al SOC, en la lista del cliente («Por fuente: …» y los contadores de cada regla) y en «Q-Feeds en los clientes»;
- al cliente, en «Firewalls», el informe semanal y el mensual (HTML y PDF): cuántas IPs de su lista figuran en CrowdSec y cuántas en Q-Feeds, y la lista preventiva con sus paquetes cortados. Solo cifras agregadas, sin IPs ni motivos (invariante 3).

**Q-Feeds en los clientes** («Listas de bloqueo › Q-Feeds en los clientes», permiso de operaciones):
- tabla con todos los clientes: lista publicada, entradas de Q-Feeds (entrada y salida), preventiva (entradas, reglas activas o pendientes, UniFi, última descarga), dominios y paquetes cortados en 7 días por cada lista;
- activación o desactivación de las cuatro opciones en los clientes marcados. Primero «Ver qué cambiaría» (cambios, qué entraría en cada cliente y avisos, sin guardar nada); «Aplicar» solo vale para la selección previsualizada. Activar exige un MFA reciente; desactivar no, como el freno de emergencia. Opcional: publicar la lista del cliente si no lo estaba y, con permiso de conexiones, preparar un borrador desactivado de la regla preventiva en cada OPNsense por API (sin duplicar los que ya existen). Cada cliente queda en la auditoría (`blocklist.qfeeds_bulk`).

## Antivirus de equipos vía agente Wazuh (23/11/2026)

`core/endpoints.py`, modelos `EndpointAgent` y `EndpointDetection` (migración 0084). La página está en «Cobertura y salud › Antivirus de equipos». PC y servidores Windows de los clientes con el agente Wazuh: el SOC recoge los avisos de **Microsoft Defender**, no instala otro antivirus.

**Entrada.** Los eventos de agentes que no pertenecen a un firewall llegan por la lectura habitual de `alerts.json` (`operations.ingest_events`).
- Un agente desconocido aparece en «Agentes sin asignar».
- El SOC lo asigna a un cliente, y opcionalmente a una sede, también por lotes. Hace falta acceso global y el permiso de conexiones.
- Solo desde ese momento se le atribuyen eventos; los anteriores no cuentan para nadie (invariante 2).
- Retirarlo cierra el registro; si el identificador vuelve, es un registro nuevo.

**Eventos de Defender** (canal `Microsoft-Windows-Windows Defender/Operational`; reglas oficiales de Wazuh 4.x 62100-62599):

| Eventos | Qué se hace |
|---|---|
| 1116, 1006, 1015 | Detección. |
| 1117, 1007 | Acción tomada: «contenida» si es cuarentena, eliminación o limpieza; «permitida» si es «Allow». |
| 1118, 1119, 1008 | El antivirus no pudo actuar. |
| 1151 | Informe de salud: protección en tiempo real, antigüedad de las firmas y del último análisis rápido. Necesita la regla propia `deploy/wazuh/soc_defender_rules.xml` (111200), porque la oficial le da nivel 2 y no llega a `alerts.json`. |
| 5000, 5001, 5010, 5012 | Protección en tiempo real activada o desactivada, y análisis desactivado. |
| 2001, 2003, 2004 | Fallo al actualizar firmas o motor. |

La detección y su acción se unen por el identificador de detección de Defender. Sin acción confirmada queda «detectada» (invariante 4). Un resultado peor («permitida», «no pudo actuar») devuelve a la cola una detección ya revisada.

**Estado de cada equipo.** Los equipos asignados aparecen como:
- **Protegido;**
- **Sin protección en tiempo real;**
- **Firmas antiguas:** más de 3 días, o fallo de actualización en 2 días;
- **Sin informar:** más de 72 horas sin eventos; un PC apagado el fin de semana aparece así;
- **Sin datos del antivirus:** todavía sin eventos de Defender o sin informe de salud reciente.

**Revisión.** Las detecciones se marcan «Revisada» o se abre una incidencia interna (crítica si se permitió o no se pudo actuar). Se ven también:
- en la bandeja («Malware en equipos de clientes»);
- en el menú, con contador, en rojo si hay alguna urgente;
- en la ficha del cliente («Antivirus de equipos»).

El cliente recibe un aviso urgente cuando una detección queda «permitida» o el antivirus «no pudo actuar», si tiene los avisos urgentes activos ([correo y avisos](reports-and-mail.md#avisos-urgentes-del-antivirus-de-los-equipos)). Con la opción «Portal: antivirus de equipos» del cliente (`customer_endpoints_enabled`, desactivada por defecto), su portal muestra «Equipos». Es una proyección explícita (`endpoints.customer_context`, invariante 3), con los mismos datos en la vista previa del SOC:
- **Resumen:** equipos vigilados, protegidos, que necesitan revisión y detecciones de los últimos 30 días; también en el inicio del portal.
- **Por equipo:** nombre, sede, estado en lenguaje del cliente, antigüedad de las firmas y último informe del antivirus.
- **Detecciones de 90 días:** fecha, equipo, amenaza, gravedad y resultado.

Nunca se publican el identificador del agente, la IP, la ruta, el proceso ni el usuario.

**Límites:**
- **Recuperación desde el indexador** (trabajo `endpoint_reconciliation`, cada 5 minutos): recupera los eventos de Defender que no llegaron por `alerts.json` (rotación, parada del lector).
  - Ventana fija con 10 minutos de solape y cursor propio; la primera vez, las últimas 24 horas.
  - Con una respuesta incompleta del indexador no avanza el cursor (invariante 5) y abre `platform:endpoint-reconciliation` en «Salud del SOC».
  - Procesar dos veces un evento no duplica nada, y un evento antiguo no pisa un estado posterior.
  - Un aviso urgente de algo que llega con más de 2 horas queda caducado, sin enviarse.
  - Los agentes de firewalls quedan para la recuperación de los firewalls.
- Las rutas y usuarios de las detecciones son datos internos.
- En Linux o macOS no hay Defender: esos equipos quedan «Sin Defender (Linux)» o «(macOS)», sin contar como antivirus que revisar ([agentes Linux](#agentes-linux-y-datos-que-llegan-de-cada-equipo-28112026)). Sus accesos fallidos (SSH, sudo, PAM), su configuración segura y la integridad de sus archivos sí cuentan: [accesos fallidos](#accesos-fallidos-a-los-equipos-28112026) y [SCA](#configuración-segura-de-los-equipos-sca-28112026).

## Vulnerabilidades de los equipos (28/11/2026)

`core/endpoint_vulnerabilities.py`, modelo `EndpointVulnerability` (migración 0093), trabajo `endpoint_vulnerabilities` (cada hora). Wazuh 4.8 o posterior cruza el inventario de software de cada agente con su base de CVE y guarda el estado en `wazuh-states-vulnerabilities-*` (una fila por equipo, programa y CVE). El SOC no instala ni cambia nada en los equipos:
- **Lectura:** solo de los equipos asignados a un cliente. Se pagina con `search_after` y se comprueba cada respuesta (`indexer_results.complete`), hasta 100 páginas de 1.000 filas por pasada.
- **Fotografía:** lo que ya no aparece en una lectura **completa** se marca resuelto (programa actualizado o desinstalado). Si la lectura no termina o hay más filas de las previstas, se guarda lo leído pero no se resuelve nada (invariante 5). Si vuelve a aparecer, cuenta como nueva. Un equipo retirado deja de contar.
- **Permiso:** el usuario de solo lectura del indexador necesita leer ese índice: `sudo deploy/wazuh/permitir_vulnerabilidades.sh --aplicar` crea el rol `soc_vulnerabilities_reader` (solo lectura de `wazuh-states-vulnerabilities-*`) y se lo asigna, sin tocar sus otros permisos. Sin él, «Vulnerabilidades de los equipos sin actualizar» en «Salud del SOC» con el comando. `--ver` muestra el permiso, las filas del índice y si la detección de vulnerabilidades está activa en el gestor.
- **SOC:** «Cobertura y salud › Vulnerabilidades de equipos»: totales por gravedad, resumen por cliente y «Qué actualizar primero», agrupado por CVE y programa con los equipos, versiones y clientes afectados, y el enlace a NVD.
- **Cliente** (con «Portal: antivirus de equipos»): en «Equipos», la sección «Actualizaciones pendientes» con las críticas y altas de sus equipos (equipo, programa y versión, CVE con enlace a NVD, gravedad y puntuación) y el número de medias y bajas. En el inicio, «Actualizar N equipos con vulnerabilidades críticas». Proyección explícita: sin el texto del proveedor, identificadores de agente ni datos de otros clientes. Una vulnerabilidad conocida no prueba que se haya explotado (invariante 4).
- **Conservación:** las corregidas se borran a los 365 días.

## Accesos fallidos a los equipos (28/11/2026)

`core/endpoint_access.py`, modelos `EndpointAccessAlert` y `EndpointAccessEvent` (migración 0094). Usa los mismos eventos de los agentes de PC y servidores que el antivirus (`endpoints.observe`), sin cambiar la configuración de los agentes: Windows envía su canal Security por defecto y Linux su registro de autenticación.
- **Qué cuenta**, solo de equipos asignados y desde su asignación (invariante 2):
  - Windows: 4625 (inicio de sesión fallido, también escritorio remoto) y 4771 (preautenticación Kerberos fallida, en los controladores de dominio); 4740 (cuenta bloqueada); 4624 (inicio de sesión correcto).
  - Cualquier sistema, por los grupos de las reglas de Wazuh: `authentication_failed`, `authentication_failures` (Wazuh ya correlacionó varios fallos), `authentication_success` y la regla 40112 («varios fallos seguidos de un acceso correcto»). Así entran SSH, sudo, PAM y lo que Wazuh decodifique, sin depender del fabricante.
  - Se ignoran las cuentas de equipo (`…$`) y del sistema sin origen.
- **Ráfaga:** mismo equipo y mismo origen (o la misma cuenta si el evento no trae origen, como sudo), con menos de una hora entre intentos. Guarda las cuentas probadas (hasta 20) y si el origen es de Internet. Cada alerta de Wazuh se cuenta una vez por su identificador (`EndpointAccessEvent`): releer `alerts.json` o recuperar del indexador no infla los intentos. Más de 5.000 intentos en una ráfaga se muestran como «5000+».
- **Gravedad**, que solo empeora: fallos aislados (menos de 5 y sin correlación de Wazuh; no se muestran) → fallos repetidos → cuenta bloqueada (el 4740 se une a la ráfaga que probó esa cuenta) → acceso correcto tras los fallos (desde el mismo origen, o de la misma cuenta sin origen, en los 30 minutos siguientes al último fallo, o la regla 40112). Un acceso correcto tras fallos puede ser el propio usuario y un fallo no prueba un ataque (invariante 4).
- **SOC:** «Cobertura y salud › Accesos a equipos»: ráfagas con equipo, origen, cuentas, intentos, bloqueo y acceso; «Revisado» (vuelve a la cola si empeora), «Abrir incidencia» y «Marcar revisados los fallos repetidos» en bloque (ruido habitual de un acceso remoto expuesto). La bandeja de trabajo y el contador del menú muestran los accesos tras fallos y las cuentas bloqueadas.
- **Aviso urgente** (correo, Teams o Telegram, si el cliente tiene los avisos activos): solo el acceso correcto tras los fallos **desde una IP de Internet**, uno por ráfaga. Lleva equipo, sede, hora, número de intentos y la IP pública; explica que puede ser el usuario y qué hacer. Nunca la cuenta ni la IP interna. Desde la red interna va solo a la cola del SOC.
- **Cliente** (con «Portal: antivirus de equipos»): en «Equipos», «Intentos de acceso fallidos» de 30 días: equipo, sede, qué pasó, número de intentos, si vino de Internet (con la IP pública) o de la red interna y si el SOC lo ha revisado. Sin cuentas ni IP internas (invariante 3). El inicio pide confirmar los accesos tras fallos desde Internet sin revisar.
- **Recuperación:** el trabajo `endpoint_reconciliation` recupera también, con su propio cursor (`endpoint-access-reconciliation`), los fallos, correlaciones, bloqueos y la regla 40112 que no llegaron por `alerts.json`. Con una respuesta incompleta no avanza (invariante 5) y abre `platform:endpoint-access-reconciliation`. No recupera los accesos correctos sueltos (son demasiados) y no mira más de 25 días atrás.
- **Conservación:** identificadores contados, 30 días; fallos aislados, 7 días; ráfagas revisadas sin incidencia, con el plazo de las evidencias.

## Configuración segura de los equipos (SCA, 28/11/2026)

`core/endpoint_hardening.py`, modelos `EndpointPolicy` y `EndpointPolicyCheck` (migración 0095). El agente de Wazuh evalúa por defecto, cada 12 horas, la guía de bastionado de su sistema (CIS para Windows, Linux y macOS) y el gestor genera alertas del grupo `sca`. El SOC las toma de los mismos eventos de agentes que el antivirus, sin cambiar la configuración de los agentes ni pedir credenciales nuevas:
- **Qué llega:** la alerta de cada comprobación (`data.sca.type` «check»: título, resultado, motivo, corrección y referencias de cumplimiento como CIS, PCI DSS o NIST) en el **primer análisis y cuando cambia su resultado**, y el resumen del análisis («summary»: puntuación, superadas, fallidas y total). Las «no aplica» son de nivel 0 y no llegan.
- **Estado:** último resultado por equipo, política y comprobación. Un evento más antiguo que llega tarde no pisa uno posterior y releer no cambia nada. Guarda el resultado anterior y cuándo cambió: «Dejaron de cumplir» marca lo que cumplía y ya no.
- **Puntuación:** la del último resumen de Wazuh (superadas entre superadas y fallidas); si aún no llegó, la calculada con las comprobaciones recibidas, indicándolo.
- **Límite:** de un equipo cuyo primer análisis no llegó al SOC solo se conoce lo que cambie después. La recuperación (`endpoint_reconciliation`, flujo `sca`, cursor `endpoint-sca-reconciliation`) mira 30 días atrás en su primera pasada para traer esos primeros análisis. Con una respuesta incompleta no avanza (invariante 5) y abre `platform:endpoint-sca-reconciliation`. Leer el estado completo por la API del gestor (`/sca/{agente}`) necesitaría un usuario de la API de Wazuh: queda propuesto en pendientes.
- **SOC:** «Cobertura y salud › Configuración de equipos»: equipos evaluados, cumplimiento medio, equipos por debajo del 50 %, lo que dejó de cumplir en 7 días y «Qué corregir primero», agrupado por comprobación con los equipos, el motivo, la corrección y las referencias de cumplimiento.
- **Cliente** (con «Portal: antivirus de equipos»): en «Equipos», «Configuración segura»: guía, porcentaje que cumple, cuántas por corregir y fecha por equipo, y las 15 recomendaciones que más se repiten (título y equipos). Sin el texto de corrección ni identificadores (invariante 3). El inicio propone «Mejorar la configuración de seguridad» si algún equipo cumple menos del 50 %. No cumplir una recomendación no es un ataque ni una vulnerabilidad explotada (invariante 4).
- **Excepciones aceptadas por el cliente** (`EndpointPolicyException`, migración 0099):
  - **Propuesta:** con un cliente elegido, cada comprobación de «Qué corregir primero» permite «Proponer excepción». Se elige para todos sus equipos o solo uno, con el motivo (lo lee el cliente), la medida compensatoria opcional y la revisión a 6, 12 o 24 meses. No se duplica una propuesta o excepción vigente. Requiere `manage_operations` y queda auditada (`hardening.exception_proposed`).
  - **Decisión del cliente:** en «Equipos › Configuración segura › Excepciones» la acepta o la rechaza con un comentario opcional, con MFA reciente (`customer_exception_decision` en `FRESH_MFA_VIEWS` y en las rutas POST permitidas a las cuentas de cliente). Puede dejar de aceptarla después. Queda quién y cuándo, y se audita (`customer.hardening_exception`). El inicio del portal pide decidir las pendientes.
  - **Efecto:** mientras está aceptada y no caduca, esa comprobación no cuenta en el porcentaje (tampoco en la puntuación de Wazuh, que se recalcula sin ella) ni en «Qué corregir primero». Caducada, vuelve a contar y aparece «Caducada» en el SOC y en el portal para revisarla y, si procede, volver a proponerla.
  - **SOC:** sección «Excepciones» con estado, quién decidió y revisión; «Retirar propuesta» y «Revocar». Nada se borra.
  - **Cumplimiento:** la medida «Configuración segura» cuenta las excepciones aceptadas, con su motivo: la aceptación del riesgo también es evidencia.
- **Conservación:** es un estado, no un evento: se borra con el equipo retirado.

## Agentes Linux y datos que llegan de cada equipo (28/11/2026)

Migración 0097 (`EndpointAgent.platform`, `auth_seen_at`, `sca_seen_at`, `fim_seen_at`). Lo hace `endpoints.observe` con cada evento de agente, también antes de asignarlo (no son datos del cliente):
- **Sistema** (`platform_of`): Windows por cualquier evento de Windows (canal, registro o ruta `C:\`) o política CIS de Windows; Linux por la política CIS de su distribución o un registro de `/var/log` o journald; macOS por su política CIS. Un evento de Windows corrige una suposición anterior; uno de Linux solo decide si aún no se sabía. La migración rellena los equipos existentes con Defender, el registro de Windows o su política CIS.
- **Antivirus:** un equipo Linux o macOS sin eventos de Defender queda «Sin Defender (Linux)» (para el cliente, «Sin antivirus vigilado»), no «Sin datos del antivirus», y no cuenta como antivirus por revisar en la ficha ni en el portal.
- **Datos que llegan:** fecha del último evento de acceso, de configuración segura y de integridad de archivos de cada equipo (se reescribe como mucho una vez por hora), en la tabla de «Antivirus de equipos» con el sistema. «Sin registros de acceso»: equipo asignado hace más de un día que envía eventos pero ningún acceso en un día; en Linux suele ser que no existe `/var/log/auth.log` (Debian 12 mínimo, solo journald). Remedio en [despliegue](deployment.md#antivirus-de-equipos-agentes-wazuh-con-microsoft-defender): instalar `rsyslog`, sin añadir journald al agente (contaría dos veces).
- **Con Wazuh 5:** no hay etiquetas de agente. El cliente declarado sale del grupo `soc-CODIGO` del agente (`wazuh.agent.groups`); con varios grupos de clientes no se declara ninguno. Los grupos los mantiene el portal ([despliegue](deployment.md#antivirus-de-equipos-agentes-wazuh-con-microsoft-defender)).
- **Instalación:** `configurar_defender.sh --grupo CODIGO` muestra también los comandos de Debian/Ubuntu y RHEL/Rocky/Alma. El mismo grupo sirve para Windows y Linux (cada bloque de `agent.conf` lleva su `os`).
- **Qué cubre en Linux** sin configuración adicional: accesos (SSH, sudo, PAM), configuración segura (CIS de la distribución), integridad de archivos (más tiempo real con la plantilla del grupo) y vulnerabilidades del inventario de paquetes.

## Integridad de archivos de los equipos (28/11/2026)

`core/endpoint_integrity.py`, modelo `EndpointFileChange` (migración 0096). El agente de Wazuh vigila por defecto, cada 12 horas, los directorios del sistema (Windows: System32 y claves del registro; Linux: /etc, /bin, /sbin, /usr/bin, /usr/sbin, /boot) y el gestor genera alertas `syscheck` al añadir, modificar o eliminar algo. El SOC las toma de los mismos eventos de agentes:
- **Vigilancia en tiempo real (opcional, por cliente):** `configurar_defender.sh --grupo CODIGO` añade al grupo `deploy/wazuh/agente_integridad.conf.example` (carpeta Inicio, tareas programadas, hosts y claves Run, RunOnce, Winlogon y Services en Windows; SSH, sudoers, cron, systemd, PAM y claves SSH de root en Linux). Ver [despliegue](deployment.md#antivirus-de-equipos-agentes-wazuh-con-microsoft-defender). Saber **quién** hizo el cambio requiere `whodata` (auditoría de Windows o auditd), que no se activa por defecto.
- **Registro:** una fila por alerta, única por equipo e identificador: releer o recuperar no duplica. Solo equipos asignados y desde su asignación (invariante 2). Guarda ruta (y valor del registro), tipo de cambio, atributos cambiados, SHA-256, modo y, con whodata, usuario y proceso.
- **Clasificación por ruta** (`category`): arranque automático (Run, servicios, Winlogon, tareas programadas, carpeta Inicio, cron, systemd, init, `ld.so.preload`), usuarios y permisos (passwd, shadow, sudoers, `authorized_keys`, `sshd_config`, PAM, LSA), resolución de nombres (hosts, `resolv.conf`), programas del sistema, configuración y otros. Las tres primeras son **sensibles** y se revisan una a una; el resto se resume por equipo y día («Probable actualización» con 50 o más programas del sistema el mismo día).
- **SOC:** «Cobertura y salud › Integridad de archivos»: cambios sensibles con «Revisado», «Abrir incidencia» y revisión en bloque, y el resumen del resto. Bandeja de trabajo y contador del menú con los sensibles pendientes. Sin aviso urgente: la mayoría son instalaciones y actualizaciones (invariante 4).
- **Cliente** (con «Portal: antivirus de equipos»): en «Equipos», «Cambios en archivos importantes» de 30 días: fecha, equipo, tipo de cambio («Programas que se ejecutan al arrancar», «Usuarios, contraseñas y permisos», «Resolución de nombres») y si el SOC lo revisó. Sin rutas, usuarios, procesos ni huellas (invariante 3).
- **Recuperación:** flujo `fim` de `endpoint_reconciliation`, con su cursor (`endpoint-fim-reconciliation`), hasta 25 días atrás; invariante 5 e incidencia `platform:endpoint-fim-reconciliation`.
- **Conservación:** cambios no sensibles, 30 días; sensibles revisados sin incidencia, con el plazo de las evidencias.

## Reputación propia del SOC

`core/soc_reputation.py` y la página «Detección e investigación → Reputación propia». Requiere el permiso `manage_operations` y **acceso a todos los clientes**, porque resume ataques a varios de ellos. El SOC usa las detecciones de todos sus clientes para formar su propia lista de IPs atacantes. Desde el 28/11/2026 se distribuye en las listas de bloqueo (punto 7).

1. **Cálculo:** el trabajo `soc_reputation` se ejecuta cada hora.
   - Agrupa las detecciones de 30 días por IP de origen y cliente. Usa el propietario histórico igual al cliente actual del equipo y excluye las de política de aplicaciones.
   - Con 300.000 detecciones y 10.000 IPs que atacan a varios clientes tarda unos 11 s.
   - Guarda hasta 5000 IPs, por puntuación.
2. **Niveles** (`SocReputation`):
   - **Propia:** ataques en al menos 2 días distintos a 2 o más clientes con intrusión, robo de credenciales, malware o phishing, o a 3 o más clientes de cualquier tipo, escaneos incluidos.
   - **Confirmada:** lo mismo, y además figura en las listas de CrowdSec (dato de menos de 24 h), en su CTI como maliciosa o en Q-Feeds. Todo se consulta con datos locales.
   - **En observación:** ataca a 2 o más clientes sin llegar a lo anterior, lleva 14 días sin actividad, o la CTI la marca como ruido de fondo o posible falso positivo.
3. **Frenos:**
   - Solo IPs públicas que no sean de clientes ni del SOC ni excepciones de las listas de bloqueo (`protected_addresses`).
   - Un cliente solo cuenta si hay tráfico no UDP, porque el origen UDP se puede falsificar.
   - Al menos 3 detecciones no UDP.
4. **Medida preventiva:** cuando una IP alcanza un nivel bloqueable se guardan la fecha y los clientes que había atacado. Después se anotan los clientes **nuevos** a los que ataca. La página indica cuántas IPs marcadas hace más de un día atacaron luego a otro cliente: los ataques que la lista habría evitado si se distribuyera. También distingue cuántas IPs bloqueables no tiene ninguna fuente externa («Solo del SOC»).
5. **Visibilidad:** «Investigar IP» muestra el nivel solo a quien tiene acceso global.
6. **Límites:**
   - Solo cuentan las detecciones que recibe el SOC, no todo el tráfico.
   - Atacar a varios clientes no acredita un compromiso (invariante 4).
   - Las IPs son datos personales: uso interno para proteger a los clientes, sin compartirlas fuera del SOC.
7. **En las listas de bloqueo** (28/11/2026, decisión del usuario): opción por cliente «IPs con reputación propia del SOC», activada por defecto y en las listas existentes (migración 0092). Entran las IPs de nivel «Confirmada» o «Propia» aunque aún no hayan atacado a ese cliente, con el motivo «Reputación del SOC: ataca a N clientes» y la fuente `soc`. Solo con un cálculo de menos de 2 horas: si el trabajo deja de funcionar, no entra nada. Las excepciones, las IPs protegidas, el máximo de entradas y el freno de emergencia se aplican igual. «En observación» no entra nunca.
8. **Al cliente** (portal, «Detecciones»): junto a cada IP de origen, como mucho estas etiquetas, con datos vigentes (`customer_portal.reputation_labels`, proyección explícita, invariante 3): «Maliciosa según CrowdSec», «En listas de bloqueo de CrowdSec», «Sospechosa según CrowdSec», «En listas de amenazas de Q-Feeds» (solo si coincide en sus propias detecciones), «Ataca también a otras empresas del servicio» (reputación propia bloqueable) y «Escaneo masivo de Internet» (ruido de fondo). Nunca escenarios, comportamientos, listas concretas, cuántos ni qué otros clientes. Una IP que la CTI marca como posible falso positivo no lleva etiquetas de CrowdSec. Son contexto: no prueban un ataque dirigido ni un compromiso.

## Propagación a los firewalls (30/11/2026)

`core/propagation.py`, trabajo `propagation` (cada 5 minutos; se arranca solo con el despachador de trabajos, sin unidades nuevas). Lleva las novedades de Q-Feeds y CrowdSec a los firewalls sin esperar a los ciclos de cada pieza y comprueba que llegan:
1. **Recálculo inmediato:** una huella barata de las fuentes (versiones de las listas de Q-Feeds, coincidencias, reputación y listas de CrowdSec, detecciones del motor del SOC, bloqueos manuales) detecta datos nuevos; entonces recalcula ya las listas de los clientes y escribe las de UniFi. Sin cambios, lo hace igualmente cada 15 minutos.
2. **Versión de cada lista:** huella de lo que se sirve de cada lista del cliente (entrada, salida, preventiva, dominios) y hora del último cambio.
3. **Comprobación por destino:** OPNsense y modo guiado, descarga posterior al cambio desde la IP del equipo (o, si no se conoce, de la lista); UniFi, escritura verificada; DNS del SOC, configuración aplicada. «Al día», «Pendiente» (dentro de su margen: la frecuencia de su tabla más 30 minutos) o «Retrasada», con aviso «… sin llegar a …» en «Salud del SOC» que se cierra solo. Tabla en «Listas de bloqueo › Propagación a los firewalls».
4. **Listas DNS de OPNsense:** cuando cambian los dominios, pide la recarga (`/api/unbound/service/dnsbl`) a los OPNsense con una lista DNS del SOC aprobada y activa; como mucho una vez cada 15 minutos por equipo. Es la operación que esa lista aprobada necesita para renovarse, no un cambio de configuración.
5. **Mejoras de plantilla** (`core/template_updates.py`): la plantilla 1.1 descarga la tabla cada ~15 minutos (`updatefreq` 0.01; antes 0.04, ~1 hora) y renueva la lista DNS si su copia tiene más de 15 minutos (`cache_ttl` 900; antes 3600). Las reglas nuevas ya nacen así. Para las activas con una versión anterior, el trabajo prepara un plan «Actualización a 1.1» en **borrador** (uno por regla): solo cambia esos ajustes en el objeto que creó el SOC (comprobado por su descripción), anota los valores anteriores, se activa con aprobación y MFA, se confirma en 10 minutos o vuelve a los anteriores. Nunca se aplica sola (AGENTS: el código no autoriza cambios en firewalls).

## Capacidades por fabricante (27/11/2026)

Criterio acordado con el usuario el 27/11/2026: cada función del SOC es común a todos los fabricantes (qué se bloquea, excepciones, freno de emergencia, medición, proyección al cliente) y se aplica con un adaptador por fabricante. Donde el fabricante tiene API, el modo es **automático**; donde no, **guiado** (URL o guía del SOC y comprobación); lo que falta verificar queda **por comprobar** y no se ofrece como disponible.

`core/vendor_capabilities.py` guarda la tabla y calcula el modo efectivo de cada equipo (por ejemplo, un OPNsense sin API pasa a «Guiado»; un UniFi sin la consola vinculada, también). Se ve en «Ayuda › Capacidades por fabricante» y, para la lista preventiva y los dominios, junto a cada equipo en la lista de bloqueo del cliente. Al añadir o comprobar un adaptador, actualizar la tabla y esta sección.

| Función | OPNsense | UniFi | Hillstone | Grandstream GCC |
|---|---|---|---|---|
| Registros y detecciones | Automático | Automático | Guiado | Guiado |
| Lista de bloqueo de entrada y salida | Automático (guiado sin API) | Automático | Guiado: filtrado perimetral (entrada) y lista dinámica externa (salida) | No disponible |
| Lista preventiva de Q-Feeds | Automático (guiado sin API) | Parcial: entrada y salida, 4.000 IPv4 | Guiado | No disponible |
| Bloqueo de dominios | Automático (25.7 y API; guiado si no) | Parcial: política por dominios, 1.000, sin medición | Por comprobar | Guiado: DNS del SOC por la VPN de sedes |
| Medición de lo bloqueado | Automático (DNS: consultas, 25.7) | Parcial: indicio por detecciones | Por comprobar | No disponible |
| Cambios de política | Automático | Guiado | Guiado | Guiado |

Todo lo que se basa en los registros (detecciones, incidencias, avisos, informes, portal, índice) y el antivirus de los equipos (agente Wazuh) es igual para todos los fabricantes.

**Modo guiado comprobado** (28/11/2026). Cada descarga de una lista (entrada, salida, preventiva o dominios) anota la IP que la pide (`BlocklistFeed.fetch_sources`, las 10 más recientes por lista, con la IP real detrás del Nginx local). La lista del cliente la asocia al equipo cuya IP de gestión, origen de registros o canal seguro coincide, y muestra por equipo «Descarga comprobada» o «Aún no consta ninguna descarga». Una IP sin asociar puede ser otra salida a Internet del cliente o alguien con la URL: si no se reconoce, se genera un token nuevo. Los equipos en modo guiado muestran los pasos («Cómo configurarlo»).

**Hillstone (StoneOS)**, según la documentación pública del fabricante (28/11/2026):
- 5.5R9: la lista negra del filtrado perimetral (Perimeter Traffic Filtering) se puede importar de una fuente externa por HTTPS o FTP. Se usa para la lista de entrada y la preventiva (guiado). El filtrado perimetral de reputación IP necesita su licencia; falta confirmar si la lista propia también.
- 5.5R12: External Dynamic List, una lista de IPs en un servidor referenciada en el destino de una política. Se usa para la lista de salida y la preventiva de salida (guiado).
- La API REST (5.5R10) puede consultar libretas de direcciones y políticas, importar y exportar políticas y direcciones, borrar contadores de aciertos y gestionar la lista de bloqueo del módulo antibotnet; las rutas exactas están en la «RESTful API User Guide», que se descarga desde el propio equipo. Sin esa guía no se escribe nada en Hillstone por API: dominios y medición siguen «por comprobar».
- Formato servido: una IP o red por línea. Por validar en un equipo real.

**Grandstream GCC**, según el manual del cortafuegos del GCC6000 y la referencia de la API de GDMS (GWN), 28/11/2026:
- el cortafuegos no descarga listas por URL. Las reglas usan grupos de direcciones IP o FQDN que se mantienen a mano («Networking › Profiles»);
- el filtrado DNS y el filtrado de URL importan reglas desde un archivo con la plantilla del propio equipo, no desde una URL;
- la API de GDMS (GWN) solo cubre red, SSID, clientes, lista de acceso por MAC, WAN, alertas, inventario y el registro de accesos web: nada del cortafuegos;
- por eso las listas de bloqueo y la preventiva son «No disponible» en el GCC: el equipo aplica sus módulos propios (IPS, antibotnet, filtrado DNS por categorías) y el SOC lo cubre con detección y avisos. Los dominios quedan «por comprobar»: con la plantilla de importación del filtrado DNS, el SOC podría generar el archivo, pero sería una copia fija que hay que reimportar;
- dominios: **DNS del SOC por la VPN de sedes** (29/11/2026, `core/dns_resolver.py`). El GCC admite WireGuard como cliente y un DNS estático en la WAN o en la VPN («VPN Static DNS»). Se conecta a la VPN de sedes del SOC y reenvía su DNS a 10.255.251.1, donde un Unbound del SOC aplica a las sedes de cada cliente la lista de dominios de Q-Feeds de ese cliente (zona RPZ por cliente, etiquetada por la dirección VPN de sus sedes; respuesta NXDOMAIN). Los equipos de la sede siguen usando el GCC como DNS.
  - Se activa por cliente: «DNS del SOC» en la configuración de su lista. Requiere `deploy/configurar_dns_soc.sh` en la VM ([despliegue](deployment.md#dns-del-soc-por-la-vpn-de-sedes)).
  - Freno: detener o despublicar la lista o desactivar los dominios deja la zona vacía y las sedes siguen resolviendo. Desactivar «DNS del SOC» retira su acceso: antes hay que devolver el DNS del firewall.
  - Disponibilidad: si se pone un DNS alternativo público, la sede sigue resolviendo si el SOC no responde, pero sin la lista en ese momento.
  - Medición: el trabajo `soc-dns` cuenta en el diario de Unbound las consultas bloqueadas de cada cliente, con un cursor que solo avanza si la lectura terminó. Se muestra en la lista del cliente y al cliente (portal e informes) como consultas bloqueadas.
  - Sirve también para cualquier otra sede con la VPN de sedes cuyo firewall no tenga listas DNS. No validado aún con un GCC real.
  - Piloto (30/11/2026): la lista del cliente muestra una comprobación paso a paso, actualizada por `soc-dns`: DNS del SOC instalado, Unbound responde (`unbound-control status`), lista de dominios cargada (`unbound-control list_auth_zones`, con su número de dominios), sede conectada a la VPN y primer bloqueo visto desde una sede. Si en el diario aparecen bloqueos del SOC con un formato de `rpz-log` que no se reconoce, lo avisa en lugar de contar cero.

## Archivos

- OPNsense: `opnsense_api.py`, `provisioning.py`, `ssh_connection.py`, `protection.py`, `network_coverage.py`, `configuration_archives.py`.
- UniFi: `unifi_cloud.py`, `unifi_flow.py`, `unifi_zone_scope.py`, `unifi_policy_details.py`, `unifi_policy_history.py`.
- Hillstone: `hillstone_api.py`, `hillstone_views.py`, `hillstone_events.py`, XML en `deploy/wazuh/`.
- GCC/GDMS: `gdms_api.py`, `gdms_views.py`, `device_identity.py`, `device_inventory.py` y templates de instrucciones.
- Zenarmor: `zenarmor_export.py`, `zenarmor_scope.py`, `zenarmor_bypass.py` y decoder/rules.

## Añadir un conector

1. Acreditar modelo, versión, permisos, API y log reales/documentados en laboratorio.
2. Separar lectura/inventario de escritura/provisioning; timeouts, respuestas acotadas, hosts y redirecciones controlados.
3. Cifrar secretos; pin SSH o CA. No persistir tokens OAuth temporales/respuestas crudas en inventario.
4. Vincular dispositivo/MAC al cliente; probar conflictos, selección y reasignación.
5. Muestra anonimizada y pruebas de parser/acción/propiedad/informe. Mantener desconocido sin evidencia.
6. Wizard, guía, matriz y validación. Leer después de escribir; comprobar llegada e interpretación separadamente.

No aplicar políticas de protección nuevas como efecto secundario de un alta ni extender una configuración piloto a todos los clientes.

## Microsoft 365 y Entra ID (30/11/2026)

Registros de auditoría de Microsoft 365 de cada cliente y detecciones para revisar (`core/m365.py`, `core/m365_views.py`, módulo de licencia `microsoft365`). Es la mejora M1 de la [hoja de ruta](roadmap.md#actualización-mejoras-del-servicio-a-partir-del-análisis-de-arctic-wolf-30112026).

**Aplicación de la empresa.** «Administración › Aplicación de Microsoft 365» (acceso a todos los clientes de la empresa, `manage_connections` y MFA reciente). Cada empresa registra una vez en su Entra ID una aplicación:
- **multiinquilino**, con la URI de redirección que muestra la página;
- con un único permiso de aplicación, `ActivityFeed.Read` de «Office 365 Management APIs».

Se guardan su identificador y su secreto, cifrado y sin volver a mostrarse. Si se indica la caducidad del secreto, la página avisa 30 días antes. Cada empresa usa su aplicación, nunca la de otra.

**Alta de un cliente.** En su ficha, «Servicios del cliente › Microsoft 365»:
- «Crear el enlace de consentimiento» da un enlace de un solo uso y siete días para un administrador global del cliente.
- Al aprobarlo en Microsoft, vuelve a `/m365/consentimiento/` con el identificador de su inquilino.
- Ese identificador queda ligado al cliente **desde ese momento**: lo anterior no se le atribuye.
- Un inquilino solo puede ser de un cliente.
- También se puede escribir el identificador a mano si el cliente ya aprobó la aplicación.
- «Pausar» y «Retirar» paran la lectura; las detecciones se conservan.

**Recogida** (trabajo `m365`, cada 5 minutos):
- Lee `Audit.AzureActiveDirectory` (inicios de sesión y cambios de usuarios, roles y aplicaciones) y `Audit.Exchange` (reglas y permisos de buzón) de la Office 365 Management Activity API, por ventanas de una hora y hasta 12 por pasada.
- El cursor de cada contenido solo avanza cuando la ventana se ha leído entera, todas sus páginas y contenidos incluidos. Si algo falla, la conexión queda «Con error» y se repite.
- Solo se descarga de `manage.office.com`: las direcciones que devuelve la API se comprueban.
- La conexión usa HTTPS verificado, sin redirecciones y con 20 MB como máximo.
- No se guardan los eventos: solo las detecciones, con la operación y los datos mínimos.
- La API conserva siete días: un cliente parado más tiempo pierde lo anterior.

**Detecciones** («Cobertura y salud › Microsoft 365», con revisión y «Abrir incidencia»). Ninguna demuestra por sí sola una cuenta comprometida:

| Detección | Cuándo | Gravedad |
|---|---|---|
| Acceso desde un país no habitual | Primer inicio correcto de un usuario desde un país que no está entre los habituales de la empresa ([datos regionales](configuration.md#datos-regionales)) | Media |
| Viaje imposible | Dos inicios correctos del mismo usuario desde países distintos en menos de 2 horas | Alta |
| Muchos inicios fallidos | 20 o más fallos del mismo usuario en una hora | Media |
| MFA desactivado o métodos borrados | `Disable Strong Authentication.`, métodos de verificación borrados o el requisito de MFA vaciado | Alta |
| Nuevo administrador | Alta en un rol cuyo nombre contiene «Administrator» | Alta |
| Consentimiento a una aplicación | `Consent to application.` | Media |
| Reenvío o redirección del correo | Regla con `ForwardTo`, `ForwardAsAttachmentTo` o `RedirectTo`, o `Set-Mailbox` con reenvío | Alta |
| Acceso total a un buzón ajeno | `Add-MailboxPermission` con `FullAccess` | Media |

El país sale de la base GeoIP local; sin ella no se aplican las reglas de país. Las pruebas usan eventos con el formato de la API, pero la recogida no se ha probado contra un inquilino real.

**Avisos urgentes (01/12/2026).** Las detecciones de gravedad alta (viaje imposible, MFA desactivado, nuevo administrador y reenvío del correo) generan un aviso urgente si el cliente los tiene activados. Sale por correo y por los canales de chat y webhook del cliente, uno por detección.
- **Qué lleva:** qué ha pasado, la cuenta, el detalle que ayuda a decidir (países, rol, destino del reenvío) y qué hacer.
- **Qué no lleva:** la dirección IP ni los datos internos del SOC.
- **Agrupación:** se agrupa como el resto de avisos (por cliente, tipo y cuenta).

**Portal del cliente.** Con «Portal: Microsoft 365» en «Servicios del cliente» y el inquilino conectado, el cliente ve «Microsoft 365»:
- el estado de la conexión;
- sus detecciones de 30 días, con la fecha, la cuenta, el país, el detalle en una línea y si el SOC la revisó;
- sin direcciones IP, claves ni notas internas (invariante 3).

La vista previa del SOC muestra exactamente lo mismo.

**Informe mensual.** Con ese mismo permiso, el informe (HTML y PDF) añade cuántas detecciones hubo en el mes, cuántas importantes, cuántas acabaron en incidencia y su reparto por tipo, sin cuentas ni direcciones.


## Barrido retrospectivo de indicadores y MISP (09/12/2026)

Cuando el SOC conoce una IP o red maliciosa nueva, busca si ya apareció en los últimos 90 días de algún cliente (`core/ioc_sweep.py`, `core/misp.py`, `core/sweep_views.py`, módulo de licencia `listas_bloqueo`). Es la mejora M2 de la [hoja de ruta](roadmap.md#actualización-mejoras-del-servicio-a-partir-del-análisis-de-arctic-wolf-30112026).

**Fuentes de indicadores** (solo IP y redes públicas, de /16 o más pequeñas en IPv4 y /32 en IPv6; las evidencias no tienen dominios ni hashes, así que se ignoran):
- **Q-Feeds:** la copia local vigente de toda la instalación. Solo crea hallazgos que no estén ya en la revisión de 7 días de «Detecciones prioritarias», para no revisar dos veces lo mismo.
- **MISP de la empresa:** «Administración › MISP», ver abajo.
- **Boletines:** en «Detección e investigación › Barrido de indicadores», «Añadir indicadores de un boletín» acepta IP y redes una por línea, por comas o «desactivadas» con `[.]`, con una nota de dónde salen. Se guardan para la empresa y se barren al momento.

**Barrido** (trabajo `ioc_sweep`, cada hora, tras leer las MISP):
- Cruza los indicadores con las IP de las evidencias de 90 días y con las de las detecciones de Microsoft 365.
- Los indicadores de una empresa (MISP y boletines) solo se barren en sus clientes; Q-Feeds, en todos.
- Se guardan tres tipos de hallazgo: conexión saliente de un equipo del cliente hacia el indicador, tráfico entrante que el firewall dejó pasar e inicio de sesión de Microsoft 365 desde esa IP.
- Un escaneo bloqueado no se guarda: sería ruido. Las IP propias del SOC y las privadas tampoco cuentan.
- Repetir el barrido actualiza fechas y cifras sin duplicar hallazgos. Un hallazgo revisado vuelve a «Por revisar» si aparece tráfico nuevo después de la revisión.

**Revisión.** Cada hallazgo muestra el cliente, la IP (enlazada a «Investigar IP y eventos»), el indicador o la red que la contiene, qué tráfico hubo, cuántos eventos y cuántos permitidos, la fuente y las fechas. «Revisado» lo saca de la cola; «Abrir incidencia» crea una incidencia del cliente con esos datos (interna hasta que se publique, como cualquier otra) y la nota de que no confirma compromiso (invariante 4). Los clientes no ven esta página.

**MISP** («Administración › MISP», acceso a todos los clientes de la empresa, `manage_connections` y MFA reciente):
- dirección HTTPS, clave de API de un usuario de solo lectura (cifrada, no se vuelve a mostrar), CA propia opcional en PEM, etiquetas opcionales y días (30 por defecto);
- se piden a `/attributes/restSearch` los atributos `ip-src`, `ip-dst`, `ip-src|port` e `ip-dst|port` marcados para detección (`to_ids`) y publicados en esos días, por páginas de 1000 y hasta 50 páginas;
- a MISP no se le envía nada de los clientes;
- se lee cada hora y con «Leer ahora»; la página muestra la última lectura, cuántos indicadores hay y el error si lo hubo;
- tras una lectura completa se quitan los indicadores que MISP ya no publica en esa ventana; si la lectura falla, no se quita nada;
- una empresa que no es la plataforma solo puede usar una MISP publicada en Internet; la plataforma puede usar una interna (ver [seguridad](security.md#misp)).

Las pruebas usan respuestas con el formato de MISP; la lectura no se ha probado contra una instancia real.

## Reputación en VirusTotal (10/12/2026)

`core/virustotal.py`, `core/virustotal_views.py`, modelos `VirusTotalSettings`, `VirusTotalLookup` y `VirusTotalQuery` (migración 0116), módulo de licencia `listas_bloqueo`. Es la mejora M8 de la [hoja de ruta](roadmap.md#actualización-mejoras-del-servicio-a-partir-del-análisis-de-arctic-wolf-30112026).

**Licencia:** la API pública y gratuita de VirusTotal no permite uso comercial. Cada empresa pone su propia clave en «Administración › VirusTotal» (acceso a todos sus clientes, `manage_connections` y MFA reciente). Para activarla hay que confirmar que es de una licencia comercial; queda registrado quién lo confirmó y cuándo. La clave se guarda cifrada y no se vuelve a mostrar.

**Consulta** («Detección e investigación › VirusTotal», o «Consultar en VirusTotal» desde «Investigar IP»): un indicador cada vez, a petición de un analista; nunca automática ni masiva.
- **Se admiten:**
  - IP públicas;
  - dominios;
  - URL sin usuario, parámetros ni fragmento, porque pueden llevar datos del cliente (correos, tokens);
  - hashes MD5, SHA-1 y SHA-256.
- **Se rechazan:** las IP y URL internas.
- **Solo lectura:** se piden los informes que VirusTotal ya tiene (`GET` a la API v3). Nunca se suben archivos ni URL a analizar.
- **Caché y límite:** cada indicador se reutiliza unos días (7 por defecto). Hay un límite diario de consultas por empresa (200 por defecto, por debajo del cupo de la licencia). Las consultas fallidas no gastan el límite.
- **Registro:** cada llamada real queda en `VirusTotalQuery` y en la auditoría.
- **Separación:** las consultas de una empresa solo las ve esa empresa.

**Lectura** (invariante 4): «N de M motores lo marcan como malicioso», con lo sospechoso, la reputación de la comunidad, la fecha del último análisis y pocos datos descriptivos (red y país, registrador, tipo y nombre del archivo). Se guarda solo ese resumen, nunca la respuesta cruda. La página recuerda que una mala reputación no prueba una infección ni un ataque, que cero detecciones no prueba que sea seguro y que «no conocido» no es «limpio».

Probado con respuestas simuladas; la conexión real queda para cuando haya licencia.

## Probabilidad de explotación: EPSS de FIRST (14/12/2026)

`core/epss.py`, modelo `EpssScore` (migración 0118), trabajo `epss` (cada hora). Es la mejora M11 de la [hoja de ruta](roadmap.md#actualización-revisión-del-código-y-nuevas-mejoras-propuestas-10122026).

- **Fuente:** la API pública y gratuita de FIRST (`https://api.first.org/data/v1/epss`), sin clave ni registro. FIRST recalcula el EPSS de todas las CVE a diario.
- **Qué sale de la VM:** solo identificadores de CVE públicos, nunca equipos, versiones ni datos de clientes. Por HTTPS verificado, sin seguir redirecciones, con un tamaño máximo de respuesta.
- **Qué se guarda:** el valor, el percentil, la fecha de FIRST y la de la consulta. Nunca la respuesta cruda.
- **Uso:** ordenar dentro de la misma gravedad y resaltar desde el 10 % en las vulnerabilidades de los firewalls y de los equipos. No cambia la gravedad, KEV ni los avisos.

Funcionamiento, salud y límites: [operación](operations.md#probabilidad-de-explotación-epss). Comprobado contra la API real el 14/12/2026 (formato de la respuesta, CVE desconocidas omitidas y `limit`); las pruebas usan un servidor local con ese formato.
