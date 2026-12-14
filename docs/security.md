# Seguridad, permisos y secretos

## Autenticación

Django gestiona contraseña y sesión; `EmailBackend` busca correo normalizado de forma única. Solo dos cuentas históricas explícitas conservan login por nombre cuando no tienen correo. No ampliar esa excepción a cuentas nuevas. Los administradores crean cuentas sin contraseña utilizable y el destinatario la establece mediante invitación de 48 horas. El GET de un escáner de correo no consume el enlace.

Los fallos de contraseña se limitan por identidad intentada (8 en 15 minutos) y por IP del navegador (`SOC_PORTAL_LOGIN_IP_LIMIT`, 30 por defecto, con cualquier usuario), de modo que probar una contraseña contra muchas cuentas también se frena. Un acceso correcto solo limpia el contador de su identidad. La IP se toma de `X-Real-IP` únicamente cuando la petición llega de un proxy de `SOC_PORTAL_TRUSTED_PROXIES` (Nginx local); sin esa cabecera no se aplica el límite por IP, porque aplicarlo a la dirección del proxy bloquearía a todos los usuarios. Nginx debe sustituir la cabecera (`proxy_set_header X-Real-IP $remote_addr;`, como en `install.sh`). El límite por identidad permite que un tercero retrase el acceso de una cuenta concreta durante 15 minutos. Si el portal se publica a través de otro proxy (el Nginx público), el Nginx local debe aceptar su `X-Forwarded-For` solo desde esa IP: `sudo deploy/configurar_ip_real.sh <IP del proxy>` ([despliegue](deployment.md#ip-real-detrás-de-otro-proxy)). Sin ello, todos los accesos tienen la IP del proxy y «Salud del SOC» lo avisa (`platform:real-ip`).

MFA usa TOTP y recuperación de un solo uso, con contador/CAS contra repetición. Los códigos de recuperación (16 hexadecimales) solo se comprueban si la entrada tiene ese formato: un código TOTP erróneo no recorre los diez hashes. `SocSecurityMiddleware` vincula usuario, versión de perfil y sesión. La sesión caduca a las **2 horas de su último cambio** (`SESSION_COOKIE_AGE`: el inicio de sesión, la verificación MFA o una acción que guarde datos en la sesión), aunque se siga usando el portal, y al cerrar el navegador. `MFA_SESSION_MAX` (12 horas desde la verificación) es una segunda barrera para una sesión que se renueve. Hacer que caduque por inactividad exigiría guardar la sesión en cada petición (`SESSION_SAVE_EVERY_REQUEST`): una escritura más por visita en SQLite y sesiones más largas; queda como decisión pendiente. Hasta octubre de 2026 este apartado decía que el código se pedía a las 12 horas aunque la sesión siguiera activa, lo que no ocurría. `mfa_fresh()` (código de menos de 10 minutos) limita operaciones sensibles; el middleware lo exige también, incluidos superusuarios, en los POST de las vistas que guardan credenciales, destinos o borran datos (`FRESH_MFA_VIEWS`: correo y URL pública de informes, UniFi, OPNsense, SSH, Hillstone, GDMS, destino de exportación y borrado de sedes). Desactivar el envío de correo no lo exige: es una parada segura. Las pruebas pueden deshabilitar MFA para un escenario, no la configuración del servicio real; `testing_access.FreshMfaClient` inicia sesión con un MFA recién verificado.

Ocho fallos del código MFA en 15 minutos bloquean la cuenta ese tiempo y abren un aviso crítico `security:mfa-failures:<id>` en «Salud del SOC», también por correo de operaciones: quien llega al código ya ha acertado la contraseña. Se resuelve cuando el usuario verifica bien su código. Antes solo se bloqueaba, sin avisar a nadie.

Contraseñas de al menos 12 caracteres (validadores de Django). HSTS con `SOC_PORTAL_HSTS_SECONDS` (un día por defecto; subirlo a un año cuando se confirme que nada más se sirve por HTTP con el mismo nombre). La contraseña SFTP de las copias no se reutiliza si cambia el servidor, el puerto o el usuario: hay que escribirla de nuevo.

## Autorización

| Rol | Alcance conceptual |
|---|---|
| reader | Consulta de los clientes autorizados; sin POST de modificación. |
| operator | Operación permitida por permisos Django y ámbito asignado. No implica gestión global de credenciales. |
| manager | Administración sujeta a permisos/ámbito; operaciones globales requieren acceso global (también crear clientes y cambiar suscripciones de CrowdSec). |
| customer | Exactamente un cliente activo, sin acceso global; portal, respuestas de tareas y solicitudes al SOC. El middleware solo le admite POST en `/cliente/tareas/<id>/responder/`, `/cliente/solicitudes/`, `/cliente/solicitudes/<id>/` y `/cliente/cambios/<id>/` (aprobar o rechazar una política propuesta, con MFA reciente); cada vista vuelve a comprobar que la solicitud, la sede o la propuesta son de su empresa. |
| superuser | Acceso global; sigue sujeto al flujo MFA en las rutas protegidas. |

La tabla resume el diseño, no concede permisos por sí misma. Revisar `roles.py`, middleware y decoradores de cada vista. `core.manage_connections` y `core.manage_operations` son capacidades diferenciadas. Los formularios y querysets de relaciones también deben respetar el ámbito; filtrar únicamente la página inicial no basta.

`ScopedManager` aplica ContextVar. `None` permite consultar sin filtro y es el valor de workers; `[]` no da acceso a clientes. Los endpoints públicos salen del ámbito de sesión y comprueban token, objeto y propietario explícitamente. `_base_manager` se reserva para mantenimiento que necesite ver conflictos globales y no exponga filas a una respuesta.

## Publicación y propiedad

No inferir propiedad histórica desde la relación actual Device→Site→Client. Mantener el ledger temporal y el cliente congelado de la evidencia. Fuentes compartidas/ambiguas no se atribuyen por intuición. En reasignaciones, revocar/recrear las identidades que lo exijan; el ámbito de un canal HTTPS es inmutable.

Para clientes, usar la proyección publicable de `service_development.py`, incluido HTML/PDF/enlaces. Un enlace firmado no convierte toda la información interna en publicable. Los índices de clientes de Wazuh contienen proyección sanitizada, roles/DLS/tenants verificados; no compartir el índice bruto para simular aislamiento.

## Criptografía y transporte

- Claves separadas para UniFi, OPNsense, SSH/conectores y correo. La bóveda operativa (MFA, tokens de canales e invitaciones, lotes HTTPS, copias de cambios) deriva de SECRET_KEY salvo que se configure `SOC_PORTAL_VAULT_KEYS`; la cadena de auditoría y las firmas de enlaces siguen dependiendo de SECRET_KEY.
- **Rotación** (bóveda y conectores): cada variable admite `nueva,anterior`; se cifra con la primera y se descifra con cualquiera. Procedimiento: copia previa (`update.sh` o recuperación); generar la clave (`python -c "from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())"`); ponerla delante en `portal.env` (para la bóveda, `SOC_PORTAL_VAULT_KEYS=nueva`); parar portal y timers y arrancar el portal; `manage.py rotate_encryption_keys` (simulación) hasta que no queden valores «sin descifrar»; `--apply`; comprobar MFA y conectores; retirar la clave anterior de la lista. El comando atribuye cada valor a su clave descifrándolo, comprueba cada valor recifrado antes de escribirlo y no toca lo que no puede descifrar. La clave derivada de SECRET_KEY permanece al final de la bóveda para leer valores antiguos. **Rotar SECRET_KEY sigue sin estar soportado**: invalida sesiones y enlaces de informes y rompe la verificación de la cadena de auditoría existente.
- SSH autentica contra una huella confirmada. No aceptar automáticamente una clave cambiada. paramiko 4.0 admite firmas RSA con SHA-1 (`ssh-rsa`, CVE-2026-44405; corregido en paramiko 5.0, subida pendiente de comprobar que ningún equipo depende de SHA-1, ver [pendientes](pending.md)); prefiere `rsa-sha2-*` y solo usa SHA-1 si el equipo no admite otra cosa. En ese caso, la página de conexión SSH y la de copias SFTP lo avisan al obtener la huella, para actualizar el equipo; la huella sigue fijada.
- Las respuestas de OPNsense y de la nube UniFi (que reenvía lo que contesta la consola del cliente) se leen con un máximo de 16 MiB, como ya se hacía con UniFi Network y GDMS: un equipo comprometido no puede agotar la memoria del portal.
- El script PHP que configura syslog por SSH recibe sus datos en JSON codificado en base64 dentro de comillas simples, que PHP no interpreta. Antes cada valor iba entre comillas dobles, donde PHP evalúa `$…` y `{$…}`: hoy eran una IP y un texto fijo, pero bastaba con añadir un dato escrito por un usuario para ejecutar código en el firewall.
- HTTPS valida cadena y nombre. `indexer_tls.py` relaja únicamente un requisito de perfil de la PKI privada instalada; conserva CERT_REQUIRED y hostname. No generalizar esa excepción.
- Root/mTLS del indexador pertenece al worker protegido; el reader usa una credencial limitada distinta.
- **Canal con la VM de Wazuh** ([M23](specs/m23-separacion-portal-wazuh.md), S.1): lo abre la VM de Wazuh. Nginx privado con TLS 1.3, CA propia del canal y certificado de cliente obligatorio, solo desde la IP de la VM y solo dos rutas; el servidor público responde 404 en `/nodo/`. Además, token del servicio (el portal guarda su SHA-256). El estado deseado va firmado con Ed25519: la VM de Wazuh solo tiene la clave pública, y rechaza un estado sin firma válida, mal formado, con una acción fuera de la lista cerrada, caducado o más antiguo que el último aplicado. Las vistas del canal no tienen sesión ni cookies (sin CSRF, como `central.report`) y calculan el estado de toda la instalación solo tras autorizar el token. El informe se valida contra la misma lista, sin textos crudos. Las claves precompartidas de la VPN solo viajan dentro del estado firmado por este canal; en la VM de Wazuh se escriben en un archivo 0600 que se borra tras `wg syncconf`, y no aparecen en el informe ni en los registros. Las listas de dominios del DNS se descargan aparte (`/nodo/dns/<zona>/`) y se aplican solo si coinciden con el SHA-256 firmado y cada línea es un dominio. Con dos máquinas, el certificado de administración del indexador solo lo usa la VM de Wazuh, para el contenido propio, el SSO y lo de cada cliente; el portal envía de cada cliente solo su identificador, su nombre y la marca de su empresa, validados como texto de una línea y direcciones https, y uno que no cumple se deja fuera en lugar de bloquear todo el estado. Para leer y publicar, el portal usa dos usuarios propios del indexador (S.2): el lector y `soc_portal_projection`, que solo escribe, borra y busca en `soc-customer-*-events`; no crea índices ni lee los de Wazuh ni la API de seguridad (comprobado en el laboratorio). Sus contraseñas se generan y se quedan en el portal; al estado firmado solo va su hash bcrypt, y la VM de Wazuh crea los usuarios con nombres y roles fijos. La asignación de la proyección es exacta (solo su usuario), para que ninguna sesión del SSO pueda escribir con ella. Las conexiones del lector y de la proyección verifican CA y nombre, no pasan por proxy y no siguen redirecciones, que reenviarían la credencial a otra dirección. La copia de la VM de Wazuh (S.4) va cifrada con una clave que solo tiene esa VM: el portal la recibe por el canal, comprueba nombre, formato y huella, y la guarda y la copia tal cual, sin poder leerla.
- **SSO con JWT** (M23, S.6): con Wazuh 5, la autenticación por proxy está desactivada. Confiaba en cabeceras, y un proceso que llegara a la instancia SSO o al indexador podía presentarse como administrador (hallazgo de M22, comprobado en el laboratorio).
  - **Firma:** el portal firma con ES256 un token de 5 minutos con el usuario y sus roles (`core/jwt_soc.py`, sin dependencias nuevas). Nginx lo pasa como `Authorization` y el indexador lo valida con la clave pública, con el emisor obligatorio.
  - **Verificación de aislamiento:** con dos máquinas, la VM de Wazuh firma con su propia clave y su propio emisor; no puede firmar como el portal.
  - **SOC con acceso global:** rol propio, `soc_portal_global`, con los índices de Wazuh y el espacio global del panel (`.kibana`), nunca los de los clientes. Antes usaba el rol del lector, sin acceso a ningún espacio.
  - **Probado en el laboratorio:** un token caducado, de otra clave o de otro emisor, y las cabeceras de antes, reciben 401.
  - **Wazuh 4** sigue con su configuración manual de producción.
- **API del servidor de Wazuh** (M23, S.2; 22.5):
  - **Portal, solo lectura:** el usuario `soc-portal` lee agentes y grupos y nada más. No configura grupos, no asigna agentes, no lee sus claves ni crea tokens de alta (probado en el laboratorio: 403).
  - **Administración, solo root:** la cuenta de administración de la API solo la usan el servicio del SOC de la VM de Wazuh y `manage.py wazuh5_agentes`, para crear ese usuario y los grupos `soc-CODIGO`, cuya configuración es fija en el código.
  - **Comodín de grupos:** se acepta `group:id:soc-*` en una política, pero no concede nada (laboratorio), así que el portal no escribe grupos.
  - **Contraseña en el estado:** con dos máquinas, la del usuario del portal viaja en el estado firmado por el canal privado autenticado, como las claves de la VPN, porque la API no acepta un hash. Nunca va al informe ni a la base de la VM.
  - **Errores:** solo el código HTTP y un texto propio, sin la respuesta de Wazuh.
- **SSO entre máquinas** (M23, S.3): el Nginx del portal publica `/wazuh/` hacia la instancia SSO de la VM de Wazuh con TLS verificado contra la CA del panel, y sigue sustituyendo siempre las cabeceras de identidad que mande el navegador (comprobado con cabeceras falsas de administrador). Además del JWT (S.6), la instancia escucha solo en la IP privada y una tabla nft propia deja el 5602, el 9200 y el 55000 solo al portal y a la propia VM.
- No registrar cuerpos, tokens, credenciales o respuestas completas de fabricante. Auditoría usa una allowlist.
- Cadena de auditoría: el trabajo horario `housekeeping` la recorre entera una vez al día, por partes de un minuto (`check_audit_chain`); si un evento no coincide con su firma o con el anterior, aviso crítico `platform:audit-integrity`. La página «Auditoría» solo comprueba los eventos posteriores a esa pasada y si sigue existiendo el último evento ya comprobado (detecta que se haya recortado la cola). Antes recorría toda la cadena en cada visita.

## Terceros con datos de IP

Reputación CrowdSec: en el modo gratuito (motor local) la consulta no sale de la VM; el motor descarga las listas y, si se activa, comparte con CrowdSec las IPs que él mismo detecta atacando a la VM. En el modo CTI de pago, CrowdSec recibe direcciones IP. En ambos solo se consultan orígenes públicos de tráfico entrante hacia clientes; nunca IPs internas, de clientes o del SOC ni destinos de conexiones salientes. Ningún otro dato del evento o del cliente sale del SOC. Limitación conocida: si un motor registra como origen la respuesta de un servidor externo visitado (por ejemplo, una alerta sobre contenido descargado), esa IP puede consultarse. La clave de bouncer solo viaja por HTTP hacia el propio equipo; hacia otro equipo se exige HTTPS.

Q-Feeds: el trabajo `threat_intel` solo **descarga** listas completas con la clave en la cabecera; no envía IPs, dominios ni datos de clientes. Por eso las coincidencias con destinos salientes se calculan en local sin romper la regla anterior. La copia local deja de usarse a las 36 horas sin comprobar y se borra a los 7 días. Su lista entera no se publica nunca: el acuerdo con Q-Feeds, como el de CrowdSec, permite repartir en `/feeds/bloqueo/` las IPs de sus listas vistas en las detecciones de los clientes. La revisión de destinos salientes (plan A) está limitada al permiso de operaciones y al ámbito de clientes; abrir una incidencia exige además `add_incident`, y la incidencia es interna hasta que se publique. Consulta de contexto (IOC Lookup): solo para indicadores que ya figuran en las listas descargadas, encolada desde la web y enviada por el trabajo protegido `qfeeds_lookup`; se guarda un resumen acotado. La telemetría de Q-Feeds no se usa.

Reputación propia del SOC: combina detecciones de todos los clientes, así que la página y el bloque de «Investigar IP» exigen acceso global (como «Bloquear en todos»). No sale del SOC ni se publica en `/feeds/bloqueo/` en esta fase.

Vista previa del portal del cliente (`/clients/<id>/customer-view/`): reutiliza los contextos del portal del cliente, de modo que el SOC ve la misma proyección y nunca datos adicionales. Solo GET, limitada al ámbito del usuario mediante `Client.objects`, sin acciones de respuesta y auditada por página. Los usuarios con rol cliente no la alcanzan porque el middleware los limita a `/cliente/`.

Service API de CrowdSec: su clave puede cambiar las suscripciones de toda la organización. Solo la usa el trabajo protegido `crowdsec_lists`; la web deja las altas y bajas en cola (permiso `manage_connections`, acceso global y MFA reciente) y todas quedan auditadas. La evaluación de las listas usa datos ya obtenidos (decisiones del motor y referencias de la CTI): no descarga listas ni envía IPs de clientes a CrowdSec.

Listas de bloqueo para firewalls (`/feeds/bloqueo/`): ruta pública sin sesión, autorizada solo por un token por cliente (guardado como hash y cifrado, comparación en tiempo constante, rotación con `manage_connections` y MFA reciente). Va en la URL porque los alias de OPNsense no admiten cabeceras: no registrar la ruta completa en logs compartidos y rotarlo si se expone. La lista vacía es el estado seguro (desactivada, detenida o cliente inactivo). La regla en el firewall solo se crea y activa con el control de cambios. La lista preventiva de Q-Feeds (`…/qfeeds/`) y la de dominios (`…/dominios/`) usan el mismo token y el mismo freno, y además se sirven vacías si las listas de Q-Feeds no están vigentes. Vulnerabilidades de los equipos: el usuario de solo lectura del indexador recibe además lectura de `wazuh-states-vulnerabilities-*` con un rol propio (`soc_vulnerabilities_reader`); el cliente solo ve sus críticas y altas, sin el texto del proveedor. Clave de Q-Feeds: el SOC vigila si se usa fuera de él (compara una vez al día el uso que registra Q-Feeds con sus propias peticiones) y muestra si la clave está limitada a la IP del SOC; conviene limitarla en el portal de Q-Feeds. DNS del SOC por la VPN de sedes (`core/dns_resolver.py`): Unbound escucha solo en 10.255.251.1 y responde únicamente a las direcciones VPN de sedes de clientes con «DNS del SOC» activado (control de acceso de Unbound y reglas nft de `wg-soc`); cualquier otro origen recibe REFUSED, así que no es un resolvedor abierto. Ve todas las consultas DNS de esas sedes, pero no las registra: solo anota las bloqueadas (`rpz-log`, en el diario de systemd), y el SOC guarda únicamente su número por día. Cada cliente tiene su zona y solo la aplican sus sedes. Cada descarga con el token válido anota la IP que la pide (las 10 más recientes por lista) para comprobar qué equipo la usa; es la IP pública del firewall del cliente, solo visible para el SOC.

Catálogo de vulnerabilidades (NVD): a NVD solo se le pide la lista de CVE de cada producto vigilado (`a:opnsense:opnsense`, `o:ui:…`). No salen versiones, equipos ni datos de clientes; el cruce es local. Lo detectado no llega al cliente hasta que el SOC lo publica (invariante 3).

Probabilidad de explotación (EPSS de FIRST, `core/epss.py`): a `api.first.org` solo se envían identificadores de CVE públicos, en bloques de 100, sin clave, por HTTPS verificado, sin seguir redirecciones y con un tamaño máximo de respuesta. No salen equipos, versiones ni clientes. Se guarda solo el valor, el percentil y las fechas, nunca la respuesta cruda; una respuesta incompleta o con filas no pedidas se descarta entera. EPSS no cambia la gravedad ni lo publicado: el cliente lo ve solo en lo que ya se le muestra, como una estimación y no como prueba de ataque (invariantes 3 y 4).

Avisos por Teams y Telegram: salen los mismos datos que el correo urgente, al canal del propio cliente. La URL del flujo de Teams se valida contra hosts de Microsoft por HTTPS (sin redirecciones) para que el portal no sirva para llamar a otras direcciones, y se guarda cifrada. El token del bot de Telegram vive solo en el entorno; «Buscar grupos del bot» exige acceso global porque lista los grupos de todos los clientes.

## Proxy y SSO Wazuh

Adjuntos de las solicitudes (`core/request_attachments.py`):
- **Tipos:** se admiten por extensión y por contenido real (cabecera; los de texto, sin bytes nulos). Nada ejecutable, comprimido ni de Office.
- **Almacenamiento:** cifrados en la base con la bóveda del SOC; se borran con su solicitud.
- **Visibilidad:** heredan la del mensaje; el cliente no puede descargar los de una nota interna, ni siquiera conociendo su número (invariante 3).
- **Descarga:** siempre como archivo (`application/octet-stream`, `attachment`, `nosniff`, CSP `sandbox`, sin caché). Las del SOC quedan en la auditoría.
- **Antivirus:** ClamAV en la propia VM (`core/antivirus.py`, trabajo `attachment_scan`). El archivo descifrado va al socket local de `clamd`; no sale del servidor. Con una amenaza, el cliente no puede descargarlo (403), el SOC solo como muestra (`?muestra=1`, con confirmación y auditoría), y se añade una nota interna en la solicitud. Sin ClamAV instalado, los adjuntos quedan «sin analizar» y se analizan cuando lo esté. «Sin amenazas» no garantiza que un archivo sea inofensivo.

Antivirus de equipos: un agente se atribuye a un cliente solo cuando alguien con acceso global y el permiso de conexiones lo asigna, y solo para los eventos posteriores (invariante 2). Los operadores limitados ven los equipos y detecciones de sus clientes, no los agentes sin asignar. Rutas, procesos y usuarios de las detecciones son datos internos. Al cliente llegan los avisos urgentes y, con la opción «Portal: antivirus de equipos», una proyección de su estado y sus detecciones sin esos datos ni el identificador o la IP del agente.

Vuelta tras el MFA: al pedir el código, la sesión guarda a dónde volver (la página pedida o, tras una acción, la página desde la que se envió, según `Referer`). Solo se aceptan rutas del propio portal del mismo host, nunca las de MFA, login o logout; un cliente solo vuelve a `/cliente/`. Las acciones no se repiten solas.

Nginx consulta `/security/wazuh/check/` con un secreto interno. El backend comprueba sesión, MFA, permisos y ámbito listo; devuelve identidad/rol controlados. El proxy debe sustituir cabeceras de identidad del navegador y proteger la ruta interna. No es un token administrador reutilizable en el frontend. Las rutas de Nginx están en `/etc/nginx/snippets/soc-wazuh-rutas.conf` (root, 0600), incluidas en cada bloque del portal; en la VM el secreto está aparte, en `snippets/soc-wazuh-auth-key.conf`, incluido dentro de la comprobación interna. La plantilla sin secreto es `deploy/nginx/soc-wazuh-rutas.conf.example` y `deploy/configurar_wazuh_nginx.sh` las mueve allí en una VM existente ([despliegue](deployment.md#wazuh-del-soc-por-nombre-y-por-ip)).

## Multiempresa

Una instalación puede dar servicio a varias empresas (integradores o MSSP), cada una con sus clientes y sus usuarios (`Tenant`, `core/tenancy.py`, migración 0102). La empresa que ya operaba la instalación es la **plataforma**, y una instalación con una sola empresa funciona como antes.
- **Ámbito:** el middleware calcula los clientes visibles con `tenancy.scope_ids`: con «todos los clientes», los de su empresa; si no, los asignados que sean de su empresa. Así los modelos acotados por cliente (`ScopedManager`) quedan aislados sin cambiar cada vista. Solo un superusuario no tiene ámbito.
- **Filas sin cliente** (avisos de la plataforma, bloqueos para todos los clientes): solo las ve quien opera la plataforma (`platform_scope`), nunca otra empresa.
- **Dos niveles:** `tenant_wide` (todos los clientes de su empresa: gestionar sus usuarios, crear clientes, dar acceso al portal y, desde la fase 2, su marca, su bot de Telegram, su SendGrid, su WhatsApp y su auditoría) y `platform_access` (superusuario o gestor de todos los clientes de la empresa plataforma). Solo el segundo abre lo que es de toda la instalación:
  - copias y recuperación;
  - la cadena de auditoría completa y su ancla diaria;
  - claves de Q-Feeds, CrowdSec, NVD y continuidad, y la página «Empresas»;
  - trabajos y versión en «Salud del SOC»;
  - Wazuh general (rol de lectura de todos los índices);
  - reputación propia del SOC y bloqueos para todos los clientes;
  - suscripciones de CrowdSec;
  - asignar agentes sin cliente que no declaran uno de sus clientes, y la administración técnica.
- **Wazuh:** un usuario con todos los clientes de otra empresa entra por el panel de cada cliente de su empresa, como los usuarios limitados.
- **Usuarios:** un gestor ve y edita solo los usuarios de su empresa; los que crea son de su empresa y solo puede asignarles clientes de ella. La plataforma elige la empresa al crear un usuario. Los responsables elegibles en incidencias y acciones son de la empresa del cliente.
- **Clientes:** se crean en la empresa de quien los da de alta; el código se comprueba en todas las empresas, porque nombra los grupos de Wazuh de la instalación.
- **Empresa desactivada:** sus usuarios y los portales de sus clientes reciben 403; los datos se conservan.

### Empresas independientes (fase 2)

Cada empresa tiene lo suyo y nunca usa ni ve lo de otra (migración 0103, `core/test_multitenant_independence.py`):
- **Empresa activa** (`tenancy.active_tenant`): el middleware la fija con la del usuario o, sin sesión, con la del dominio (`Tenant.public_origin`). Los trabajos la fijan por cliente con `tenancy.for_client(cliente)` antes de preparar correos, avisos por chat, versiones de informes, PDF y paneles de Wazuh. Los informes por enlace y la activación de cuentas usan la empresa del cliente o de la persona invitada (con un enlace inventado, la del dominio: no revela de qué empresa es una cuenta).
- **Marca** (`CompanySettings.tenant`): la plataforma usa la suya o la predeterminada; otra empresa sin marca propia, una neutra con su nombre, color gris azulado y un escudo genérico (`static/brand/neutral-*.png`), nunca la de la plataforma. Los logos propios se sirven en `/marca/<empresa>/logo/<tipo>.png`.
- **Claves:** el bot de Telegram es de cada empresa (`IntegrationSetting.tenant`); una empresa sin el suyo no envía por Telegram, nunca con el de la plataforma ni con el del entorno. Q-Feeds, CrowdSec, NVD y continuidad siguen siendo de la instalación y una empresa no los ve ni los cambia.
- **Correo** (`MailSettings.tenant`): cada empresa puede tener su cuenta de SendGrid, remitente, copia oculta y URL de informes. Sin la suya activada, sus correos salen por la de la plataforma con su marca, **sin la copia oculta de la plataforma** y con respuesta a su correo de soporte. La cuenta de la plataforma no se muestra a otra empresa.
- **WhatsApp** (`WhatsAppSettings.tenant`): cada empresa su número; sin él, sus clientes no reciben avisos por WhatsApp.
- **Dominio propio** (`Tenant.public_origin`, solo HTTPS, sin ruta, distinto del de la instalación y de otras empresas): enlaces de correos, informes, invitaciones y portal. Lo configura la plataforma en «Empresas» y exige añadirlo a `SOC_PORTAL_ALLOWED_HOSTS` y al proxy con su certificado. Lo que conecta un equipo (VPN, listas de bloqueo, relé de logs, exportaciones de Zenarmor y Q-Feeds) usa siempre el dominio de la instalación (`installation_origin`).
- **Avisos internos** (solicitudes nuevas, decisiones de clientes, incidencias críticas de sus equipos): al correo de operaciones de la empresa del cliente (`Tenant.operational_email`); los de la plataforma y los de filas sin cliente, al de «Copias y recuperación». Un envío agrupa solo los de una empresa.
- **Avisos de «Salud del SOC»** (fase 3): cada aviso guarda su cliente (`OperationalIssue.client`: el del equipo o el del caso). Los de plazos de incidencias y solicitudes, informes y avisos urgentes de un cliente solo los ve su empresa; los que no tienen cliente (servicios, copias, discos, Q-Feeds), solo la plataforma. Antes de la fase 3, los avisos de plazos de solicitudes y de casos sin equipo quedaban sin cliente y la plataforma veía los de otras empresas.
- **Plazos y horario** (fase 3, `SlaSettings.tenant`, `SlaPolicy.tenant`): cada empresa activa y ajusta los suyos; el trabajo de plazos recorre las empresas una a una con su configuración y deja la auditoría en cada empresa.
- **Webhook de eventos de SendGrid** (fase 3, `DeliverySettings.tenant`): la plataforma en `/reports/delivery-events/` (también recibe los de las empresas que envían por su cuenta) y cada empresa con cuenta propia en `/reports/delivery-events/<empresa>/`, firmado con su clave, que solo actualiza envíos de sus clientes. El recordatorio de avisos urgentes sin atender usa el umbral de la empresa de cada cliente.
- **Agentes sin asignar** (fase 3): una empresa ve y asigna solo los que declaran (etiqueta `soc.cliente` del grupo de Wazuh) el código de uno de sus clientes activos, y solo a ese cliente. La etiqueta la puede escribir quien controla el equipo: propone, no asigna; nombre, IP y fechas de un agente sin asignar no son datos de ningún cliente.
- **Cuotas** (fase 3, `Tenant.max_clients`, `Tenant.max_staff`; 0 es sin límite): las fija la plataforma en «Empresas» y se comprueban al crear o reactivar un cliente y al crear o activar un usuario del SOC (no cuentan las cuentas del portal).
- **Reputación propia y listas compartidas:** siguen siendo de la instalación. Solo publican IPs observadas atacando, sin cliente ni evidencia, y mejoran con más empresas; decisión de la fase 3.
- **Auditoría:** cada evento guarda la empresa del actor o la que fijó el trabajo (`AuditEvent.tenant`, fuera de la huella para no cambiar la cadena firmada). Un gestor ve solo los de su empresa y no ve la cadena ni el ancla; la plataforma ve todos. Los eventos anteriores a la fase 2 quedan en la plataforma.

## Primer arranque

Una instalación nueva no tiene usuarios. `deploy/install.sh` genera un código aleatorio en `/etc/soc-portal/setup-token` (root, 0600) y guarda solo su huella SHA-256 en el entorno (`SOC_PORTAL_SETUP_TOKEN_HASH`). Mientras no haya ningún usuario, el portal lleva de `/` y `/login/` a `/primer-arranque/`, que exige ese código para crear el primer administrador y la marca (`core/first_run.py`). Así, publicar el portal antes de terminar no permite que otro se adueñe de la instalación. Los intentos fallidos se limitan (8 en 15 minutos), la creación reserva el escritor antes de comprobar que sigue sin usuarios y, en cuanto existe uno, la página devuelve 404 aunque se conserve el código. La contraseña pasa los validadores de Django (12 caracteres como mínimo) y el MFA se configura al entrar. El evento `setup.completed` queda en la auditoría. «Primeros pasos» (solo la plataforma) solo lee estado.

## Licencia

La licencia de la instalación se comprueba con Ed25519 contra las claves públicas de `core/license_keys.py` (y `SOC_PORTAL_LICENSE_PUBLIC_KEYS`). La clave privada del fabricante nunca está en el repositorio ni en los servidores vendidos. Una licencia que no verifica, de otra instalación o con contenido inválido no se guarda. Un módulo fuera de la licencia o de la empresa responde 403 en sus páginas y no aparece en el menú; la licencia nunca detiene la vigilancia, las listas servidas a firewalls ni los avisos configurados. Detalle en [licencias](licensing.md).

## Panel central de instalaciones

Solo con `SOC_PORTAL_VENDOR=1`; sin él, sus páginas y `/central/informe/` devuelven 404. Los tokens de informe se guardan como huella SHA-256, se muestran una vez y quedan ligados al primer identificador que informa. El punto de recepción limita los intentos fallidos, acota el tamaño (8 KB) y solo acepta recuentos y versiones con formato. Lo que envía una instalación no incluye datos de sus clientes. Una licencia recibida del panel se comprueba igual que una subida a mano. Detalle en [licencias](licensing.md#panel-central-de-instalaciones).

## Microsoft 365

La aplicación de cada empresa solo tiene `ActivityFeed.Read`: lee la auditoría y no cambia nada en los inquilinos de sus clientes. Su secreto se guarda cifrado y no se muestra. El enlace de consentimiento lleva un estado firmado, de un solo uso y siete días. La vuelta pública `/m365/consentimiento/` solo liga un inquilino si ese estado es válido, y nunca un inquilino que ya es de otro cliente. Los eventos se atribuyen desde el alta (invariante 2). La recogida solo descarga de `manage.office.com`, sin redirecciones, y su cursor no avanza con lecturas incompletas (invariante 5). No se guardan eventos crudos. Detalle en [integraciones](integrations.md#microsoft-365-y-entra-id-30112026).

## MISP

La MISP de cada empresa es de solo lectura: se le piden indicadores y no se le envía nada de los clientes. La clave de API se guarda cifrada y no se muestra; la página exige MFA reciente. La verificación TLS no se desactiva: una CA propia se añade pegando su certificado, que sustituye a las del sistema solo para esa conexión. Para que el panel no sirva para alcanzar la red interna del SOC, la dirección de una empresa que no es la plataforma debe resolverse solo a IP públicas y la conexión va a la IP comprobada, sin redirecciones (como el webhook); la plataforma puede usar una MISP interna. La respuesta se limita a 16 MB. Una lectura fallida no borra indicadores (invariante 5). Detalle en [integraciones](integrations.md#barrido-retrospectivo-de-indicadores-y-misp-09122026).

## Superficie externa

La revisión desde Internet de las IP y dominios de un cliente es una acción activa contra sistemas que no son del SOC, así que solo se hace con su autorización registrada:
- en el portal, con MFA reciente, o por escrito con quién la da y el documento;
- sobre una lista cerrada de direcciones, durante 12 meses como mucho, y revocable por el cliente sin esperar al MFA.

Sin autorización vigente no sale ninguna conexión. Además:
- **Objetivos:** se rechazan redes y direcciones internas; un dominio que resuelve a una red interna no se conecta. Los puertos de las IP a las que apunta un dominio no se prueban, porque pueden ser de terceros (hosting compartido).
- **Alcance de las pruebas:** una conexión TCP a 21 puertos fijos, el certificado TLS (verificado, sin desactivar la comprobación) y consultas DNS públicas. Ni versiones, ni contraseñas, ni explotación.
- **Carga:** acotada por cliente (16 IP y 10 dominios), con 6 conexiones a la vez y una revisión por semana o por mes.

Detalle en [operación](operations.md#superficie-de-ataque-externa).

## Guardia del SOC

El aviso de guardia no lleva datos del cliente (solo el número del aviso, los minutos y el enlace al panel, que exige sesión y MFA), porque pasa por Telegram y por el correo personal del analista. El chat de Telegram de cada analista se guarda cifrado y cambiarlo pide MFA reciente. Cada envío se reserva antes de hacerlo y no se repite (invariante 6). Detalle en [informes y correo](reports-and-mail.md#guardia-del-soc-escalado-de-avisos-urgentes-sin-acusar).

## Asistente de IA

El modelo corre en una máquina propia, nunca en un proveedor de terceros:
- **Dirección:** por defecto, solo una de bucle local o de red privada (también a través de la VPN), comprobada al resolverla. Una máquina propia publicada en Internet solo se admite marcándola como servidor externo: con HTTPS verificado y una clave `Bearer` (cifrada) que exige el proxy delante de Ollama, que no tiene autenticación propia. En ambos casos, sin proxy y sin redirecciones.
- **Configuración:** la configura la plataforma con MFA reciente.
- **Contexto:** se limita a la incidencia pedida, sin datos de otros clientes, y con los patrones de secretos tachados.
- **Decisión humana:** los borradores no hacen nada por sí solos; aceptar uno para el cliente crea una publicación sin publicar.

Detalle en [operación](operations.md#asistente-de-ia-local).

## VirusTotal

Solo se envía a VirusTotal el indicador que consulta un analista, uno cada vez y por `GET`, sin subir archivos ni URL a analizar. Se rechazan las IP y URL internas y las URL con usuario, parámetros o fragmento, porque pueden llevar datos del cliente. La clave es de cada empresa, se guarda cifrada, pide MFA reciente y exige confirmar una licencia comercial. Hay caché, límite diario y registro de cada llamada. Detalle en [integraciones](integrations.md#reputación-en-virustotal-10122026).

## Ajustes de la empresa

La marca y las claves de servicios se cambian en el panel con acceso a todos los clientes de la empresa, `manage_connections` y MFA reciente; cada empresa, las suyas ([empresas independientes](#empresas-independientes-fase-2)). Las claves se guardan cifradas y no se vuelven a mostrar; la auditoría no guarda valores. Los logos subidos se abren con Pillow y se re-codifican a PNG (sin SVG, sin metadatos) y se sirven con `X-Content-Type-Options: nosniff` y `Content-Security-Policy: default-src 'none'` en `/marca/logo/` y `/marca/<empresa>/logo/`, las únicas rutas públicas nuevas, que solo devuelven el logo. Los textos de marca se escriben en plantillas con escape automático y no admiten `< > { }`.

## Llamadas a direcciones de clientes (webhook)

El canal webhook es la única función en la que el portal llama a una URL que escribe un usuario (`core/chat_webhook.py`). Para que no sirva de puerta hacia la red interna (SSRF):
- solo `https`, a los puertos 443 u 8443, sin usuario ni contraseña en la URL y sin seguir redirecciones;
- se resuelve el nombre y se rechaza si alguna dirección no es pública (privadas, *loopback*, *link-local* como 169.254.169.254, reservadas);
- la conexión se hace a la IP ya comprobada, con el nombre solo para el SNI y la verificación del certificado, que nunca se desactiva.

Teams solo admite dominios de Microsoft; WhatsApp y Telegram llaman a direcciones fijas de Meta y Telegram.

## Secretos en URL y registros

Tres rutas llevan el secreto en la propia URL, porque quien la abre no puede enviar cabeceras: los enlaces de informes del cliente (`/reports/<token>/`, 90 días sin login), la lista que descarga cada firewall (`/feeds/bloqueo/<cliente>/<token>/`) y la invitación (`/activate/<usuario>/<token>/`, con la que se pone la contraseña de una cuenta nueva). No deben quedar en los registros:

- **Django** (errores 500 y rechazos CSRF) los escribe con `socportal.log_redaction.RedactingFormatter`, que sustituye el token por `[oculto]`, también en la traza.
- **Gunicorn** no guarda registro de accesos (`deploy/gunicorn.conf.py`); antes escribía en el diario la URL completa de cada petición.
- **Nginx** del portal registra con el formato `soc_redacted` (`deploy/nginx/soc-log-redaction.conf`), que oculta el token en la ruta y en el `Referer`. El registro de errores de Nginx no admite formato y puede incluir la petición de una respuesta fallida.

Las instalaciones anteriores lo adoptan con `sudo deploy/configurar_registros.sh` ([despliegue](deployment.md#registros-sin-secretos-de-url)). Los registros ya escritos siguen conteniendo esas URL hasta que roten: si se han compartido, rotar el token de la lista de bloqueo, renovar los enlaces de informe afectados y reenviar las invitaciones pendientes. El proxy público que publica el portal también registra las peticiones: conviene aplicarle el mismo `map`.

## Revisión de código del 10/12/2026

Revisión de todo `core` (41 000 líneas en 208 módulos y 185 plantillas). Se hizo con las reglas de seguridad de ruff (`S`), cobertura de pruebas y revisión manual de lo delicado.

**Qué se comprobó, sin hallazgos:**
- Rutas públicas: todas autorizan con token, firma o estado firmado.
- Vistas sin CSRF: webhooks y receptores autenticados.
- `|safe` solo con HTML propio (informes congelados y QR).
- Ninguna variable dentro de `<script>`.
- Redirecciones calculadas con `reverse()` y el `next` del MFA validado.
- XML de OPNsense con DOCTYPE y ENTITY rechazados y tamaño limitado.
- `_base_manager` en peticiones solo para comprobar existencias o filas ya acotadas.
- Modelos de empresa filtrados por la empresa del usuario en cada vista.
- Los `except: pass` son lecturas «si se puede», documentadas.
- El middleware de ámbito, empresa, MFA y licencia, completo.

**Qué se corrigió** (pruebas en `core/test_review_2026_12.py`):
- Un identificador de formulario con letras daba un error 500 en 17 puntos de 11 vistas. Ahora se lee con `request_values.posted_id` y es «no encontrado».
- MISP con más de unos 32 000 indicadores: la consulta de existentes superaba el límite de parámetros de SQLite. Ahora va por bloques de 1000.
- Superficie externa:
  - sin configuración DNS, el trabajo fallaba entero; ahora marca «no comprobado»;
  - los hallazgos de una dirección quitada dejan de mostrarse, sin darlos por corregidos;
  - los de una dirección sin autorización se marcan «ya no se revisa».
- VirusTotal seguía redirecciones, y urllib habría reenviado la clave. Ahora no se siguen.
- Bloqueos para todos los clientes: las demás empresas ven «Plataforma» en lugar del usuario que los creó.

**Observaciones sin cambio:**
- La MAC de un firewall es única en toda la instalación: el aviso «ya registrada en otro equipo» revela que existe en otra empresa, pero no de cuál.
- Un doble clic en «Abrir incidencia» (barrido, Microsoft 365, Q-Feeds) puede crear dos incidencias.
- El barrido de indicadores recorre 90 días de evidencias cada hora sin índice por IP: hay que medir su duración en producción.

## Límites conocidos

La cadena HMAC local detecta modificaciones internas, pero sola no prueba que no se haya borrado su tramo final. Por eso tiene un **anclaje externo** (`core/audit_anchor.py`):

- **Envío diario:** el trabajo «Conservación y limpieza» envía por correo, fuera de la VM, el número del último registro, su huella HMAC (no permite firmar eventos) y el número de registros hasta él. Destinatario: `SOC_PORTAL_AUDIT_ANCHOR_EMAIL` o, si no hay, la copia de informes. Se guarda en `AuditAnchor` y figura en «Entrega y avisos» como «Ancla de auditoría».
- **Comprobación:** cada ancla enviada debe seguir cumpliéndose: el evento existe con esa huella y hay los mismos registros hasta él. Si no, aviso crítico `platform:audit-anchor`. Sin destinatario, o con más de 3 días sin un ancla aceptada, aviso `platform:audit-anchor-missing`.
- **Comprobación a mano:** quien pudiera borrar la auditoría podría borrar también las anclas guardadas. Por eso «Auditoría → Comprobar un ancla recibida por correo» compara el número y la huella de un correo con la base actual. Conservar esos correos en un buzón que no administre la misma persona.
- **Límite:** el ancla se envía una vez al día, así que un borrado de los registros de las últimas horas antes del ancla siguiente solo se detecta si rompe la cadena.

La rotación versionada de `SECRET_KEY` (que firma la auditoría) sigue en roadmap. El canal de logs autentica al emisor configurado; no acredita que todos sus mensajes sean ciertos ni que UDP no pierda datagramas. Probar aislamiento al añadir cada nueva superficie.
