# Configuración

## Regla general

Los servicios leen el entorno, normalmente mediante `EnvironmentFile=/etc/soc-portal/portal.env`. Django no interpreta archivos `.env`. [.env.example](../.env.example) es una plantilla sin secretos; los valores reales pertenecen al gestor de secretos/archivo protegido del entorno y a registros cifrados del panel.

## Variables por finalidad

Las claves de Q-Feeds, CrowdSec, NVD, Telegram, el monitor exterior y el correo del ancla también se pueden guardar en «Ajustes de la empresa»; el valor del panel tiene prioridad sobre el del entorno.

| Variable | Uso / formato | Observación |
|---|---|---|
| SOC_PORTAL_DEBUG | `1` solo en desarrollo | Modifica cookies seguras y redirección HTTPS. Ausente/otro valor mantiene comportamiento de producción. |
| SOC_PORTAL_SECRET_KEY | Secreto persistente de Django | Obligatorio fuera de DEBUG; también deriva bóveda operativa y firma de auditoría. No rotar sin migración. |
| SOC_PORTAL_ALLOWED_HOSTS | Hosts separados por comas | Sin esquema, rutas ni `*` como solución genérica. |
| SOC_PORTAL_CSRF_ORIGINS | Orígenes HTTPS separados por comas | Incluir esquema y puerto si procede; no desactivar CSRF. |
| SOC_PUBLIC_ORIGIN | Origen HTTPS público sin ruta | Invitaciones y recursos de correo; mantenerlo coherente con el proxy. |
| SOC_PORTAL_LICENSE_REQUIRED | 1 o vacío | Con 1 se exige licencia ([licencias](licensing.md)); `install.sh` lo pone en las instalaciones nuevas. Vacío: instalación propia, sin límites. |
| SOC_PORTAL_LICENSE_PUBLIC_KEYS | Claves públicas Ed25519 en base64, separadas por comas | Se añaden a las de `core/license_keys.py`. |
| SOC_PORTAL_DEMO | 1 o vacío | Instalación de demostración: aviso de datos ficticios, no sale ningún correo ni aviso y permite `demo_datos` ([despliegue](deployment.md#instalación-de-demostración)). Nunca en producción. |
| SOC_PORTAL_UPDATE_URL | URL HTTPS | Dirección de `ultima.manifest`: comprobación diaria de versiones firmadas ([despliegue](deployment.md#versiones-firmadas)). Vacía: sin aviso (instalación por Git). |
| SOC_PORTAL_VENDOR | 1 o vacío | Activa el panel central de instalaciones (solo en la instalación de quien vende; [licencias](licensing.md#panel-central-de-instalaciones)). |
| SOC_PORTAL_VENDOR_KEY_FILE | Ruta privada | Clave Ed25519 del fabricante para firmar licencias desde el panel. Opcional: sin ella se firman fuera. |
| SOC_PORTAL_CENTRAL_URL | URL HTTPS | En una instalación vendida: dirección del informe diario al panel central. |
| SOC_PORTAL_CENTRAL_TOKEN | Secreto | Token de esa instalación (lo crea el panel central y se muestra una vez). |
| SOC_PORTAL_TIME_ZONE | Zona IANA | Zona horaria de la instalación (por defecto `Europe/Madrid`; `instalar_soc.sh --zona`). Cada empresa puede tener la suya. |
| SOC_PORTAL_SETUP_TOKEN_HASH | SHA-256 hexadecimal | Huella del código de primer arranque (lo escribe `install.sh`). Sin usuarios, activa `/primer-arranque/`; después no tiene efecto. |
| SOC_PORTAL_MFA_REQUIRED | `1` normal; `0` únicamente en pruebas aisladas | No modificar en producción para arreglar un login. |
| SOC_PORTAL_VAULT_KEYS | Claves Fernet «nueva,anterior» de la bóveda operativa | Opcional. Vacío: solo la clave derivada de SECRET_KEY (comportamiento previo). Ver rotación en [seguridad](security.md). |
| SOC_PORTAL_UNIFI_KEY | Clave Fernet (o «nueva,anterior» para rotar) | Cifra la clave API UniFi; no es una API key del fabricante. |
| SOC_PORTAL_OPNSENSE_KEY | Clave Fernet | Cifra credenciales OPNsense. |
| SOC_PORTAL_SSH_KEY | Clave Fernet | Cifra SSH y credenciales reutilizadas por conectores Hillstone/GDMS. |
| SOC_PORTAL_MAIL_KEY | Clave Fernet | Cifra la API key SendGrid. |
| SOC_PORTAL_RECEIVER_IP / SOC_PORTAL_RECEIVER_PORT | IPv4 y puerto UDP del receptor Syslog de Wazuh en la VM | Por defecto `172.20.10.20` y `5514` (instalación actual). Se usan en el aprovisionamiento, el asistente, el reenvío HTTPS→UDP, la regla nftables de la VPN y la búsqueda del bloque `<remote>` en Wazuh. Un valor no válido detiene el arranque. Cambiarlos no reconfigura Wazuh, Nginx ni el DNAT ni los equipos ya configurados. |
| SOC_PORTAL_PUBLIC_SYSLOG_IP | IPv4 pública de destino | Distinguir destino de envío de IP de origen del firewall. |
| SOC_PORTAL_EXTRA_SYSLOG_IPS | IPs adicionales separadas por comas | Opciones de transición, no reconocimiento automático de clientes. |
| SOC_INDEXER_READER_FILE | Ruta JSON privada | `username` y `password` del reader, fuera de Git. Con dos máquinas ([M23](specs/m23-separacion-portal-wazuh.md), S.2), también el `hash` bcrypt que crea `manage.py nodo_credenciales`; solo el hash viaja a la VM de Wazuh. |
| SOC_INDEXER_PROJECTION_FILE | Ruta JSON privada (por defecto `/etc/soc-portal/indexer-projection.json`) | Usuario limitado `soc_portal_projection`, con contraseña y hash: publica la proyección de los clientes con dos máquinas, sin el certificado de administración. Lo crea `manage.py nodo_credenciales --aplicar` (root:socportal, 0640). |
| SOC_INDEXER_URL | URL del indexador para el lector y la proyección (por defecto `https://127.0.0.1:9200`) | Con dos máquinas, la dirección privada del indexador de la VM de Wazuh. Su certificado debe valer para ese nombre o IP: TLS y nombre verificados. |
| SOC_INDEXER_CA | Ruta a CA privada del indexador | Se exige validación del servidor. Con dos máquinas, la CA del indexador copiada al portal (`/etc/soc-portal/indexer-ca.pem`). |
| SOC_WAZUH_JWT_KEY | Clave ECDSA P-256 del JWT del SSO (por defecto `/etc/soc-portal/wazuh-jwt.key`) | Wazuh 5 ([M23](specs/m23-separacion-portal-wazuh.md), S.6): el portal firma con ella el token de 5 minutos del SSO del panel; la crean `manage.py wazuh5_sso --aplicar` o `nodo_credenciales --aplicar` (root:socportal, 0640). En la VM de Wazuh, su propia clave de verificación (`/etc/soc-nodo/jwt-verificacion.key`). |
| SOC_WAZUH_JWT_ISSUER | Emisor del JWT de la verificación de aislamiento (por defecto `centro-soc-portal`) | En la VM de Wazuh, `centro-soc-verificacion` (`nodo.env`): cada emisor solo vale con su clave. |
| SOC_WAZUH_API_URL | API del servidor de Wazuh 5 (por defecto `https://127.0.0.1:55000`) | [M23](specs/m23-separacion-portal-wazuh.md), S.2: con dos máquinas, la IP privada de la VM de Wazuh. El portal solo lee agentes y grupos. |
| SOC_WAZUH_API_CA | CA del certificado de la API (por defecto `/etc/soc-portal/wazuh-api-ca.pem`) | La del gestor (`/etc/wazuh-manager/certs/root-ca.pem`), copiada al portal. TLS siempre verificado. En la VM de Wazuh, esa misma ruta (`nodo.env`). |
| SOC_WAZUH_API_FILE | JSON privado del usuario del portal en la API (por defecto `/etc/soc-portal/wazuh-api.json`) | Usuario `soc-portal`, solo lectura de agentes y grupos. Lo crean `nodo_credenciales --aplicar` o `wazuh5_agentes --aplicar` (root:socportal, 0640) y nunca cambian una contraseña existente. |
| SOC_WAZUH_API_ADMIN_FILE | JSON privado de la cuenta de administración de la API (por defecto `/etc/soc-portal/wazuh-api-admin.json`) | Lo pone el usuario (root, 0600). Solo lo leen `manage.py wazuh5_agentes` (una máquina) y el servicio del SOC (`/etc/soc-nodo/api-admin.json`); nunca el proceso web. |
| SOC_WAZUH_SSO_URL | URL de la instancia SSO del panel (por defecto `https://127.0.0.1:5602/wazuh`) | La usa la verificación de aislamiento de cada cliente. Solo trabajos root y laboratorio. |
| SOC_WAZUH_SECURITYADMIN | Ruta de `securityadmin.sh` (por defecto la del plugin `wazuh-indexer-security` de Wazuh 5) | `manage.py wazuh5_sso --aplicar` carga con él la configuración de seguridad, verificando el nombre del indexador. |
| SOC_INDEXER_ADMIN_URL | URL del indexador para el certificado de administración (por defecto `https://127.0.0.1:9200`) | Solo trabajos root y ensayos de laboratorio (p. ej. `manage.py wazuh5_contenido`). No cambia el certificado ni la verificación TLS. |
| SOC_WAZUH_REMOTO | `1` = Wazuh en su propia VM ([M23](specs/m23-separacion-portal-wazuh.md)) | Exige `SOC_WAZUH_VERSION=5` (si no, el portal no arranca). El portal publica el estado deseado firmado en el canal privado (`/nodo/`) y el receptor se marca listo solo con lo que confirma el servicio del SOC de esa VM; sin informe en 5 minutos, aviso crítico en Salud. Se activa en el cambio (S.5), no antes. |
| SOC_NODO_FIRMA_KEY | Ruta de la clave Ed25519 de firma del estado deseado (por defecto `/etc/soc-portal/nodo-firma.key`) | La crea `deploy/wazuh5/nodo/preparar_portal.sh` (root:socportal, 0640). Solo su clave pública sale hacia la VM de Wazuh. |
| SOC_NODO_TOKEN_SHA256 | SHA-256 del token del servicio del SOC | El token se crea y se queda en la VM de Wazuh (`instalar_servicio_soc.sh`); el portal solo guarda su resumen. Sin él, el canal responde 401. |
| SOC_NODO_COPIAS_DIR | Carpeta del portal para las copias recibidas de la VM de Wazuh (por defecto `data/nodo-copias`) | Con dos máquinas (M23, S.4): se guardan las tres últimas, cifradas con la clave de la VM, y la última entra en la copia del portal. |
| SOC_NODO_* (VM de Wazuh) | `/etc/soc-nodo/nodo.env` (de `deploy/wazuh5/nodo/nodo.env.example`) | Dirección privada del portal, CA privada del canal, certificado de cliente, token, clave pública de firma y directorio de estado del servicio. No forman parte de `portal.env`. Admite también `SOC_INDEXER_ADMIN_URL` y `SOC_WAZUH_SSO_URL`, como en una sola máquina. |
| SOC_PORTAL_TRUSTED_PROXIES | IPs de proxies separadas por comas | Por defecto `127.0.0.1,::1`. Solo desde ellas se acepta `X-Real-IP` para el límite de login por IP. |
| SOC_PORTAL_LOGIN_IP_LIMIT | Entero | Fallos de contraseña por IP en 15 minutos (30 por defecto). |
| SOC_PORTAL_HEARTBEAT_URL | URL HTTPS sin credenciales | Latido saliente para un monitor exterior (p. ej. Healthchecks.io): cada 5 minutos si el SOC está sano y `<URL>/fail` si no. Vacía, sin latido. Véase [operación](operations.md#monitor-exterior). |
| SOC_PORTAL_HSTS_SECONDS | Entero | Duración de HSTS en segundos (86400 por defecto; 0 lo desactiva). Subir a 31536000 tras comprobar que el nombre del portal solo se usa con HTTPS. |
| SOC_WAZUH_PROXY_KEY | Secreto interno de autorización del proxy | El navegador no decide identidad/rol por cabeceras. |
| SOC_WAZUH_VERSION | Versión mayor de Wazuh de la instalación: `4` (por defecto) o `5` | Con `5`, la recuperación de alertas, el informe semanal, los avisos urgentes y la conexión a Internet leen los índices y campos de Wazuh 5 ([migración](specs/m22-migracion-wazuh-5.md)). La entrada Syslog pasa a rsyslog: preparar antes el servidor con `deploy/wazuh5/ingesta/preparar_ingesta.sh` ([entrada Syslog](ingestion.md#entrada-syslog-con-wazuh-5)). Exige el contenido propio cargado en Wazuh 5 (`deploy/wazuh5/contenido`) con su detector por integración: sin él, Wazuh 5 descarta los eventos de UniFi, Hillstone y Zenarmor. La proyección por cliente, los paneles, la recuperación y los equipos aún leen solo Wazuh 4: no usar `5` en producción hasta terminar la migración. |
| SOC_GEOIP_DATABASE / SOC_ASN_DATABASE | Rutas a bases MMDB | Geografía/reputación de red son contexto aproximado, no atribución personal. |
| SOC_REPORT_EMAIL_BACKEND | Backend de correo Django | No sustituye MailSettings ni bloquea el envío directo SendGrid. |
| SOC_PORTAL_DB_ENGINE | `sqlite` (por defecto) o `postgresql` | Cambiarlo no traslada datos: seguir [base de datos](database.md). Otro valor detiene el arranque. |
| SOC_PORTAL_DB_NAME / _USER / _PASSWORD / _HOST / _PORT / _SSLMODE | Conexión PostgreSQL | Solo con `postgresql`. Contraseña en el archivo protegido; `_SSLMODE` por defecto `prefer` (usar `require` o superior fuera del host local). |
| SOC_PORTAL_SQLITE_PATH | Ruta del archivo SQLite | Por defecto `data/portal.sqlite3`. Para staging y pruebas; en producción no cambiarla sin mover la base y las copias. |
| SOC_PORTAL_DB_TEST_NAME | Ruta de base SQLite de archivo para pruebas | Solo para los ensayos de concurrencia; nunca la base real. |
| SOC_PORTAL_CROWDSEC_LAPI_KEY | Clave de bouncer del motor CrowdSec local | Opcional; modo gratuito y preferente (lista comunitaria y listas de la consola). Secreto: solo en el archivo protegido. Ver [integraciones](integrations.md). |
| SOC_PORTAL_CROWDSEC_LAPI_URL | URL | API local del motor; `http://127.0.0.1:8080` por defecto. HTTP solo hacia el propio equipo; en otro equipo, HTTPS. |
| SOC_PORTAL_CROWDSEC_KEY | Clave de la API CTI de CrowdSec (de pago) | Opcional; se combina con las listas del motor si también hay clave de bouncer. Sin ninguna de las dos no se consulta nada. Secreto. |
| SOC_PORTAL_CROWDSEC_DAILY_LIMIT | Entero | Consultas CTI al día (30 por defecto). Con plan mensual, el cupo mensual entre 31. No aplica al motor local. |
| SOC_PORTAL_CROWDSEC_SERVICE_KEY | Service API Key de la consola de CrowdSec | Opcional; permite medir y suscribir listas. Secreto con capacidad de cambiar suscripciones de la organización: solo en el archivo protegido. |
| SOC_PORTAL_CROWDSEC_ENGINE_ID | Identificador del motor | Solo si la organización tiene más de un motor. |
| SOC_PORTAL_TELEGRAM_BOT_TOKEN | Token del bot de Telegram del SOC (@BotFather) | Opcional; permite enviar avisos urgentes a grupos de Telegram de los clientes. Secreto: quien lo tenga escribe como el bot. Solo en el archivo protegido; si se expone, revocarlo en @BotFather y poner el nuevo. Ver [informes y correo](reports-and-mail.md#avisos-urgentes-por-teams-telegram-whatsapp-y-webhook). |
| SOC_PORTAL_MAP_HOME | `latitud,longitud` | Opcional, Palma (`39.57,2.65`) por defecto. Zona aproximada de las sedes protegidas: el mapa de detecciones dibuja hacia ella las líneas desde cada país. Es ilustrativo; no es la ubicación de ningún cliente concreto. |
| SOC_PORTAL_POLICY_HOME_COUNTRIES | Códigos de país separados por comas | Opcional, `ES` por defecto. Países habituales de los clientes: las políticas propuestas sugieren un filtro por país cuando casi todos los ataques llegan de fuera de ellos. Ver [operación](operations.md#políticas-de-firewall-propuestas). |
| SOC_PORTAL_NVD_KEY | Clave gratuita de la API de NVD | Opcional; acelera la descarga del catálogo de vulnerabilidades (50 peticiones cada 30 s en lugar de 5). Secreto: solo en el archivo protegido. Ver [operación](operations.md#avisos-de-vulnerabilidad-dirigidos). |
| SOC_PORTAL_QFEEDS_KEY | Clave de API del portal de Q-Feeds | Opcional; activa la inteligencia Q-Feeds (descarga de listas, sin enviar IPs). Secreto: solo en el archivo protegido. Ver [integraciones](integrations.md#inteligencia-q-feeds-fase-1). |
| SOC_PORTAL_QFEEDS_FEEDS | Listas separadas por comas | Opcional; por defecto `malware_ip,malware_domains`. Solo se descargan las incluidas en la licencia. |
| SOC_PORTAL_ATTACHMENTS_MAX_MB | Número (MB) | Tamaño total de los adjuntos de un mensaje de una solicitud; 1,8 por defecto, para caber en `client_max_body_size 2m` de Nginx. Subirlo exige subir también ese límite en los dos bloques del portal. |
| SOC_PORTAL_CLAMD_SOCKET | Ruta | Socket de `clamd` para analizar los adjuntos; por defecto `/run/clamav/clamd.ctl`. Si se indica y no responde, se avisa en «Salud del SOC». [Despliegue](deployment.md#antivirus-de-los-adjuntos-clamav). |
| SOC_PORTAL_CROWDSEC_AUTO_SUBSCRIBE | Entero (0–50) | Listas que el SOC puede suscribir por su cuenta; 0 = solo recomendar. |
| SOC_PORTAL_CROWDSEC_CTI_PER_RUN | Entero (1–20) | Consultas CTI por ejecución del trabajo, cada 15 minutos (2 por defecto). Subirlo solo si CrowdSec no responde 429. |
| SOC_PORTAL_CROWDSEC_MONTHLY_LIMIT | Entero | Cupo CTI mensual del plan; vacío o 0 = sin tope mensual propio (solo el diario). |
| SOC_NATIVE_ENGINE_GATE | `1` solo para ensayo optativo | Nunca activarlo en servicios de producción. |

La [referencia generada](reference/environment.md) enlaza cada variable a sus lectores reales. Existen rutas fijas y configuración en base de datos que **no** se cambian con estas variables; ver código antes de trasladar la instalación.

## Datos que se configuran en el panel

### Ajustes de la empresa (marca y claves de servicios)

«Administración › Ajustes de la empresa» (acceso a todos los clientes de la empresa, `manage_connections` y MFA reciente; `core/company_settings.py`, modelos `CompanySettings` e `IntegrationSetting`, migraciones 0101 y 0103). Cada empresa de la instalación tiene los suyos ([empresas independientes](security.md#empresas-independientes-fase-2)):
- **Marca:**
  - nombre, nombre corto, nombre del servicio, correo y teléfono de soporte, web, pie legal, color principal y dos logos (fondo oscuro y fondo claro);
  - se aplica en el panel, el portal del cliente, los informes y sus PDF, los correos (asunto, remitente y logo), los avisos por chat y webhook, el emisor del código MFA, las políticas de UniFi, los paneles de Wazuh del cliente y las evidencias de cumplimiento;
  - en la plataforma, lo que se deja vacío vuelve al valor predeterminado, así que una instalación sin ajustes se ve igual que antes; en otra empresa, a una marca neutra con su nombre;
  - los logos se aceptan en PNG, JPEG o WebP (no SVG), de hasta 1 MB y 2000 px; se guardan re-codificados en PNG, sin metadatos, y se sirven en `/marca/logo/<dark|light>.png` (plataforma) o `/marca/<empresa>/logo/<dark|light>.png`, direcciones públicas porque las usan los correos;
  - el color se aplica como variable CSS (`--brand`) sobre el verde de ib-red.
- **Claves de servicios:** Q-Feeds (clave y listas), CrowdSec (API local, Service API, motor y cupos CTI), NVD, bot de Telegram, monitor exterior y correo del ancla de auditoría. Una empresa que no es la plataforma solo ve y guarda su bot de Telegram; el resto es de la instalación.
  - Las claves se guardan cifradas con `SOC_PORTAL_MAIL_KEY` y no se vuelven a mostrar; la página indica si cada una está «En el panel», «En el entorno» o «Sin configurar».
  - Sin valor en el panel se usa la variable de entorno del mismo nombre (`integration_settings.value`), así que las instalaciones anteriores siguen igual. «Quitar del panel» vuelve a la del entorno.
  - El panel no admite otras variables: base de datos, `SECRET_KEY`, claves de cifrado y dominios se quedan en la instalación, porque dan acceso a todo lo demás.
  - La auditoría (`company.brand`, `company.integration`) guarda los nombres de los campos, nunca los valores.
- **Direcciones:** las que antes eran fijas (`soc.ibred.es` en la VPN, el webhook de SendGrid, el envío a Zenarmor, el correo de incidencias y los paneles de Wazuh) salen ahora de `SOC_PUBLIC_ORIGIN`.
- **Correo de operaciones** (empresas que no son la plataforma): avisos internos de solicitudes, decisiones de clientes e incidencias críticas de sus equipos. La plataforma usa el de «Copias y recuperación».

### Datos regionales

En «Ajustes de la empresa › Datos regionales» cada empresa (también la plataforma) fija (`core/regional.py`):
- **Zona horaria:**
  - Es la del panel y el portal de sus usuarios y clientes, y la de los correos, avisos (correo, Teams, Telegram, WhatsApp, webhook), informes y PDF de sus clientes.
  - Los avisos dicen la hora con su zona: «hora de Madrid», «hora de Canarias», «hora de Bogotá».
  - Vacía: la de la instalación (`SOC_PORTAL_TIME_ZONE`).
- **Países habituales de los clientes:** códigos ISO de dos letras que las políticas propuestas no cuentan como extranjeros. Vacío: `SOC_PORTAL_POLICY_HOME_COUNTRIES` o ES.

Los festivos y el horario laboral son de cada empresa en «Plazos de atención». Los trabajos programados del servidor (por ejemplo, el informe semanal de los lunes a las 09:00) siguen la hora del servidor.

### Empresas: dominio propio y correo de operaciones

«Administración › Empresas» (solo la plataforma) fija para cada empresa:
- **Cuotas:** máximo de clientes activos y de usuarios del SOC activos (0: sin límite).
- **Dirección pública** (`Tenant.public_origin`): `https://` y solo el dominio, distinto del de la instalación y del de otra empresa. Se usa en los enlaces de sus correos, informes, invitaciones y en su página de acceso, que muestra su marca. Antes de ponerla: apuntar el DNS al servidor, añadir el dominio a `SOC_PORTAL_ALLOWED_HOSTS` y a `SOC_PORTAL_CSRF_ORIGINS` (con `https://`) en `/etc/soc-portal/portal.env`, y al proxy con su certificado. La página avisa si el dominio aún no está en `ALLOWED_HOSTS`. Los equipos (VPN, listas de bloqueo, relé de logs) siguen usando `SOC_PUBLIC_ORIGIN`.
- **Correo de operaciones** (`Tenant.operational_email`): también lo puede cambiar la propia empresa en sus ajustes.

Cada empresa configura además sus «Plazos de atención» y su horario laboral, su webhook de eventos en «Entrega y atención › Ajustes» (con su cuenta de SendGrid) y el umbral de avisos urgentes sin atender, su SendGrid en «Correo del SOC» (sin él, sale por el de la plataforma con su marca y sin copia a la plataforma) y su número en «WhatsApp del SOC» (sin él, sin avisos por WhatsApp).

### Otros datos del panel

Credenciales de conectores, selección cloud/sede, CA por dispositivo, SSH con huella confirmada, remitente/región/copia/reply-to SendGrid, URL pública de informes, destinos y permisos de clientes, preferencias de envío, publicación, cobertura y recuperación. No colocar secretos en notas libres.

## Archivos y rutas de la instalación Linux

| Ruta | Propósito |
|---|---|
| `/srv/soc-portal` | Código instalado, root propietario; `data/` para el proceso web. |
| `/srv/soc-portal/data/portal.sqlite3` | Base del portal con SQLite (por defecto), distinta del indexador y DB interna Wazuh. |
| `/opt/soc-portal-venv` | Runtime Python. |
| `/etc/soc-portal` | Entorno, reader, certificados/configuración de aplicación. |
| `/etc/soc-portal/recovery.key` | Clave envolvente de copias; preservar separadamente del archivo que cifra. |
| `/var/ossec` | Manager Wazuh principal y alertas existentes. |
| `/var/lib/soc-wazuh-https/var/ossec` | Perfil, cola, DB y logs del motor HTTPS privado. |
| `/var/lib/soc-recovery` | Copias cifradas y configuraciones de firewall. |

`deploy/install.sh` contiene valores de una instalación concreta (dirección local y puerto, entre otros); el código de la aplicación los toma de `SOC_PORTAL_RECEIVER_IP`/`_PORT`, pero el instalador y los textos de ayuda de la VPN siguen fijos. Revisarlos en staging; cambiar variables no reescribe automáticamente el Nginx generado ni el DNAT de la red.
