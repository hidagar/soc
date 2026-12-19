# Trabajo pendiente

Lista única de lo que falta, actualizada el **14/12/2026** con la probabilidad de explotación (EPSS, M11), tras la revisión de código del 10/12 ([seguridad](security.md#revisión-de-código-del-10122026)). Lo que ya funciona está en [qué hace hoy el Centro SOC](capacidades.md) y cada entrega, en el [registro de cambios](changelog.md).

**Cómo se mantiene:** cada entrega quita aquí lo que cierra y añade lo que deja pendiente, en el mismo pull request (AGENTS.md, «Antes de terminar»). Cada punto indica quién puede hacerlo:
- **Usuario:** requiere producción, credenciales, equipos de clientes o una decisión de negocio. No se hace desde el código.
- **Código:** desarrollo en el repositorio.

## Lo primero

1. **Arreglar el `git push origin main` del servidor** (usuario). No llega a GitHub desde #92: `main` se ha avanzado desde aquí, con permiso, hasta lo desplegado. Revisar las credenciales de escritura del usuario `ibred` (clave SSH o token con permiso de escritura en `hidagar/soc`).
2. **Desplegar `main` en `socibred`** (usuario): `main` está en `5ba7d77` desde el 19/12 y producción sigue en `c2e9714`.
   - **Qué entra:** #135 a #165. Con Wazuh 4, lo de Wazuh 5 queda inactivo.
   - **Al desplegar:** `update.sh` aplica las migraciones 0117 y 0118, y el trabajo EPSS empieza a salir por HTTPS a `api.first.org` cada hora.
   - **Por qué antes del cambio:** `trasladar_portal --exportar` se ejecuta en `socibred` y necesita este código.
3. **Generar la clave del fabricante** (licencias y versiones): en tu ordenador, `python manage.py licencia_claves --salida ~/licencias/clave-privada.pem`, guardar una copia cifrada y pasarme la clave **pública** para `core/license_keys.py` ([licencias](licensing.md)). Con #119 desplegado, activar el panel central en tu SOC con `SOC_PORTAL_VENDOR=1` y decidir si la clave privada va en el servidor (`SOC_PORTAL_VENDOR_KEY_FILE`) o se firma fuera. Para vender: una web de descargas HTTPS para los paquetes y `ultima.manifest`.
4. **Preparar Wazuh para los equipos** (usuario), en este orden:
   - `sudo deploy/wazuh/configurar_defender.sh --reglas`;
   - `--grupo CODIGO` por cliente, también en los ya creados, para la vigilancia en tiempo real.

   El permiso de lectura de vulnerabilidades ya está aplicado (17/12).

   Después, instalar el agente en un PC Windows y un servidor Linux propios y hacer las comprobaciones de la sección «Equipos de los clientes».
5. **Un cliente piloto de punta a punta** (Pollença o Conservas Roselló): lista de bloqueo en observación, Q-Feeds, equipos con agente, una excepción de configuración y una evidencia de cumplimiento publicada.
6. **Poner en marcha lo desplegado desde el 30/11** (usuario), con ese mismo piloto: plan de seguridad y plan de respuesta, guardia del SOC (turnos y Telegram), superficie externa (texto legal y autorización) y Microsoft 365 (aplicación de Entra ID). El detalle de cada una está en «Mejoras del servicio».

## Acciones del usuario fuera del código

### Servidor, despliegue y continuidad

| Pendiente | Origen | Notas |
|---|---|---|
| Arreglar el `git push origin main` del servidor | 28/11 | Ver «Lo primero». |
| Ejecutar `sudo deploy/configurar_registros.sh` | Auditoría 29/10 | Registros de Nginx y gunicorn sin URL secretas. [Despliegue](deployment.md#registros-sin-secretos-de-url). |
| `X-Forwarded-For` en el Nginx público y `deploy/configurar_ip_real.sh` | Continuidad 29/10 | Sin esto, el límite de login por IP ve la IP del proxy. |
| Configurar `SOC_PORTAL_HEARTBEAT_URL` (monitor exterior) | Bloque 8 | Implementado, falta la URL del servicio de monitorización. |
| Ensayo completo de recuperación de la VM | Bloque 8 | Restaurar en una VM aislada y medir pérdida de datos y tiempo. |
| Instalar ClamAV en la VM: `sudo deploy/configurar_antivirus.sh` | Antivirus, 23/11 | Necesita unos 1,5 GB de memoria libre y salida a `database.clamav.net`. Hasta entonces los adjuntos quedan «sin analizar». [Despliegue](deployment.md#antivirus-de-los-adjuntos-clamav). |
| «Correo de operaciones» activo en «Copias y recuperación» | 11/11 | Para recibir las solicitudes y las decisiones de los clientes. |
| `SOC_PORTAL_AUDIT_ANCHOR_EMAIL` (opcional) | Anclaje, 06/11 | Sin ella, el ancla va al correo de copia de informes. |
| Activar el webhook firmado de SendGrid | Bloque 6 | Hasta entonces, «Aceptado por SendGrid» no confirma la entrega. |
| Confirmar los plazos de conservación de los registros operativos | Mantenimiento, 20/11 | Propuestos: avisos por chat 1 año, caídas de Internet 400 días, solicitudes resueltas 2 años, propuestas «Ya no aplica» 180 días, consultas de Q-Feeds 90 días, cambios de archivos no sensibles 30 días. [Operación](operations.md#conservación-de-datos). |
| Revisar las 12 unidades systemd de la VM que difieren de `deploy/` | Traspaso 20/10 | Formato o ajustes locales. |
| Comprobar si algún equipo usa firma SSH `ssh-rsa` (SHA-1) antes de subir `paramiko` a 5.x | Auditoría 11/11 | Las páginas de conexión SSH y de copias SFTP lo avisan al obtener la huella. Si ninguno lo usa, la subida es segura. |
| Cerrar en GitHub los PR antiguos que ya están en `main` | Registro de cambios | Siguen abiertos #4–#24, #26, #27, #29, #31, #48, #54 y #56 (comprobado el 29/11). Su contenido está en `main` con otros hashes. Se pueden cerrar desde aquí si se pide. |

### Equipos de los clientes (agente Wazuh)

| Pendiente | Origen | Notas |
|---|---|---|
| Preparar Wazuh y los primeros agentes | Antivirus de equipos, 23/11 | `sudo deploy/wazuh/configurar_defender.sh --reglas` y `--grupo CODIGO` por cliente. Decidir cómo llegan los agentes al gestor (VPN de la sede o publicación limitada). Instalar el agente en un equipo propio primero y asignarlo en el portal. [Despliegue](deployment.md#antivirus-de-equipos-agentes-wazuh-con-microsoft-defender). |
| Añadir la vigilancia en tiempo real a los grupos ya creados | Integridad de archivos, 28/11 | Repetir `--grupo CODIGO`: añade solo el bloque nuevo y guarda copia. `--ver` debe indicar «vigila en tiempo real». |
| Comprobar los accesos fallidos con un equipo propio | Accesos a equipos, 28/11 | Equivocar la contraseña 5 veces (en Windows, también por escritorio remoto) y entrar después: en segundos debe aparecer «Acceso correcto tras los fallos» y, desde la red interna, sin aviso al cliente. Si no aparece nada, comprobar la auditoría de inicio de sesión (`auditpol /get /subcategory:"Logon"`). |
| Comprobar la configuración segura con un equipo propio | Configuración de equipos, 28/11 | En unas 12 horas como máximo debe aparecer en «Configuración de equipos» con su guía CIS y su porcentaje. Si no, comprobar el bloque `<sca>` del `ossec.conf` del agente. |
| Comprobar la integridad de archivos con un equipo propio | Integridad de archivos, 28/11 | Crear un acceso directo en la carpeta Inicio (Windows) o un archivo en `/etc/cron.d` (Linux): debe aparecer en «Integridad de archivos» en un minuto. |
| Instalar el agente en un servidor Linux propio | Agentes Linux, 28/11 | Con los comandos que muestra `--grupo`. Debe aparecer como Linux, «Sin Defender (Linux)», y en un día no debe salir «Sin registros de acceso» (si sale, instalar `rsyslog`). |
| Probar una excepción de configuración con un cliente piloto | Excepciones, 29/11 | Proponerla en «Configuración de equipos» con el cliente elegido, aceptarla con una cuenta de cliente (pide el código MFA) y comprobar que el porcentaje sube y que sale en «Cumplimiento». |
| Revisar las evidencias de cumplimiento con un cliente piloto | Cumplimiento, 29/11 | En la ficha del cliente, «Cumplimiento»: revisar las medidas y sus referencias NIS2/ENS, congelar el periodo, publicarlo y abrirlo con «Ver como cliente». Enseñarlo a su responsable de seguridad o auditor y anotar qué ajustar. |

### Bloqueo e inteligencia

| Pendiente | Origen | Notas |
|---|---|---|
| Lista de bloqueo en observación para Pollença | Bloqueo, 27/10 | Piloto acordado; también Conservas Roselló. |
| Contratar el plan de pago de Q-Feeds para el SOC (plan A) | Q-Feeds, 20/11 | Q-Feeds confirmó el 20/11 que el uso central cabe en el plan normal. Antes de elegir entre Plus y Premium: mirar «Evolución» unos días y probar Premium 7 días (cambiando `SOC_PORTAL_QFEEDS_KEY`). Tras contratar, añadir a `SOC_PORTAL_QFEEDS_FEEDS` las listas nuevas que muestre «Listas que ofrece tu licencia». |
| Confirmar con Q-Feeds que el acuerdo cubre la lista completa y los dominios | Q-Feeds para los clientes, 23/11 | La lista preventiva reparte todas las IPs de Q-Feeds y la de DNS, sus dominios. Conservar la confirmación junto al contrato antes de activarlas en clientes. |
| Limitar la clave de Q-Feeds a la IP pública del SOC | Q-Feeds, 30/11 | En el portal de Q-Feeds. Si se limitan también los programas, incluir `ib-red-SOC/1`. «Inteligencia Q-Feeds» muestra si ya está limitada. |
| Activar Q-Feeds en la lista de bloqueo de los clientes | Q-Feeds, 20/11 | Las listas que ya existían la tienen desmarcada. Empezar por Pollença y extender desde «Q-Feeds en los clientes» (activación masiva con vista previa). La lista de salida con Q-Feeds es opcional. |
| Lista preventiva de Q-Feeds en el piloto | Q-Feeds para los clientes, 23/11 | Activarla, preparar la regla de entrada con el control de cambios y comprobar «IPs cargadas» tras la primera medición. Si el firewall carga menos de lo publicado, subir «Máximo de entradas de tablas» en OPNsense o bajar el máximo de la lista. Revisar excepciones con el cliente (proveedores, nube). |
| Dominios de Q-Feeds por DNS en un OPNsense real | Q-Feeds para los clientes, 23/11; plantilla 27/11 | En un OPNsense 25.7 o posterior con API, «Preparar bloqueo DNS» (crear borrador, activar, probar y confirmar en 10 minutos). Comprobar que los equipos usan ese DNS y activar la recogida local de estadísticas de Unbound («Informes › Ajustes») para medir. |
| Dominios de Q-Feeds en una consola UniFi real | UniFi, 28/11 | En UniFi Network 10.1 o posterior: crear «Dominios Q-Feeds», revisar en UniFi la política (desactivada) y su orden, activarla y comprobar que un dominio de la lista no abre y uno normal sí. Confirmar si admite los 1.000 dominios. |
| Probar las listas por URL en un Hillstone | Hillstone, 28/11 | StoneOS 5.5R9 o posterior: importar la URL de entrada en el Perimeter Traffic Filtering (y, en 5.5R12, una External Dynamic List con la de salida). Comprobar «Descarga comprobada» y si pide la licencia de reputación IP. |
| Descargar la «RESTful API User Guide» de un Hillstone | Hillstone, 28/11 | La ofrece el propio equipo (información del sistema › API). Permite pasar a automático. Compartirla como archivo, sin credenciales. |
| Instalar el DNS del SOC: `sudo deploy/configurar_dns_soc.sh --instalar` | DNS del SOC, 29/11 | Necesita la VPN de sedes activa en la VM y salida DNS a Internet. [Despliegue](deployment.md#dns-del-soc-por-la-vpn-de-sedes). |
| Piloto del DNS del SOC con un GCC | DNS del SOC, 29/11 | Conectar el GCC por WireGuard, activar «DNS del SOC» y los dominios de Q-Feeds, poner 10.255.251.1 como DNS del GCC y seguir los pasos «Correcto/Falta/Pendiente» de la lista del cliente. Decidir si se deja un DNS alternativo público. |
| Probar la fase 2 de las políticas en un firewall propio | 13/11 | Preparar un plan en un OPNsense de ib-red, revisar el alias y la regla desactivada en su consola, activarlo y comprobar el acceso desde un origen autorizado y desde otro. |
| Activar la política BCM | Conversación 05/11 | Pendiente de decisión. |

### Atención al cliente, avisos y comunicación

| Pendiente | Origen | Notas |
|---|---|---|
| Activar los plazos de atención (SLA) y los de las solicitudes | Bloque 5, 30/10; 13/11 | Desactivados hasta activarlos en «Plazos de atención». Revisar antes los valores de las solicitudes (8 h y 5 días; urgentes, 1 h y 1 día). |
| Configurar el horario laboral | 13/11 | Jornada, días y festivos de Baleares del año; decidir si se aplica a urgentes y a incidencias medias y bajas. |
| Decidir si se activa la pausa de las incidencias | 13/11 | Casilla en «Plazos de atención», desactivada por defecto. |
| Probar una segunda empresa | Multiempresa, 29/11 y 30/11 | En «Administración › Empresas», crear una empresa de prueba con su correo de operaciones y su administrador (en «Usuarios y permisos», eligiendo la empresa y «Todos los clientes»). Con esa cuenta: crear un cliente de prueba y comprobar que no ve ningún cliente, incidencia, usuario ni evento de auditoría de ib-red, que ve una marca neutra con su nombre, que su «Correo del SOC» y su «WhatsApp del SOC» están vacíos y que sus «Plazos de atención» empiezan desactivados, que no entra en copias ni Wazuh general y que una cuota de clientes en «Empresas» impide crear uno más. Subir un logo y comprobar que la plataforma sigue con el suyo. Después, desactivarla. |
| Dominio propio de una empresa | Multiempresa, 30/11 | Solo cuando un cliente lo pida: DNS al servidor, dominio en `SOC_PORTAL_ALLOWED_HOSTS` y `SOC_PORTAL_CSRF_ORIGINS`, certificado y sitio en el proxy, y después «Dirección pública» en «Empresas». [Configuración](configuration.md#empresas-dominio-propio-y-correo-de-operaciones). |
| Revisar la marca | Ajustes de la empresa, 29/11 | En «Ajustes de la empresa», comprobar que todo sigue como ib-red (nada cambia sin ajustes). Opcional: pasar las claves del `.env` al panel una a una y comprobar que el servicio sigue funcionando; después se pueden quitar del `.env`. |
| Preparar WhatsApp Business en Meta para el servicio | WhatsApp, 29/11 | Empresa verificada en Meta Business, aplicación con WhatsApp, número dedicado (no puede estar en la aplicación del móvil), usuario del sistema con token sin caducidad y la plantilla `aviso_urgente_soc` aprobada (texto en [informes y correo](reports-and-mail.md#avisos-urgentes-por-teams-telegram-whatsapp-y-webhook)). Después, «Administración › WhatsApp del SOC» y «Comprobar con Meta». Probar con un número propio antes que con clientes. Meta cobra por conversación. |
| Probar el webhook con un receptor real | Webhook, 29/11 | Con la [receta de n8n](n8n.md) (M10), que ya comprueba la firma. Enviar la prueba y activar. |
| Bot de Telegram del SOC (`SOC_PORTAL_TELEGRAM_BOT_TOKEN`) y primer cliente con Teams | Avisos por chat, 06/11 | [Guía](reports-and-mail.md#avisos-urgentes-por-teams-telegram-whatsapp-y-webhook). |
| `SOC_PORTAL_NVD_KEY` (opcional) y activar «Avisos de vulnerabilidad» por cliente | Vulnerabilidades, 06/11 | Revisar la primera tanda en «Vulnerabilidades». |
| Revisar los valores del índice de seguridad con clientes reales | Índice, 06/11 | Ajustar `WEIGHTS` si algún factor no refleja la realidad. |

### Fabricantes y cobertura

| Pendiente | Origen | Notas |
|---|---|---|
| Primer relay HTTPS real en una sede | Bloque 3/7 | Descartado por ahora por el usuario; no reabrir sin su decisión. |
| Licencia de exportación de Zenarmor (SOHO/Business) | Bloque 7 | Requisito para recibir sus eventos. |
| Confirmar la ruta de menú de Syslog en un GCC real | Traspaso 20/10 | Las pruebas siguen la plantilla actual. |

### Equipo de desarrollo

| Pendiente | Origen | Notas |
|---|---|---|
| Revisar `CLAUDE.md`, las specs y las convenciones con el equipo | Reglas del equipo, 16/12 | Los cambios se proponen por pull request. Escribir la spec de la siguiente mejora (M12) con `/nueva-spec M12`. Probar `/entrega`, `/capturas` y `/desplegado` en la próxima entrega y ajustarlas. Al sumar desarrolladores: dar acceso al repositorio y proteger `main` en GitHub (revisión obligatoria y CI en verde antes de integrar). |

## Desarrollo pendiente por área

### Equipos de los clientes
- **Configuración segura:**
  - leer el estado completo por la API del gestor de Wazuh (`/sca/{agente}`) con un usuario de solo lectura, para los equipos cuyo primer análisis no llegó;
  - llevar la puntuación al índice de seguridad y al informe mensual;
  - avisar por correo al cliente de las excepciones pendientes y de las que caducan.
- **Integridad de archivos:**
  - activar `whodata` en servidores para saber quién hizo cada cambio (requiere la auditoría de Windows o auditd, y probar su carga);
  - excepciones por ruta y cliente (programas de gestión que cambian el registro a diario);
  - enlazar el SHA-256 de los binarios nuevos con la consulta de VirusTotal (M8, ya hecha: falta el botón en «Integridad de archivos»).
- **Accesos fallidos:**
  - el bloqueo de cuenta solo se reconoce en Windows (4740); en Linux, `faillock`/`pam_tally` quedan como fallos repetidos;
  - la recuperación no trae los accesos correctos sueltos, solo la correlación 40112 de Wazuh;
  - umbrales fijos (5 intentos, 1 hora, 30 minutos): ajustarlos por cliente tras el piloto.
- **Agentes Linux:**
  - antivirus en Linux si algún cliente lo usa (ClamAV o Defender para Linux);
  - aviso en «Salud del SOC» de los equipos sin registros de acceso;
  - versión del sistema desde el inventario de Wazuh.

### Cumplimiento (NIS2 y ENS)
- Revisar las referencias con el consultor o auditor de un cliente real.
- Adjuntar evidencias de la entidad (copias, formación) en la misma página.
- Incluirlas en el informe mensual.
- Detalle de los controles CIS que no cumple cada equipo con su referencia (ya guardada en la configuración segura).

### Políticas de firewall propuestas
- **Fase 2 · filtro por país en OPNsense:** alias GeoIP con la misma plantilla. Antes hay que comprobar que la base GeoIP del firewall carga la tabla: vacía, bloquearía a todo el mundo.
- **Fase 2 · IPv6 y destinos que no son una IP fija** (alias, el propio firewall, varias interfaces): hoy se aplican a mano.
- El control de exposición debería reconocer la regla del SOC y dejar de mostrar el servicio como abierto a cualquier origen.
- **Fase 2 · UniFi por API:** reenvíos de puertos y restricción por región. Hoy es una actuación guiada.
- **Fase 3 · mínimo privilegio:** conocer el tráfico legítimo con resúmenes de Zenarmor por API (aplicaciones y categorías). Antes, confirmar qué ofrece su API.

### Inteligencia y bloqueo
- Hillstone automático (libretas, políticas, contadores, lista antibotnet) cuando se tenga su guía REST.
- Q-Feeds: TAXII 2.1 (hashes) si se contrata Enterprise.

### Solicitudes, avisos y plazos
- WhatsApp: integrar el webhook de estados de Meta para pasar de «aceptado» a «entregado» y «leído».
- Webhook: formatos listos para Slack y Microsoft Teams sin receptor intermedio, si se piden.
- Plazos propios por cliente en las solicitudes.
- Avisos de actuaciones o del informe mensual por Teams o Telegram, si se piden.
- Mostrar al cliente el cumplimiento de los plazos de atención (decidir qué se publica de los casos internos).
- Jornadas partidas en el horario laboral (las guardias ya existen: M9).

### Motor HTTPS privado de Wazuh
- Copiar en su perfil la base de referencia `mitre.db` del gestor (datos de ATT&CK, sin nada de clientes), desde `prepare_https_engine.py`. Hoy el motor avisa al arrancar «Couldn't open DB mitre» y sus alertas no llevan los nombres de táctica y técnica; el portal no los usa, pero hará falta para la cobertura por técnica (M18). Visto el 17/12; ya ocurría antes de actualizar Wazuh.

### Vulnerabilidades de los firewalls
- UniFi Network Application, si se obtiene su versión.
- Productos de Hillstone y Grandstream con datos reales de NVD.

### Conexión a Internet
- Duración de las caídas con el estado de las consolas en la nube de UniFi (requiere comprobarlo en campo).
- Regla de Wazuh para las alarmas de gateway de OPNsense, si se envían.

### Base, despliegue y continuidad (bloques 4 y 8)
- Ensayo con una copia de la base real en staging y restauración completa de la copia cifrada con PostgreSQL.
- Configuración multiambiente y entrega reproducible completa.
- Rotación de `SECRET_KEY` (afecta a sesiones, enlaces firmados y cadena de auditoría): necesita un plan propio.

### Conectores y cobertura (bloque 7)
- Matriz fabricante/versión/capacidades con una muestra real por motor y red (GCC, ClamAV).
- Lectura de Zenarmor cuando exista contrato contrastado.

### Seguridad, mantenimiento y usabilidad (auditoría de noviembre)
- **De la revisión del 10/12** ([detalle](security.md#revisión-de-código-del-10122026)):
  - evitar que un doble clic en «Abrir incidencia» (barrido, Microsoft 365, Q-Feeds) cree dos incidencias: reservar el escritor y comprobar dentro de la transacción;
  - medir en producción cuánto dura el trabajo `ioc_sweep` (recorre 90 días de evidencias cada hora). Si se acerca a los 180 s, añadir un índice por IP o bajar la frecuencia;
  - probar las conexiones de red de MISP y de la superficie externa con servidores locales, como ya se hace con VirusTotal y Ollama (hoy solo se prueban sus reglas).
- Subir `paramiko` de 4.0.0 a 5.x (PYSEC-2026-2858). La batería completa pasa con 5.1.0, pero un firewall antiguo que solo acepte `ssh-rsa` dejaría de conectar: comprobarlo antes.
- Buscador: añadir usuarios del portal y texto de las conversaciones si se echa en falta.
- Línea de tiempo: versión resumida para el portal del cliente, solo con lo publicado.
- Revisión con un lector de pantalla real y con usuarios; pruebas automáticas del JavaScript; tema oscuro, si se pide.

### Producto vendible (marca blanca y multiempresa)
- Hecho el 29/11: ajustes de la empresa (marca y claves de servicios en el panel).
- Hecho el 30/11: datos regionales por empresa (zona horaria y países habituales; los festivos ya estaban en «Plazos de atención»).
- Pendientes de marca:
  - colores de los correos (hoy en línea con el verde de ib-red);
  - tono oscuro del menú lateral;
  - valor por defecto del nombre del servicio de WhatsApp y del «Correo de operaciones»;
  - identificadores técnicos (`ib-red-SOC/1` en las peticiones a Q-Feeds y CrowdSec; los nombres «Centro SOC equipo N» de los destinos syslog creados en los firewalls), que se cambian con un plan para no cortar lo que ya funciona;
  - favicon.
- Hecho el 30/11: instalador completo (`deploy/instalar_soc.sh`), asistente de primer arranque y «Primeros pasos».
- Instalador, siguiente: ensayarlo en una VM limpia de punta a punta (usuario); certificado válido con Let's Encrypt; motor HTTPS de Wazuh y proxy SSO por nombre dentro del instalador; copia y restauración de una instalación a otra VM.
- Hecho el 30/11: licencia por instalación con módulos y límites, y módulos por empresa.
- Hecho el 30/11: versiones firmadas con aviso de actualización (`version_publicar`, `update.sh --paquete`).
- Ensayar `update.sh --paquete` en un servidor de prueba con dos versiones publicadas (usuario y código).
- Hecho el 30/11: panel central de instalaciones con emisión y renovación de licencias e informe diario opcional.
- Hecho el 30/11: modo demostración con datos ficticios (`instalar_soc.sh --demo` y `demo_datos`).
- Hecho el 29/11: multiempresa, fase 1 (empresas, aislamiento de clientes, usuarios y datos, nivel plataforma, página «Empresas»).
- Hecho el 30/11: multiempresa, fase 2 (marca, bot de Telegram, SendGrid, WhatsApp, dominio, correo de operaciones y auditoría por empresa).
- Hecho el 30/11: multiempresa, fase 3 (avisos por cliente, plazos y horario, webhook de SendGrid, agentes por etiqueta y cuotas por empresa).
- Multiempresa, siguiente:
  - alta automática del dominio de una empresa (hoy `ALLOWED_HOSTS`, `SOC_PORTAL_CSRF_ORIGINS` y proxy a mano);
  - Q-Feeds y CrowdSec propios por empresa, si alguna los pide (hoy de la instalación);
  - copias y restauración de una sola empresa (hoy de toda la instalación);
  - avisos de MFA fallidos de un usuario de otra empresa: hoy los ve la plataforma (sin datos de clientes).

### Mejoras del servicio (análisis de Arctic Wolf, 30/11, y de la infografía «Modern SOC», 09/12)

Por orden; detalle y criterios de cierre en la [hoja de ruta](roadmap.md#actualización-mejoras-del-servicio-a-partir-del-análisis-de-arctic-wolf-30112026).
1. **M1 · Microsoft 365 y Entra ID:** desplegado (#121), con avisos urgentes, portal e informe mensual (#122). Falta del usuario: registrar la aplicación multiinquilino en el Entra ID de ib-red, guardarla en «Administración › Aplicación de Microsoft 365», conectar primero un inquilino propio o de prueba y, con datos reales, decidir si los umbrales (20 fallos por hora, 2 horas para el viaje imposible) encajan. Siguiente, en código y solo si se piden: registros de SharePoint y OneDrive.
2. **M2 · Barrido retrospectivo de indicadores:** desplegado (#123), con Q-Feeds, la MISP de cada empresa y boletines añadidos a mano. Del usuario: pedir acceso de lectura a una instancia MISP (comunidad sectorial, CCN-CERT o INCIBE) si interesa, guardarlo en «Administración › MISP» y comprobar la primera lectura. Siguiente, en código y solo si se piden: CrowdSec como fuente (sus listas no se pueden descargar y su reputación es bajo consulta, así que no hay lista que barrer), STIX/TAXII y dominios cuando las evidencias los tengan (DNS de Unbound).
3. **M3 · Plan de seguridad por cliente y analista asignado:** desplegado (#124). Del usuario: probarlo con un cliente piloto (asignar analista, preparar el plan, mostrarlo y registrar la primera revisión) y decidir la frecuencia de revisión habitual. Siguiente, en código y solo si se piden: que el cliente marque como hecha una mejora a su cargo desde el portal (hoy usa «Solicitudes»), aviso por correo de la revisión y exportar el plan en PDF para el auditor.
4. **M4 · Plan de respuesta a incidentes y ejercicios:** desplegado (#125), con la notificación NIS2 de cada incidencia. Del usuario: revisar con el consultor o el auditor de un cliente NIS2 los textos de los plazos y qué autoridad corresponde a cada sector, y preparar el plan y un ejercicio de mesa con un cliente piloto. Siguiente, en código y solo si se piden: informe intermedio a petición de la autoridad, plantillas de alerta temprana con los datos técnicos de la incidencia, ejercicios en el informe mensual y aviso por correo de los plazos.
5. **M5 · Superficie de ataque externa:** desplegado (#126). Del usuario: revisar con el asesor legal el texto de la autorización del portal y el modelo de autorización por escrito (anexo del contrato); comprobar que el servidor puede abrir conexiones salientes a los puertos de la lista y que el proveedor del servidor permite este tipo de revisión; probarlo primero con una IP y un dominio propios. Siguiente, en código y solo si se piden: avisos por correo de hallazgos altos, apartado en el informe mensual, enlazar un hallazgo con una mejora del plan de seguridad y caducidad de dominios.
6. **M6 · Asistente de IA para analistas:** desplegado (#130) y **en pausa** por decisión del usuario (10/12): queda desactivado y no se trabaja en él. Cuando se retome: elegir la máquina con GPU (mejor en la red interna o por la VPN; si está en Internet, con HTTPS y un proxy con clave delante de Ollama), instalar Ollama y `qwen2.5:7b`, configurarlo en «Administración › Asistente de IA» y medir la velocidad.
7. **M7 · Métricas de servicio:** desplegado (#127), en el informe mensual y en «Respuesta › Métricas de servicio». Del usuario: revisar con un cliente piloto si quiere ver también la media o solo la mediana, y si los plazos de atención deben activarse antes de enseñarle «dentro de plazo». Siguiente, en código y solo si se piden: tiempos en horario laboral para los casos medios y bajos, evolución mes a mes y exportar a CSV.
8. **M8 · Reputación en VirusTotal:** desplegado (#131), desactivado hasta tener licencia. Del usuario: contratar la licencia comercial (la API gratuita no permite uso comercial), pegar la clave en «Administración › VirusTotal», confirmar la licencia, ajustar el límite diario al cupo contratado y hacer una consulta real. Siguiente, en código y solo si se piden: consultar los hashes de las detecciones del antivirus cuando los envíen los equipos.
9. **M9 · Guardia del SOC:** desplegado (#128), por Telegram y correo. Del usuario: crear los turnos, que cada analista guarde su chat de Telegram y se envíe una prueba, activar el escalado y probarlo fuera de horario con un aviso de prueba que se acuse desde el enlace. Siguiente, en código y solo si se piden: SMS o llamada con un proveedor (requiere contratarlo), turnos que se repiten cada semana y escalado de los plazos NIS2.
10. **M10 · Receta de n8n:** publicada (#129), con [documentación](n8n.md) y un flujo de ejemplo. Del usuario: importarlo en una instancia de n8n, configurar el secreto, `NODE_FUNCTION_ALLOW_BUILTIN=crypto`, Slack y Jira, y comprobar con «Probar» y con un aviso real de prueba que crea el ticket una sola vez.

Descartado por ahora: otro SIEM o panel (Graylog, Splunk, Elastic, Grafana), otra herramienta de casos (TheHive, Zammad), SOAR con acciones automáticas, sandbox de malware comercial, respuesta autónoma en los equipos, integración directa con Jira o ServiceNow (va por M10), formación antiphishing propia, garantía económica y aplicación móvil.

### Mejoras nuevas propuestas (revisión del 10/12)

Detalle, tamaño y criterio de cierre en la [hoja de ruta](roadmap.md#actualización-revisión-del-código-y-nuevas-mejoras-propuestas-10122026). Del usuario: decidir cuáles interesan y en qué orden.
- **M11** EPSS en las vulnerabilidades: en `main` sin desplegar (#165, que sustituye a #134; migración 0118). Del usuario: desplegarlo y comprobar que la VM sale por HTTPS a `api.first.org`; en una hora, «Vulnerabilidades» debe indicar «Probabilidad de explotación (EPSS de FIRST): actualizada el …» en lugar de «primera descarga pendiente». Siguiente, en código y solo si se piden: EPSS en el informe mensual y en el correo de aviso de vulnerabilidades, e historial para ver cuándo sube.
- **M12** Dominios parecidos y certificados nuevos.
- **M13** Informes DMARC agregados.
- **M14** Equipos nuevos en la red (era una idea sin empezar).
- **M15** Copias de seguridad vigiladas.
- **M16** Exportación y borrado de los datos de un cliente.
- **M17** Encuesta tras cerrar una solicitud o incidencia.
- **M18** Cobertura de detección por técnica (MITRE ATT&CK).
- **M19** Acceso del personal con SSO y llaves de seguridad.
- **M20** Aislar un equipo con doble aprobación.
- **M21** Credenciales filtradas del dominio del cliente (era una idea sin empezar; requiere un servicio de pago).
- **M22** Migración a Wazuh 5: [spec](specs/m22-migracion-wazuh-5.md) acordada el 17/12. **Lo que abajo dice «en rama» está en `main` desde el 19/12, sin desplegar.** Laboratorio de Wazuh 5.0 hecho en un entorno aislado, con el recorrido completo (resultados en la spec). 22.1 terminada en rama (#140): traducción de eventos y findings, ingesta, recuperación de alertas, informe semanal, avisos urgentes y conexión a Internet con `SOC_WAZUH_VERSION=5`. 22.2 terminada en rama (#141): decodificadores y reglas propios de UniFi, Hillstone y Zenarmor, probados en el laboratorio; con ellos esos clientes ya tienen informe con Wazuh 5 (solo ClamAV queda fuera). 22.3 terminada en rama (#142): entrada Syslog por rsyslog en el mismo puerto, con un archivo por IP de origen, el agente del servidor y la verificación del asistente, probada en el laboratorio con rsyslog real. 22.4 terminada en rama (#143): el canal HTTPS no se ofrece con Wazuh 5 (decisión del 17/12; el diseño para retomarlo está en la spec). 22.5 primera parte en rama (#144): equipos Linux (accesos con la correlación del SOC), configuración segura desde el estado de Wazuh 5 y vulnerabilidades, y corregido que una línea de firewall leída por el agente del servidor pudiera tomarse como un equipo. 22.6 primera parte en rama (#145): carga y comprobación del contenido propio y sus detectores (`manage.py wazuh5_contenido`, aviso en Salud) y lector con los índices de Wazuh 5. 22.6 segunda parte en rama (#146): lectura continua de Wazuh 5 desde el indexador (sustituye a `alerts.json`), servicios en Salud, rutas de la copia e instalador. 22.6 tercera parte en rama (#147): snapshot y prueba de restauración con los índices de Wazuh 5, probados en el laboratorio. 22.6 cuarta parte en rama (#148): proyección por cliente comprobada en Wazuh 5 (rol reservado del asistente de IA tolerado solo si no cambia). 22.6 quinta parte en rama (#149): SSO del panel en el repositorio (`manage.py wazuh5_sso`, instancia SSO y unidad), con la verificación de aislamiento completa en el laboratorio. 22.6 sexta parte en rama (#150): paneles internos del SOC con eventos y findings; 22.6 terminada. Siguiente en código: 22.7, el cambio (instalación en la VM nueva, script de actualización dentro de Wazuh 5, comprobación de `wazuh-install-files.tar`, ensayo de la unidad SSO con systemd y del inicio de sesión desde el navegador). **M23 acordada (#151):** separar el portal y Wazuh en dos máquinas del clúster Proxmox, junto con 22.7 ([spec](specs/m23-separacion-portal-wazuh.md)). S.1 primera parte en rama (#152): servicio del SOC en la VM de Wazuh, estado deseado firmado e informe, emisores de rsyslog y receptor listo solo con confirmación, ensayado en local. S.1 segunda parte en rama (#153): VPN de sedes y DNS del SOC por el servicio, con handshakes, tráfico y bloqueos de vuelta sin duplicar, ensayado con Unbound real. S.1 tercera parte, primera mitad, en rama (#154): contenido propio, seguridad del SSO y lo de cada cliente por el servicio, probado contra el laboratorio. S.1 tercera parte, segunda mitad, en rama (#155): paneles internos y snapshot diario del indexador por la VM de Wazuh, probado contra el laboratorio; S.1 completa en rama. S.2 primera parte en rama (#156): lector por la red privada y proyección con un usuario limitado creado con el hash que manda el portal, probado contra el laboratorio. S.3 en rama (#157): SSO entre máquinas con TLS verificado y puertos de la VM de Wazuh solo desde el portal, probado contra el laboratorio. S.4 primera parte en rama (#158): Salud del SOC ve las dos máquinas. S.4 segunda parte en rama (#159): copia propia de cada máquina, la de la VM verificada por partes y dentro de la del portal. S.6 en rama (#160): SSO con JWT, la autenticación por proxy desactivada con Wazuh 5 y rol propio del SOC global, probado contra el laboratorio. S.2 segunda parte en rama (#161), con la tercera de 22.5: el portal lee agentes y grupos por la API del servidor con un usuario de solo lectura, la VM de Wazuh crea ese usuario y el grupo `soc-CODIGO` de cada cliente con la configuración del SOC, y el cliente declarado sale del grupo (Wazuh 5.0 eliminó las etiquetas), probado contra el laboratorio. Plan del cambio acordado el 19/12 (dos VM nuevas, Wazuh en la .20 y portal en la .21, datos del portal trasladados, sin histórico de Wazuh 4). S.5a en rama (#162): `manage.py trasladar_portal` exporta de `socibred` e importa en el portal nuevo con todo parado, ensayado con bases reales. S.5b en rama (#163): `instalar_wazuh5.sh` instala Wazuh 5 por pasos con la IP final, en una red aislada de Proxmox hasta la ventana (decidido el 19/12), probado contra una VM simulada; sin probar con el asistente real. El actualizador dentro de 5.0.x espera a una 5.0.x posterior y a su procedimiento oficial. S.5c en rama (#164): `cambio_wazuh5 --comprobar|--empezar|--parar` y el procedimiento de la ventana con su vuelta atrás. Todo el código de M23 queda en rama. Por ensayar antes de la ventana, en un laboratorio con un gestor 4.14 y un agente: la herramienta oficial de identidades de los agentes (`wazuh-migrate.sh` o `wazuh-migrate-identity.py`) y el canal heredado del gestor 5.0. Del usuario: crear en Proxmox el puente aislado y las dos VM (Wazuh en la .20 con una tarjeta de instalación con salida a Internet, portal en la .21), instalar Wazuh con `instalar_wazuh5.sh` comparando la huella del asistente, ensayar el traslado en la del portal y guardar fuera de la VM `/etc/soc-nodo/wazuh-ca` y `wazuh-install-files.tar`. Del usuario, en el cambio: poner la cuenta de administración de la API de Wazuh en `/etc/soc-nodo/api-admin.json` (JSON, 0600), copiar al portal la CA del gestor como `/etc/soc-portal/wazuh-api-ca.pem` y crear los tokens de alta de los agentes 5.0; después, actualizar los agentes de los clientes de 4.14 a 5.0 (Salud del SOC dice cuántos quedan). Del usuario, en el cambio: guardar fuera de la VM de Wazuh una copia de `/etc/soc-nodo/copia.key`; ensayar la restauración de las dos máquinas en VM aisladas (criterio de M23); copiar al portal la CA del indexador y la del panel, y que los certificados del indexador y del panel incluyan la IP o el nombre privado de la VM de Wazuh. Por probar: el canal entre dos VM reales, las unidades con systemd y WireGuard real. En el cambio, del usuario: copiar a la VM de Wazuh la clave del servidor de la VPN (`/etc/wireguard/wg-soc.key`) para que las sedes no cambien, e instalar allí el DNS del SOC. **Por decidir (DNS del SOC):** una zona RPZ con `dominio CNAME .` no bloquea sus subdominios (visto en el ensayo con Unbound real); añadir `*.dominio` bloquearía también los subdominios de cada dominio de la lista. Del usuario: crear en Proxmox la VM de Wazuh y la red privada, medir recursos en un laboratorio, y cambiar la redirección pública del 443 al portal en el cambio. **Resuelto en rama (#160):** el SSO usa JWT firmado por el portal (M23, S.6), así que unas cabeceras ya no bastan para entrar como administrador del indexador. **Pendiente en código:** 22.5 segunda parte (Windows: Defender y accesos; integridad de archivos), cuando haya un equipo Windows de laboratorio. Por revisar en el informe (también en Wazuh 4): «otras alertas altas» resta las caídas de Internet aunque una caída no llegue a nivel alto. Pendiente en el laboratorio: eventos de Windows, herramienta de migración e histórico, y SSO del panel. Del usuario: un equipo Windows de laboratorio con el agente 5.0, para la segunda parte de 22.5 (Defender y accesos de Windows; decidido el 17/12 esperar a tenerlo en lugar de usar solo muestras de logtest), muestras anonimizadas reales de UniFi, Hillstone y Zenarmor (las del laboratorio son de la estructura conocida y la caída de Internet es construida), y la VM de laboratorio propia.
