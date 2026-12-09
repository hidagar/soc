# Informes, publicaciones y comunicaciones

## Del dato al informe

`reporting.py` consulta el indexador con reader limitado, fuentes y propiedad temporal; mantiene un informe por cliente/lunes. Ventana semanal en Europe/Madrid. Consulta parcial, timeout o fallo de shards no debe sustituir el último informe válido ni presentarse como cero incidencias.

`event_contract.py`, `findings.py` y el contexto aportan acción, motor, activo y recomendaciones. Software del equipo no es versión del motor. No atribuir infección por firma/reputación aislada. Los conteos describen datos recibidos, no toda la actividad del fabricante.

## Superficies y publicación

- Interna: contexto/permisos del operador.
- Cliente autenticado y enlace: `service_development.customer_report_context`, con datos publicables. No filtrar solo el listado dejando una descarga sin scope.
- PDF: ReportLab con el mismo contexto de cliente; no volver a consultar el contexto interno para renderizar.
- `ReportShare`: firma, nonce, revocación y caducidad. Concede acceso a ese informe, no al panel.
- `CustomerPublication`: comunicación visible vinculada a cliente/incidencia/informe; notas internas no se publican automáticamente.

Los enlaces actuales tienen vigencia de 90 días en `report_sharing.py`. Publicación completamente inmutable con rectificaciones versionadas sigue pendiente; firma no equivale a instantánea histórica.

## Correo

SendGrid se configura en el panel: clave cifrada, región, remitente probado, reply-to y copia. Preferencias/direcciones semanales y urgentes son distintas del contacto general y requieren activación. Pauta acordada: **semanal**, formal, logo de empresas, `ib-red` en minúsculas y enlace HTTPS; sin PDF adjunto, con descarga web. La instalación usa NOC como respuesta/copia; comprobar valores vivos en MailSettings.

`weekly_soc_reports --send` puede enviar correos reales; sin esa opción actualiza informes. `poll_urgent_alerts` escanea y entrega pendientes, incluso si falla una fase; no es diagnóstico inocuo. `send_test_email` genera un envío real.

## Entrega

`MailDispatch` correlaciona envío/destinatario y `MailEvent` deduplica. `/reports/delivery-events/` exige firma ECDSA, tamaño, ventana temporal, dispatch y destinatario coincidente. Procesa processed/delivered/deferred/bounce/dropped; no confiar en JSON sin firma.

La activación del webhook quedó pendiente por decisión del usuario. Hasta observar eventos firmados, indicar aceptación del proveedor, no entrega. Una petición incierta pudo enviar correo: revisar antes de repetir.

## Bienvenida y urgentes

Invitación de un solo uso y 48 h: usuario establece contraseña sin que el administrador la elija. GET de escáner no consume el enlace. Avisos urgentes usan interpretación común, agrupación/estado y acuse; no convertir toda alerta menor o fallo del colector en ataque al cliente.

### Trabajo del SOC en el informe mensual

Desde el 13/11/2026 el informe mensual añade la sección «Trabajo del SOC con vuestra empresa» (`monthly_report._service`), en el portal, el enlace y el PDF:
- **Vulnerabilidades:** avisadas en el mes, corregidas y pendientes de actualizar al publicar, con los firewalls afectados y un aviso si alguna pendiente se está explotando.
- **Solicitudes:** recibidas, resueltas y abiertas al publicar, con el tiempo habitual (mediana) hasta la primera respuesta.
- **Cambios propuestos:** propuestos, aplicados y comprobados en el mes, y los que esperan la decisión del cliente, con el título que se le mostró.

Solo cuenta lo que el cliente ya ve en su portal (invariante 3): avisos publicados, sus propias solicitudes y los cambios ofrecidos. La sección se congela con la versión publicada; los informes anteriores no cambian.

Desde el 09/12/2026, si el cliente ve su plan de seguridad, el informe añade «Plan de seguridad»: mejoras visibles hechas en el mes, pendientes (y cuántas a su cargo), las que están fuera de plazo, las revisiones del mes con su analista y la próxima revisión. Ver [plan de seguridad](operations.md#plan-de-seguridad-del-cliente).

### Tiempos de atención (métricas de servicio)

Desde el 09/12/2026 el informe mensual añade «Tiempos de atención» (`core/service_metrics.py`, mejora M7 de la [hoja de ruta](roadmap.md#actualización-mejoras-del-servicio-a-partir-del-análisis-de-arctic-wolf-30112026)), en el portal, el enlace y el PDF:
- **Incidencias:** las comunicadas al cliente que entraron en el SOC en el mes, con la mediana y la media del acuse, el diagnóstico y la resolución. Si los plazos de atención están activos, también cuántas cumplieron cada plazo. Debajo va una tabla con cada caso (título publicado, gravedad y sus tres tiempos) para poder rehacer las cifras.
- **Solicitudes:** mediana de la primera respuesta y de la resolución de las suyas del mes.
- **Avisos urgentes:** mediana desde la detección hasta el envío. Se mide hasta que el servicio de correo lo aceptó, no hasta que llegó (invariante 6).

Cómo se mide:
- Solo con los momentos registrados, en tiempo natural desde la entrada en el SOC.
- Un caso resuelto cuenta como acusado y diagnosticado al resolverse si no se anotó antes, como en los plazos de atención.
- La resolución no cuenta el tiempo que el caso esperó al cliente.

Lo que no aplica se dice:
- sin casos, «no hay tiempos que medir», nunca «0 minutos»;
- los hitos no alcanzados se cuentan aparte como pendientes y no entran en la mediana;
- «dentro de plazo» solo aparece con los plazos activos y para los casos creados después de activarlos.

En el SOC, «Respuesta › Métricas de servicio» muestra lo mismo por cliente y mes, con todas las incidencias o solo las comunicadas (como el informe), y el detalle de cada caso con los plazos incumplidos.

### Guardia del SOC: escalado de avisos urgentes sin acusar

`core/oncall.py`, `core/oncall_views.py`, modelos `OnCallSettings`, `OnCallShift`, `OnCallContact`, `AlertOnCall` y `OnCallPage` (migración 0114), dentro del trabajo `notifications` (cada minuto). Es la mejora M9 de la [hoja de ruta](roadmap.md#actualización-mejoras-del-servicio-a-partir-del-análisis-de-arctic-wolf-30112026).

**Dónde:** «Respuesta › Guardia del SOC» (permiso `manage_operations`; turnos y ajustes, quien gestiona toda la empresa).
- **Turnos:** cada uno con una persona de la empresa (operador o administrador), titular o suplente, desde, hasta (31 días como mucho) y una nota. Si se solapan, manda el que empezó más tarde.
- **Mi contacto de guardia:** cada analista guarda su chat de Telegram (cifrado, con el bot de la empresa de «Ajustes de la empresa») y, si quiere, otro correo. «Enviarme una prueba» comprueba ambos.
- **Escalado** (por empresa, desactivado por defecto): siempre o solo fuera del horario laboral de «Plazos de atención» (sin horario configurado, siempre), y los minutos hasta el titular y hasta el suplente (15 y 15 por defecto, de 5 a 240).

**Cómo escala:**
1. Un aviso urgente sin acusar durante los primeros minutos (desde que se creó) se envía al titular por Telegram y por correo. Sin titular, va al suplente.
2. Si sigue sin acusar los minutos siguientes, se envía al suplente.
3. Acusarlo lo detiene: cada pasada lo comprueba antes de enviar.

Sin nadie de guardia, queda registrado y el aviso sigue en «Entrega y atención» y en «Salud del SOC», como antes.

**Mensaje:** «Aviso urgente sin acusar desde hace N min (n.º X). Estás de guardia como titular o suplente», con el enlace a «Guardia › Aviso n.º X», donde se ve el aviso y se acusa con un botón. No lleva cliente, equipo, IP ni firma, porque pasa por Telegram y por el correo personal.

**Sin repetir** (invariante 6): cada envío se reserva antes de hacerlo (uno por aviso, nivel y canal). Un fallo o un resultado dudoso no se reintenta solo, y se ve en «Escalados recientes».

**Registro:** cada aviso escalado guarda quién era titular y suplente en ese momento y a quién se avisó, por qué canal, cuándo y con qué resultado.

SMS y llamada quedan para cuando haya proveedor.

### Avisos urgentes del antivirus de los equipos

Tipo «Malware en un equipo» (`endpoint_malware`). Se crea al llegar el evento de Defender cuando una detección queda **permitida** (por el usuario o por una exclusión) o el antivirus **no pudo actuar**. Solo se crea si el equipo está asignado al cliente y el cliente tiene activados los avisos urgentes. Ver [antivirus de equipos](integrations.md#antivirus-de-equipos-vía-agente-wazuh-23112026).
- **Envío:** sale por correo y por Teams o Telegram como los de los firewalls: agrupación de repetidos en 1 hora, caducidad a las 2 horas, sin reenvío si la entrega es dudosa (invariante 6) y acuse del SOC en «Avisos urgentes».
- **Qué lleva:** equipo, sede, hora, amenaza, gravedad de Defender y resultado del antivirus, con pasos para el cliente. **No** lleva la ruta del archivo, el proceso ni el usuario, que siguen siendo datos internos del SOC.
- **Cuántos:** como mucho uno por detección. Las detecciones contenidas (cuarentena, eliminación) no generan aviso; se revisan en la cola del SOC.

### Avisos urgentes de Microsoft 365

Tipo «Microsoft 365» (`m365`). Se crea con las detecciones de gravedad alta de Microsoft 365 (viaje imposible, MFA desactivado, nuevo administrador y reenvío del correo) si el cliente tiene activados los avisos urgentes y el módulo `microsoft365`. El aviso dice «Cuenta» en lugar de «Equipo» y no lleva la IP. Ver [Microsoft 365](integrations.md#microsoft-365-y-entra-id-30112026).

### Avisos urgentes por Teams, Telegram, WhatsApp y webhook

Los avisos urgentes pueden llegar también a un canal de Microsoft Teams, a un grupo de Telegram, a hasta cinco números de WhatsApp o a un webhook del cliente (`core/chat_alerts.py`, `core/chat_whatsapp.py`, `core/chat_webhook.py`). El correo sigue saliendo igual; el chat es una copia con el mismo contenido (`urgent_alerts.content`): qué ha pasado, equipo, origen, acción del firewall y qué hacer. Las URL del registro se desactivan (`hxxp://`) y los corchetes se cambian para que no haya enlaces pulsables.

- **Dónde:** ficha del cliente › «Servicios del cliente» › «Avisos urgentes por chat o webhook» › «Configurar». Guardar, probar o activar exige `change_client` y MFA reciente; desactivar no espera al MFA. Todo queda auditado sin el destino.
- **Orden:** guardar el destino, «Enviar mensaje de prueba», comprobar que ha llegado y «Activar». Cambiar el destino desactiva el canal hasta repetir la prueba. Solo salen los avisos creados después de activar, dentro del plazo de envío inmediato (2 h); los ya revisados por el SOC, los de caídas de Internet sin esa opción y los repetidos de la última hora no salen.
- **Teams:** en el canal, «⋯ › Workflows» y la plantilla «Publicar en un canal cuando se recibe una solicitud de webhook». Solo se aceptan URL HTTPS de flujos de Microsoft (`*.logic.azure.com`, `*.powerplatform.com`, `*.webhook.office.com`), sin seguir redirecciones. La URL lleva su firma: se guarda cifrada con `SOC_PORTAL_MAIL_KEY` y no se vuelve a mostrar. Teams responde 202: «Aceptado por Teams» indica que el flujo aceptó la tarjeta, no que se publicara.
- **Telegram:** un bot único del SOC (`SOC_PORTAL_TELEGRAM_BOT_TOKEN`, ver [configuración](configuration.md)). El cliente añade el bot a su grupo; «Buscar grupos del bot» (acceso global, porque muestra los grupos de todos los clientes) lista los grupos de las últimas 24 h con su identificador. «Publicado en Telegram» se confirma con el identificador del mensaje.
- **Entrega:** un registro por aviso y canal (`ChatNotice`, restricción única), reservado antes de llamar a la API. Un rechazo se reintenta hasta 3 veces (Telegram 429: lo que pida esperar). Un corte de conexión, un tiempo agotado o un 5xx quedan «Entrega por comprobar» y **no se reintentan**: podría haberse publicado. Lo envía `poll_urgent_alerts` cada minuto, después del correo; un fallo del chat no retrasa el correo.
- **WhatsApp** (API oficial de Meta, WhatsApp Business Cloud API):
  - **Número emisor:** es de cada empresa (multiempresa, fase 2). Se configura una vez en «Administración › WhatsApp del SOC» (acceso a todos los clientes de la empresa, `manage_connections` y MFA reciente): identificador del número (*Phone number ID*), token de un usuario del sistema (cifrado, no se vuelve a mostrar), plantilla, idioma, versión de la API Graph (por defecto `v23.0`) y nombre del servicio. «Comprobar con Meta» lee el número visible y su nombre verificado sin enviar nada.
  - **Plantilla:** Meta exige una plantilla aprobada para escribir primero. Crear en WhatsApp Manager la plantilla `aviso_urgente_soc`, categoría *Utilidad*, idioma español, con este cuerpo:

    ```
    ⚠️ Aviso urgente de {{1}} para {{2}}: {{3}}. Equipo: {{4}}. Detectado el {{5}}. Qué hacer ahora: {{6}} El detalle completo os llega por correo.
    ```

    Variables: nombre del servicio, cliente y sede, qué ha pasado, equipo, fecha y hora con su zona («30/11/2026 a las 10:15 (hora de Madrid)», según los datos regionales de la empresa), y la primera acción recomendada. Van sin saltos de línea ni espacios repetidos, con las URL desactivadas y hasta 200 caracteres cada una. El mensaje de prueba usa la misma plantilla, así que también la comprueba.
  - **Destinatarios:** hasta 5 números por cliente. Un móvil o fijo español de 9 cifras recibe el `+34`. Se guardan cifrados, se muestran en parte (`+34 6•• ••• 222`) y hay que confirmar que han aceptado recibir avisos por WhatsApp.
  - **Envío:** un mensaje por número. Los números que ya lo aceptaron se anotan por su huella (`ChatNotice.delivered_to`) y un reintento no les vuelve a escribir. Meta devuelve el identificador del mensaje: «Aceptado por el servicio», no entregado (no se integra el webhook de estados de Meta).
  - **Errores:** se explican con texto propio según el código, sin el mensaje de Meta: token caducado, plantilla no aprobada o con otras variables, número sin WhatsApp o fuera de la lista de prueba, límite de envío (se reintenta) y cortes (por comprobar).
  - **Coste:** Meta cobra cada conversación iniciada por la empresa.
- **Webhook:**
  - **Envío:** un `POST` JSON a una URL HTTPS del cliente (Slack, n8n, PagerDuty, su SIEM…). Cuerpo: `version`, `type` (`urgent_alert` o `test`), `id`, `kind`, `headline`, `client`, `site`, `observed_at`, `priority`, `facts` (pares etiqueta/valor), `meaning` y `actions`. Es el mismo contenido del correo.
  - **Cabeceras:** `X-SOC-Event`, `X-SOC-Delivery` (igual en los reintentos de un aviso, para descartar repetidos), `X-SOC-Timestamp` y `X-SOC-Signature: sha256=<hex>`.
  - **Firma:** es el HMAC-SHA256, con el secreto del cliente, de `"<X-SOC-Timestamp>." + cuerpo`. El secreto lo genera el SOC al guardar la URL, se muestra una sola vez y se puede cambiar («Generar un secreto nuevo» desactiva el canal hasta probarlo). Comprobación en el receptor (Python):

    ```python
    expected = 'sha256=' + hmac.new(secret.encode(), f'{timestamp}.'.encode() + body, hashlib.sha256).hexdigest()
    ok = hmac.compare_digest(expected, signature) and abs(time.time() - int(timestamp)) < 300
    ```
  - **Seguridad (SSRF):** solo `https`, puertos 443 u 8443, sin usuario en la URL y sin redirecciones. El nombre se resuelve, se rechaza si alguna de sus direcciones no es pública, y la conexión va a la IP comprobada verificando el certificado con el nombre. Así un DNS que cambie entre medias no cuela una dirección interna.
  - **Respuestas:** 2xx es «Aceptado por el servicio»; 429 se reintenta (respeta `Retry-After`); 5xx, 408 o un corte quedan «por comprobar»; las redirecciones y otros 4xx son error.
- **Límites:** el chat no sustituye al correo (los avisos urgentes siguen necesitando su correo activado); no hay confirmación de lectura; el token del bot va en la ruta de la API de Telegram, así que los errores se describen con texto propio, sin URL ni respuesta del fabricante.

Revisar HTML, texto, PDF, logo y pruebas de scope al cambiar comunicaciones. Véase [frontend](frontend.md) e [inventario de pruebas](reference/verification.md).


Para llevar los avisos a Jira, Slack o Teams sin programar, hay una [receta de n8n](n8n.md) que comprueba la firma, descarta los reintentos y abre el ticket.

## Avisos de actuaciones

Con «Avisar por correo de las actuaciones del portal» activado en la ficha del cliente (desactivado por defecto), el cliente recibe un correo cuando una actuación publicada en su portal:

- **se le asigna:** se publica pendiente, o el SOC la vuelve a dejar pendiente;
- **se le devuelve:** el SOC pide más información («Requiere más información»);
- **se valida:** el SOC la da por buena.

Guardar sin cambiar el estado, un borrador, la respuesta del propio cliente o una cancelación no avisan. El destinatario es «Correo para avisos de actuaciones» o, si está vacío, el de contacto (después, el de informes).

El correo lleva la marca común, el nombre de la empresa, el título de la actuación, la fecha acordada y el enlace al portal, donde se entra con MFA. **Nunca** las instrucciones, la respuesta del SOC, el caso interno ni datos técnicos (invariante 3).

Cada aviso es una fila `CustomerNotice` que envía el trabajo «Avisos operativos» (cada minuto, hasta 5 por vuelta):

- Si antes del envío la actuación cambió de estado, se despublicó o el cliente desactivó los avisos, queda «Ya no aplica».
- Un error de configuración queda «No enviado».
- Un error de red, o un envío interrumpido más de 10 minutos, queda «Por comprobar» y **no se reintenta solo** (invariante 6).
- La aceptación de SendGrid queda «Aceptado por SendGrid»; la entrega se sigue en «Entrega y avisos» como «Aviso de actuación».

El último aviso de cada tarea aparece en la ficha de la incidencia.

## Versiones publicadas (inmutables)

El cliente nunca ve el informe calculado en el momento: ve una `ReportVersion` congelada (HTML y PDF con sus SHA-256). La versión 1 se crea al enviar el informe o, si se publicó sin correo, la primera vez que el cliente lo abre por el portal o el enlace firmado. Después no cambia aunque cambien sedes, equipos, casos, publicaciones o el propio `WeeklyReport`.

Rectificar (ficha del informe, permiso `manage_connections`) congela el contenido actual como versión siguiente con un motivo obligatorio que el cliente ve; no envía correo. El portal del cliente lista todas las versiones y permite abrir cada una y su PDF (`?version=N`); el enlace firmado muestra la última con el aviso de rectificación. Los cambios de seguimiento posteriores aparecen en «Seguimiento y próximos pasos», no en informes ya publicados.

Cada versión guarda el PDF en la base (del orden de cien KB por informe y semana). Las versiones congeladas antes de esta entrega no existen: los informes ya enviados se congelan con el contenido del primer acceso posterior al despliegue.

## Informe mensual para dirección

`core/monthly_report.py`, desde «Resumen mensual» del cliente (sección «Informe mensual para el cliente»). El resumen ejecutivo de esa página sigue siendo interno del SOC; el informe mensual es una proyección distinta, solo con lo que ya se publica al cliente (invariante 3):

- **Cifras:** la suma de los informes semanales de las semanas que **empiezan** en el mes, para que coincidan con lo que el cliente recibió cada semana. Se comparan con el mes anterior solo si tiene todas sus semanas.
- **Contenido:**
  - evolución por semanas y firewalls con datos;
  - bloqueo proactivo (cifras agregadas del mes);
  - hasta 5 recomendaciones de los hallazgos semanales, por frecuencia;
  - comunicaciones publicadas;
  - actuaciones del portal validadas en el mes y pendientes al publicar;
  - la **valoración del SOC**, texto libre que se escribe al publicar.
- **Nunca incluye:** incidencias sin publicar, acciones o notas internas, ni borradores de tareas.

**Publicación** (permiso `change_incident`):
- Solo cuando han terminado el mes y su última semana, y cada semana se puede publicar (recopilación completa y propiedad verificada). Si no, la página explica qué falta.
- «Vista previa para el cliente» muestra el resultado con los datos de hoy sin congelar nada.
- Publicar congela HTML y PDF como versión 1 (`MonthlyReportVersion`, con SHA-256). Dos publicaciones simultáneas no crean dos versiones.
- Rectificar (`manage_connections`) añade la versión siguiente con motivo, y puede cambiar la valoración. No envía correo.
- El cliente lo ve en «Informes», con sus versiones y el PDF.

**Correo opcional:** en la ficha del cliente, «Informe mensual», con un destinatario propio (por ejemplo, dirección) o el de informes.
- Al publicar se puede enviar en el mismo paso. Lo envía el trabajo «Avisos operativos» con copia a NOC, como el semanal.
- El correo solo lleva un enlace firmado a `/reports/mensual-<token>/`, válido 90 días, revocable y renovable desde la página. Los registros de Django y Nginx ocultan el token con las reglas del semanal.
- Un error de red o un envío interrumpido queda «Por comprobar» y no se repite solo. Reenviarlo exige confirmar que se ha revisado «Entrega y avisos», donde figura como «Informe mensual».
- Con el envío activado, si el informe del mes anterior sigue sin publicar 3 días después de poder publicarse, se abre un aviso en «Salud del SOC» (`report:monthly:<cliente>`).

