# Receta de n8n: avisos urgentes del SOC en Jira, Slack o Teams

Los avisos urgentes pueden llegar a cualquier herramienta del cliente o del equipo por el webhook firmado del SOC. Esta receta usa [n8n](https://n8n.io) para recibir ese webhook, comprobar la firma y abrir un ticket en Jira y un mensaje en Slack. Es la mejora M10 de la [hoja de ruta](roadmap.md#actualización-mejoras-del-servicio-a-partir-del-análisis-de-arctic-wolf-30112026): integra herramientas sin meter un SOAR en el núcleo del SOC. n8n lo instala y mantiene quien lo use; el SOC no lo despliega.

Archivos:
- [`n8n/aviso-urgente-soc.json`](n8n/aviso-urgente-soc.json): el flujo para importar en n8n.
- [`n8n/verificar_firma.js`](n8n/verificar_firma.js): la comprobación de la firma, que también va dentro del nodo «Comprobar firma». La prueba `core/test_n8n_recipe.py` la ejecuta en Node.js con avisos firmados por el SOC.

## Qué envía el SOC

Formato del webhook (`core/chat_webhook.py`, detalle en [informes y correo](reports-and-mail.md#avisos-urgentes-por-teams-telegram-whatsapp-y-webhook)):
- `POST` JSON a una URL HTTPS pública, puertos 443 u 8443, sin redirecciones.
- Cabeceras:
  - `X-SOC-Event`: `urgent_alert` o `test`;
  - `X-SOC-Delivery`: el mismo en los reintentos de un aviso;
  - `X-SOC-Timestamp`: segundos Unix;
  - `X-SOC-Signature`: `sha256=` seguido del HMAC-SHA256, con el secreto del webhook, de `<X-SOC-Timestamp>.<cuerpo>`.
- Cuerpo: `version`, `type`, `id`, `kind`, `kind_label`, `headline`, `client`, `site`, `observed_at`, `priority`, `facts` (etiqueta y valor), `meaning` y `actions`. Es el mismo contenido que el correo urgente al cliente (invariante 3).
- Respuesta esperada:
  - 2xx: aceptado;
  - 5xx, tiempo agotado o corte: «por comprobar», y el SOC no lo reintenta solo (invariante 6);
  - 429: se reintenta más tarde;
  - otro 4xx: error.

## Qué hace el flujo

1. **Webhook del SOC:** `POST /webhook/aviso-urgente-soc`, con la opción «Raw Body» para tener el cuerpo exacto. Responde desde los nodos de respuesta.
2. **Comprobar firma** (nodo de código):
   - rehace el HMAC sobre la marca de tiempo y el cuerpo exacto;
   - lo compara en tiempo constante;
   - rechaza marcas de más de 5 minutos;
   - recuerda 48 horas los `X-SOC-Delivery` ya vistos, para que un reintento no abra otro ticket.
3. **¿Firma válida?:** si no lo es, responde **401** con el motivo y no hace nada más.
4. **¿Aviso nuevo?:** un `test` o un repetido responden **200** sin crear nada. Por eso «Probar» en el SOC funciona.
5. **Mensaje en Slack:** POST al webhook entrante de Slack con el título y el resumen.
6. **Ticket en Jira:** tarea en el proyecto indicado, con el resumen en la descripción.
7. **Aceptar (200):** solo después de crear el ticket. Si Slack o Jira fallan, n8n responde con error y el SOC marca el aviso «por comprobar».

Para usar solo uno de los dos, borra el otro nodo y une los extremos.

## Puesta en marcha

1. **Importar:** en n8n, «Import from file» con `aviso-urgente-soc.json`.
2. **Secreto:** en el SOC, en la ficha del cliente, «Avisos por chat y webhook» › webhook, guarda la URL de producción del nodo «Webhook del SOC». El SOC muestra **una sola vez** el secreto `whsec_…`.
   - Ponlo en la variable de entorno `SOC_WEBHOOK_SECRET` de n8n.
   - Si n8n bloquea el acceso a variables en los nodos (`N8N_BLOCK_ENV_ACCESS_IN_NODE=true`), pégalo en la constante del nodo «Comprobar firma».
   - No lo publiques ni lo subas a un repositorio.
3. **`crypto` en el nodo de código:** en n8n autoalojado, permítelo con `NODE_FUNCTION_ALLOW_BUILTIN=crypto`.
4. **Slack:** crea un webhook entrante en el canal y ponlo en `SLACK_WEBHOOK_URL` (o directamente en el nodo).
5. **Jira:**
   - `JIRA_URL` (`https://tuempresa.atlassian.net`) y `JIRA_PROJECT` (clave del proyecto; `SOC` por defecto);
   - en el nodo «Ticket en Jira», una credencial «Basic Auth» con el correo de la cuenta y un token de API de Atlassian;
   - el tipo de incidencia es `Task`: cámbialo si el proyecto usa otro.
6. **Probar:** activa el flujo y pulsa «Probar» en el SOC. Debe responder 200 sin crear ticket. Después, un aviso real de prueba debe crear el mensaje y el ticket una sola vez.

**Microsoft Teams:** los conectores «Incoming Webhook» de Office 365 están retirados. Usa el nodo Microsoft Teams de n8n (con su credencial) o un flujo de Power Automate «cuando se recibe una solicitud de webhook» en lugar del nodo de Slack.

## Seguridad

- La firma es lo único que demuestra que el aviso viene del SOC: no quites la comprobación ni respondas 200 antes de hacerla.
- La URL de n8n debe ser HTTPS con un certificado válido, publicada en Internet en el 443 o el 8443. El SOC no envía a direcciones internas.
- El aviso lleva datos del cliente (equipo, sede, la detección): el ticket y el mensaje heredan esa confidencialidad. Usa un proyecto de Jira y un canal de Slack restringidos.
- Si el secreto se expone, pulsa «Generar un secreto nuevo» en el SOC: el anterior deja de valer y el webhook queda desactivado hasta que pongas el nuevo en n8n y lo vuelvas a probar.

## Qué está probado

`core/test_n8n_recipe.py` ejecuta en Node.js el nodo «Comprobar firma» del flujo exportado, con lo que le da n8n simulado, sobre avisos firmados por `core/chat_webhook.py`:
- acepta un aviso real una vez y marca el reintento como repetido;
- rechaza un cuerpo alterado, un secreto distinto, una marca de tiempo antigua y la falta de secreto;
- responde a la prueba sin ticket;
- comprueba que el flujo es coherente y no lleva ningún secreto.

**No se ha ejecutado dentro de una instancia real de n8n** ni contra Jira o Slack: queda para la primera instalación (punto 6).
