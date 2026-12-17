# Ingesta y significado de las confirmaciones

## Dos recorridos coexistentes

1. **Existente:** firewall → Syslog UDP 5514 → manager principal → Filebeat/indexador → lector local/reconciliación del portal.
2. **HTTPS opcional:** firewall → UDP LAN 5515 → relay con SQLite → HTTPS por canal → bandeja cifrada → motor Wazuh privado → archivo nativo → índice → proyección del portal.

**Con Wazuh 5** (`SOC_WAZUH_VERSION=5`, [migración](specs/m22-migracion-wazuh-5.md), 22.3), el primer recorrido cambia de receptor y no de puerto: firewall → Syslog UDP 5514 → **rsyslog** → `/var/log/remote/<IP>.log` → agente 5.x del servidor → gestor → indexador. Las sedes, el DNAT y la regla de la VPN no cambian. Ver [entrada Syslog con Wazuh 5](#entrada-syslog-con-wazuh-5).

El segundo permite cambiar IP pública sin usarla como identidad. **No está disponible con Wazuh 5** ([entrega HTTPS](entrega-wazuh-https.md)). Requiere un reenviador/emisor compatible; no convierte automáticamente un firewall Syslog en cliente HTTPS. El piloto en sede está pendiente.

## Entrada Syslog con Wazuh 5

El gestor de Wazuh 5 no recibe Syslog. `core/wazuh5_syslog.py` genera `/etc/rsyslog.d/60-soc-remoto.conf` y lo aplica el mismo trabajo root de siempre (`sync_wazuh_sources`, cada minuto) en lugar de `<allowed-ips>`:

- **Identidad:** un archivo por IP de red del emisor (`%fromhost-ip%`), que Wazuh guarda en `wazuh.protocol.location` y `wazuh5.sender` convierte en la IP. El nombre que dice el mensaje no cuenta (invariante 2).
- **Emisores:** solo se escribe lo que llega de una IP registrada; el resto se descarta sin crear archivos. Como `<allowed-ips>`, la lista solo crece.
- **Aplicación:** se valida toda la configuración con `rsyslogd -N1`, se reinicia rsyslog solo si cambia y, ante un fallo, se restaura la anterior. El receptor queda listo (`receiver_ready`) solo con rsyslog y el agente activos y el agente leyendo `/var/log/remote/*.log`.
- **La línea:** fecha, equipo, programa y mensaje, como la recibía Wazuh 4, con los caracteres de control escapados (un salto de línea no crea un segundo evento) y hasta 64 KB. Dos adaptaciones que piden los decodificadores estándar: el EVE de Suricata sin cabecera y filterlog con la cabecera RFC 5424 completa. Lo que llega en RFC 5424 se escribe con la cabecera clásica.
- **Agente:** `only-future-events` en `no`, para seguir cada archivo desde donde lo dejó al reiniciarse. Con el valor por defecto, lo escrito mientras está parado se pierde.
- **Rotación:** diaria, con HUP a rsyslog. Sin el HUP, rsyslog sigue escribiendo en el archivo rotado, que el agente ya no lee.
- **Preparación del servidor:** `deploy/wazuh5/ingesta/preparar_ingesta.sh --comprobar|--aplicar` crea `/var/log/remote` (syslog:adm, 0750), instala la rotación y añade la lectura al agente. No escribe la lista de emisores.
- **Verificación del asistente:** sin `alerts.json`, lee del indexador los eventos del archivo del emisor desde el inicio de la verificación. Solo acredita un evento clasificado por su integración, nunca el Syslog genérico (`wazuh-core`), y una respuesta incompleta es un error.

Límites comprobados en el laboratorio:
- Un archivo nuevo se descubre en la siguiente revisión del agente (alrededor de un minuto) y se lee desde el principio. Si se rotara antes, lo de ese minuto se perdería; con la rotación diaria no ocurre.
- Si el agente está parado durante una rotación, no lee lo que quedó en el archivo rotado.

```mermaid
sequenceDiagram
  participant R as Relay
  participant P as Portal
  participant D as Bandeja SQL
  participant W as Wazuh privado
  participant I as Indexador
  R->>P: UUID de lote + mensajes + Bearer
  P->>D: Guardar cifrado y digest en transacción
  P-->>R: 202 con confirmación durable
  Note over R: Retirar lote solo tras verificar respuesta
  P->>W: Worker envía frame con UID estable
  W-->>P: Archivo nativo; fsync antes de ACK SQL
  alt Alerta de nivel 3 o superior
    P->>I: create con ID estable
    P->>I: mget y comparación del documento
    P->>D: Evidencia, contador y confirmación idempotentes
  else Sin alerta
    P->>D: Procesado sin inventar amenaza
  end
```

## Contrato del receptor

`POST /ingest/<uuid:channel_id>/`, HTTPS obligatorio, `Authorization: Bearer <clave del canal>`, `Content-Type: application/json`.

Ejemplo de estructura, **no una orden de inyección en producción**:

```json
{"batch_id":"00000000-0000-4000-8000-000000000001","messages":["mensaje de laboratorio"]}
```

Entre 1 y 32 mensajes por lote; una línea UTF-8 de hasta 8192 bytes por mensaje, controles limitados, cuerpo de hasta 128 KiB. Límite por canal: 200 lotes/minuto y 10 MiB/minuto. Cola pendiente: hasta 64 MiB por canal y 256 MiB globales de payload contabilizado. Son límites de admisión, no SLA de rendimiento.

| Resultado | Significado |
|---|---|
| 202 | Persistencia cifrada; validar `persisted`, UUID, digest y cantidad. No basta el status. |
| 202 duplicate | UUID/digest ya conocido; no crear otro lote. |
| 400 | HTTPS/cuerpo/formato inválido; corregir origen. |
| 401 | Canal/token no autorizado, revocado o fuera de ámbito. |
| 409 | UUID reutilizado con otro contenido; no cambiar payload pendiente. |
| 429 | Cuota temporal; conservar lote y esperar. |
| 503 | Receptor no preparado o cola sin capacidad; conservar y revisar. |
| 405 / 413 | Método/cuerpo fuera del contrato. |

El digest es SHA-256 del JSON compacto de la lista (`ensure_ascii=False`, separadores `,` y `:`). El relay conserva UUID tras una respuesta perdida. `wazuh_processed` cambia tras cerrar la confirmación; `wazuh_verified` permanece separado y no acredita una prueba de detección.

## Motor privado y deduplicación

`wazuh_delivery.py` deriva UID de canal/lote/digest/posición, reemplaza encabezado de transporte y conserva programa/cuerpo en formatos ensayados. No se presume soporte para todo Syslog: RFC5424/desconocidos se conservan opacos hasta disponer de adaptador contrastado.

Una línea completa pero corrupta del archivo nativo (p. ej. tras un fallo de analysisd) se cuenta (`corrupt_lines`), se salta y se avisa en «Salud del SOC» (`platform:native-archive-corrupt`); saltarla no confirma nada. Antes bloqueaba todos los acuses siguientes del archivo. Una línea sin terminar sigue deteniendo la lectura: el motor puede estar escribiéndola. El archivo se sincroniza (fsync) una vez por lectura y solo se procesan los bytes anteriores a esa sincronización.

El recibo nativo debe coincidir en alias, marcador y huella. El lector soporta rotación/compresión y comprueba generación antes de saltarse bytes. Congela el primer resultado confirmado. Alertas: documento `soc-relay-<uid>` con create y verificación; pipeline privado con fechas precisas y errores explícitos. `projected_at` y la transacción evitan doble contribución al portal.

## Cortes, limpieza y límites

Ocho intentos sin confirmación llevan a revisión; no se borran pendientes. Solo cuentan los envíos que salieron: con el motor local caído, el mensaje se reintenta cada minuto sin gastar intentos (antes, unos 45 minutos de caída dejaban todo «fallido»). Publicación al índice espera al menos 60 segundos ante incertidumbre. Perfil cambiado obliga a verificar/sincronizar reglas/binarios. Archivos privados cerrados: 24 h; cuerpos confirmados y alertas cifradas indexadas: siete días. Marcas de deduplicación permanecen. Pausa por logs privados >512 MiB o espacio libre <15 %, con mínimo de seguridad.

La ejecución interna de Wazuh es al menos una vez: un reenvío ambiguo puede afectar correlación interna. El documento/proyección estable no debe duplicarse. El primer salto UDP sigue sin garantía. Recibos v1 conservan revisión de envíos ambiguos; no inventar un ACK retroactivo.

## Lector local y avisos urgentes

`read_receipts` ingiere `alerts.json` en bloques de 200 eventos: cada bloque confirma sus evidencias y la posición del final de su última línea en la misma transacción, con un máximo de 100 s por ejecución. Antes, 3000 eventos en una sola transacción retenían el escritor de SQLite decenas de segundos y un corte repetía el lote indefinidamente. **Con Wazuh 5** no hay `alerts.json`: `read_indexed_receipts` lee `wazuh-events-v5-*` por ventanas de tiempo, con orden estable y cursor guardado en la misma transacción que la ingesta. Cada evento va con su finding, así que la evidencia lleva el nivel de la regla y es una sola. Deja un margen de 5 minutos, porque los detectores crean los findings uno o dos minutos después y un evento indexado tarde tiene que estar ya visible. Índices compuestos para la agrupación de episodios, los agregados de cada caso, la proyección pendiente y la búsqueda por `wazuh_id` (migración 0057).

La exploración urgente prepara el inventario de cada fuente (puede consultar la nube de UniFi) antes de reservar el escritor y solo carga las evidencias de los eventos de la página.

Los informes semanales se recopilan y envían cliente a cliente: el envío llega dentro de la vigencia de 15 minutos de su recopilación y el fallo de un cliente no detiene a los demás (el trabajo termina con error y los nombra).

Más detalle: [entrega 3B](entrega-wazuh-https.md), [relay](../deploy/relay/LEEME.md), `test_wazuh_delivery`, `test_durable_operations` y `test_native_pipeline`.
