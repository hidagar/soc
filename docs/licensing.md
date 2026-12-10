# Licencias

Cómo se vende y se controla el uso de una instalación del Centro SOC: licencia firmada de la instalación y módulos por empresa. Código: `core/licensing.py`, `core/license_views.py`, `core/license_keys.py` y las órdenes `licencia_claves` y `licencia_firmar`.

## Qué controla una licencia

- **Titular y caducidad**, con días de gracia (30 por defecto).
- **Módulos** contratados:
  - `equipos`: antivirus, accesos, configuración, integridad y vulnerabilidades de PC y servidores;
  - `cumplimiento`: evidencias NIS2 y ENS, plan de seguridad y plan de respuesta;
  - `avisos_chat`: Teams, Telegram, WhatsApp y webhook;
  - `informe_mensual`;
  - `listas_bloqueo`: listas de bloqueo, Q-Feeds, CrowdSec, MISP, VirusTotal y barrido de indicadores;
  - `vulnerabilidades`: de los firewalls y superficie de ataque externa.

  El resto va siempre incluido: firewalls, detecciones, incidencias, informe semanal, portal del cliente, solicitudes y multiempresa.
- **Límites:** clientes activos y empresas activas de la instalación (0: sin límite). Además, cada empresa tiene sus cuotas en «Empresas».
- **Instalación** (opcional): el identificador que muestra «Administración › Licencia». Con él, la licencia solo vale en esa instalación.

## Lo que nunca hace

Una licencia caducada o sin un módulo no detiene la recepción de registros, las detecciones, las listas que ya se sirven a los firewalls, los avisos ya configurados ni los informes ya enviados. Un módulo fuera de la licencia, o de los módulos de una empresa, solo oculta sus páginas («Módulo no incluido»). Al caducar, tras la gracia, solo impide añadir clientes y empresas.

En un servidor del comprador, quien es root puede cambiar el código: la licencia es un control contractual y de configuración, no una protección técnica contra el titular del servidor.

## Estados

| Estado | Cuándo | Efecto |
|---|---|---|
| Instalación propia | Sin licencia y sin `SOC_PORTAL_LICENSE_REQUIRED=1` | Todo, sin límites (la instalación de quien vende). |
| Evaluación | Se exige licencia y no hay una válida | Todos los módulos, 2 clientes y ninguna empresa además de la plataforma. |
| Válida | Hasta la fecha de fin | Lo que diga la licencia. Aviso en los últimos 30 días. |
| En gracia | Caducada, dentro de los días de gracia | Igual, con aviso. |
| Caducada | Pasada la gracia | Sigue vigilando; no deja añadir clientes ni empresas. |

`deploy/install.sh` pone `SOC_PORTAL_LICENSE_REQUIRED=1` en las instalaciones nuevas. Las existentes no lo tienen y siguen como «Instalación propia».

## Para quien vende: claves y firma

1. **Una sola vez**, en tu ordenador y no en el servidor:

   ```sh
   python manage.py licencia_claves --salida ~/licencias/clave-privada.pem
   ```

   - Crea la clave privada (0600). Se niega a escribirla dentro del repositorio o encima de otra.
   - Muestra la clave pública. Añádela a `VENDOR_PUBLIC_KEYS` en `core/license_keys.py` en un pull request.
   - Guarda una copia cifrada de la privada fuera del ordenador: sin ella no se pueden renovar licencias.
   - No la subas ni la pegues en chats: quien la tenga puede firmar licencias.
2. **Por cada cliente:**

   ```sh
   python manage.py licencia_firmar --clave ~/licencias/clave-privada.pem --titular "Integrador S.L." \
       --hasta 2027-12-31 --modulos equipos,cumplimiento,informe_mensual --clientes 50 --empresas 5 \
       --instalacion <identificador> --salida integrador-2027.txt
   ```

   Envía el archivo al cliente. Para renovar, firma otra con la nueva fecha; la nueva sustituye a la anterior al subirla.
3. **Cambiar de clave:** añade la nueva a `VENDOR_PUBLIC_KEYS` sin quitar la anterior mientras haya licencias firmadas con ella.

La misma clave firma las [versiones](deployment.md#versiones-firmadas) (`version_publicar`), con otro contexto de firma.

`SOC_PORTAL_LICENSE_PUBLIC_KEYS` (separadas por comas) añade claves públicas desde el entorno, para pruebas o una instalación concreta.

## Para quien opera la instalación

- «Administración › Licencia» (plataforma, `manage_security`, MFA reciente) muestra:
  - el estado, el titular y la fecha;
  - los módulos;
  - el uso frente a los límites;
  - el identificador de la instalación.

  Para subir o renovar la licencia, pega el texto completo. Se comprueba la firma antes de guardarlo; si no vale, no cambia nada. Todo queda en la auditoría (`license.updated` o `license.rejected`).
- «Administración › Empresas» elige qué módulos de la licencia usa cada empresa. Todos marcados equivale a «los que traiga la licencia», también los que se añadan al renovar.

## Panel central de instalaciones

Solo en la instalación de quien vende: `SOC_PORTAL_VENDOR=1` en `/etc/soc-portal/portal.env`. Aparece «Administración › Instalaciones» (plataforma, `manage_security`; MFA reciente para firmar y crear tokens). Código: `core/central.py`, `core/central_client.py`.

- **Registro:** cada instalación vendida con su nombre, titular, contacto, identificador e historial de licencias emitidas, que se pueden descargar.
- **Emitir o renovar una licencia:**
  - Con `SOC_PORTAL_VENDOR_KEY_FILE` (ruta de la clave privada en el servidor, 0600, legible por `socportal`), «Firmar y guardar» la firma en el panel.
  - Sin ella, «Preparar la orden de firma» muestra el `licencia_firmar` exacto para tu ordenador y después se registra el texto pegado, tras comprobar la firma y que sea de esa instalación.
  - Tener la clave en el servidor es más cómodo, pero quien controle ese servidor podría firmar licencias.
- **Informe diario (opcional):**
  - «Crear el token del informe» lo muestra una sola vez; el panel guarda solo su huella.
  - En la instalación vendida, `SOC_PORTAL_CENTRAL_URL=https://<tu SOC>/central/informe/` y `SOC_PORTAL_CENTRAL_TOKEN=<token>`. Una vez al día envía su identificador, versión, estado e identificador de la licencia, y cuántos clientes, empresas y usuarios del SOC activos tiene. Nunca nombres ni datos de clientes.
  - El primer informe liga el token a esa instalación: el mismo token desde otra devuelve 409. Una instalación desactivada no se acepta (401).
- **Renovación automática:** la respuesta trae la licencia más reciente emitida para esa instalación si no es la que ya tiene. La instalación la comprueba (firma del fabricante y que sea suya) antes de guardarla; si no vale, la ignora y lo muestra en «Administración › Licencia».
- El panel señala las licencias que caducan en 30 días y las instalaciones con más de 3 días sin informar.
