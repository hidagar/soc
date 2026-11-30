# Licencias

Cómo se vende y se controla el uso de una instalación del Centro SOC: licencia firmada de la instalación y módulos por empresa. Código: `core/licensing.py`, `core/license_views.py`, `core/license_keys.py` y las órdenes `licencia_claves` y `licencia_firmar`.

## Qué controla una licencia

- **Titular y caducidad**, con días de gracia (30 por defecto).
- **Módulos** contratados:
  - `equipos`: antivirus, accesos, configuración, integridad y vulnerabilidades de PC y servidores;
  - `cumplimiento`: evidencias NIS2 y ENS;
  - `avisos_chat`: Teams, Telegram, WhatsApp y webhook;
  - `informe_mensual`;
  - `listas_bloqueo`: listas de bloqueo, Q-Feeds y CrowdSec;
  - `vulnerabilidades`: de los firewalls.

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
