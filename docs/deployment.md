# Despliegue y reversión

## Estado

Hay integración continua de comprobaciones (`.github/workflows/ci.yml`), pero no despliegue continuo ni reconstrucción de toda la infraestructura demostrada solo con `deploy/install.sh`. Prepara aplicación, venv, entorno, Nginx local y algunos servicios; contiene rutas/direcciones de la instalación original. Wazuh, indexador, SSO/proxy, credenciales, objetos y backups tienen requisitos adicionales. Versionar la entrega completa es bloque 4. Un push no despliega.

## Staging

1. Seleccionar commit/branch y árbol limpio. No desplegar un directorio con datos/cambios sin revisar.
2. Revisar Python/SO y rutas/IP/puertos del instalador. DNS, HTTPS, cabeceras y CA; solo puertos necesarios.
3. Secretos propios del entorno; reader separado de admin mTLS. Código root y escritura web solo en su zona de datos.
4. Pruebas, migraciones `--check`, renders y aislamiento; verificar recuperación de la versión anterior.
5. Manifiesto: commit, dependencias, esquema, reglas, unidades y objetos Wazuh. Aún no se genera completo automáticamente.

## Instalación completa

Para una VM nueva (Ubuntu 22.04 o 24.04, Debian 12), `deploy/instalar_soc.sh` encadena los scripts del repositorio en orden. Primero, sin cambiar nada:

```sh
sudo deploy/instalar_soc.sh --plan --direccion 10.0.0.5 --dominio soc.empresa.es --wazuh --crowdsec --antivirus
```

`--zona` fija la zona horaria de la instalación (por defecto `Europe/Madrid`; también se elige en el asistente de primer arranque). Muestra los pasos y lo que impide instalar (sistema no probado, memoria —8 GB con Wazuh—, disco —50 GB con Wazuh—, checkout con cambios o un portal ya instalado). Después, lo mismo con `--instalar`:

1. **Wazuh** (`--wazuh`): descarga el asistente oficial de la versión fijada (`SOC_WAZUH_VERSION`, por defecto 4.14, la rama de producción; Wazuh 5 no es compatible con el Centro SOC: [evaluación](wazuh-5.md)) desde packages.wazuh.com, muestra su huella SHA-256 y pide confirmarla antes de ejecutarlo (`-a`: gestor, indexador y panel en esta VM, el panel en el 443). Las contraseñas que genera quedan en `/root/wazuh-install-files.tar` (solo root) y no se muestran. Después, las reglas del SOC (`configurar_defender.sh --reglas`). Si Wazuh ya está, no lo reinstala.
2. **Portal**: `deploy/install.sh` con la IP, el puerto (8443 por defecto) y el nombre público. Con Wazuh presente instala también los trabajos que dependen de él.
3. **Lector del indexador** (`--wazuh`): `deploy/wazuh/crear_lector_indexador.sh --aplicar` crea el usuario `soc_portal_reader`, de solo lectura de `wazuh-alerts-*` y `wazuh-states-vulnerabilities-*`, con contraseña aleatoria que no se muestra, y `/etc/soc-portal/indexer-reader.json` (root:socportal, 0640). Si el archivo existe, no cambia nada.
4. **CrowdSec** (`--crowdsec`): repositorio oficial (con su huella), paquete `crowdsec` y `configurar_crowdsec_privado.sh --aplicar`.
5. **DNS del SOC** (`--dns`): `configurar_dns_soc.sh --instalar` (Unbound solo en la VPN de sedes).
6. **Antivirus de adjuntos** (`--antivirus`): `configurar_antivirus.sh` (ClamAV).

Al terminar, abrir `https://<nombre o IP>:8443/primer-arranque/` con el código de `sudo cat /etc/soc-portal/setup-token`: crea el administrador (superusuario y gestor de la plataforma) y la marca; al entrar se configura el MFA. Después, «Administración › Primeros pasos» comprueba correo, URL de informes, lectura del indexador, copias, ancla, monitor exterior, antivirus y el primer cliente. El registro del instalador (sin secretos) queda en `/var/log/soc-instalador.log`.

No hace: certificado válido (el del portal es autofirmado), el motor HTTPS de Wazuh (`install_https_engine.sh`), el proxy SSO de Wazuh por nombre (`configurar_wazuh_nginx.sh`), la VPN de sedes, ni restaurar datos. Probado con `--plan` y pruebas de los scripts; la instalación real en una VM limpia está pendiente de ensayo.

## Versiones firmadas

Para las instalaciones vendidas, que no tienen acceso al repositorio. La versión del producto está en el archivo `VERSION` (AAAA.MM.N), que se instala con el código (`core/updates.py`).

**Publicar (quien vende),** en el checkout Git, con `VERSION` cambiado y confirmado:

```sh
python manage.py version_publicar --clave ~/licencias/clave-privada.pem --numero 2026.12.1 \
    --notas "Resumen de la versión" [--seguridad] --url-base https://descargas.ejemplo.es/soc/ --salida dist/
```

- `soc-2026.12.1.tar.gz`: el código del commit (lo mismo que instala `update.sh`).
- `soc-2026.12.1.manifest`: versión, commit, SHA-256, tamaño, fecha, notas y si es de seguridad, firmado con la misma clave que las licencias. Un contexto distinto impide que una firma de licencia valga como versión.
- `ultima.manifest`: el mismo, con la dirección del paquete. Se sube a la web de descargas después del paquete y su manifiesto.

**Aviso en cada instalación:** con `SOC_PORTAL_UPDATE_URL` (la dirección de `ultima.manifest`), el trabajo «Comprobación de versiones» la descarga una vez al día por HTTPS verificado, sin redirecciones y con 64 KB como máximo, y comprueba la firma. Si hay una versión posterior, la plataforma ve un aviso (más fuerte si es de seguridad) y «Administración › Actualizaciones» muestra las notas y los comandos. Nunca descarga ni instala el paquete por su cuenta.

**Instalar (en el servidor, como root):**

```sh
sudo /srv/soc-portal/deploy/update.sh --paquete /var/tmp/soc-2026.12.1.tar.gz
```

Busca el manifiesto junto al paquete (o `--manifiesto`). Antes de parar nada, comprueba cuatro cosas:
- la firma, con las claves del código **ya instalado**, nunca con las del paquete;
- la huella y el tamaño;
- que el paquete contiene la versión de su manifiesto;
- que no es anterior a la instalada (`--permitir-anterior` para forzarlo; mejor `--rollback`).

Después sigue el procedimiento de siempre: copia, migración, comprobación y reversión con `--rollback`.

Requisitos:
- la clave pública del fabricante en `core/license_keys.py` de la versión instalada;
- una versión instalada que ya incluya `version_verificar` (desde 2026.11.30).

La primera instalación de un comprador se verifica con la huella SHA-256 que publique el fabricante, porque aún no hay código instalado con el que comprobar la firma. La instalación propia, desde Git, sigue con `update.sh` sin `--paquete`. Ensayado con pruebas de las órdenes y de la verificación; el modo `--paquete` de `update.sh` está pendiente de ensayo en un servidor.

## Instalación de demostración

Para enseñar el producto sin datos reales: una VM aparte, nunca la de producción.

```sh
sudo deploy/instalar_soc.sh --instalar --direccion 10.0.0.9 --demo
```

- `--demo` escribe `SOC_PORTAL_DEMO=1` en el entorno (y no exige licencia). El panel, el portal del cliente y la página de acceso muestran «Demostración: datos ficticios». No sale nada: el correo y los avisos por Teams, Telegram, WhatsApp y webhook fallan con «Instalación de demostración» (`core/demo.py`).
- Tras el primer arranque, `manage.py demo_datos --crear` (el resumen del instalador muestra el comando completo) crea:
  - cuatro clientes ficticios de la plataforma y una segunda empresa («Seguridad Demo MSSP») con su cliente;
  - firewalls OPNsense, UniFi y Hillstone, con entre 40 y 90 detecciones cada uno repartidas en los últimos días (`--dias`, 14 por defecto) e IPs de documentación (RFC 5737);
  - incidencias abiertas y resueltas, solicitudes, avisos urgentes y cuatro equipos con antivirus y una detección contenida;
  - las cuentas `demo-analista`, `demo-cliente`, `demo-mssp` y `demo-mssp-cliente` (`@demo.test`). Sus contraseñas se muestran una sola vez y entran con MFA como cualquier cuenta.
- `demo_datos --borrar` quita solo lo que creó (y cualquier cliente con código `demo-…`); `--ver` lo resume.
- Sin `SOC_PORTAL_DEMO=1`, `demo_datos` se niega: no mezcla datos ficticios con los de una instalación real.

Los informes semanales necesitan el indexador y no se generan con estos datos.

## Instalación base

El script root cambia el host: leerlo completo y no usarlo para actualizar (para eso, `update.sh`). Ya no crea un administrador con nombre fijo: deja el código de primer arranque en `/etc/soc-portal/setup-token` (solo root) y su huella en `SOC_PORTAL_SETUP_TOKEN_HASH`; el administrador se crea en `/primer-arranque/` ([seguridad](security.md#primer-arranque)).

```sh
sudo SOC_INSTALL_ADDRESS=10.0.0.5 SOC_INSTALL_PORT=8443 deploy/install.sh /ruta/del/checkout
```

`SOC_INSTALL_ADDRESS` y `SOC_INSTALL_PORT` (por defecto `172.20.10.20` y `8443`, la VM original) fijan la escucha de Nginx, el certificado autofirmado, `ALLOWED_HOSTS`, `CSRF_ORIGINS` y `SOC_PUBLIC_ORIGIN`; `SOC_INSTALL_DOMAIN` (opcional) añade el nombre público a todo ello; `SOC_INSTALL_PYTHON_PACKAGE` el paquete de venv (`python3.14-venv`). Si el origen es un checkout Git limpio instala exactamente su commit y lo registra en `.deployed-commit`, como `update.sh`; con una carpeta copiada mantiene el comportamiento anterior.

Ensayado en un contenedor limpio (Ubuntu, Python 3.13, systemd simulado, sin Wazuh): instalación en 22 s, login y estáticos por HTTPS a través de Nginx, administrador inicial válido y `update.sh` operativo sobre la instalación nueva. No instala Wazuh, el indexador, el motor HTTPS, el proxy SSO ni las unidades de trabajos si falta `/var/ossec`; tampoco restaura datos.

`deploy/wazuh/install_https_engine.sh` requiere entorno protegido, Wazuh/indexador locales y mTLS root. Servicios privados parados antes de sustituir el perfil. No instala todo Wazuh.

## Actualización existente

`deploy/update.sh` automatiza los pasos siguientes para una instalación ya creada con `install.sh`. Se ejecuta como root desde un checkout Git limpio en el servidor:

```sh
cd /ruta/del/checkout && git pull
sudo deploy/update.sh                      # muestra cambios y pide confirmación
sudo deploy/update.sh --rollback /var/backups/soc-portal/<copia>
```

1. Toma el código del commit (`git archive`), nunca de archivos sin commit, y rechaza un checkout con cambios. Avisa si la rama no es `main` o no coincide con `origin`.
2. Antes de tocar producción ejecuta `manage.py check` y `makemigrations --check` sobre ese commit en un directorio temporal. Muestra versión instalada, commits, migraciones nuevas, cambios de dependencias y unidades systemd que difieran de las instaladas.
3. Comprueba que hay espacio para la copia (unas tres veces la base más 300 MiB) antes de parar nada. Para los timers `soc-*` activos, espera a que terminen los trabajos en curso y para `soc-portal`. No para `soc-wazuh-https` ni `soc-wazuh-https-db`.
4. Copia en `/var/backups/soc-portal/<fecha>-<commit>/`: base SQLite con la API backup e `integrity_check`, código instalado, commit, timers activos y huellas SHA-256 de las claves de cifrado (`key-fingerprints.txt`, nunca las claves). Conserva las 10 copias más recientes.
5. Sustituye el código, instala dependencias si cambian, migra, ejecuta collectstatic y `check`, registra el commit en `/srv/soc-portal/.deployed-commit`, rearranca exactamente los timers que estaban activos y comprueba que el login responde HTTP 200.
6. Si falla antes de sustituir el código (espera de trabajos, copia, espacio), vuelve a arrancar el portal y los timers: no ha cambiado nada. Si falla después, se detiene con servicios parados e indica la orden de reversión. `--rollback` comprueba antes de parar nada que la copia es legible (`pg_restore --list` o `integrity_check`) y que las claves con que se hizo siguen configuradas (si falta alguna se niega; `--ignore-keys` lo fuerza), guarda el estado actual y restaura código, base, estáticos y timers de la copia; se pierden los datos escritos después de esa copia. Al terminar comprueba, sin escribir, que los secretos se descifran (`rotate_encryption_keys`).

El archivo de entorno se lee con `deploy/envfile.py`, con las reglas de `EnvironmentFile` de systemd: un `$` o un espacio en una contraseña son texto, como para el portal. `requirements-postgresql.txt` forma parte del código desplegado y se instala con PostgreSQL.

Con `SOC_PORTAL_DB_ENGINE=postgresql` la copia usa `pg_dump` y la reversión restaura la base antes que el código y en una sola transacción ([base de datos](database.md)); requiere `postgresql-client`. El SQL de restauración se genera completo en la carpeta de la copia antes de tocar la base: con una copia truncada, la base queda como estaba (comprobado con PostgreSQL 16; antes, la tubería confirmaba una restauración parcial).

Límites: no instala ni modifica unidades systemd, Nginx, Wazuh, el perfil del motor HTTPS, secretos ni índices; si una entrega los cambia, aplicar los pasos manuales siguientes. La copia no sustituye la copia de VM ni la de `recovery.py`. Probado en una instalación simulada (systemd simulado) con despliegue, migración nueva, migración fallida, commit con error y reversión, y desplegado en la VM el 20/10/2026 (véase [traspaso](handoff.md)). La reversión aún no se ha ensayado en la VM.

Pasos manuales equivalentes o adicionales:

1. Copia consistente SQLite mediante API backup, código/configuración/secretos protegidos y snapshot del índice cuando proceda. No copiar una base viva ignorando WAL/journal.
2. Identificar timers/escritores; detener los afectados y coordinar ventana del portal.
3. Instalar código con permisos; migrar con usuario/entorno adecuados; collectstatic y check.
4. Verificar unidades/perfil incluidos en entrega; daemon-reload; dependencias, servicios y timers.
5. Cotejar archivos/versión, esquema y éxito de tareas. Probar HTTPS/scope; no inyectar amenazas ficticias en clientes.
6. Registrar respaldo privado y aceptación. `active` no acredita recepción.

## Actualizar Wazuh dentro de 4.14

`deploy/wazuh/actualizar_4_14.sh` actualiza indexador, gestor, panel y Filebeat a la última 4.14 (por defecto 4.14.11) en un servidor de un solo nodo. Sigue la guía oficial de Wazuh, con estas diferencias para nuestra instalación:
- consulta el indexador con el certificado de administración y su CA, sin contraseña y sin `-k`;
- antes de parar nada, comprueba que la copia de la seguridad del indexador contiene todos los usuarios, roles y asignaciones que hay ahora (el lector del SOC se crea por la API y solo vive en el índice), y después de actualizar, que siguen todos;
- para el motor HTTPS privado del SOC, que usa el `wazuh-analysisd` que se sustituye. Si estaba activo, al final sincroniza su perfil con el gestor nuevo (`install_https_engine.sh`: reglas, `internal_options.conf` y binarios copiados) y comprueba que arranca; si no arranca, lo avisa y termina con error sin deshacer la actualización;
- conserva los archivos de configuración (los nuevos de los paquetes quedan como `.dpkg-dist` y los lista al final);
- al terminar, desactiva el repositorio de Wazuh y bloquea los paquetes (`apt-mark hold`), para que un `apt upgrade` no los toque;
- se para en el primer error y, si Wazuh quedó parado, intenta arrancarlo todo;
- nunca actualiza a Wazuh 5 ([evaluación](wazuh-5.md)).

Antes: snapshot de la VM (la única vuelta atrás del indexador) y una copia verificada en «Copias y recuperación» (botón «Crear copia interna y comprobar integridad»; `soc-backup.service` solo procesa las copias en cola). Como root, desde el checkout del servidor:

```sh
cd /home/ibred/soc && runuser -u ibred -- git fetch origin
bash <(runuser -u ibred -- git show origin/main:deploy/wazuh/actualizar_4_14.sh) --comprobar   # no cambia nada
bash <(runuser -u ibred -- git show origin/main:deploy/wazuh/actualizar_4_14.sh) --aplicar
```

Pide escribir `ACTUALIZAR` antes de parar Wazuh y deja un registro y las copias en `/root/wazuh-4.14.11/`. Wazuh estará parado entre 15 y 30 minutos. Probado con un servidor simulado (`core/test_wazuh_upgrade_script.py`) y **ejecutado en producción el 17/12/2026** (4.14.8 → 4.14.11): copia con los 71 usuarios, roles y asignaciones, seguridad igual después, clúster en verde y ningún `.dpkg-dist` pendiente. Esa primera versión del script no sincronizaba el perfil del motor HTTPS: `wazuh-analysisd` 4.14.11 no arrancaba con el `internal_options.conf` de 4.14.8 (`Definition not found for: 'analysisd.rule_tree_memory_warning'`) y la entrega quedó en pausa, sin perder mensajes. Se resolvió con `install_https_engine.sh` y el script ya lo hace solo. Para otra corrección de 4.14, `SOC_WAZUH_OBJETIVO=4.14.N-1` delante del comando.

## IP real detrás de otro proxy

Si el portal se publica a través de otro Nginx (en la instalación actual, el Nginx público 172.20.10.112), el Nginx local ve siempre la IP de ese proxy. Entonces el límite de intentos por IP trata a todo internet como un solo usuario y la auditoría no ve el origen. «Salud del SOC» lo avisa (`platform:real-ip`) cuando todos los accesos de una semana llegan desde una única IP interna.

1. En el proxy público, dentro del bloque que publica el SOC: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` y recargar.
2. En la VM del SOC: `sudo deploy/configurar_ip_real.sh 172.20.10.112`. Escribe `/etc/nginx/conf.d/soc-real-ip.conf` (`set_real_ip_from` solo para esa IP), comprueba `nginx -t` y recarga; si la comprobación falla, restaura el archivo anterior. Solo admite IPs o redes privadas de /24 o menos. `--ver` muestra la configuración y `--quitar` la retira.
3. Comprobar que aparecen IPs públicas en `/var/log/nginx/access.log`. El aviso se resuelve con el primer acceso desde una IP pública.

`update.sh` no modifica Nginx: este paso se hace una vez y se conserva entre actualizaciones.

## Registros sin secretos de URL

Una sola vez en las instalaciones anteriores a octubre de 2026, después de desplegar con `update.sh` (que avisa mientras falte):

```sh
sudo deploy/configurar_registros.sh          # --ver muestra el estado; --quitar lo deshace
```

1. Instala `/etc/nginx/conf.d/soc-log-redaction.conf` y añade `access_log /var/log/nginx/access.log soc_redacted;` al servidor del portal. Comprueba `nginx -t`; si falla, restaura lo anterior sin recargar.
2. Añade `/etc/systemd/system/soc-portal.service.d/gunicorn.conf`, que arranca gunicorn con `deploy/gunicorn.conf.py` (sin registro de accesos). Reinicia el portal y comprueba que el login responde; si no, deshace el cambio.

Desde entonces, las opciones de gunicorn viajan con el código y `update.sh` las actualiza. `install.sh` ya instala así las instalaciones nuevas. Motivo y alcance: [seguridad](security.md#secretos-en-url-y-registros).

## SSO del panel con Wazuh 5

Con Wazuh 4 se configuró a mano en producción. En Wazuh 5 viene desactivado ([migración](specs/m22-migracion-wazuh-5.md), 22.6). En la VM nueva, como root y por este orden:
1. `manage.py wazuh5_sso --aplicar`.
   - Crea, si falta, la clave con la que el portal firma el JWT del SSO (`/etc/soc-portal/wazuh-jwt.key`, ECDSA P-256, root:socportal 0640).
   - Crea por la API los roles `soc_portal_scoped` (cliente) y `soc_portal_global` (SOC con acceso global: índices de Wazuh y espacio global del panel), con sus asignaciones.
   - Carga con `securityadmin.sh`, porque la API no deja cambiarlos, el dominio JWT con la clave pública del portal y la multitenencia, y desactiva la autenticación por proxy ([M23](specs/m23-separacion-portal-wazuh.md), S.6).
   - `--comprobar` dice qué falta.
2. Copiar `deploy/wazuh5/sso/opensearch_dashboards_sso.yml.example` a `/etc/wazuh-dashboard/opensearch_dashboards_sso.yml` (root:wazuh-dashboard, 0640) y `wazuh-dashboard-sso.service` a `/etc/systemd/system/`. Después, `systemctl enable --now wazuh-dashboard-sso`. Escucha solo en `127.0.0.1:5602` y en modo JWT: la identidad es el token que firma el portal y Nginx pasa como `Authorization`.
3. Las rutas de Nginx, como en Wazuh 4 (abajo).

Con el portal y Wazuh en dos máquinas ([M23](specs/m23-separacion-portal-wazuh.md), S.3), la instancia SSO escucha solo en la IP privada de la VM de Wazuh y el Nginx del portal la publica en `/wazuh/` con TLS verificado. Lo preparan `proteger_red.sh` y `preparar_portal.sh` (abajo, «Servicio del SOC en la VM de Wazuh»).

Probado en el laboratorio de Wazuh 5.0.0, con JWT (S.6):
- **Tokens del portal:** un usuario de cliente solo ve su panel, y el usuario global del SOC ve los paneles del espacio global.
- **Rechazos:** un token caducado, de otra clave o de otro emisor recibe 401, y las cabeceras del proxy de antes también.
- **Verificación de aislamiento:** pasa completa con el token de verificación.

La unidad de systemd no se ha probado: el laboratorio es de contenedores. Wazuh 4 sigue con su configuración manual y las cabeceras de siempre.

## Traslado del portal a una VM nueva

Para el cambio a dos máquinas ([M23](specs/m23-separacion-portal-wazuh.md), S.5a), el portal se monta desde cero en una VM nueva (172.20.10.21) con los datos de `socibred`. `manage.py trasladar_portal` (root) lleva en un archivo cifrado con la clave de copias:
- la base;
- `/etc/soc-portal`, con `portal.env` y sus claves;
- las copias cifradas de los firewalls;
- los datos de los flujos;
- la clave pública de la VPN.

No lleva Wazuh 4 ni su histórico. Tampoco la clave privada de la VPN (`/etc/wireguard/wg-soc.key`), que se copia aparte a la VM de Wazuh. El sitio de Nginx va solo como referencia.

Requisito: en `socibred`, el código con este comando, desplegado con `update.sh`; en la VM nueva, el mismo o uno más nuevo (si es más antiguo, la importación se niega). Se ensaya tantas veces como haga falta:
1. **VM nueva:** `sudo deploy/instalar_soc.sh --instalar --direccion 172.20.10.21 --dominio NOMBRE_PÚBLICO`, sin `--wazuh`. Copiar de `socibred` la clave de copias como `/etc/soc-portal/recovery.key` (root, 0600), de root a root. Nunca por el chat ni por el repositorio.
2. **`socibred`:** `sudo bash -c 'eval "$(python3 /srv/soc-portal/deploy/envfile.py --shell /etc/soc-portal/portal.env)"; cd /srv/soc-portal && /opt/soc-portal-venv/bin/python manage.py trasladar_portal --exportar'`. No para nada. Deja el archivo en `/var/lib/soc-recovery/traslado/` (0600) y dice cuántos archivos y migraciones lleva y qué temporizadores estaban activos. No muestra su contenido.
3. **VM nueva**, con el mismo entorno cargado, de este modo:
   - `manage.py trasladar_portal --comprobar ARCHIVO` descifra y comprueba huellas e integridad de la base, sin cambiar nada;
   - `manage.py trasladar_portal --importar ARCHIVO`, más `--sustituir` si la base ya tiene usuarios (el del primer arranque, o un ensayo anterior).
4. **Qué hace la importación:**
   - para el portal, sus trabajos y los temporizadores, y guarda lo que había en `/var/lib/soc-recovery/traslado/antes-*`;
   - instala base, configuración y datos. `portal.env` es el de origen, con `SOC_WAZUH_VERSION=5` y los nombres admitidos de las dos máquinas;
   - aplica las migraciones e instala desde el repositorio las unidades de los trabajos del portal. Hasta ahora ningún script las instalaba en una máquina sin Wazuh local;
   - **las deja paradas**, para que no salga nada (correos, avisos ni cambios en firewalls) hasta la ventana del cambio, y anota en `/etc/soc-portal/temporizadores-cambio` las que se activarán entonces;
   - después, `manage.py comprobar_restauracion`.
5. **Mientras tanto, no operar desde la VM nueva:** sus datos son una copia y una acción contra un firewall saldría de verdad.

**En la ventana del cambio** (S.5c):
- en `socibred`, `trasladar_portal --exportar --final`, que antes para y desactiva el portal y sus trabajos y anota sus temporizadores en `/var/lib/soc-recovery/traslado/temporizadores-origen`;
- en la VM nueva, `--importar ARCHIVO --sustituir`.

**Vuelta atrás:** en `socibred`, `systemctl enable --now soc-portal $(cat /var/lib/soc-recovery/traslado/temporizadores-origen)`.

**Comprobar a mano tras importar:** el sitio de Nginx del origen (referencia en el archivo), y la clave de licencia si `SOC_PORTAL_VENDOR_KEY_FILE` apunta fuera de `/etc/soc-portal`, que no se lleva.

**Probado** con dos bases SQLite reales (origen con datos y destino recién instalado, con otra `SECRET_KEY` y un usuario de primer arranque):
- la primera importación se niega sin `--sustituir`; con él, el destino queda con los clientes y usuarios del origen y sin migraciones pendientes;
- `comprobar_restauracion` da la cadena de auditoría íntegra con la `SECRET_KEY` de origen;
- no se activa ningún temporizador, y los paneles de Wazuh no se llevan.

Sin probar en dos VM reales con systemd.

## VM de Wazuh 5 desde cero

Para el cambio a dos máquinas ([M23](specs/m23-separacion-portal-wazuh.md), S.5b). La VM se monta ya con su IP final, 172.20.10.20, en una **red aislada de Proxmox**, porque `socibred` la conserva hasta la ventana. Los certificados y la escucha del indexador quedan atados a esa IP, así que no hay que reinstalar ni rehacer certificados al pasar a producción.

1. **Proxmox (el usuario):**
   - un puente sin tarjeta física (p. ej. `vmbr-soc`) para la red aislada;
   - la VM de Wazuh (Ubuntu 24.04 o 26.04; mínimo 4 vCPU, 8 GB y 120 GB) con `net0` en ese puente y la IP 172.20.10.20, y una segunda tarjeta con salida a Internet en otra red, solo para la instalación;
   - el portal nuevo (172.20.10.21), en el mismo puente, para preparar todo antes de la ventana.

   En la ventana se pasa `net0` de las dos al puente de producción y se retira la tarjeta de instalación.
2. **VM de Wazuh:**
   - `sudo deploy/wazuh5/instalar_wazuh5.sh --comprobar --ip 172.20.10.20`;
   - después, `--aplicar --ip 172.20.10.20 [--nombre NOMBRE] [--sha256 HUELLA]`. Wazuh no publica la huella del asistente: compararla con una descarga desde otro equipo o pasarla con `--sha256`.
3. **Qué hace el instalador:**
   - **Asistente oficial por pasos** (`-g`, `-wi`, `-s`, `-wm`, `-wd`), con un `config.yml` de un nodo en el que indexador, gestor y panel llevan la IP, 127.0.0.1 y el nombre opcional. El modo «todo en uno» no sirve con dos máquinas: deja el indexador solo en 127.0.0.1 y los certificados sin la IP.
   - **Archivos del SOC:** deja `wazuh-install-files.tar` en `/home/deploy/soc-setup` (root, 0600), donde lo leen la copia de la VM y los paneles. En Wazuh 5 trae `credentials.env` en lugar de `wazuh-passwords.txt`, y los paneles ya leen los dos. Guarda la CA con su clave en `/etc/soc-nodo/wazuh-ca` y escribe `/etc/soc-nodo/api-admin.json` con la cuenta de administración de la API, sin mostrar la contraseña.
   - **Agente 5.0 del servidor:** lo instala desde el repositorio firmado de Wazuh, comprobando la huella de la clave, y lo da de alta con un token de un solo uso y una hora que crea el propio gestor (`wazuh-manager-authd --create-enrollment-token`). También instala rsyslog.
   - **Instancia SSO del panel:** la configura apuntando al indexador por la IP.
   - **Paquetes:** los retiene y desactiva el repositorio.

   La salida del asistente queda en `/var/log/soc-wazuh5-instalacion.log` (0600). Se puede repetir: solo completa lo que falte.
4. **Después, por este orden:**
   - `deploy/wazuh5/ingesta/preparar_ingesta.sh --aplicar`;
   - `deploy/wazuh5/nodo/instalar_servicio_soc.sh --aplicar https://172.20.10.21:8443`, que apunta el servicio al indexador por la IP;
   - `deploy/wazuh5/nodo/proteger_red.sh --aplicar 172.20.10.21 172.20.10.20`;
   - los pasos del portal en «Servicio del SOC en la VM de Wazuh».
5. **Custodia:** guardar fuera de la VM una copia de `/etc/soc-nodo/wazuh-ca` y de `wazuh-install-files.tar`. Llevan claves privadas y contraseñas.

**Probado** contra una VM simulada (los programas y el asistente son falsos; el script se ejecuta con bash):
- el orden de los pasos y el `config.yml`;
- que una huella distinta o una clave del repositorio ajena paran antes de ejecutar nada;
- que una IP que no es de la VM no instala nada;
- que un paso fallido para ahí, que el token y la contraseña no salen en pantalla ni en el registro, y que repetir no reinstala.

Sin probar con el asistente real ni en una VM con systemd. El actualizador dentro de 5.0.x queda pendiente: no hay todavía una 5.0.x posterior ni un procedimiento oficial publicado.

## Ventana del cambio

El paso de `socibred` a las dos máquinas ([M23](specs/m23-separacion-portal-wazuh.md), S.5c). Antes de la ventana ya están hechos:
- la VM de Wazuh 5 con la .20 ([arriba](#vm-de-wazuh-5-desde-cero)) y el portal nuevo con la .21, los dos en la red aislada de Proxmox;
- al menos un ensayo del [traslado](#traslado-del-portal-a-una-vm-nueva) y el canal entre las dos máquinas ([servicio del SOC](#servicio-del-soc-en-la-vm-de-wazuh)), con `SOC_WAZUH_REMOTO=1` en el portal nuevo;
- `sudo manage.py cambio_wazuh5 --comprobar` en el portal nuevo, sin más bloqueos que la clave de la VPN (que llega en la ventana).

**Ventana** (orientativo: una hora, avisando antes a los clientes). Entre las VM se pasan archivos por la red de instalación o por el anfitrión de Proxmox, siempre de root a root:
1. **`socibred`** (unos 5 minutos):
   - `trasladar_portal --exportar --final`: para el portal y sus trabajos y deja el archivo final;
   - `systemctl stop wazuh-manager`;
   - exportar las identidades de los agentes (abajo, «Agentes 4.14»).

   Copiar a la VM de Wazuh `/etc/wireguard/wg-soc.key` y las identidades, y al portal nuevo el archivo del traslado. Después, apagar `socibred`, que suelta la .20.
2. **VM de Wazuh, aún aislada** (unos 10 minutos):
   - importar las identidades de los agentes;
   - instalar la clave de la VPN como `/etc/wireguard/wg-soc.key` (root, 0600) y `deploy/configurar_dns_soc.sh --instalar`.
3. **Portal nuevo** (unos 10 minutos):
   - `trasladar_portal --importar ARCHIVO --sustituir`;
   - esperar una vuelta del servicio del SOC (1 o 2 minutos);
   - `cambio_wazuh5 --comprobar` debe acabar en «Sí».
4. **Proxmox y firewall perimetral** (unos 5 minutos):
   - pasar `net0` de las dos VM al puente de producción y retirar sus tarjetas de instalación;
   - en el firewall perimetral, el 443 a la .21; los agentes, Syslog y la VPN siguen hacia la .20.
5. **Portal nuevo:** `sudo manage.py cambio_wazuh5 --empezar`.
   - Pone la lectura de Wazuh 5 en el momento del traslado final, así que no se pierden los eventos llegados desde entonces ni se repasa lo anterior.
   - Activa los trabajos del portal anotados al importar.
6. **Comprobar** (unos 20 minutos):
   - en Salud del SOC, que llegan logs de cada emisor y que la VPN tiene handshakes;
   - el panel de Wazuh desde el navegador, el portal de un cliente con MFA y la vista previa de un informe;
   - que los agentes vuelven a conectar (`wazuh5_agentes`, o el aviso de agentes de Salud).

**Volver atrás** si a los 15 minutos de abrir no llegan logs de las sedes, o si el acceso o el SSO fallan sin arreglo en la ventana:
1. en el portal nuevo, `cambio_wazuh5 --parar`, que deja de enviar;
2. en Proxmox, devolver `net0` de las dos VM al puente aislado y arrancar `socibred`;
3. en el firewall perimetral, el 443 otra vez a `socibred`;
4. en `socibred`, `systemctl enable --now soc-portal $(cat /var/lib/soc-recovery/traslado/temporizadores-origen)` y `systemctl start wazuh-manager`.

Los agentes que sigan en 4.14 vuelven solos. Lo que entró en las VM nuevas durante el intento no vuelve a `socibred`.

**Agentes 4.14 de los clientes.** El gestor nuevo debe tener sus identidades (identificador, nombre y clave) antes de que lleguen: con la misma IP se reconectan sin tocarlos y conservan el identificador, así que el portal sigue con su asignación (invariante 2). Si no, se dan de alta de nuevo con otro identificador y hay que reasignarlos.
- **Herramientas oficiales** (guía de migración de Wazuh 5):
  - `wazuh-migrate.sh export|import`, que se publica con su SHA-512;
  - o, solo para identidades, `wazuh-migrate-identity.py export|import|check`, del repositorio de Wazuh.

  La importación se hace con el gestor fuera del alcance de los agentes, que es lo que da la red aislada. Sin el histórico de alertas: está decidido no llevarlo.
- **Canal heredado:** el gestor debe tener activado el canal de los agentes 4.x (`<remote><legacy><enabled>yes</enabled>`, puertos 1514 y 1515). `instalar_wazuh5.sh --comprobar` dice cómo está.
- **Ensayar antes** en un laboratorio con un gestor 4.14 y un agente: la herramienta y sus opciones no se han probado aquí.
- **Después, sin prisa:** actualizar los agentes a 5.0, en remoto (`wazuh-migrate.sh import --upgrade-agents`) o a mano. Un agente actualizado ya no vuelve a 4.14, así que se hace cuando ya no se piense volver atrás. Cuando no quede ninguno en 4.x, se cierra el canal heredado.

**Tras unos días sin volver atrás:** vzdump de `socibred` y retirarla. Guardar fuera de las VM la clave de copias del portal, `/etc/soc-nodo/copia.key`, `/etc/soc-nodo/wazuh-ca` y `wazuh-install-files.tar`, y ensayar la restauración de las dos máquinas en VM aisladas (criterio de M23).

## Servicio del SOC en la VM de Wazuh

Con el portal y Wazuh en dos máquinas ([M23](specs/m23-separacion-portal-wazuh.md), entrega S.1), la VM pública del portal no entra en la de Wazuh. Un servicio root de la VM de Wazuh (`core/servicio_soc.py`, unidad `soc-nodo`) pide cada minuto al portal, por la red privada, el estado deseado firmado. Aplica solo su lista cerrada de acciones y devuelve un informe:
- **Emisores de rsyslog.** El portal marca el receptor como listo solo con lo que confirma el informe.
- **VPN de sedes.** Pares de WireGuard, rutas y la tabla nft `soc_wg`. El informe trae los handshakes y el tráfico, y el trabajo `soc-vpn` del portal los registra; una medida repetida no se vuelve a aplicar.
- **DNS del SOC.** Acceso de las sedes y zonas RPZ en Unbound. Las listas de dominios no van en el estado: van su SHA-256 y su tamaño, el trabajo `soc-dns` del portal las publica cada 15 minutos y la VM las descarga de `/nodo/dns/<zona>/` solo cuando cambian, comprobándolas contra el estado firmado. Un freno o una lista detenida vacía la zona en el siguiente minuto. Los bloqueos se cuentan en la VM con su cursor y se informan como totales por día; el portal guarda el mayor, así que repetir no suma.

- **Contenido propio y detectores.** El estado lleva la huella del contenido del portal; si la de la VM no coincide, no aplica nada y avisa de que hay que actualizar el servicio. Se comprueba cada 30 minutos, o al cambiar la huella, y si algo falta o difiere se aplica, como `manage.py wazuh5_contenido --aplicar`. Salud del SOC usa el informe en lugar del certificado de administración.
- **Seguridad del SSO.** Como `manage.py wazuh5_sso --aplicar`, cada 30 minutos o al cambiar una clave: roles y asignaciones por la API, y la configuración con `securityadmin.sh`, que verifica el nombre del indexador de `SOC_INDEXER_ADMIN_URL` en su certificado. Tiene dos dominios JWT (S.6): el del portal, con la clave pública que viaja en el estado, y el de la verificación de aislamiento de la VM, con su propia clave (`/etc/soc-nodo/jwt-verificacion.key`, que crea el instalador). Cada emisor va atado a su clave: la de la VM no puede firmar como el portal.
- **Servicios y disco** (S.4): el estado de una lista cerrada de unidades (gestor, indexador, panel, instancia SSO, agente del servidor, rsyslog, VPN, tabla de puertos, temporizador del snapshot y, con el DNS del SOC, Unbound) y el espacio libre del sistema y de los datos del indexador. Salud del SOC lo muestra en la tarjeta «VM de Wazuh».
- **Usuarios del portal en el indexador.** El lector y `soc_portal_projection`, con el hash bcrypt que manda el portal: la contraseña no sale de él. Nombres y roles fijos: el lector, el mismo de `crear_lector_indexador.sh`, conservando el rol de fondo que le añade el SSO; la proyección, solo escritura en `soc-customer-*-events`. Se comprueban cada 30 minutos, o al cambiar un hash, y antes que el SSO, que necesita el rol del lector.
- **Usuario de la API y grupos de agentes** (S.2, con la tercera parte de 22.5). Con la cuenta de administración de la API del servidor de esta VM (`/etc/soc-nodo/api-admin.json`, que pone el usuario), cada 30 minutos o al cambiar los clientes o la contraseña:
  - crea o corrige el usuario `soc-portal` de la API, de solo lectura de agentes y grupos, con la contraseña que manda el portal (la de `SOC_WAZUH_API_FILE`). Viaja en el estado como las claves de la VPN, porque la API no acepta un hash, y nunca va al informe;
  - crea el grupo `soc-CODIGO` de cada cliente activo con la configuración del SOC (Defender y vigilancia en tiempo real de la integridad de archivos). Un cambio hecho a mano se sustituye; nunca borra un grupo ni mueve un agente.
- **Cada cliente activo.** El estado lleva su identificador, su nombre y la marca de su empresa (nombre, logo del panel y dirección pública). La VM crea el índice de proyección, el tenant, el rol con DLS y su asignación, rehace los objetos del tenant si cambia el nombre y verifica el aislamiento por el SSO. Lo hace cada 5 minutos por cliente, como mucho tres por vuelta. El portal da el panel del cliente por preparado solo con esa verificación, que caduca a los 15 minutos. La publicación de la proyección pasa a un usuario limitado en S.2.
- **Paneles internos del SOC.** El estado lleva los clientes activos y sus fuentes con el receptor listo, lo que el trabajo antiguo `soc-wazuh-dashboards` leía de la base del portal. La VM actualiza los paneles con el diseño de Wazuh 5 cada 30 minutos, o en cuanto cambian. En la VM de Wazuh no se instala `soc-wazuh-dashboards`; si está activado, `--comprobar` lo avisa.
- **Snapshot del indexador y copia de la VM.** Lo hace una unidad aparte, `soc-nodo-snapshot`, a diario a las 03:17, para que un snapshot con su prueba de restauración no retrase los cambios de cada minuto. Hace el snapshot de los mismos índices que la copia de una sola máquina, prueba la restauración cuando cambian las familias de índices o cada 30 días, y retira los antiguos con la retención de «Copias» del portal, que viaja en el estado. El informe de cada minuto trae el último resultado. Un snapshot de más de 36 horas, fallido o con la prueba fallida o pospuesta es un aviso. Tras el snapshot hace la copia cifrada de la configuración de la VM, la verifica por partes y el servicio la sube al portal, que la incluye en su copia diaria ([recuperación](recovery.md#con-el-portal-y-wazuh-en-dos-máquinas)). La copia del portal tiene su propio perfil, sin las piezas de Wazuh.

En la VM de Wazuh no hay Django ni base del portal: solo los módulos que copia el instalador (una prueba comprueba que bastan y que no traen Django), la clave pública de firma y las credenciales del canal. Allí siguen el certificado de administración del indexador (`/etc/wazuh-indexer/certs`) y `wazuh-install-files.tar`, que usan el contenido, el SSO y los objetos de los clientes; el portal ya no los necesita para esto.

Preparación, como root y por este orden:
1. **VM de Wazuh:** `apt install python3-cryptography` y `deploy/wazuh5/nodo/instalar_servicio_soc.sh --aplicar https://IP_PRIVADA_PORTAL:8443`. Copia el código a `/srv/soc-nodo` y crea en `/etc/soc-nodo` (0700) el certificado de cliente de la VM, el token y `nodo.env`. Instala `soc-nodo.service` y su temporizador. Hay que poner en `/etc/soc-nodo/api-admin.json` (root, 0600) la cuenta de administración de la API del servidor de Wazuh, como JSON con `username` y `password` (la de la instalación de Wazuh); `--comprobar` avisa mientras falte. Al final muestra lo que hay que llevar al portal: el certificado de cliente (público) y el SHA-256 del token. El token no sale de la VM. Crea también la clave de la copia de la VM (`/etc/soc-nodo/copia.key`) y muestra solo su huella: hay que guardar una copia fuera de la VM.
2. **Portal:** copiar ese certificado como `/etc/soc-portal/nodo-cliente.crt` y ejecutar `deploy/wazuh5/nodo/preparar_portal.sh --aplicar IP_PRIVADA_PORTAL IP_PRIVADA_WAZUH SHA256_DEL_TOKEN`. Crea la clave Ed25519 de firma y la CA privada del canal con el certificado del servidor privado. Instala el servidor privado de Nginx (`deploy/nginx/soc-nodo.conf.example`): puerto 8443 en la IP privada, solo la IP de la VM de Wazuh, certificado de cliente obligatorio y solo `GET /nodo/estado/`, `GET /nodo/dns/<zona>/`, `POST /nodo/informe/` y `POST /nodo/copia/` (la copia cifrada de la VM, hasta 1 GiB). Añade la IP privada a `SOC_PORTAL_ALLOWED_HOSTS` y guarda `SOC_NODO_TOKEN_SHA256`. Apunta el lector y la proyección al indexador de la VM de Wazuh (`SOC_INDEXER_URL=https://IP_PRIVADA_WAZUH:9200` y `SOC_INDEXER_CA=/etc/soc-portal/indexer-ca.pem`, la CA del indexador copiada de la VM, `/etc/wazuh-indexer/certs/root-ca.pem`). El certificado del indexador debe incluir esa IP o nombre. Crea las credenciales del portal en el indexador con su hash, la clave del JWT del SSO y el archivo del usuario del portal en la API del servidor (`manage.py nodo_credenciales --aplicar`); del JWT solo va en el estado la clave pública. Para que el portal lea los agentes: `SOC_WAZUH_API_URL=https://IP_PRIVADA_WAZUH:55000` y `SOC_WAZUH_API_CA=/etc/soc-portal/wazuh-api-ca.pem`, la CA del gestor copiada de la VM (`/etc/wazuh-manager/certs/root-ca.pem`); el certificado de la API debe incluir esa IP o nombre. Si Nginx rechaza la configuración, retira el servidor privado. Instala también los trabajos del portal que leen el informe (`soc-wazuh-sources`, `soc-vpn` y `soc-dns`); sus temporizadores solo se activan con `SOC_WAZUH_REMOTO=1`, porque antes intentarían aplicar en esta máquina.
3. **VM de Wazuh:** copiar del portal `nodo-ca.crt` como `/etc/soc-nodo/portal-ca.pem` y `nodo-firma.pub` como `/etc/soc-nodo/portal-firma.pub`, y repetir `instalar_servicio_soc.sh --aplicar`: activa los temporizadores de `soc-nodo` y `soc-nodo-snapshot`. Tras la primera vuelta de `soc-nodo`, que deja la retención, el primer snapshot se puede lanzar con `systemctl start soc-nodo-snapshot.service`.
   - **Red y SSO (S.3):** `deploy/wazuh5/nodo/proteger_red.sh --aplicar IP_PRIVADA_PORTAL IP_PRIVADA_WAZUH`.
     - Carga la tabla nft propia `soc_portal`, también en el arranque (`soc-puertos.service`): el indexador (9200), la instancia SSO (5602) y la API del servidor (55000) solo desde el portal y la propia VM. Es una defensa más: desde S.6, el SSO exige el JWT firmado por el portal. Syslog, VPN, agentes y las reglas existentes no cambian.
     - Deja la instancia SSO escuchando solo en la IP privada (no en la red de las sedes) y apunta la verificación de aislamiento del servicio a esa dirección.
     - Los certificados del panel y del indexador deben valer para la IP privada; `--comprobar` lo revisa.
   - **Portal:** copiar la CA del panel (`/etc/wazuh-dashboard/certs/root-ca.pem` de la VM) como `/etc/soc-portal/dashboard-ca.pem` y repetir `preparar_portal.sh --aplicar`. Genera las rutas `/wazuh/` desde la plantilla de una sola máquina, cambiando solo el destino (la instancia SSO de la VM), la CA y el nombre TLS (la IP privada, o `NOMBRE_TLS_PANEL`), con la clave interna de `portal.env`. Si Nginx no las acepta, deja las anteriores.
4. **En el cambio (S.5):**
   - **VPN:** copiar de la máquina actual a la VM de Wazuh la clave del servidor de la VPN (`/etc/wireguard/wg-soc.key`), con `wg-quick@wg-soc` y la IP 172.20.10.20. Así las sedes no cambian nada. Si la VM de Wazuh informa de otra clave pública que la del portal (`/usr/local/share/soc-portal/wg-soc.pub`), Salud avisa (`platform:wazuh-node-vpn-key`).
   - **DNS:** `deploy/configurar_dns_soc.sh --instalar` en la VM de Wazuh.
   - **Portal:** `SOC_WAZUH_REMOTO=1` en `portal.env`, reiniciar el portal y repetir `preparar_portal.sh --aplicar` para activar los temporizadores. Antes, el canal responde 404.

Los dos scripts tienen `--comprobar` y nunca sustituyen claves, certificados ni el token existentes. Solo se copian entre máquinas archivos públicos y un resumen: la clave de firma, la de la CA y el token no salen de su VM. Diagnóstico en la VM de Wazuh: `journalctl -u soc-nodo.service` y `/var/lib/soc-nodo/` (último estado aplicado y último error, sin datos de clientes). En el portal: el aviso `platform:wazuh-node` de Salud del SOC.

Probado en un ensayo local:
- **Canal y emisores:** los dos scripts, Nginx con certificado de cliente, el portal y el servicio aplicando rsyslog con `rsyslogd -N1` real. Sin certificado o con uno ajeno, Nginx responde 400. Con un token incorrecto, el portal responde 401. Con una clave de firma que no es la del portal, no se aplica nada y salta el aviso. Con el portal caído, se conserva lo último aplicado.
- **Contenido, SSO y clientes:** contra el laboratorio de Wazuh 5.0, sin cambios pendientes, las tres acciones salen correctas: el cliente 990 queda verificado con la comprobación completa de aislamiento por el SSO, y la segunda vuelta no repite nada. Con un detector borrado, el servicio lo vuelve a crear. Los objetos del tenant no se rehicieron, porque no había credencial del panel en el laboratorio; su construcción es el mismo código de antes y la cubre su prueba.
- **SSO entre máquinas:** un Nginx aislado con las rutas generadas, contra la instancia SSO del laboratorio con TLS verificado:
  - un usuario del cliente 990 solo ve el panel de su cliente;
  - con cabeceras falsas de administrador desde el navegador, la identidad efectiva sigue siendo la que da el portal;
  - con otra CA, Nginx no se conecta (502).
  - Las reglas nft pasan `nft --check`. No se cargaron en el laboratorio, que es de contenedores.
- **Usuarios del portal:** contra el laboratorio, el servicio creó los dos usuarios con los hashes del portal. El portal leyó con el lector 1128 eventos por la dirección configurada, y publicó y retiró un documento de la proyección con el usuario limitado, que recibió 403 en los eventos de Wazuh y no pudo usar la API de seguridad. Con el SSO a la vez, la asignación del lector conserva su rol de fondo y la segunda vuelta no cambia nada.
- **Snapshot:** contra el laboratorio, `soc-nodo-snapshot` hizo el snapshot (20 índices), probó la restauración y no dejó índices de prueba (con el límite de disco subido solo allí, porque su disco está por encima del 80 %; con el límite normal, la prueba se pospuso y avisó). Con todos los snapshots anteriores al plazo, la retención dejó el más reciente.
- **DNS:** el servicio aplicó una zona en un Unbound real. Desde la dirección de la sede, un dominio de la lista da NXDOMAIN; desde otra dirección, REFUSED. La segunda vuelta no recarga.
- **VPN:** solo las reglas nft generadas, con `nft --check`.

Sin probar:
- las dos VM reales en Proxmox con su red privada;
- las unidades con systemd (el ensayo no tenía systemd);
- WireGuard real (el núcleo del ensayo no lo tiene);
- el recuento desde el diario de systemd (cubierto con pruebas).

## Wazuh del SOC por nombre y por IP

El botón «SOC general en Wazuh» (y el panel de cada cliente) lleva a `/wazuh/…` en el mismo host por el que se entró al portal. Nginx debe tener las rutas de Wazuh en **todos** los bloques del portal:
- `/_soc_wazuh_auth`: pregunta al portal la sesión, el doble factor y el ámbito, con el secreto `SOC_WAZUH_PROXY_KEY`;
- `/wazuh` y `/wazuh/`: reenvío al Wazuh Dashboard local (`https://127.0.0.1:5602`) con la identidad devuelta;
- `@soc_wazuh_login`: vuelta a la entrada del portal si no hay sesión.

Sin esas rutas, el portal responde «Not Found» (su 404) a `/wazuh/…`. Así ocurría al entrar por `https://172.20.10.20:8443`, cuyo bloque, el que genera `install.sh`, no las tenía (20/11/2026).

- **VM existente:** `sudo deploy/configurar_wazuh_nginx.sh`.
  - Mueve las rutas del bloque que ya las tiene a `/etc/nginx/snippets/soc-wazuh-rutas.conf` (root, 0600), sin mostrar el secreto. El secreto puede estar escrito en ellas o incluido desde otro archivo, como `snippets/soc-wazuh-auth-key.conf` en la VM, que no se toca.
  - Las incluye en ese bloque y en el del portal por IP (`sites-available/soc-portal`).
  - Guarda copia en `/var/backups/soc-nginx/` y comprueba `nginx -t`; si falla, lo restaura todo sin recargar.
  - `--ver` muestra qué bloques las incluyen.
- **Instalación nueva:** copiar `deploy/nginx/soc-wazuh-rutas.conf.example` a `/etc/nginx/snippets/soc-wazuh-rutas.conf`, poner el valor de `SOC_WAZUH_PROXY_KEY` y dejar el archivo con permisos 0600. El bloque que genera `install.sh` ya lo incluye si existe.

## Antivirus de los adjuntos (ClamAV)

`sudo deploy/configurar_antivirus.sh`:
1. Comprueba la memoria libre; `clamd` necesita unos 1,5 GB.
2. Instala `clamav-daemon` y `clamav-freshclam` y espera a la primera descarga de firmas. Necesita salida a `database.clamav.net`.
3. Arranca el demonio y prueba que detecta el archivo de prueba EICAR por el socket que usa el portal (`/run/clamav/clamd.ctl`).

`--ver` muestra servicios, socket y fecha de las firmas; `--probar` repite la prueba EICAR. El trabajo «Antivirus de adjuntos» (cada minuto) empieza a analizar solo, también los adjuntos anteriores. No hace falta reiniciar el portal ni tocar Nginx.

Si ClamAV deja de responder con adjuntos esperando más de 15 minutos, o sus firmas tienen más de 3 días, aparece «Antivirus de adjuntos» en «Salud del SOC». Otro socket se indica con `SOC_PORTAL_CLAMD_SOCKET`.

## Vulnerabilidades de los equipos

`sudo deploy/wazuh/permitir_vulnerabilidades.sh --aplicar` permite al usuario de solo lectura del SOC leer el índice de vulnerabilidades de Wazuh (rol `soc_vulnerabilities_reader`), con el certificado de administración del indexador de la VM. Del archivo del usuario de lectura solo lee el nombre. `--ver` muestra el permiso, cuántas filas tiene el índice y si la detección de vulnerabilidades está activa en el gestor (`<vulnerability-detection>` en `ossec.conf`, activa por defecto desde Wazuh 4.8). Los agentes envían su inventario sin configuración adicional. [Integraciones](integrations.md#vulnerabilidades-de-los-equipos-28112026).

## Antivirus de equipos: agentes Wazuh con Microsoft Defender

En el gestor de Wazuh del SOC:
1. `sudo deploy/wazuh/configurar_defender.sh --reglas`: instala la regla del informe de salud de Defender y reinicia `wazuh-manager` solo si `wazuh-analysisd -t` la acepta; si no, deja todo como estaba.
2. `sudo deploy/wazuh/configurar_defender.sh --grupo CODIGO`, por cliente (el código del portal): crea el grupo de agentes `soc-CODIGO` con su `agent.conf` (canal de Defender, plantilla `deploy/wazuh/agente_defender.conf.example`) y muestra el comando de instalación del agente. Añade también la vigilancia en tiempo real de la integridad de archivos (`deploy/wazuh/agente_integridad.conf.example`): carpeta Inicio, tareas programadas, archivo hosts y claves Run, RunOnce, Winlogon y Services en Windows; SSH, sudoers, cron, systemd, PAM y claves SSH de root en Linux. Añade la etiqueta `soc.cliente=CODIGO` (bloque `soc-etiqueta`), que viaja en cada evento: el portal la muestra como «Declara» en «Agentes sin asignar» y la empresa de ese cliente puede asignar el agente (solo a ese cliente). La etiqueta solo propone: no asigna nada sola, porque la puede escribir quien controla el equipo. Se puede repetir en un grupo ya creado: añade solo lo que falte y guarda una copia del `agent.conf` anterior. Los agentes reciben el cambio en unos minutos, sin reiniciar el gestor.

En cada equipo Windows del cliente se instala el agente con `WAZUH_AGENT_GROUP="soc-CODIGO"`. El agente debe alcanzar el gestor del SOC (puertos 1514 y 1515):
- **Preferible:** por la VPN de la sede con el SOC;
- **Alternativa:** una publicación limitada a las IP de las sedes.

Si el gestor exige contraseña de alta, se pasa con `WAZUH_REGISTRATION_PASSWORD`; no se copia en el chat ni en el repositorio.

**Equipos Linux:** con el repositorio de paquetes de Wazuh añadido (misma versión que el gestor), `WAZUH_MANAGER="…" WAZUH_AGENT_GROUP="soc-CODIGO" apt-get install wazuh-agent` (o `dnf install` en RHEL, Rocky o Alma) y `systemctl enable --now wazuh-agent`; `--grupo` muestra los comandos. Sin configuración adicional el agente envía los accesos (SSH, sudo, PAM) de `/var/log/auth.log` o `/var/log/secure`, la configuración segura (CIS de su distribución), la integridad de archivos y el inventario para las vulnerabilidades. En distribuciones solo con journald (Debian 12 mínimo), instalar `rsyslog` para que exista `/var/log/auth.log`; no añadir además journald al agente, porque cada intento contaría dos veces. En el portal, el equipo aparece como «Sin Defender (Linux)» y, si no llega ningún acceso en un día, «Sin registros de acceso».

Después, en el portal, «Antivirus de equipos › Agentes sin asignar»: marcar los equipos y asignarlos al cliente. El grupo de Wazuh no asigna nada por sí solo. `--ver` muestra si la regla y los grupos están aplicados.

**Con Wazuh 5** ([M22](specs/m22-migracion-wazuh-5.md), 22.5; [M23](specs/m23-separacion-portal-wazuh.md), S.2) el script no se usa: se niega si encuentra un gestor de Wazuh 5.
- **Grupos:** el grupo `soc-CODIGO` de cada cliente activo lo mantiene el portal por la API del servidor, con la misma configuración salvo la etiqueta. Con una sola máquina, `sudo manage.py wazuh5_agentes --aplicar`, con la cuenta de administración de la API en `/etc/soc-portal/wazuh-api-admin.json` (JSON con `username` y `password`, root 0600). Con dos máquinas lo hace el servicio del SOC de la VM de Wazuh.
- **Usuario del portal en la API:** el mismo comando crea `/etc/soc-portal/wazuh-api.json` y el usuario `soc-portal`, que solo lee agentes y grupos. `--comprobar` dice qué falta y resume los agentes.
- **Sin etiqueta:** Wazuh 5.0 eliminó las etiquetas de agente. El cliente que declara un agente sale de su grupo `soc-CODIGO`, que viaja en cada evento; como la etiqueta, solo propone.
- **Instalación del agente 5.0:** con `WAZUH_ENROLLMENT_TOKEN` (alta por el 1517) y `WAZUH_AGENT_GROUP="soc-CODIGO"`; `WAZUH_MANAGER` y `WAZUH_REGISTRATION_PASSWORD` ya no tienen efecto. El token de alta se crea en la VM de Wazuh con la cuenta de administración (`POST /agents/enrollment-tokens`): el portal no puede crearlos.
- **Salud del SOC** (cada 30 minutos): avisa si faltan grupos o difieren, si quedan agentes con Wazuh 4 (llegan con capacidades limitadas: actualizarlos a 5.0) o si hay agentes en varios grupos de clientes. Sin poder leer la API, es «sin dato».

## DNS del SOC por la VPN de sedes

Para bloquear dominios en sedes cuyo firewall no admite listas DNS (Grandstream GCC). `sudo deploy/configurar_dns_soc.sh --instalar`:
1. Comprueba que la VPN de sedes (`wg-soc`, 10.255.251.1) está activa y que nada más escucha en su puerto 53.
2. Instala Unbound y su configuración base (`/etc/unbound/unbound.conf.d/soc-base.conf`): escucha **solo** en 10.255.251.1, rechaza cualquier origen salvo las sedes que autorice el SOC y no registra las consultas resueltas. Si `unbound-checkconf` no la acepta, la retira. Carga el módulo `respip`, que necesitan las zonas RPZ: sin él, `unbound-checkconf` no protesta, pero Unbound se detiene al cargar la primera zona (visto en el ensayo del 18/12/2026; corregido antes de su primera instalación). Una base instalada antes de esa fecha se actualiza repitiendo `--instalar`.
3. Instala y arranca el trabajo `soc-dns` (cada 15 minutos, root), que escribe la configuración de los clientes (`soc-qfeeds.conf`) y sus zonas (`/var/lib/unbound/soc`), la comprueba y recarga Unbound solo si cambió.

Necesita salida DNS (53/UDP y TCP) desde la VM hacia Internet: Unbound resuelve por sí mismo. Las reglas nft de la VPN (`soc-vpn`) solo abren el puerto 53 a las sedes de clientes con «DNS del SOC» activado; sin ninguno, no cambian. `--ver` muestra el estado. Después, en el portal, se activa «DNS del SOC» en la lista de bloqueo del cliente y se configura su firewall con la guía.

## CrowdSec sin compartir señales

`sudo deploy/configurar_crowdsec_privado.sh --aplicar` deja el motor CrowdSec del SOC sin enviar señales ni datos a CrowdSec. Escribe `sharing: false` en `/etc/crowdsec/config.yaml.local` y desactiva las opciones de la consola; si `crowdsec -t` no lo acepta, retira el ajuste. Si `config.yaml.local` ya existe con otros ajustes, se detiene e indica qué añadir a mano. La lista comunitaria pasa a la versión reducida. `--ver` muestra el estado. [Integraciones](integrations.md#instalar-el-motor-local-modo-gratuito).

## Reversión

Detener escritores/timers y servicios nuevos antes de restaurar código/unidades y base compatible. Retirar archivos nuevos ausentes en versión anterior; no dejar migraciones importándose contra un esquema restaurado. Recargar systemd, regenerar estáticos y arrancar componentes previstos.

Recuperar una base anterior puede perder datos posteriores al corte: coordinar tráfico y ventana. Deshacer Git no revierte datos, índices, cambios remotos o secretos. Ensayar rollback y guardar diagnóstico privado.

3B conservó backup previo y verificó servicios/archivos; eso no equivale a reconstruir VM completa desde este repositorio.
