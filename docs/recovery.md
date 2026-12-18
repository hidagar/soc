# Copias y recuperación

## Almacenes distintos

Portal SQLite, índices/objetos/seguridad OpenSearch, RBAC/API Wazuh, secretos/configuración, proxy/red, copias de firewalls y estado del motor privado requieren tratamientos propios. Exportar Django no cubre toda la solución.

`recovery.py`: copia consistente de la base del portal (API backup de SQLite o `pg_dump` con PostgreSQL; ver [base de datos](database.md)), snapshot nativo, manifiesto/hashes, cifrado y verificación. `recovery_components.py`: perfil/componentes exigidos. RBAC se copia separadamente evitando WAL obsoleto. Revisar rutas exactas de la versión instalada.

**Con Wazuh 5** ([migración](specs/m22-migracion-wazuh-5.md), 22.6):
- **Snapshot:** copia los índices de respaldo de los data streams de eventos y findings (`.ds-wazuh-events-v5-*`, `.ds-wazuh-findings-v5-*`), además de los objetos guardados y la proyección por cliente.
- **Lo que no copia:** los estados (`wazuh-states-*`) los reconstruyen los agentes, y el contenido propio lo vuelve a aplicar `manage.py wazuh5_contenido --aplicar`.
- **Ensayo de restauración:** la familia de un índice de respaldo es la de su generación (`-000001`).
- **Configuración copiada:** la del gestor (`/etc/wazuh-manager`), su API (`/var/wazuh-manager/api/configuration`, con `rbac.db` aparte) y la entrada Syslog.
- **Probado en el laboratorio:** snapshot de 17 índices y restauración de prueba con prefijo de los 17 (2872 documentos), sin restos.

| Evidencia | Qué acredita |
|---|---|
| local_verified | Archivo local validado, no persistencia fuera de VM. |
| verified / external_verified | Transferencia externa comprobada según destino. |
| native_restore en detalles | Ensayo del snapshot en índices temporales con prefijo propio: una muestra (el índice más reciente de cada familia, más los objetos guardados), no todo el histórico. `pospuesta` si dejaría el disco del indexador por encima del 80 %; se avisa en «Salud del SOC» (`platform:restore-test`). |
| Declaración de backup VM | Información del operador; no consulta automática del hipervisor. |

El ensayo del indexador se repite a los 30 días o cuando cambian las familias de índices (un cliente nuevo), no con la rotación diaria de alertas: antes cada copia diaria restauraba todos los índices en el clúster vivo y duplicaba su disco. La espera de recuperación llega a 10 minutos. Al empezar cada copia se borran los índices `soc-restore-check-*` y las carpetas `build-*` que dejara una copia cortada (contienen el entorno y la base en claro). Si systemd para la copia (SIGTERM), se ejecuta su limpieza y queda como fallida. Los archivos de copias fallidas caducan con la misma retención.

La copia diaria (03:15) se crea si ese día local aún no tiene ninguna en cola, en curso o correcta (`queue_daily_backup`). Antes se comparaba con la fecha UTC: si el temporizador se recuperaba entre las 00:00 y las 02:00 tras un apagado, la copia del día anterior contaba como la de hoy.

Tras una copia verificada se retiran las copias y snapshots que superan la retención (con dos máquinas, los snapshots los retira la VM de Wazuh); siempre queda al menos un snapshot (antes, con todos fuera de plazo, por ejemplo con las copias detenidas, se borraban todos; corregido el 18/12/2026). Si eso falla (por ejemplo, el repositorio de snapshots no responde), la copia sigue verificada y se avisa aparte (`platform:backup-retention`, advertencia); antes ese fallo la marcaba como fallida con aviso crítico. La limpieza de detecciones antiguas ya no depende de las copias: véase [operación](operations.md#conservación-de-datos).

El usuario realiza copias de VM: no inventar/configurar SFTP por ello. Registrar fecha/destino externo y restaurar en aislamiento. No afirmar RPO/RTO sin medir pérdida máxima y tiempo real.

## Con el portal y Wazuh en dos máquinas

Con `SOC_WAZUH_REMOTO=1` ([M23](specs/m23-separacion-portal-wazuh.md), S.4), cada máquina tiene su copia, y las dos salen por el mismo camino: el destino externo de «Copias y recuperación». vzdump de Proxmox copia además cada VM entera.

- **Copia del portal (perfil 3).**
  - **Contenido:** la base, la configuración (`/etc/soc-portal` con sus claves, las credenciales del indexador y la clave de firma del canal), el código, las rutas de Nginx y las unidades. No lleva el snapshot ni la seguridad del indexador, que son de la VM de Wazuh.
  - **Verificación:** la de siempre (descifrar, huellas de cada archivo e integridad de la base), con las piezas propias del portal exigidas (`PORTAL_REQUIRED`).
  - **Dentro va también la última copia de la VM de Wazuh, tal cual** (`wazuh-vm/…`): el portal no tiene su clave y no puede leerla; así sale de la VM con esta. El manifiesto anota además lo que informó la VM de su snapshot y su copia.
- **Copia de la VM de Wazuh.**
  - **Cuándo:** la hace `soc-nodo-snapshot` a diario, tras el snapshot y su prueba.
  - **Contenido:** la configuración del gestor, del indexador, del panel, de la API (con `rbac.db` copiado de forma consistente) y del agente; la seguridad viva del indexador exportada; rsyslog, VPN, DNS del SOC, `/etc/soc-nodo`, las unidades y `wazuh-install-files.tar`.
  - **Cifrado:** con el mismo formato que la del portal (`core/copia_cifrada.py`) y su propia clave, `/etc/soc-nodo/copia.key`, que queda fuera de la copia.
  - **Verificación por partes, al momento:** descifrar, leer el archivo entero, comparar cada huella con el manifiesto, exigir las piezas imprescindibles y comprobar la integridad del `rbac.db`.
  - **Dónde queda:** en `/var/lib/soc-nodo/copias`, con la retención de «Copias», y el servicio del SOC la sube al portal por el canal privado (`POST /nodo/copia/`). El portal comprueba el nombre, el formato y la huella, y guarda las tres últimas.
  - **Avisos:** Salud del SOC avisa si falta la copia de las últimas 36 horas, si no se verificó o si no ha llegado al portal.
- **Custodia de la clave de la VM.** `instalar_servicio_soc.sh` la crea y muestra solo su huella. Hay que guardar una copia fuera de la VM, como la del portal: sin ella no se puede restaurar por partes la copia de la VM si se pierde la máquina. vzdump la incluye, pero dentro de la propia VM.
- **Restaurar por partes:** `cd /srv/soc-nodo && python3 -m core.copia_cifrada --descifrar COPIA.socbak copia.tar.gz /etc/soc-nodo/copia.key`, y después extraer del tar lo necesario. `manifest.json` trae la huella de cada archivo.
- **Probado contra el laboratorio de Wazuh 5.0:** copia de 2406 archivos (1,1 MiB) con la seguridad viva exportada y el `rbac.db` real, verificada; descifrada con el comando de arriba, con las huellas iguales al manifiesto y el `rbac.db` íntegro. Sin probar: la restauración completa de las dos máquinas en VM aisladas, criterio de aceptación de M23 que queda para el ensayo con las VM reales.

## Claves

`/etc/soc-portal/recovery.key` queda fuera del archivo que cifra. Custodia separada y recuperación ensayada. Claves de conectores, SECRET_KEY, reader y proxy deben recuperarse con los datos compatibles; regenerarlas no descifra valores previos.

No subir `.socbak`, tar, snapshots, bases o entornos a GitHub, ni en repositorios privados.

## Motor HTTPS

Copia interna incluye su `etc`, pero no acredita restaurar todas las correlaciones. La copia VM debe cubrir `/var/lib/soc-wazuh-https`. Bandeja SQL/UID permiten reintentar transporte; no reconstruyen por sí solos el estado interno exacto de Wazuh.

## Ensayo

Con copias de VM, «Salud del SOC» avisa (`platform:restore-rehearsal`) si no hay un ensayo registrado con la pérdida de datos y el tiempo medidos, o si tiene más de 6 meses.

Procedimiento:

1. **Aislar.** Restaurar la copia más reciente de la VM como una VM nueva **sin red** o en una red sin salida (sin acceso a los firewalls de clientes, UniFi, CrowdSec, SendGrid ni a la IP de producción). Anotar la hora de inicio.
2. **Parar lo que habla con el exterior** antes de dar red interna a la VM: `sudo systemctl disable --now 'soc-*.timer'`.
3. **Arrancar** `soc-portal`, Wazuh y PostgreSQL si lo usa, y ejecutar como en `update.sh`:
   `sudo bash -c 'eval "$(python3 /srv/soc-portal/deploy/envfile.py --shell /etc/soc-portal/portal.env)"; cd /srv/soc-portal && runuser -u socportal -- /opt/soc-portal-venv/bin/python manage.py comprobar_restauracion'`
   Es solo lectura. Muestra si quedan temporizadores con salida activos, migraciones, recuentos, el último dato de cada tipo, la cadena de auditoría (que también confirma `SECRET_KEY`) y si las claves descifran los valores guardados. No muestra IPs, clientes ni claves.
4. **Probar a mano** desde un equipo de la red aislada: acceso con MFA, una ficha de cliente, un informe HTML/PDF y los dashboards de Wazuh. Anotar la hora en que todo funciona.
5. **Medir.** Pérdida de datos: «Última detección recibida» del clon frente a la hora en que se hizo la copia restaurada (o el mismo dato en producción en ese momento). Tiempo: del paso 1 al paso 4.
6. **Registrar** en «Copias y recuperación» la fecha, la confirmación de red aislada, la referencia, la pérdida (horas) y el tiempo (minutos). El aviso desaparece.
7. **Destruir el clon** cuando termine: contiene datos y claves reales.

Requisitos generales: VM/red aislada, sin salida a equipos reales, correos ni IP en conflicto. Validar manifiesto/rutas, restaurar claves/configuración/DB/snapshots bajo procedimiento revisado; arrancar dependencias, verificar permisos, scope, HTML/PDF, SSO, colas/trabajos. Comparar IDs, conteos y propiedad. Medir tiempos y faltantes.

No lanzar recuperación como prueba inocua en producción. Revisar prefijos y limpieza de índices temporales antes de autorizar el ensayo. Bloque 4 debe adaptar backup/restore antes de migrar a PostgreSQL.
