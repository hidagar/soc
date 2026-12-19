# M23 · Portal y Wazuh en dos máquinas

**Estado:** Entregada (#151 a #164, en `main` el 19/12; falta el cambio en producción). Acordada el 18/12/2026 · **Pide:** responsable del producto · **Desarrolla:** equipo del SOC · **Fecha:** 18/12/2026

## Problema

Hoy todo vive en una sola VM (`socibred`): el portal público de los clientes, Wazuh (gestor, indexador y panel), la recepción de logs y la VPN de las sedes.
- Un fallo de seguridad en el portal, que está expuesto a Internet, deja al atacante en la misma máquina que todos los logs y el certificado de administración del indexador. Con la autenticación por proxy del SSO, cualquier proceso local puede presentarse como administrador del indexador (hallazgo de M22, 22.6).
- El indexador compite con el portal por memoria y disco.
- La migración a Wazuh 5 (M22, 22.7) ya exige una máquina nueva.

## Qué se entrega

Dos VM en el clúster Proxmox, comunicadas por IP privada:
- **VM de Wazuh** (logs): gestor, indexador y panel de Wazuh 5 con la instancia SSO; rsyslog y el agente del servidor; la VPN de las sedes y su resolvedor DNS; y un **servicio del SOC** que aplica lo que decide el portal.
- **VM del portal** (pública): Django, Nginx, la base del portal y sus trabajos. Es la única publicada a los clientes.

**Por entregas:**

| Entrega | Qué incluye |
|---|---|
| **S.1 Servicio del SOC en la VM de Wazuh** | Servicio root con una lista cerrada de acciones que, cada minuto, pide al portal por la red privada el estado deseado y lo aplica allí: emisores de rsyslog, pares y reglas de la VPN, resolvedor DNS de las sedes, contenido propio y detectores (`wazuh5_contenido`), seguridad del SSO (`wazuh5_sso`), roles y espacios de cada cliente, y snapshot. Devuelve el resultado; el portal marca «receptor listo» solo con esa respuesta. |
| **S.2 Portal remoto** | El portal lee el indexador por IP privada con su usuario lector y escribe la proyección por cliente con un usuario limitado a `soc-customer-*`, sin el certificado de administración. Usa la API del servidor de Wazuh (55000) con un usuario propio limitado a agentes y grupos, para la tercera parte de 22.5. |
| **S.3 SSO entre máquinas** | El Nginx del portal publica `/wazuh/` hacia la instancia SSO de la VM de Wazuh por TLS verificado. Esa instancia solo acepta conexiones de la IP privada del portal. |
| **S.4 Salud y copias** | Salud del SOC ve las dos máquinas: el servicio del SOC informa del estado de sus servicios y de la última aplicación, y la falta de informe es un aviso. Cada máquina tiene su copia: la del portal (base y configuración) y la de Wazuh (snapshot y configuración), con la prueba de restauración en cada una. |
| **S.6 SSO con JWT** | Decisión 7: el portal firma un JWT corto con el usuario, los roles y el espacio, y el indexador y la instancia SSO lo validan. Unas cabeceras falsas ya no bastan y la autenticación por proxy se desactiva. Va antes del cambio. |
| **S.5 Cambio** | Junto con 22.7: la VM nueva de Wazuh 5 recibe los logs y el portal empieza a usarla. Volver atrás es apuntar de nuevo al Wazuh 4 local. |

- **SOC:** las mismas pantallas. En «Salud del SOC», el estado de cada máquina y la última aplicación del servicio del SOC.
- **Cliente:** nada. La misma dirección y el mismo portal, con una interrupción corta en el cambio.
- **Fuera del alcance:**
  - clúster de varios nodos y alta disponibilidad;
  - PostgreSQL;
  - la separación con Wazuh 4: solo se admite con `SOC_WAZUH_VERSION=5`, porque la lectura 4.x depende de archivos locales (`alerts.json`, `/var/ossec`).

## Criterios de aceptación

- [ ] La VM del portal no tiene el certificado de administración del indexador ni acceso root a la de Wazuh.
- [ ] El servicio del SOC solo ejecuta acciones de la lista cerrada. Un estado deseado mal formado o no firmado no se aplica y deja un aviso.
- [ ] Un cambio de emisor, de par VPN o de cliente en el portal queda aplicado en la VM de Wazuh en menos de 2 minutos, y el receptor no se marca listo hasta que el servicio lo confirma.
- [ ] Las sedes no cambian nada: siguen enviando Syslog y VPN a 172.20.10.20.
- [ ] Sin respuesta de la VM de Wazuh, el portal muestra «sin dato» o «no comprobado», nunca «sin detecciones» ni 0.
- [ ] La verificación de aislamiento de cada cliente pasa con el SSO entre máquinas.
- [ ] Las dos copias se restauran en un ensayo en VM aisladas.
- [ ] La VM de Wazuh solo acepta desde el portal los puertos que este necesita (indexador, API del servidor, SSO y servicio del SOC).

## Datos

- **Nuevo:** el estado deseado, que el portal calcula de lo que ya tiene (IP de los emisores, pares de la VPN, clientes y su proyección), y el último informe del servicio del SOC. Son datos de plataforma, sin datos de clientes más allá de las IP de origen y los nombres de las sedes.
- **Claves de la VPN:** siguen cifradas en la base del portal y solo viajan en el estado deseado por el canal privado autenticado. Nunca en registros ni pantallas.
- **Existentes:** nada se migra de modelo. Las tablas de estado de trabajos (`WorkerState`) sirven de modelo para el informe.
- **Conservación:** el estado deseado se recalcula siempre. De los informes se guarda el último y un historial corto, por ejemplo 7 días.

## Seguridad y aislamiento

- **Ámbito:** toda la instalación (`platform_access`). Ninguna vista de una empresa ve el estado deseado ni los informes.
- **Permisos y MFA:** no hay acciones nuevas en el portal; los cambios siguen saliendo de las pantallas actuales (VPN, conexiones, clientes) con sus permisos y MFA.
- **Canal entre máquinas:** solo red privada. El servicio del SOC se autentica ante el portal con una credencial propia, solo para leer el estado deseado y escribir su informe, y comprueba el certificado del portal. El portal no puede ordenar nada fuera de la lista cerrada.
- **Qué sale hacia fuera:** nada nuevo. La VM del portal sigue haciendo las llamadas externas (fabricantes, feeds, correo).
- **Invariantes de AGENTS.md:**
  - **1 y 2:** el ámbito y la propiedad de las fuentes siguen en el portal; el servicio del SOC solo aplica la lista de emisores.
  - **3:** la proyección por cliente no cambia; se escribe con un usuario limitado.
  - **4 y 5:** una VM sin responder o una lectura incompleta es un aviso y no avanza cursores.
  - **6:** el estado deseado es idempotente; aplicarlo dos veces no cambia nada.
  - **7:** sin cambios en la base del portal.
  - **8:** lista cerrada de acciones en el servicio root; nada genérico.
  - **9:** TLS verificado en todas las conexiones entre máquinas.

## Dependencias y pasos del usuario

- **Proxmox:** crear la VM de Wazuh (recursos a medir en el laboratorio) y una red o VLAN privada entre las dos. Copias de las VM con vzdump.
- **Direcciones:**
  - la VM de Wazuh se queda con 172.20.10.20, con Syslog 5514, WireGuard 51820 y agentes 1514, 1515 y 1517;
  - el portal recibe otra IP privada;
  - en el firewall perimetral, cambiar la redirección pública del 443 al portal y mantener la de los agentes hacia Wazuh.
- **Firewall de Proxmox o nftables:** entre las dos VM, solo los puertos de los criterios.
- **Certificados:** el del indexador y el del panel deben valer para el nombre o la IP privada que use el portal.

## Pruebas previstas

- **Servicio del SOC:**
  - aplica cada tipo de estado;
  - un estado repetido no cambia nada;
  - rechaza un estado mal formado o con una acción fuera de la lista;
  - si el portal no responde, conserva lo último aplicado y avisa.
- **Portal sin la VM de Wazuh:** muestra «sin dato» y no avanza cursores. Una respuesta incompleta del indexador remoto es un error.
- **Aislamiento:** la verificación de cada cliente por el SSO entre máquinas; el usuario de la proyección no lee los índices de Wazuh.
- **Red:** desde fuera de la red privada no se llega al indexador, al SSO ni al servicio del SOC.
- **Recuperación:** ensayo de restauración de las dos máquinas en VM aisladas.

## Avance

**S.1, primera parte (18/12/2026, en rama, [#152](https://github.com/hidagar/soc/pull/152)): canal firmado y emisores.** S.1 se entrega por partes, como 22.6.
- **Portal** (`core/wazuh_node.py`): con `SOC_WAZUH_REMOTO=1` (exige `SOC_WAZUH_VERSION=5`), `GET /nodo/estado/` devuelve el estado deseado, recalculado en cada petición y firmado con Ed25519. `POST /nodo/informe/` valida el informe contra la lista cerrada y lo guarda (`WazuhNodeReport`, 7 días). Las dos rutas exigen el token del servicio, del que el portal solo guarda el SHA-256. `sync_wazuh_sources` ya no toca rsyslog en este modo: marca listas solo las IP que confirma un informe de los últimos 10 minutos. Sin informe en 5 minutos, con un estado rechazado o con una acción sin aplicar, hay un aviso en Salud del SOC (`platform:wazuh-node`).
- **VM de Wazuh** (`core/servicio_soc.py`, unidad `soc-nodo` cada minuto): sin Django y con `python3` del sistema. Verifica la firma, el formato, la lista cerrada (hoy solo `emisores`), la fecha (no más de 10 minutos ni 2 en el futuro) y que el estado no sea más antiguo que el último aplicado. Aplica cada acción por separado e informa de lo que rsyslog admite de verdad. Sin el portal no toca nada.
- **Canal** (`deploy/wazuh5/nodo`): Nginx privado con TLS 1.3, la CA privada del canal y el certificado de cliente de la VM de Wazuh, solo desde su IP y solo las dos rutas. El servidor público responde 404 en `/nodo/`. Entre máquinas solo viajan archivos públicos y el SHA-256 del token.
- **Desviaciones de lo previsto:** además del certificado de cliente, un token del servicio (la credencial propia de «Seguridad»). El certificado de cliente es autofirmado y el portal lo fija como única CA admitida; así su clave no sale de la VM de Wazuh y no hace falta firmar una petición.
- **Probado:** pruebas sin red ni root, y un ensayo local con los dos scripts, Nginx real y rsyslog validado con `rsyslogd -N1`. Ver [despliegue](../deployment.md#servicio-del-soc-en-la-vm-de-wazuh).

**S.1, segunda parte (18/12/2026, en rama, [#153](https://github.com/hidagar/soc/pull/153)): VPN de sedes y DNS del SOC.**
- **Sin Django:** lo que toca el sistema pasa a `core/vpn_sistema.py` (WireGuard, rutas y tabla nft `soc_wg`) y `core/dns_sistema.py` (Unbound, zonas RPZ y diario). Los usan el trabajo de una sola máquina y el servicio de la VM de Wazuh; con una máquina, los mismos comandos.
- **VPN:** el estado lleva los pares activos con su clave precompartida, las direcciones retiradas y las sedes con DNS. El servicio valida claves y direcciones antes de tocar nada, aplica y mide con `wg show`. En el portal, `soc-vpn` registra la medida del informe; una medida ya registrada no se repite, para no dar tráfico 0. Si la clave pública del servidor de la VM no es la del portal, hay un aviso, porque las sedes no conectarían.
- **DNS:**
  - Las sedes de cada zona van al momento, así que un freno vacía la zona en el siguiente minuto. Las listas (hasta 250 000 dominios) las publica `soc-dns` cada 15 minutos y van en el estado solo con su SHA-256 y su tamaño. La VM las descarga de `/nodo/dns/<zona>/` cuando cambian y las comprueba.
  - Los bloqueos se cuentan en la VM con un cursor que solo avanza si la lectura termina, y se informan como totales por día. El portal guarda el mayor de lo guardado y lo informado.
  - Sin informe, «sin dato».
- **Despliegue:** `preparar_portal.sh` instala en la VM del portal los trabajos que leen el informe (también `soc-wazuh-sources`, que faltaba en la primera parte) y solo activa sus temporizadores con `SOC_WAZUH_REMOTO=1`. En el cambio se copia la clave del servidor de la VPN, así que las sedes no cambian.
- **Hallazgos del ensayo con Unbound real:**
  - La base de `configurar_dns_soc.sh` no cargaba el módulo `respip`. `unbound-checkconf` la aceptaba, pero Unbound se detenía con la primera zona RPZ. Corregido; el DNS del SOC aún no estaba instalado en producción.
  - Una zona RPZ con `dominio CNAME .` no bloquea sus subdominios. Queda pendiente decidir si se añade `*.dominio`.

**S.1, tercera parte, primera mitad (18/12/2026, en rama, [#154](https://github.com/hidagar/soc/pull/154)): contenido, SSO y clientes.** La tercera parte se entrega en dos: esta y la de los paneles internos y el snapshot.
- **Contenido propio y detectores:** el estado lleva la huella del contenido del portal. La VM solo aplica si la suya coincide, porque las dos máquinas han de llevar la misma versión. Comprueba cada 30 minutos, o al cambiar la huella, y aplica lo que falte o difiera. Salud del SOC usa el informe.
- **Seguridad del SSO:** como `wazuh5_sso --aplicar`, cada 30 minutos.
- **Clientes:** cada cliente activo viaja con su identificador, su nombre y la marca de su empresa. La VM crea el índice, el tenant, el rol y la asignación, los objetos del tenant y la verificación de aislamiento con `core/wazuh_clientes.py`, el mismo código que el trabajo de una sola máquina. El portal da el panel por preparado solo con la verificación informada, que caduca a los 15 minutos. Un índice recién creado hace volver a publicar la proyección una sola vez.
- **En el informe, solo mensajes propios:** los del Content Manager o del indexador no viajan. Un cliente con una marca no válida se deja fuera en lugar de bloquear todo el estado.
- **Instalación:** la lista de módulos que copia el instalador la comprueba una prueba, que importa todo sin Django en un directorio vacío y calcula la misma huella del contenido.
- **Probado contra el laboratorio de Wazuh 5.0:** contenido y SSO correctos; el cliente 990 verificado con la comprobación completa de aislamiento; un detector borrado, recreado por el servicio. Los objetos del tenant no se rehicieron en el laboratorio porque no había credencial del panel.
- **Queda para S.2:** publicar la proyección con un usuario limitado. Con dos máquinas el portal ya no publica con el certificado de administración.

**S.1, tercera parte, segunda mitad (18/12/2026, en rama, [#155](https://github.com/hidagar/soc/pull/155)): paneles internos y snapshot.** Con ella, S.1 queda completa en rama.
- **Paneles internos:** el estado lleva los clientes activos y sus fuentes con el receptor listo, lo que el trabajo antiguo leía de la base del portal. La VM actualiza los paneles con el diseño de Wazuh 5 cada 30 minutos, o al cambiar. `soc_dashboard_design.sync` admite recibir los clientes y la versión y no guardar los originales.
- **Snapshot:**
  - Va en su propia unidad diaria (`soc-nodo-snapshot`) y no en la acción de cada minuto: un snapshot con su prueba puede tardar minutos y retrasaría los cambios de emisores y VPN (criterio de 2 minutos). La acción del estado solo pasa la retención y devuelve el último resultado.
  - El código del snapshot pasa a `core/snapshot_indexador.py`, compartido con la copia de una sola máquina.
  - Una prueba pospuesta por disco es un aviso, como en una sola máquina.
- **Corrección:** la retención de snapshots podía dejar el repositorio vacío si todos estaban fuera de plazo; ahora siempre queda el más reciente.
- **Con dos máquinas, la copia del portal falla con un mensaje claro hasta S.4,** porque su perfil exige piezas que pasan a la VM de Wazuh.
- **Probado contra el laboratorio:** snapshot de 20 índices, prueba de restauración sin restos y retención que deja el más reciente. Los paneles no se cargaron allí porque no había credencial del panel.

**S.2, primera parte (18/12/2026, en rama, [#156](https://github.com/hidagar/soc/pull/156)): indexador por la red privada y proyección con un usuario limitado.** S.2 se entrega en dos. La API del servidor de Wazuh (55000) con su usuario limitado a agentes y grupos va en la segunda parte, junto con la tercera de 22.5, que es quien la usa.
- **Lector:** `SOC_INDEXER_URL` apunta el lector y la proyección al indexador de la VM de Wazuh, con TLS y nombre verificados (`SOC_INDEXER_CA`).
- **Usuarios del portal:**
  - `manage.py nodo_credenciales` crea en el portal el usuario de la proyección y añade el hash bcrypt a los archivos, sin cambiar ninguna contraseña.
  - En el estado firmado solo viajan los hashes; la acción `usuarios` del servicio crea los dos usuarios con nombres y roles fijos.
  - La proyección (`soc_portal_projection`) escribe, borra y busca solo en `soc-customer-*-events`. Permisos mínimos comprobados en el laboratorio: con menos, la retención da 403.
  - La asignación del lector conserva el rol de fondo del SSO; sin eso, las dos acciones se la quitaban la una a la otra, como se vio en el laboratorio.
- **Proyección:** `wazuh_scoped` publica y aplica la retención con ese usuario; el portal ya no usa el certificado de administración.
- **Aviso:** si faltan las credenciales, `platform:wazuh-node-credentials`.
- **Probado contra el laboratorio de Wazuh 5.0** de punta a punta.

**S.3 (18/12/2026, en rama, [#157](https://github.com/hidagar/soc/pull/157)): SSO entre máquinas.**
- **Portal:** `deploy/wazuh5/nodo/red.py` genera las rutas `/wazuh/` del Nginx del portal desde la plantilla de una sola máquina, cambiando solo el destino (la instancia SSO de la VM de Wazuh), la CA del panel y el nombre TLS. Las comprobaciones con el portal y la sustitución de las cabeceras de identidad no cambian. La clave interna se lee de `portal.env` sin pasar por la línea de órdenes.
- **VM de Wazuh:** `proteger_red.sh` deja la instancia SSO escuchando solo en la IP privada y carga, también en el arranque, una tabla nft propia: 9200, 5602 y 55000 solo desde el portal y la propia VM. Es imprescindible hasta el JWT de S.6, porque hoy quien llega al 5602 con cabeceras entra como quiera.
- **Probado contra el laboratorio:** un usuario del cliente 990 solo ve su panel; unas cabeceras falsas de administrador no cambian la identidad; con otra CA no hay conexión.
- **Sin cambios de código en el portal:** la verificación de aislamiento ya corre en la VM de Wazuh (S.1), ahora por la IP privada.

**S.4, primera parte (18/12/2026, en rama, [#158](https://github.com/hidagar/soc/pull/158)): salud de las dos máquinas.** S.4 se entrega en dos; la copia propia de cada máquina, con su prueba de restauración, va en la segunda.
- **Servicio:** la acción `salud`, sin parámetros, informa del estado de una lista cerrada de unidades de la VM de Wazuh y del espacio libre.
- **Portal:** con dos máquinas, `platform_health` solo comprueba en local el portal; los servicios y el disco de Wazuh salen del informe. Sin informe no se resuelve nada.
- **Salud del SOC:** la tarjeta «VM de Wazuh», solo para quien opera la plataforma, muestra el último informe, lo aplicado, los servicios, el disco y el último snapshot. Un informe viejo se muestra como «Sin dato reciente». Capturas a 1366 y 390 px con informe reciente, viejo y sin informe.

**S.4, segunda parte (18/12/2026, en rama, [#159](https://github.com/hidagar/soc/pull/159)): copia de cada máquina.** Con ella, S.4 queda completa en rama.
- **Portal:** con dos máquinas, la copia tiene su propio perfil (3): base, configuración y claves del portal, sin snapshot ni seguridad del indexador. Lleva dentro la última copia de la VM de Wazuh tal cual (cifrada con la clave de la VM).
- **VM de Wazuh:** `soc-nodo-snapshot` hace a diario la copia cifrada de su configuración, con la seguridad viva exportada y el `rbac.db`. La verifica por partes al momento y el servicio la sube al portal por el canal privado. El formato cifrado pasa a `core/copia_cifrada.py`, compartido por las dos.
- **Avisos:** si falta la copia de las últimas 36 horas, si no se verificó o si no ha llegado al portal.
- **Probado contra el laboratorio:** copia real verificada y restaurada por partes con el comando documentado.
- **Pendiente para el ensayo con las VM reales:** restaurar las dos máquinas enteras en VM aisladas (criterio de aceptación).

**S.2, segunda parte (19/12/2026, en rama, [#161](https://github.com/hidagar/soc/pull/161)): API del servidor y grupos de los clientes,** junto con la tercera parte de 22.5 (lo visto en el laboratorio, en la [spec de M22](m22-migracion-wazuh-5.md)).
- **Portal:** lee la API del servidor (55000) con su usuario `soc-portal`, que solo puede leer agentes y grupos (`core/wazuh_api.py`, `core/wazuh5_agentes.py`). Con él, Salud del SOC avisa cada 30 minutos de los grupos que faltan, los agentes que siguen en Wazuh 4 y los que están en varios grupos de clientes. Sin poder leerla, es «sin dato».
- **Decisión de diseño:** la spec preveía un usuario «limitado a agentes y grupos». Como un comodín parcial de grupos no concede nada, configurar grupos exigiría poder cambiar cualquiera, también `default`. Se queda en solo lectura, y los grupos `soc-CODIGO` los crea la VM de Wazuh, con una configuración fija en el código, dentro de la lista cerrada del servicio (invariante 8).
- **Servicio del SOC:** acción nueva `agentes`, con la cuenta de administración de la API de la VM (`/etc/soc-nodo/api-admin.json`, que pone el usuario). Crea o corrige el usuario del portal con la contraseña que manda el estado (la API no acepta un hash, así que viaja como las claves de la VPN) y el grupo de cada cliente activo. Nunca borra un grupo ni mueve un agente.
- **Una sola máquina:** `manage.py wazuh5_agentes --comprobar|--aplicar` (root).
- **Cliente declarado:** del grupo del agente, porque Wazuh 5.0 eliminó las etiquetas.
- **Probado contra el laboratorio de punta a punta:**
  - la acción crea las políticas, el rol, el usuario y dos grupos, y la segunda vuelta no cambia nada;
  - un grupo cambiado a mano, una política de más en el rol y otra contraseña se corrigen en la siguiente vuelta;
  - con el usuario del portal, configurar un grupo, crear uno o mover un agente recibe 403;
  - un evento real de un agente en `soc-labcli` propone el cliente `labcli`;
  - el comando de una sola máquina y la comprobación de Salud, con un cliente inactivo que no recibe grupo.

**S.6 (18/12/2026, en rama, [#160](https://github.com/hidagar/soc/pull/160)): SSO con JWT.** Con ella, todo el código de M23 queda en rama; falta el cambio (S.5), con 22.7.
- **Portal:** con Wazuh 5, `wazuh_sso.check` firma con ES256 un token de 5 minutos con el usuario y sus roles (`core/jwt_soc.py`, sin dependencias nuevas). Nginx lo pasa como `Authorization` y sigue borrando lo que mande el navegador.
- **Indexador:** valida el token con la clave pública y el emisor obligatorio; la autenticación por proxy queda desactivada. La instancia SSO del panel pasa a modo JWT.
- **Claves:** la del portal viaja solo como clave pública en el estado; la VM de Wazuh tiene la suya para verificar el aislamiento, con su propio emisor.
- **Encontrado y corregido en el laboratorio:** el usuario global del SOC entraba con el rol del lector, que no da acceso a ningún espacio del panel. Ahora tiene un rol propio, `soc_portal_global`, con los índices de Wazuh y el espacio global, nunca los de los clientes.
- **Probado contra el laboratorio de punta a punta:**
  - un token caducado, de otra clave o de otro emisor, y las cabeceras del proxy, reciben 401;
  - un cliente solo ve su panel y el SOC ve el espacio global;
  - el servicio aplica la configuración con `securityadmin.sh` y verifica el aislamiento del cliente 990 con su token, sin cambios en la segunda vuelta;
  - la clave de la VM no puede firmar como el portal.

## Plan del cambio (S.5, con 22.7)

**Decidido el 19/12/2026 por el responsable del producto:**
- **Dos VM nuevas.** Una para el portal, montado desde cero con los datos de `socibred`, y otra para Wazuh 5. `socibred` no se toca: queda parada para volver atrás.
- **Direcciones:** Wazuh en 172.20.10.20, para que las sedes no cambien nada, y el portal en 172.20.10.21. Las dos se comunican por esas IP. Hasta la ventana viven en una red aislada de Proxmox (decidido el 19/12, S.5b), porque `socibred` conserva la .20. En el firewall perimetral, el 443 pasa a la .21.
- **Datos del portal:** se trasladan clientes, equipos, usuarios con su MFA, evidencias, informes, incidencias y la configuración con sus claves.
- **Histórico de Wazuh 4:** no se conserva. Sin reindexado ni índices `wazuh-legacy-4x-*`: las evidencias, informes e incidencias del portal ya guardan lo necesario. El criterio de 22.7 de «histórico 4.x accesible» queda fuera.

**Por partes**, cada una con su PR:
1. **S.5a, traslado del portal:**
   - `manage.py trasladar_portal`: exporta de `socibred` un archivo cifrado con la clave de copias (base, `/etc/soc-portal`, copias de los firewalls y datos de flujos) y lo importa en el portal nuevo;
   - instala las unidades de trabajos del portal, que hoy no instala ningún script en una máquina sin Wazuh local, y las deja paradas hasta la ventana;
   - se ensaya tantas veces como haga falta antes de la ventana.
2. **S.5b, VM de Wazuh 5 desde cero:** instalación con el asistente oficial y versión fijada, certificados con la IP final y retención de paquetes. Incluye `wazuh-install-files.tar` en su sitio, la ingesta, la instancia SSO, el servicio del SOC y la protección de red, más el script de actualización dentro de 5.0.x.
3. **S.5c, la ventana:**
   - `manage.py cambio_wazuh5 --comprobar` como lista de «sí o no» antes de abrir el tráfico;
   - el cursor de lectura empieza en el momento del cambio, para no perder ni repetir eventos;
   - activa los trabajos del portal;
   - procedimiento con tiempos, vuelta atrás y agentes de los equipos. Los 4.14 se reconectan con sus claves (herramienta de migración de identidades, a probar en el laboratorio) o con un alta nueva, según lo que se vea.

**S.5a en rama (19/12/2026, [#162](https://github.com/hidagar/soc/pull/162)):** `manage.py trasladar_portal` ([despliegue](../deployment.md#traslado-del-portal-a-una-vm-nueva)).
- **Hueco encontrado y corregido:** en una máquina sin Wazuh local, `install.sh` no instala el ejecutor de trabajos, los informes, los avisos urgentes, las copias ni los cambios, y ningún otro script lo hacía. La importación instala esas unidades desde el repositorio, paradas.
- **Ensayado con dos bases SQLite reales:** el portal nuevo queda con los datos de origen, y `comprobar_restauracion` da la auditoría íntegra.

**S.5b en rama (19/12/2026, [#163](https://github.com/hidagar/soc/pull/163)):** `deploy/wazuh5/instalar_wazuh5.sh` ([despliegue](../deployment.md#vm-de-wazuh-5-desde-cero)).
- **Decidido el 19/12:** la VM de Wazuh se instala ya con la .20 en una red aislada de Proxmox, con el portal nuevo, y en la ventana se pasan las dos a la red de producción. Así no hay que rehacer certificados.
- **Encontrado:**
  - el modo «todo en uno» del asistente no sirve con dos máquinas: el indexador escucha solo en 127.0.0.1 y los certificados no llevan la IP;
  - en Wazuh 5, `wazuh-install-files.tar` trae `credentials.env` y no `wazuh-passwords.txt`: los paneles habrían fallado al leer la credencial (corregido).
- **Pendiente:** el actualizador dentro de 5.0.x, hasta que haya una 5.0.x posterior y su procedimiento oficial.

**S.5c en rama (19/12/2026, [#164](https://github.com/hidagar/soc/pull/164)):** `manage.py cambio_wazuh5 --comprobar|--empezar|--parar` y el procedimiento de la ventana, con su vuelta atrás ([despliegue](../deployment.md#ventana-del-cambio)).
- **Comprobación de «sí o no»:** configuración, credenciales, un informe reciente de la VM con cada acción correcta, la clave de la VPN igual a la de `socibred` si hay sedes con VPN, el lector del indexador, la API y los trabajos listos. Sin dato es un bloqueo.
- **Empezar:** la lectura de Wazuh 5 empieza en el momento del traslado final y se activan los trabajos anotados al importar.
- **Agentes 4.14:** la guía de Wazuh exige importar sus identidades con el gestor fuera de su alcance, y la red aislada lo da. La herramienta oficial queda por ensayar en un laboratorio con 4.14.

Con esto, todo el código de M23 está en rama. Queda el cambio en sí, con las VM reales.

**Vuelta atrás:** hasta que las sedes y los clientes dependan del portal nuevo, devolver la .20 a `socibred`, apuntar el 443 a ella y arrancarla. Lo que entre en las VM nuevas durante el intento no vuelve a `socibred`.

## Decisiones abiertas

**Decididas el 18/12/2026:** el responsable del producto acepta las siete recomendaciones. Entra en la hoja de ruta como **M23** y se hace junto con el cambio de M22 (22.7). El canal lo abre la VM de Wazuh, que pide el estado al portal por HTTPS con certificado propio. La VPN, su DNS y la IP 172.20.10.20 van a la VM de Wazuh. Habrá copia propia de cada máquina y vzdump de Proxmox. Los recursos se miden en un laboratorio en Proxmox. El SSO pasa a JWT firmado por el portal antes del cambio, como entrega propia (abajo).

1. **¿Entra en la hoja de ruta como M23, unida al cambio de 22.7?** Recomendado: sí. La VM nueva ya hace falta, y separar a la vez evita migrar dos veces.
2. **Canal entre máquinas.** Recomendado: que el servicio del SOC pida el estado al portal (HTTPS con certificado de cliente propio). Así la VM pública nunca entra en la de Wazuh. La alternativa, que el portal envíe por SSH, le daría acceso a la VM de Wazuh.
3. **¿Dónde terminan la VPN de las sedes y su resolvedor DNS?** Recomendado: en la VM de Wazuh, porque los logs llegan allí. Por la VPN solo pasan Syslog y DNS; las API de los firewalls salen del portal.
4. **¿Qué máquina se queda con 172.20.10.20?** Recomendado: la de Wazuh, para que las sedes no cambien nada. El portal solo cambia su redirección pública.
5. **Copias.** Recomendado: las dos, la copia propia de cada máquina, que se puede verificar y restaurar por partes, y vzdump de Proxmox para la máquina entera.
6. **Recursos de cada VM.** Medir en el laboratorio con la carga real antes de crear la VM de Wazuh.
7. **SSO con JWT** (hallazgo de M22). Con dos máquinas, el riesgo de las cabeceras se limita a la VM de Wazuh y a lo que envíe el portal. Recomendado antes del cambio; queda como entrega S.6.

## Tamaño orientativo

Grande: unas 5 a 7 semanas para una persona con el SSO con JWT, además del laboratorio en Proxmox. La mayor parte es S.1 (servicio del SOC), S.4 (salud y copias) y S.6 (JWT).

## Al entregar

PR de cada entrega, desviaciones respecto a lo previsto y enlace a la guía donde quedó documentado ([arquitectura](../architecture.md), [despliegue](../deployment.md), [recuperación](../recovery.md)).
