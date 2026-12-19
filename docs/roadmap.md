# Hoja de ruta

Actualizada: 20 de octubre de 2026; secciones «Actualización» hasta el 10/12/2026. Lo que funciona hoy está en [qué hace hoy el Centro SOC](capacidades.md), lo entregado en el [registro de cambios](changelog.md) y lo que falta, consolidado, en [trabajo pendiente](pending.md).



Tamaño relativo: **S** cambio acotado; **M** varias capas y pruebas integradas; **L** datos/infraestructura y ensayo de migración o recuperación. Son tamaños de planificación, no fechas comprometidas.

| Orden | Entrega | Qué recibe el equipo | Tamaño | Criterio para cerrarla |
|---|---|---|---|---|
| **1** | **Permisos, publicación e integridad inmediata** | Corregir SEC-01/02/03, DAT-01/02, ALT-01 y NOC-01. Una proyección de datos de cliente compartida por portal, enlace y PDF; prioridad antes del límite; envío independiente del escaneo. | L, dividir en cambios pequeños | Cliente ajeno recibe 404 en HTML/JSON/descargas; caso no publicado no aparece por ningún canal; consulta parcial no reemplaza informe ni avanza cursor; tormenta de 50.000 candidatos progresa; riesgo alto sigue visible. |
| **2** | **Modelo de evento e informe coherente** | Acción, motor, firma, propietario y activo históricos coherentes; corregir REP-01/02/03, DAT-03 y COM-01. Conjunto de formatos reales anonimizados por versión. | M | Un evento produce la misma interpretación en evidencia, informe, mapa y aviso; un cambio de fuentes no pierde el atraso; escaneo y malware conservan recomendaciones distintas. |
| **3** | **Ingesta durable y operación medible** | Bandeja persistente del relay HTTPS, cursores por fuente, entrega reintentable, trabajos independientes y métricas de retraso/error por cliente. | L | Reinicio en cada punto de entrega sin pérdida ni doble evidencia; reintentos idempotentes; una API caída no bloquea recepción o avisos de otras fuentes; prueba de carga reproducible. |
| **4** | **Base y despliegue preparados para crecimiento** | PostgreSQL en staging, migración verificada, backup/restore adaptado, versión de entrega visible y despliegue completo reproducible con CI. | L | Conteos, IDs y propiedad conservados; dos escritores concurrentes correctos; reconstrucción desde una VM de prueba limpia; reversión y restauración ensayadas. |
| **4A / C1** | **Contexto de reputación CrowdSec** | Tras 3B y la base de 4: enriquecer IP/incidencias/mapa mediante worker CTI con caché, cuotas y fecha del dato. Reputación separada de detección e infección; sin remediación en esta entrega. | M | Límites y plan comprobados; fallos no bloquean el SOC; aislamiento por cliente; informes históricos conservan el contexto emitido; la reputación sola no genera un caso de infección. |
| **4B / V1** | **Piloto condicional VictoriaLogs** | Medir archivo de logs y búsqueda desde incidencias en instancia aislada. Decisión de adopción por recursos, cobertura, aislamiento y recuperación; no retrasa las correcciones de 5/6. | M/L | Corpus e identidades conciliados, incluidos rechazos parciales; pruebas de reinicio/disco/retención y acceso cruzado; capacidad/coste medidos y restauración verificada. No sustituye el indexador Wazuh ni cierra 3B por sí solo. |
| **5** | **Investigación y colaboración con el cliente** | Corregir OPS-01/02 y UX-01; conversación completa, pendientes e histórico separados, SLA de acuse/investigación/resolución por cliente y severidad, mantenimiento con motivo y caducidad. | M | Reabrir tarea reabre acción; historial conserva todas las respuestas; tarea pendiente no desaparece por volumen; plazos y escalados explicables y auditados. |
| **6** | **Informes publicados verificables y comunicaciones** | Versión publicada inmutable de HTML/PDF, rectificación explícita, cobertura y fecha de corte, marca común en semanal/mensual/urgente/bienvenida y preferencias por destinatario. | M | Abrir el informe emitido meses después reproduce la versión original; los cambios de seguimiento aparecen en su espacio actual; corrección conserva ambas versiones; entrega firmada correlacionada cuando se active SendGrid. |
| **7** | **Conectores y cobertura efectiva** | Matriz fabricante/versión/capacidades; primer GCC y primer relay reales; Hillstone integrado en el recorrido API opcional; completar lectura Zenarmor cuando exista contrato contrastado, UPnP/ACL y políticas/NAT aplicados. | M/L según equipo disponible | Una muestra real por motor/red y versión, con origen/destino/acción; distinguir API accesible, logs recibidos y amenaza validada. Cada ausencia tiene motivo y siguiente paso. |
| **7A / C2** | **CrowdSec: detección y remediación controlada** (fase 1 en revisión: listas por cliente, observación, freno y plantilla OPNsense) | Tras C1 y controles de casos/auditoría: observar logs reales del reverse proxy; primer bouncer acotado al SOC, con caducidad, excepciones y retirada. Integración por cliente y versión en fases posteriores. | M/L | IP real validada; decisiones aisladas; prueba de detección, aplicación, eficacia y retirada; gestión recuperable; cero bloqueos cruzados entre clientes. Observar o emitir una decisión no acredita bloqueo efectivo. |
| **8** | **Confianza y continuidad del servicio** | Rotación de claves independiente, anclaje externo de auditoría, prueba completa de recuperación VM y monitor exterior. | M/L | Rotar sin perder MFA/secretos; detectar truncamiento de auditoría; restaurar la VM aislada y medir pérdida máxima de datos y tiempo de recuperación. |

Las pruebas de autorización, navegador y concurrencia deben acompañar todas las entregas. La auditoría y la recuperación se preparan desde el primer bloque; su cierre depende de disponer del destino y laboratorio necesarios.



## Actualización: revisión del código y nuevas mejoras propuestas (10/12/2026)

**Revisión del código.** Se revisó todo `core` con reglas de seguridad, cobertura (87 %) y lectura de lo delicado. No hubo fugas entre clientes ni entre empresas. Se corrigieron siete fallos con sus pruebas: errores 500 con identificadores mal formados, el límite de parámetros de SQLite en MISP, dos casos de la superficie externa, las redirecciones de VirusTotal, el autor de los bloqueos comunes y un comentario engañoso del barrido. Detalle en [seguridad](security.md#revisión-de-código-del-10122026).

**Estado de M1 a M10.** Todas entregadas en código y desplegadas:
- **En pausa:** M6 (asistente de IA), por decisión del 10/12.
- **Esperando licencia:** M8 (VirusTotal).
- **Pendientes de puesta en marcha por el usuario:** las demás ([trabajo pendiente](pending.md#mejoras-del-servicio-análisis-de-arctic-wolf-3011-y-de-la-infografía-modern-soc-0912)).

**Mejoras nuevas propuestas.** Salen de la revisión y de lo que piden NIS2, el ENS y un MSSP que vende a pymes. M11 está entregada en código (#134, pendiente de despliegue); las demás no están empezadas. Van por orden de valor y esfuerzo:

| Orden | Entrega | Qué recibe el equipo y el cliente | Tamaño | Criterio para cerrarla |
|---|---|---|---|---|
| **M11** | **EPSS en las vulnerabilidades** (primera entrega en #165, antes #134) | Probabilidad de explotación (EPSS de FIRST, pública) junto a la marca KEV que ya existe, para ordenar qué actualizar primero en firewalls y equipos. | S | Dato con su fecha y su fuente; sin dato se dice «sin EPSS», nunca 0; no cambia la gravedad publicada, solo el orden. |
| **M12** | **Dominios parecidos y certificados nuevos** (amplía M5) | Vigilancia de los dominios autorizados del cliente en los registros públicos de certificados (Certificate Transparency): certificados emitidos para sus dominios y dominios parecidos (suplantación, phishing). | M | Solo dominios declarados y autorizados; un dominio parecido es «para revisar», no «phishing confirmado»; sin enviar nada del cliente salvo el nombre del dominio. |
| **M13** | **Informes DMARC agregados** (amplía M5) | Lectura de los informes `rua` de DMARC de los dominios del cliente: quién envía correo en su nombre, qué falla SPF o DKIM y si alguien intenta suplantarlo, con evolución mensual. | M | Buzón propio para los informes; XML con los mismos límites que el de OPNsense; resultados por dominio y cliente, sin publicar IP de terceros sin revisar. |
| **M14** | **Equipos nuevos en la red** (idea ya anotada) | Aviso de equipos que aparecen por primera vez en la red de una sede (DHCP y ARP de los firewalls, que el inventario ya lee). El cliente confirma si son suyos. | M | Primer aviso tras un periodo de aprendizaje; sin avisos repetidos del mismo equipo; MAC aleatorias de móviles tratadas aparte. |
| **M15** | **Copias de seguridad vigiladas** | Estado de las copias del cliente (Veeam, Synology, Proxmox Backup u otras, por su API o por los correos de resultado): última copia correcta y pruebas de restauración. Da evidencia a la medida «Copias» de NIS2 y el ENS, hoy fuera del SOC. | M | «Sin dato», «fallida» y «correcta» bien separados; nunca se dan por buenas copias sin dato; enlace con el plan de respuesta (recuperación). |
| **M16** | **Exportación y borrado de los datos de un cliente** | Al terminar un contrato: paquete con todos los datos del cliente (JSON y PDF) y borrado verificado con su certificado, también para una empresa entera. Necesario para vender y para el RGPD. | M | Inventario completo de los modelos con datos del cliente (los de `ScopedManager`), ensayo sin borrar, auditoría y copia de seguridad previa; nada de otros clientes en el paquete. |
| **M17** | **Encuesta tras cerrar una solicitud o incidencia** | Valoración breve del cliente (1 a 5 y comentario) al cerrar, con su media en las métricas de servicio (M7) y en el informe mensual. | S | Una encuesta por caso, opcional y sin recordatorios insistentes; el comentario no se publica fuera del SOC. |
| **M18** | **Cobertura de detección por técnica (MITRE ATT&CK)** | Por cliente, qué técnicas de ATT&CK cubren las reglas y fuentes que tiene (Wazuh ya trae el identificador en sus reglas) y qué huecos quedan. Útil en preventa y en la revisión del plan de seguridad (M3). | M | Cobertura de reglas no es detección garantizada y así se dice; solo fuentes que envían datos de verdad; enlace con las mejoras del plan. |
| **M19** | **Acceso del personal con SSO y llaves de seguridad** | Entrada del personal con Entra ID u otro proveedor OIDC, y llaves de seguridad o passkeys (WebAuthn) como segundo factor. Lo piden los MSSP medianos. | M | El MFA sigue siendo obligatorio (si el proveedor no lo acredita, se pide el del SOC); invitaciones, bajas y auditoría iguales que hoy. |
| **M20** | **Aislar un equipo con doble aprobación** | Acción cerrada de Wazuh (*active response*) para aislar de la red un equipo con malware sin contener, aprobada por el SOC y por el cliente con MFA, con vuelta atrás. | L | Lista cerrada de acciones (invariante 8), doble aprobación, caducidad y vuelta atrás probadas en un equipo propio; nunca automática. |
| **M21** | **Credenciales filtradas del dominio del cliente** (idea ya anotada) | Aviso de cuentas del dominio del cliente que aparecen en filtraciones conocidas (por ejemplo, Have I Been Pwned por dominio, de pago y con el dominio verificado), para cambiar contraseñas y activar MFA. | S/M | Dominio verificado por el cliente; solo la cuenta, la filtración y la fecha, nunca contraseñas; aviso al cliente sin presentar la filtración como acceso confirmado. |
| **M22** | **Migración a Wazuh 5** (añadida el 17/12; [spec](specs/m22-migracion-wazuh-5.md)) | Pasar gestor, indexador, panel y agentes a Wazuh 5 sin perder ingesta, detecciones, equipos ni histórico. Hoy no es compatible: [evaluación](wazuh-5.md). | L | VM de laboratorio con Wazuh 5 y spec previa; decodificadores y reglas reescritos y validados con muestras; lectura de eventos con las invariantes 4 a 6; recuperación ensayada; histórico 4.x accesible en solo lectura. |
| **M23** | **Portal y Wazuh en dos máquinas** (añadida el 18/12; [spec](specs/m23-separacion-portal-wazuh.md)) | En el clúster Proxmox, una VM de Wazuh (logs, VPN de las sedes, SSO y un servicio del SOC con lista cerrada) y otra del portal, pública, por IP privada; el portal sin el certificado de administración del indexador. Se hace con el cambio de M22 (22.7), con el SSO firmado con JWT. | L | Portal sin certificado de administración ni acceso root a la VM de Wazuh; estado deseado aplicado en menos de 2 minutos y con lista cerrada; sedes sin cambios; aislamiento por cliente y restauración de las dos máquinas ensayados. |

**Deuda técnica que conviene abordar** (detalle en [trabajo pendiente](pending.md)):
- Migrar producción a PostgreSQL. El código y la CI ya lo soportan; falta el ensayo con una copia real.
- Ensayar el instalador, la demostración y `update.sh --paquete` en una VM limpia antes de la primera venta.
- Rotación versionada de `SECRET_KEY`, que firma la auditoría.
- Medir el trabajo de barrido en producción y probar con servidores locales las conexiones de red que hoy solo se simulan (MISP, superficie externa).

## Actualización: mejoras del servicio a partir del análisis de Arctic Wolf (30/11/2026)

Se revisó la oferta Aurora SOC de Arctic Wolf (páginas de Aurora SOC, MDR, plataforma Aurora, modelo «Concierge», Exposure Management e Incident Response, leídas el 30/11/2026) para ver qué servicio dan que nosotros no. Sus cifras son de marketing y no se toman como referencia; sí lo que hace el servicio.

**Lo que ya tenemos equivalente:**
- vigilancia y triage con prioridad, bandeja, plazos y avisos urgentes por correo, chat y WhatsApp;
- su «Concierge» y sus revisiones de postura: índice de seguridad, informe mensual, políticas propuestas y evidencias NIS2/ENS;
- parte de su gestión de exposición: vulnerabilidades de firewalls y equipos, control de exposición, inventario;
- parte de su inteligencia y caza: Q-Feeds, CrowdSec, reputación propia y ataques a varios clientes;
- respuesta con aprobación humana: listas de bloqueo y cambios aprobados por el cliente con MFA.

**Mejoras, por orden** (tamaños como en la tabla superior):

| Orden | Entrega | Qué recibe el equipo y el cliente | Tamaño | Criterio para cerrarla |
|---|---|---|---|---|
| **M1** | **Microsoft 365 y Entra ID** (identidad y correo; primera entrega en #121, directo desde el portal con la Office 365 Management Activity API en lugar de Wazuh, para que cada empresa lo configure sin root) | Registros de inicio de sesión, auditoría y correo de M365 por cliente: accesos desde países no habituales y viajes imposibles, MFA desactivado, reglas de reenvío del buzón, consentimientos a aplicaciones, cambios de administradores. Detecciones, casos y avisos como el resto. | M | Un tenant de prueba con su consentimiento: cada detección reproducida con un evento real anonimizado, atribución al cliente sin ambigüedad y sin credenciales en registros ni pantallas. |
| **M2** | **Barrido retrospectivo de indicadores** (con MISP como fuente; primera entrega en #123: Q-Feeds, MISP de cada empresa y boletines, solo IP y redes) | Al llegar un indicador nuevo (Q-Feeds, CrowdSec, un boletín o una instancia **MISP**: comunidad sectorial, CCN-CERT o INCIBE si dan acceso; también STIX/TAXII), búsqueda en los últimos 90 días de evidencias de todos los clientes y caso donde aparezca. | S/M | Un indicador añadido encuentra sus apariciones pasadas una sola vez y sin cruzar clientes; el barrido se puede repetir sin duplicar casos. MISP solo de lectura, con su clave por empresa y sin publicar datos de clientes hacia fuera. |
| **M3** | **Plan de seguridad por cliente y analista asignado** (primera entrega en #124) | Hoja de ruta de mejoras por cliente (responsable, fecha, estado) con revisión periódica registrada, visible en el portal y en el informe mensual; analista asignado visible para el cliente. | S | Plan y revisiones con historial; el cliente solo ve lo publicado; enlace con las evidencias NIS2/ENS. |
| **M4** | **Plan de respuesta a incidentes y ejercicios** (primera entrega en #125, con la notificación NIS2 de cada incidencia) | En el portal: contactos de crisis, activos críticos, escalado, plazos de notificación NIS2 (aviso temprano 24 h, informe 72 h) y registro de simulacros. | S/M | Plan por cliente con versión, recordatorio de revisión y evidencia exportable; plazos NIS2 calculados desde la detección. |
| **M5** | **Superficie de ataque externa** (primera entrega en #126) | Revisión programada, con autorización del cliente, de sus IP y dominios públicos: servicios expuestos, certificados por caducar, SPF/DMARC y comprobación de lo corregido. | M | Solo objetivos declarados y autorizados; frecuencia y alcance acotados; resultados por cliente sin falsos «sin riesgo». |
| **M6** | **Asistente de IA para analistas** (modelo en la nube o en local; primera entrega en #130, modo local con Ollama; **en pausa** desde el 10/12) | Resumen de un caso, siguientes pasos propuestos y borrador de la comunicación al cliente, siempre aprobados por una persona; ninguna acción automática. Dos modos por empresa: un proveedor en la nube con contrato de tratamiento, o un **modelo abierto en el propio servidor** (Ollama con Llama, Qwen o Mistral) para que los datos de los clientes no salgan de la instalación. | M | Decisión previa sobre qué datos salen al proveedor del modelo, contrato de tratamiento y aceptación del cliente; sin secretos ni datos de otros clientes en el contexto. En local: requisitos de memoria y GPU medidos y respuesta aceptable sin GPU, o el modo desactivado. |
| **M7** | **Métricas de servicio en el informe al cliente** (primera entrega en #127) | Tiempos medios de acuse, diagnóstico y resolución, a partir de los plazos ya registrados. | S | Cifras reproducibles desde los casos del periodo, con lo que no aplica marcado como tal. |
| **M8** | **Consulta de reputación de hashes, URL y dominios** (primera entrega en #131) | Desde la investigación y las detecciones, consulta bajo demanda (nunca automática ni masiva) en VirusTotal con la clave de cada empresa, con caché y cupo como CrowdSec; resultado guardado con su fecha. | S | Licencia comercial de VirusTotal contratada (la API gratuita no permite uso comercial); solo se envían indicadores, nunca archivos ni datos de clientes; una reputación mala no se presenta como infección (invariante 4). |
| **M9** | **Guardia del SOC** (primera entrega en #128, por Telegram y correo) | Calendario de guardias por empresa; un aviso urgente sin acusar escala al analista de guardia (Telegram, SMS o llamada) y, si no responde en el plazo, al siguiente. Hoy ese escalado se queda en «Salud del SOC». | M | Escalado probado fuera de horario con un acuse que lo detiene; sin datos del cliente en el SMS o la llamada; registro de quién estaba de guardia en cada aviso. |
| **M10** | **Receta de n8n con el webhook** (primera entrega en #129) | Documentación y un flujo de ejemplo que recibe el webhook firmado del SOC, comprueba la firma y abre un ticket en Jira o un mensaje en Slack o Teams. Integra las herramientas del cliente sin meter un SOAR en el núcleo. | S | Flujo de ejemplo probado con un aviso real de prueba; la firma rechaza un cuerpo alterado. |

M2 (con MISP), M6 (modo local) y M8 a M10 salen de comparar el SOC con una infografía «Modern SOC: open source vs commercial» (09/12/2026). En ella VirusTotal, ANY.RUN y la API de OpenAI aparecían como código abierto y no lo son; Grafana y Prometheus vigilan la infraestructura, no los incidentes de los clientes.

**No se copia por ahora:**
- **Otro SIEM o panel** (Graylog, Splunk, Elastic, Grafana): Wazuh, el portal y los informes ya cubren recogida, normalización por cliente y paneles.
- **Otra herramienta de casos** (TheHive, Zammad): las incidencias, solicitudes, bandeja y plazos del portal ya lo cubren.
- **SOAR con acciones automáticas** (Shuffle, Cortex XSOAR): las acciones siguen cerradas y con aprobación (invariante 8); la automatización del cliente entra por el webhook (M10).
- **Análisis de malware en sandbox** (ANY.RUN, Joe Sandbox): servicio comercial; solo si un cliente lo pide, con su licencia.
- **Respuesta autónoma en los equipos** (aislar, deshabilitar cuentas): más adelante, como acciones cerradas de Wazuh con doble aprobación (invariante 8).
- **Integración con Jira o ServiceNow:** basta el webhook.
- **Formación y simulación de phishing:** mejor con un socio especializado.
- **Garantía económica y respuesta forense:** son contratos y servicios, no software.
- **Aplicación móvil:** el portal ya funciona en el móvil.

## Actualización: producto vendible (29–30/11/2026)

Se entregó todo lo necesario para vender la solución a integradores y MSSP, instalada en su servidor o como servicio multiempresa (#108 a #120; detalle en el [registro de cambios](changelog.md)):
- **Marca blanca y claves de servicios** en el panel.
- **Multiempresa en tres fases:** aislamiento; empresas independientes con su marca, correo, canales, dominio y auditoría; plazos, entregas, agentes y cuotas por empresa.
- **Instalación y arranque:** instalador completo con asistente de primer arranque, y modo demostración.
- **Licencias y versiones:** licencia firmada con módulos, versiones firmadas con aviso de actualización y panel central de instalaciones.
- **Datos regionales por empresa.**

Pendiente: la clave del fabricante, la web de descargas y los ensayos en una VM limpia ([trabajo pendiente](pending.md#lo-primero)).

## Actualización: equipos de los clientes y cumplimiento (23–29/11/2026)

El SOC pasa de vigilar solo los firewalls a vigilar también los PC y servidores de los clientes con el agente Wazuh, sin depender del fabricante del firewall:
- antivirus (Defender) con avisos urgentes;
- vulnerabilidades del software;
- accesos fallidos;
- configuración segura (CIS), con excepciones aceptadas por el cliente;
- integridad de archivos;
- equipos Linux.

Encima de todo ello, evidencias de cumplimiento NIS2/ENS por cliente, congeladas con huella y publicables en el portal. En el mismo periodo, el bloqueo se volvió independiente del fabricante: tabla de capacidades, DNS del SOC por la VPN, propagación automática y medición. Estado de cada pieza: [capacidades](capacidades.md).

Pendiente:
- validar cada pieza con un equipo y un cliente piloto reales;
- revisar las referencias de cumplimiento con un auditor;
- las mejoras listadas en [trabajo pendiente](pending.md#equipos-de-los-clientes).

## Actualización: políticas de firewall propuestas, fase 1 (11/11/2026)

El SOC propone por cliente, con la evidencia de 30 días:
- restringir servicios publicados;
- filtro por país;
- IPS en bloqueo;
- lista de salida C2;
- lista de bloqueo.

El SOC revisa y ofrece; el cliente aprueba o rechaza en su portal con MFA; el SOC aplica; a los 7 días se verifica el efecto. Detalle: [operación](operations.md#políticas-de-firewall-propuestas).

Pendiente:
- fase 2: aplicar con el control de cambios en OPNsense y por API en UniFi;
- fase 3: mínimo privilegio con el tráfico legítimo.

Ver [trabajo pendiente](pending.md).

## Actualización: solicitudes al SOC desde el portal (06/11/2026)

El cliente pide al SOC desde su portal:
- consultas;
- cambios;
- desbloqueos;
- sospechas de incidente.

El SOC las atiende desde su bandeja:
- responde (con aviso por correo sin el texto);
- pide información o resuelve;
- añade notas internas;
- abre una incidencia enlazada.

Detalle: [operación](operations.md#solicitudes-de-clientes).

Pendiente: plazos de respuesta para las solicitudes, adjuntos y solicitudes en el informe mensual.

## Actualización: avisos de vulnerabilidad dirigidos (06/11/2026)

El SOC cruza el modelo y la versión de cada firewall con las CVE de NVD (gravedad alta o crítica, o explotadas según CISA). Revisa, publica al cliente con una nota y el portal muestra el seguimiento hasta la versión corregida. Se envía un solo correo por cliente y el resultado cuenta en el factor «Firmware al día» del índice. Detalle: [operación](operations.md#avisos-de-vulnerabilidad-dirigidos).

Pendiente:
- llevar las vulnerabilidades avisadas al informe mensual;
- vigilar UniFi Network Application si se obtiene su versión;
- productos de Hillstone y Grandstream con datos reales.

## Actualización: avisos urgentes por Teams y Telegram (06/11/2026)

Los avisos urgentes llegan también a un canal de Teams (flujo de Workflows) o a un grupo de Telegram (bot del SOC), con el mismo contenido que el correo, prueba antes de activar y una sola publicación por aviso y canal. Detalle: [informes y correo](reports-and-mail.md#avisos-urgentes-por-teams-telegram-whatsapp-y-webhook).

Pendiente: crear el bot del SOC y probarlo con un cliente real; avisos de actuaciones o del informe mensual por chat si se piden.

## Actualización: conexión a Internet por sede (06/11/2026)

Se recogen las caídas de Internet que notifican los firewalls UniFi. Se muestran por sede en el portal, en el informe mensual y en la ficha del SOC.

No hay duración ni porcentaje de disponibilidad: el fabricante no envía la recuperación, y OPNsense no envía sus alarmas de gateway (comprobado con los datos reales). Detalle: [operación](operations.md#conexión-a-internet-por-sede).

Pendiente: duración mediante el estado de las consolas en la nube de UniFi.

## Actualización: índice de seguridad del cliente (06/11/2026)

Implementado el índice de seguridad, de 0 a 100, con 8 factores medidos por el SOC y una foto diaria con su evolución. Se ve en el portal (resumen y página propia, con los 3 pasos que más lo mejorarían), en el informe mensual y en la ficha del cliente. Detalle: [operación](operations.md#índice-de-seguridad-del-cliente).

Siguientes ideas de valor para el cliente:
- disponibilidad de Internet por sede;
- avisos urgentes por Teams (hecho, también Telegram);
- avisos de vulnerabilidad dirigidos (hecho);
- solicitudes al SOC desde el portal (hecho).

## Actualización: bloque 8, anclaje externo de la auditoría (06/11/2026)

Implementado el ancla diaria de la auditoría por correo:
- comprobación automática de las anclas enviadas, con aviso crítico si se borra o altera el final de la cadena;
- comprobación manual de un ancla recibida por correo desde «Auditoría».

Detalle: [seguridad](security.md).

Pendiente del bloque: rotación de `SECRET_KEY`, ensayo completo de recuperación de la VM y configurar la URL del monitor exterior.

## Actualización: bloque 6, informe mensual para dirección (05/11/2026)

Implementado el informe mensual para dirección:
- calculado con los informes semanales del mes y lo ya publicado al cliente;
- valoración del SOC;
- versión inmutable con rectificación;
- marca común en página, PDF y correo;
- correo opcional por cliente, con enlace firmado y sin reintento si el resultado es dudoso.

Detalle: [informe mensual](reports-and-mail.md#informe-mensual-para-dirección).

Con esto el bloque 6 queda cubierto. Pendiente: mostrar al cliente el cumplimiento de los plazos de atención, cuando se decida qué publicar sobre casos internos.

## Actualización: reputación propia del SOC, observación (05/11/2026)

Implementada la reputación propia del SOC: IPs que atacan a varios clientes, clasificadas en confirmada, propia o en observación, con frenos contra falsos positivos.

La página mide si la lista habría protegido a otros clientes: cuántas IPs marcadas atacan después a un cliente nuevo. Detalle: [integraciones](integrations.md#reputación-propia-del-soc).

Pendiente: distribuirla como opción de la lista de bloqueo de cada cliente, cuando la medida preventiva lo justifique.

## Actualización: inteligencia Q-Feeds, fase 1 (05/11/2026)

Implementada la descarga de las listas de Q-Feeds como fuente de inteligencia del SOC, en modo observación:
- copia local con vigencia;
- consulta en «Investigar IP»;
- coincidencias con los orígenes entrantes y, por primera vez, con los destinos salientes de los clientes, sin enviar IPs a terceros.

Detalle: [integraciones](integrations.md#inteligencia-q-feeds-fase-1).

Comprobado con una clave real del plan gratuito, que no incluye categorías por indicador.

Pendiente:
- fase 2: firewalls propios de ib-red, con el plugin oficial y la regla creada por el SOC con control de cambios;
- fase 3: firewalls de clientes, solo con acuerdo escrito de licencia.

## Actualización: bloque 6, avisos de actuaciones (30/10/2026)

Implementado el aviso por correo al cliente al asignar, devolver o validar una actuación publicada. Es opcional por cliente, con bandeja propia y sin reintento automático si el resultado es dudoso. Lleva solo el título, la fecha y el enlace al portal. Detalle: [avisos de actuaciones](reports-and-mail.md#avisos-de-actuaciones). Pendiente del bloque: informe mensual para dirección con versión publicada inmutable y correo mensual opcional.

## Actualización: bloque 5, plazos de atención (30/10/2026)

Implementados: plazos de acuse, diagnóstico y resolución por gravedad (globales y por cliente), hitos registrados la primera vez que ocurren, escalado con constancia en el caso, auditoría y aviso (crítico y por correo con gravedad alta o crítica), cola y columna en la bandeja, panel en la ficha y mantenimiento con motivo y caducidad (30 días). Detalle: [operación](operations.md#plazos-de-atención-sla). Pendiente del bloque: horario laboral, pausa mientras se espera al cliente y mostrar el cumplimiento al cliente (informes). Desactivados hasta que se activen en «Plazos de atención».

## Actualización: 4A/C1 en revisión (21/10/2026)

Reputación CrowdSec implementada con caché, fecha del dato y filtro de privacidad, solo para el equipo SOC y sin remediación. Modo gratuito preferente: listas del motor local (lista comunitaria y de la consola), comprobado contra un motor real; la API CTI de pago se combina con las listas para las IPs prioritarias, con cupo diario y mensual. Pendiente: instalar e inscribir el motor en la VM y decidir si comparte señales (lista completa o «Lite»); mostrarla en incidencias, mapa o informes requiere decidir qué se publica al cliente (y, en informes, congelarla con la versión publicada).

## Actualización: 3B servidor desplegado (20/10/2026)

Bandeja cifrada, confirmación por mensaje del motor nativo, identidad estable en el índice y deduplicación de evidencias/contadores. Pruebas de cortes, reinicio y repetición en laboratorio, y servicios privados comprobados con systemd. El Syslog anterior conserva su recorrido.

No se cierra el bloque 3 completo: falta el piloto real. El usuario ha descartado por ahora instalar un reenviador Linux en una sede. No se sustituye esa validación por pruebas de laboratorio. El siguiente bloque de desarrollo independiente es PostgreSQL y despliegue reproducible (4).

Detalle: [Entrega confirmada Wazuh 3B](entrega-wazuh-https.md).
