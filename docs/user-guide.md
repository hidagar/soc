# Guía funcional para entender el producto

Los nombres de menús pueden evolucionar; las rutas/handlers están en la referencia. Usar un entorno de desarrollo para recorrer estos flujos sin cambiar equipos o enviar correo reales.

## Operador

1. Acceder por correo y contraseña propia; completar MFA. El perfil de cuenta limita clientes y acciones.
2. **Alta guiada en 7 pasos:** cliente → sede → firewall → conexión → envío de logs → comprobación → servicios.
   - «+ Añadir cliente» abre el paso 1: nombre y, si se quiere, contacto. El identificador se genera solo.
   - Cada paso lleva al siguiente. Al confirmar la recepción, «Activar los servicios del cliente» abre su panel de servicios.
   - Se puede dejar a medias: la ficha del cliente indica el siguiente paso («Añadir la primera sede», «añadir firewall», «Continuar asistente»).
   - Un equipo nuevo siempre se da de alta con el asistente; la edición del cliente solo tiene sus datos básicos.
   - **«Servicios del cliente»**, en la ficha del cliente y en la de cada sede, reúne todo lo que se activa:
     - **Se editan ahí, con un solo botón:** portal (firewalls y detecciones, mapa en vivo), informe semanal y mensual por correo, avisos urgentes (y caídas de Internet) y avisos de actuaciones, cada uno con su destinatario.
     - **Se ven con su estado y un enlace a su página,** que conserva MFA y control de cambios: avisos urgentes por Teams o Telegram, lista de bloqueo, plazos de atención, informe mensual y panel Wazuh.
     - **Avisos de vulnerabilidad:** activarlo para que el cliente reciba un correo cuando el SOC publique vulnerabilidades de sus firewalls. Se revisan y publican en «Cobertura y salud › Vulnerabilidades».
     - **Teams o Telegram:** guardar el canal, enviar la prueba, comprobar que llega y activar. Solo salen los avisos nuevos; el correo sigue saliendo igual.
     - **Acceso al portal:** con administración de seguridad y acceso global, «Dar acceso al portal» crea la cuenta del cliente (solo verá ese cliente) y le envía la invitación en un paso. Pide el MFA reciente. La lista muestra quién tiene la invitación pendiente.
   - **«Sedes y firewalls»** (o «Firewalls de esta sede») muestra por equipo la recepción de registros, Zenarmor, la regla de bloqueo del SOC y las copias de configuración.
3. Añadir equipo con fabricante/perfil (incluido OPNsense + Zenarmor). Elegir gestión API/SSH cuando se necesite automatización, o instrucciones manuales cuando basten.
4. Completar dirección remota/selección cloud/MAC y credenciales solo en formularios específicos. Inventario descubre datos disponibles sin borrar los últimos hechos conocidos si falla una lectura.
5. Configurar exportación siguiendo el wizard. Revisar conflictos, categorías, destino, protocolo y red protegida. API conectada no cierra la recepción.
6. Comprobar evento real recibido e interpretado. La validación de amenaza es un paso aparte; dejarlo pendiente si no se puede generar/observar una muestra real segura.
7. Consultar Salud del SOC y bandeja de trabajo. Investigar detecciones, activos, acciones, exposición y cobertura; asignar tareas/runbook y publicar solo la comunicación apropiada.
   - El menú lateral muestra junto a «Solicitudes de clientes», «Vulnerabilidades» y «Políticas propuestas» cuántas esperan al SOC, en rojo si hay algo urgente.
   - «Línea de tiempo», en la ficha de cada cliente, reúne por día todo lo ocurrido con él (incidencias, avisos, solicitudes, vulnerabilidades, cambios, informes y caídas de Internet), con filtros por tipo y periodo.
   - «Inteligencia y bloqueo» reúne en pestañas la reputación CrowdSec, sus listas, las listas de bloqueo, Q-Feeds y la reputación propia.
   - El buscador del menú (tecla `/`) encuentra clientes, sedes, firewalls, incidencias, solicitudes (`SOL-`), políticas (`POL-`), CVE e IPs.
8. Atender los plazos de cada caso (si están activados en «Plazos de atención»): asumirlo es el acuse; la primera nota, acción, tarea para el cliente o comprobación de la guía es el diagnóstico. La cola «Plazo vencido o próximo» de la bandeja ordena lo urgente.
9. Con Q-Feeds configurado, revisar las conexiones salientes hacia indicadores de malware o C2. Están en la bandeja de trabajo («Conexiones hacia destinos maliciosos») y en «Inteligencia Q-Feeds». Cada una es un motivo para investigar el equipo interno, no una infección confirmada: marcarla «Sin riesgo» con el motivo o abrir una incidencia interna. Vuelve a la cola si hay tráfico nuevo hacia ese destino. Para indicadores de las listas, «Ver contexto en Q-Feeds» muestra veredicto, motivos y MITRE si la licencia incluye consultas.
10. Q-Feeds en la lista de bloqueo de un cliente: «IPs en listas de Q-Feeds» en su configuración, junto a CrowdSec. La tarjeta «Q-Feeds en esta lista» resume lo que aporta y permite excluir IPs. Además, la lista preventiva (todas las IPs de Q-Feeds, con su propia regla) y los dominios para el DNS. «Listas de bloqueo › Q-Feeds en los clientes» muestra el estado de todos y activa o desactiva estas opciones en varios clientes a la vez, con vista previa. En OPNsense 25.7 con API, «Preparar bloqueo DNS» crea la lista DNS con el control de cambios. «Ayuda › Capacidades por fabricante» indica qué es automático, guiado o está por comprobar en cada fabricante.
11. Antivirus de los equipos de los clientes («Cobertura y salud › Antivirus de equipos»): asignar los agentes nuevos a su cliente, revisar las detecciones de Defender («Revisada» o «Abrir incidencia») y vigilar los equipos sin protección, con firmas antiguas o que no informan.
10. Con acceso global, «Reputación propia» muestra las IPs que atacan a varios clientes y si, una vez marcadas, atacaron después a otros: es la medida para decidir si distribuir esa lista. No bloquea nada.
11. Atender las **solicitudes de clientes** («Respuesta › Solicitudes de clientes», también en la bandeja). Opciones:
    - **Responder:** el cliente lo ve en su portal y recibe un aviso por correo sin el texto. Al responder se elige si la solicitud queda en curso, esperando al cliente o resuelta.
    - **Nota interna:** no la ve el cliente.
    - **Asignársela.**
    - **Abrir una incidencia enlazada:** se usa cuando hay que investigar.

    Si los plazos de solicitudes están activados («Plazos de atención»), cada una muestra hasta cuándo hay que dar la primera respuesta y resolverla; las vencidas salen en el resumen.

    Las nuevas, y las que tienen un mensaje nuevo del cliente, llegan por correo al «Correo de operaciones» (Copias y recuperación). Si el cliente marca «afecta al trabajo ahora», el aviso lleva «URGENTE».
12. Revisar las **políticas propuestas** («Cobertura y salud › Políticas propuestas»):
    - Descartar las que no proceden.
    - Ofrecer las demás al cliente, con una explicación y una ventana.
    - Cuando el cliente apruebe, aplicar en la ventana y marcarlas como aplicadas. Para «restringir un servicio» en un OPNsense con API, «Preparar con el control de cambios» crea el plan con los orígenes autorizados; al confirmarlo activo, la propuesta se marca sola. El SOC comprueba el efecto a partir de los 7 días.
13. Revisar informe y acciones propuestas antes de activar envío semanal/avisos. Publicación y dirección de contacto no equivalen a preferencias de correo activadas.

## Cliente

Recibe invitación para establecer contraseña. La cuenta pertenece exactamente a su empresa; puede consultar comunicaciones e informes publicados, responder tareas permitidas y acceder a su dashboard Wazuh si el ámbito está preparado.

**Cambios propuestos** (portal › «Cambios propuestos», solo si el SOC ha ofrecido alguno):
- El SOC propone cambios en sus firewalls, con el motivo en cifras y una ventana.
- El cliente los aprueba o los rechaza con su código de doble factor, y puede dejar un comentario (por ejemplo, la IP de su proveedor).
- Nada se aplica sin su aprobación, y el historial muestra si se aplicaron y comprobaron.

**Inicio del portal:** arriba, «Estado de vuestra seguridad»:
- dice si todo está en orden o qué necesita atención (actuaciones, cambios por decidir, solicitudes que esperan respuesta, malware sin eliminar, equipos sin protección, firewalls por actualizar), con un enlace a cada cosa;
- incluye un botón para pedir algo al SOC.

«Ayuda» explica qué hace el SOC, qué hay en cada página y qué significa cada término.

**Solicitudes al SOC** (portal › «Solicitudes»):
- Elige qué necesita: consulta, cambio en el firewall o la red, desbloquear algo o sospecha de incidente. Después indica el asunto, la sede (opcional), el detalle y si afecta al trabajo ahora.
- Sigue la conversación y recibe un correo, sin el texto, cuando el SOC responde.
- Puede cerrarla cuando está resuelta y reabrirla, si no lo está, durante 14 días.
- **Equipos** (si el SOC activa «Portal: antivirus de equipos»): estado de Microsoft Defender en sus PC y servidores y sus detecciones de los últimos 90 días, sin rutas ni usuarios.
- Puede adjuntar archivos al abrirla y en cada mensaje: capturas (PNG, JPG, GIF, WebP), PDF, texto (TXT, LOG, CSV) y correos (EML, MSG). Como mucho 3 por mensaje, 1,8 MB en total y 20 por solicitud. El SOC también puede adjuntar en sus respuestas y en sus notas internas, que el cliente no ve. ClamAV analiza cada adjunto en el servidor del SOC. Si detecta una amenaza, el cliente ve el archivo «Bloqueado por el antivirus» y el SOC recibe una nota interna en la solicitud; solo puede descargarlo como muestra para analizarlo.
- Límites: 20 abiertas a la vez y 10 nuevas al día. El mapa agregado es opcional. No accede a notas/secretos del operador ni a incidentes internos por el hecho de existir.

Con «Mostrar firewalls y detecciones en el portal del cliente» activado en la ficha del cliente (desactivado por defecto), el portal añade:

- **Firewalls:** por equipo, sede, fabricante, modelo, versión, estado resumido («Protegido y monitorizado», «Comprobaciones en curso», «En revisión por el SOC», mantenimiento o pausa), último registro recibido, motores de protección con su estado y modo IPS/IDS, aviso de actualizaciones disponibles y detecciones de los últimos 7 días. No muestra los textos de las brechas del SOC, errores de gestión ni datos de conexión.
- **Detecciones:** periodo de 24 h, 7 o 30 días, con filtros por firewall y acción; totales, evolución diaria, tipo de detección, países de origen, firmas más frecuentes, IPs públicas de origen más activas y registro paginado con fecha, firewall, firma, categoría, origen, país, destino, puerto y acción. Son los mismos campos que la proyección del índice Wazuh del cliente.
- **Menú del portal** (Resumen, Firewalls, Detecciones, Mapa si está activado, Informes y Actuaciones). Informes y Actuaciones son páginas propias y siempre están disponibles: todos los informes publicados, y las tareas pendientes y las 20 cerradas más recientes. El Resumen muestra los tres últimos informes y las tareas pendientes y enlace «Panel avanzado (Wazuh)» solo cuando su ámbito Wazuh está verificado. El menú también aparece al abrir un informe o una tarea.
- **Índice de seguridad:** una cifra de 0 a 100 en el resumen y en su propia página, con lo que suma y lo que resta, los 3 pasos que más la subirían y su evolución. También aparece en el informe mensual, congelado con su versión, y el SOC lo ve en la ficha del cliente. Véase [operación](operations.md#índice-de-seguridad-del-cliente).
- **Conexión a Internet:** el resumen muestra, por sede, las caídas de Internet que ha notificado su firewall en 30 días. Se indica cuándo un firewall no informa de caídas, y no se muestra la duración porque el fabricante no la envía. Véase [operación](operations.md#conexión-a-internet-por-sede).
- **Informes mensuales:** cuando el SOC publica el informe del mes, aparece en «Informes» por encima de los semanales, con su PDF y sus versiones. Si el cliente lo pide, también llega un enlace por correo a la dirección. Véase [informe mensual](reports-and-mail.md#informe-mensual-para-dirección).
- **Informes:** el listado muestra el estado de cada informe («Publicado el…», «Rectificado · versión N»), no las cifras del momento, que pueden diferir de lo publicado. Una publicación que enlace un informe sin recopilación completa (semana abierta, sin fuentes o con la propiedad histórica pendiente) no lo publica: no aparece ni se congela al abrirlo.
- **Actuaciones:** «Ver tarea y responder» solo mientras está pendiente o el SOC pide más información. Tras responder, la tarea muestra «Respuesta enviada» hasta que el SOC la valide; las validadas y canceladas indican que no hay que hacer nada más.
- **Avisos de actuaciones por correo:** con la opción activada en la ficha del cliente, recibe un correo al asignarle, devolverle o validarle una actuación, con el título y el enlace al portal; las instrucciones solo se ven en el portal. Véase [avisos de actuaciones](reports-and-mail.md#avisos-de-actuaciones).
- **Desde Internet:** cuando el SOC ha dado de alta vuestras IP públicas y dominios, autorizáis aquí (con vuestro código de verificación) que los revise desde fuera durante 12 meses, y podéis retirarlo cuando queráis. Muestra qué servicios responden, si el certificado de la web caduca, si el correo tiene SPF y DMARC, qué se pudo comprobar y qué no, y lo ya corregido.
- **Plan de seguridad:** cuando el SOC lo muestra, las mejoras acordadas (quién las hace, para cuándo, en qué estado y a qué medida de NIS2 o del ENS contribuyen), el analista asignado y las conclusiones de cada revisión. Las mejoras a cargo del cliente que pasan su fecha aparecen en el resumen. Para comentar una mejora o cambiar una fecha, «Solicitudes».
- **Plan de respuesta:** cuando el SOC lo muestra, la versión aprobada del plan para imprimir (contactos de crisis, activos críticos, escalado y a quién notificar), las anteriores y los ejercicios. Si un incidente publicado es significativo según NIS2, sus plazos de notificación (24 horas, 72 horas y un mes) y lo ya enviado; mientras quede algo pendiente, aparece en el resumen.
- **Cumplimiento:** cuando el SOC publica una evidencia de un periodo, «Cumplimiento» muestra, medida por medida, lo que el SOC acredita con su referencia a NIS2 y al ENS (inventario, registros, detección, antivirus, vulnerabilidades, configuración, cambios, accesos e incidencias comunicadas) y lo que depende de la entidad. Se imprime o se guarda en PDF para el auditor; lleva una huella SHA-256 que permite comprobar que no se ha modificado.
- **Configuración segura:** en «Equipos», qué parte de las recomendaciones de su guía de configuración (CIS) cumple cada equipo y las que más se repiten sin cumplir; el inicio avisa si un equipo cumple menos de la mitad. Si el SOC propone no aplicar una recomendación (por ejemplo, porque la necesita un programa), el cliente la acepta o la rechaza en «Excepciones» con su código MFA; aceptada, deja de contar hasta su fecha de revisión y puede retirarla cuando quiera.
- **Cambios en archivos importantes:** en «Equipos», los cambios de 30 días en lo que decide qué programas arrancan solos, quién puede entrar y cómo se resuelven los nombres, con su estado de revisión por el SOC; sin rutas ni usuarios.
- **Intentos de acceso fallidos:** en «Equipos», las contraseñas equivocadas repetidas al entrar en sus equipos (Windows, escritorio remoto, SSH) en 30 días, si vinieron de Internet o de la red interna y si el SOC lo ha revisado, sin las cuentas probadas. Un acceso correcto después de varios fallos desde Internet llega también como aviso urgente y el inicio pide confirmarlo.
- **Actualizaciones pendientes:** en «Equipos», los programas con fallos de seguridad críticos o altos de cada equipo, con su enlace a NVD; el inicio avisa si hay equipos con fallos críticos. El SOC los ve todos en «Vulnerabilidades de equipos».
- **Probabilidad de explotación:** en «Vulnerabilidades» y en las actualizaciones pendientes de «Equipos», junto a la gravedad, «Probabilidad de explotación en 30 días: 94 % (alta)» (EPSS de FIRST) o «sin dato». Ordena qué actualizar primero dentro de la misma gravedad; no es la gravedad ni indica que haya habido un ataque.
- **Reputación de los orígenes:** en «Detecciones», cada IP de origen puede llevar etiquetas como «Maliciosa según CrowdSec», «En listas de amenazas de Q-Feeds» o «Ataca también a otras empresas del servicio». Son contexto, sin detalles internos ni datos de otros clientes.
- **Bloqueo proactivo:** si el SOC aplica su lista de bloqueo en el firewall del cliente, la página Firewalls y los informes semanal y mensual indican cuántas IPs maliciosas contiene (cuántas figuran en CrowdSec y cuántas en Q-Feeds) y cuántos paquetes bloqueó, y aparte la lista preventiva de Q-Feeds con lo que cortó, sin mostrar las IPs ni los motivos.
- **Mapa:** vista agregada por país sin el detalle de eventos; en el portal se consulta como mucho cada 60 s, también en modo presentación.

**Ver como cliente (personal del SOC):** el botón «Ver como cliente» de la ficha del cliente abre su portal tal como lo ve él, con las mismas páginas, opciones activadas y proyección de datos. Es de solo lectura: no se puede responder a tareas ni cerrar su sesión. Lo pueden usar los usuarios del SOC con ese cliente en su ámbito (fuera de él da 404), y cada página consultada queda en la auditoría (`customer.preview`). Las cuentas de cliente no tienen acceso.

Nunca se muestran notas internas, recomendaciones del SOC, identificadores de Wazuh, identidades de equipos, incidencias no publicadas ni reputación CrowdSec. Las detecciones se limitan al propietario histórico de la evidencia (`client_scope_id`) que coincide con el cliente actual del equipo, como en el resto de vistas.

El correo semanal enlaza al informe web, desde donde puede descargar PDF. No se adjunta PDF. Un enlace firmado está limitado a ese informe y puede caducar/revocarse; no da acceso al panel entero.

## Pantallas y significado

| Pantalla | Pregunta que responde |
|---|---|
| Conexiones / ficha | ¿Podemos gestionar el equipo y qué inventario se conoce? |
| Wizard / recepción | ¿Está configurada la salida y se ha recibido/interpretado un evento? |
| Salud del SOC | ¿Funcionan tareas y servicios? ¿Hay silencio, atraso o errores? |
| Protección/cobertura | ¿Qué motor/red está configurado, observado y validado? |
| Detecciones / investigación | ¿Qué evidencia llegó, qué acción indicó el motor y qué activo puede atribuirse? |
| Bandeja/incidencias/tareas | ¿Qué requiere trabajo, quién lo atiende y qué se ha comunicado? |
| Mapa | ¿Desde/hacia qué infraestructura pública se observaron eventos? No acredita identidad del atacante. |
| Auditoría | ¿Quién hizo qué acción y cuándo? Con ancla diaria por correo para detectar borrados. No sustituye los logs del firewall. |
| Copias | ¿Qué copia y verificación existen? No prueba por sí sola una restauración VM completa. |

Eliminar una sede o cambiar propiedad no es una limpieza inocua: revisar relaciones, permisos y datos históricos según el formulario/constraints. No usar una operación masiva para saltarse las señales de propiedad.
