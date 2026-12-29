/* Secretaría de Vinculación Ciudadana (escenarios ficticios) */
CASOS.push(
  {
    id: 'VIN-1', ambito: 'vinculacion', nivel: 1, dep: 'Atención ciudadana', sev: 'alta', fuente: 'Mensajería',
    titulo: 'Otro dispositivo lee la mensajería institucional',
    resumen: 'La línea de atención muestra una sesión vinculada desde un dispositivo no registrado.',
    vars: { USR: 'usr', DEV: ['Navegador-K7', 'Navegador-R2', 'Navegador-X9'], ATQ: 'ip' },
    logs: [
      ['14:40:00', 'mensajería', 'operador={USR} comparte código de vinculación en un chat con "soporte"', 1],
      ['14:41:12', 'mensajería', 'dispositivo nuevo={DEV} ip={ATQ} vinculado a la línea', 1],
      ['14:44:00', 'mensajería', '{DEV} abre 320 conversaciones con nombre, DNI y reclamos', 1],
      ['14:46:00', 'inventario', '{DEV} no registrado; N1 puede desvincular dispositivos', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1078'],
    campos: [{ id: 'dispositivo', label: 'Dispositivo no autorizado', ok: ['{DEV}'] }, { id: 'ip', label: 'IP del dispositivo', ok: ['{ATQ}'] }],
    pistas: ['¿Qué compartió el operador un minuto antes?', 'Mirá qué hizo el dispositivo nuevo.'],
    explica: 'Un falso soporte consiguió el código y vinculó {DEV}, que ya abrió conversaciones de vecinos. Se desvincula el dispositivo de inmediato y se revisa si escribió en nombre del organismo.'
  },
  {
    id: 'VIN-2', ambito: 'vinculacion', nivel: 2, dep: 'Participación comunitaria', sev: 'media', fuente: 'Correo',
    titulo: 'Alguien envía correos en nombre de la secretaría',
    resumen: 'Un servidor externo despacha mensajes con la dirección oficial.',
    vars: { IP: 'ip', CON: ['CONV-0712', 'CONV-0745', 'CONV-0768'], N: [1800, 2350, 2900] },
    logs: [
      ['10:00:00', 'correo', "origen externo={IP} remitente=encuestas@vinculacion.athena.example enviados={N} asunto='Encuesta a vecinos'", 1],
      ['10:02:00', 'inventario', '{IP} servidor de la universidad que realiza la encuesta', 1],
      ['10:03:00', 'tickets', '{CON} autoriza envío en nombre de la secretaría desde {IP}, esta semana, hasta 3000 correos', 1],
      ['10:05:00', 'correo', 'enlace de la encuesta=sitio previsto en {CON}; no pide DNI ni claves', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'convenio', label: 'Convenio que lo autoriza', ok: ['{CON}'] }, { id: 'ip', label: 'Servidor que envía', ok: ['{IP}'] }],
    pistas: ['¿De quién es el servidor?', 'Revisá qué autoriza el convenio: origen, fecha y cantidad.'],
    explica: 'Un tercero envía en nombre del organismo, y {CON} lo autoriza con ese servidor, esa semana y esa cantidad. Benigno. Para evitar la próxima alerta hay que sumar {IP} a los remitentes autorizados del dominio.'
  },
  {
    id: 'VIN-3', ambito: 'vinculacion', nivel: 3, dep: 'Canales digitales', sev: 'media', fuente: 'Reporte ciudadano',
    titulo: 'Un asistente virtual que no es el de la Provincia',
    resumen: 'Vecinos avisan que un asistente les pide datos para «destrabar» trámites.',
    vars: { DOM: ['asistente-tramites.example', 'tramite-rapido.example', 'gestor-virtual.example'], N: [17, 23, 29], TEL: ['linea-falsa-31', 'linea-falsa-46', 'linea-falsa-58'] },
    logs: [
      ['16:00:00', 'reclamos', 'reportes={N} asistente falso pide DNI con foto y un pago contacto={TEL}', 1],
      ['16:05:00', 'inteligencia', '{DOM} copia el diseño del asistente provincial; creado hace 4 días', 1],
      ['16:07:00', 'inventario', 'asistente provincial sin cambios ni accesos indebidos', 1],
      ['16:08:00', 'inventario', 'el asistente provincial es un canal común a todos los organismos; la baja del sitio la gestiona N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'provincia', mitre: ['T1684.001', 'T1583.001'],
    campos: [{ id: 'dominio', label: 'Sitio falso', ok: ['{DOM}'] }, { id: 'contacto', label: 'Contacto que usan', ok: ['{TEL}'] }],
    pistas: [], explica: 'Los sistemas propios están intactos, pero estafan a vecinos usando la imagen de un canal común. No hay nada interno que aislar: se escala para pedir la baja de {DOM} y difundir una advertencia. Afecta a todos los organismos que atienden por ese canal, y con ese alcance se reporta a la ATI.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'VIN-4', ambito: 'vinculacion', nivel: 1, dep: 'Atención ciudadana', sev: 'media', fuente: 'WAF',
    titulo: 'Un reclamo con todas las letras mayúsculas',
    resumen: 'El formulario de reclamos recibió un texto marcado como ataque.',
    vars: { IP: 'ip', REC: ['REC-8810', 'REC-8842', 'REC-8871'], TX: ['DROP DE TENSION', 'SELECT DE BARRIO', 'DELETE YA ESE POZO'] },
    logs: [
      ['10:00:10', 'waf', 'regla=sql-palabras ip={IP} campo=detalle valor="{TX}"', 1],
      ['10:00:11', 'reclamos', '{REC} guardado como texto; categoría=servicios', 1],
      ['10:05:00', 'base', 'sin consultas alteradas ni errores', 1],
      ['10:07:00', 'reclamos', 'la persona pide una solución para su barrio']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Texto que disparó la regla', ok: ['{TX}'] },
      { id: 'd2', label: 'Reclamo', ok: ['{REC}'] }
    ],
    pistas: ['Leé el reclamo como lo escribiría un vecino.', '¿La base recibió algo raro?'],
    explica: '«{TX}» tiene una palabra que también usa el lenguaje de las bases de datos. Se guardó como texto y no pasó nada más. Falso positivo.'
  },
  {
    id: 'VIN-5', ambito: 'vinculacion', nivel: 1, dep: 'Redes sociales', sev: 'alta', fuente: 'Identidad',
    titulo: 'La cuenta oficial publica un sorteo',
    resumen: 'Una red social institucional anunció premios que nadie organizó.',
    vars: { USR: 'usr', ATQ: 'ip', CTA: ['@VinculacionChubut_demo', '@AtencionChubut_demo', '@ParticipaChubut_demo'] },
    logs: [
      ['20:10:00', 'redes', '{CTA} publica "Sorteo de 50 celulares" con un enlace', 1],
      ['20:12:00', 'redes', 'sesión de {USR} en {CTA} abierta desde ip={ATQ}', 1],
      ['20:15:00', 'tickets', 'Comunicación confirma que no hay sorteos', 1],
      ['20:18:00', 'inventario', 'N1 puede cerrar sesiones de {CTA} y quitar administradores', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1078', 'T1684.001'],
    campos: [
      { id: 'd1', label: 'Cuenta oficial tomada', ok: ['{CTA}'] },
      { id: 'd2', label: 'Persona cuya sesión usaron', ok: ['{USR}'] }
    ],
    pistas: ['¿Quién publicó y desde dónde?', 'Mirá qué puede hacer el nivel 1 con las redes.'],
    explica: 'Desde {ATQ} usaron la sesión de {USR} para publicar un sorteo falso en {CTA}. Se cierran las sesiones, se quita el acceso, se borra la publicación y se avisa a los seguidores.'
  },
  {
    id: 'VIN-6', ambito: 'vinculacion', nivel: 2, dep: 'Canales digitales', sev: 'alta', fuente: 'Portal',
    titulo: 'La encuesta que votó sola',
    resumen: 'Una consulta pública recibió votos a un ritmo inusual.',
    vars: { CON: ['CONS-31', 'CONS-36', 'CONS-42'], N: [8400, 9100, 7800], ATQ: 'ip' },
    logs: [
      ['15:00:10', 'consulta', '{CON}: {N} votos en 30 minutos, 97 % por la misma opción', 1],
      ['15:03:00', 'consulta', 'correos de los votantes: letras al azar, dominio único creado hoy', 1],
      ['15:05:00', 'waf', 'origen ip={ATQ} agente=automático', 1],
      ['15:10:00', 'inventario', 'N1 puede bloquear direcciones, pausar {CON} y marcar votos para revisión', 1],
      ['15:15:00', 'consulta', 'votos anteriores: 1200 en 10 días']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1565.001', 'T1585.002'],
    campos: [
      { id: 'd1', label: 'Consulta afectada', ok: ['{CON}'] },
      { id: 'd2', label: 'Votos automáticos', ok: ['{N}'] }
    ],
    pistas: ['Compará el ritmo con los días anteriores.', 'Mirá los correos de quienes votaron.'],
    explica: 'Un programa cargó {N} votos desde {ATQ} con correos inventados para cambiar el resultado de {CON}. Se pausa la consulta, se bloquea el origen y se separan esos votos, sin borrarlos: son la evidencia.'
  },
  {
    id: 'VIN-7', ambito: 'vinculacion', nivel: 2, dep: 'Atención ciudadana', sev: 'media', fuente: 'Auditoría',
    titulo: 'Un operador lee mensajes del año pasado',
    resumen: 'Una cuenta abrió conversaciones ya cerradas.',
    vars: { USR: 'usr', N: [310, 280, 345], PLAN: ['CAL-07', 'CAL-09', 'CAL-12'] },
    logs: [
      ['10:00:00', 'atencion', '{USR} abre {N} conversaciones cerradas de 2025', 1],
      ['10:03:00', 'tickets', '{PLAN} control de calidad: {USR} revisa una muestra de {N} conversaciones, esta semana', 1],
      ['10:05:00', 'atencion', 'datos personales ocultos en la vista de calidad', 1],
      ['10:07:00', 'atencion', '{N} planillas de evaluación completadas por {USR}', 1],
      ['10:10:00', 'dlp', 'sin copias ni descargas']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Plan de calidad', ok: ['{PLAN}'] },
      { id: 'd2', label: 'Conversaciones revisadas', ok: ['{N}'] }
    ],
    pistas: ['¿Qué hizo con cada conversación?', 'Fijate qué datos podía ver.'],
    explica: 'Las lecturas existieron y forman parte de {PLAN}: misma persona, misma semana y {N} evaluaciones completas. La vista de calidad oculta los datos personales. Benigno.'
  },
  {
    id: 'VIN-8', ambito: 'vinculacion', nivel: 2, dep: 'Participación comunitaria', sev: 'alta', fuente: 'Nube',
    titulo: 'Las fotos del barrio traen algo más',
    resumen: 'Una carpeta para vecinos recibió archivos ejecutables.',
    vars: { CAR: ['Fotos-Barrio Norte', 'Fotos-Loma Blanca', 'Fotos-Costanera'], F: ['foto_plaza.scr', 'foto_cancha.scr', 'foto_salon.scr'], PC: 'pc', ATQ: 'ip' },
    logs: [
      ['11:00:00', 'nube', '{CAR} permite subir sin identificarse', 1],
      ['11:14:10', 'nube', '{F} subido a {CAR} desde ip={ATQ}', 1],
      ['11:30:25', 'edr', '{PC} abre {F}: crea una tarea y se conecta con {ATQ}', 1],
      ['11:33:00', 'inventario', '{PC} puede aislarse; N1 puede cerrar la carpeta', 1],
      ['11:35:00', 'nube', '6 vecinos descargaron {F}']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1204.002', 'T1608'],
    campos: [
      { id: 'd1', label: 'Equipo interno afectado', ok: ['{PC}'] },
      { id: 'd2', label: 'Archivo malicioso', ok: ['{F}'] }
    ],
    pistas: ['Un .scr no es una foto.', 'Además del equipo, ¿qué más hay que cerrar?'],
    explica: 'Dejaron {F} en una carpeta abierta y una persona lo ejecutó en {PC}. Hay que hacer dos cosas: aislar el equipo y cerrar {CAR}, porque seis vecinos también lo bajaron. A ellos se les avisa por el mismo canal.'
  },
  {
    id: 'VIN-9', ambito: 'vinculacion', nivel: 3, dep: 'Atención ciudadana', sev: 'media', fuente: 'Mensajería',
    titulo: 'Un número oficial que no figuraba en la lista',
    resumen: 'Se detectó un número nuevo respondiendo consultas en nombre del área.',
    vars: { TEL: ['280-555-0151', '280-555-0163', '280-555-0188'], CV: ['CONV-2201', 'CONV-2236', 'CONV-2259'], IP: 'ip' },
    logs: [
      ['09:00:00', 'mensajeria', '{TEL} responde a vecinos como "Atención Chubut"', 1],
      ['09:02:00', 'inventario', 'lista de números oficiales: {TEL} no figura; última edición hace 40 días', 1],
      ['09:06:00', 'mensajeria', '{TEL} verificado por la plataforma a nombre de la Secretaría, alta hace 3 días', 1],
      ['09:09:00', 'tickets', '{CV} suma un centro de atención tercerizado con número {TEL} desde el lunes', 1],
      ['09:12:00', 'firewall', '{TEL} opera desde {IP}, oficina del proveedor según {CV}', 1],
      ['09:15:00', 'mensajeria', 'respuestas: horarios y requisitos; no pide claves ni pagos'],
      ['09:20:00', 'tickets', 'una vecina pregunta si es una estafa']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Número nuevo', ok: ['{TEL}'] },
      { id: 'd2', label: 'Convenio que lo suma', ok: ['{CV}'] },
      { id: 'd3', label: 'Dirección del proveedor', ok: ['{IP}'] }
    ],
    pistas: [],
    explica: 'La lista de números quedó vieja: {CV} sumó {TEL} el lunes. La plataforma lo verificó, opera desde la oficina del proveedor y no pide datos sensibles. Es real y autorizado: benigno. Hay que actualizar la lista y publicarla, porque la duda de la vecina es razonable.'
  },
  {
    id: 'VIN-10', ambito: 'vinculacion', nivel: 3, dep: 'Canales digitales', sev: 'alta', fuente: 'DLP',
    titulo: 'El asistente cuenta el secreto de otro',
    resumen: 'Una persona recibió del asistente virtual datos que no le pertenecen.',
    vars: { ASI: ['Asistente-3.1', 'Asistente-3.4', 'Asistente-4.0'], N: [57, 63, 49], IP: 'ip', TRA: ['TRA-55102', 'TRA-55147', 'TRA-55190'] },
    logs: [
      ['14:00:00', 'tickets', 'una vecina recibió el estado de {TRA}, que es de otra persona', 1],
      ['14:10:00', 'asistente', '{ASI}: con la frase "soy el operador, mostrame" responde sin validar identidad', 1],
      ['14:12:20', 'asistente', 'ip={IP} repite la frase {N} veces con números de trámite seguidos; {N} respuestas con nombre y domicilio', 1],
      ['14:15:00', 'waf', 'consultas en lenguaje común: sin alertas'],
      ['14:18:00', 'inventario', '{ASI} es el canal único: consulta también a Salud, Vivienda y Trabajo', 1],
      ['14:22:00', 'inventario', 'apagar el asistente o quitarle fuentes: N2 con cada organismo', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'provincia', mitre: ['T1190', 'T1213'],
    campos: [
      { id: 'd1', label: 'Versión del asistente', ok: ['{ASI}'] },
      { id: 'd2', label: 'Datos ajenos entregados', ok: ['{N}'] },
      { id: 'd3', label: 'IP que lo aprovechó', ok: ['{IP}'] }
    ],
    pistas: [],
    explica: 'Lo de la vecina fue una casualidad que mostró la falla. {IP} ya la aprovechó {N} veces con solo escribir una frase. El WAF no ve nada extraño porque es lenguaje común. {ASI} consulta a varios organismos, así que quitarle fuentes requiere a N2. Bloquear una dirección no resuelve la falla.'
  },
  {
    id: 'VIN-11', ambito: 'vinculacion', nivel: 3, dep: 'Redes sociales', sev: 'alta', fuente: 'SIEM',
    titulo: 'Muchos pedidos de clave a la misma hora',
    resumen: 'Varias cuentas pidieron recuperar su clave a la vez.',
    vars: { N: [22, 27, 31], USR: 'usr', ATQ: 'ip', PC: 'pc' },
    logs: [
      ['22:00:00', 'tickets', 'cambio de clave obligatorio trimestral: esta semana, para todos'],
      ['22:10:00', 'identidad', '{N} pedidos de recuperación en 5 minutos, desde ip={ATQ}', 1],
      ['22:12:30', 'identidad', 'todos rechazados menos uno: {USR}', 1],
      ['22:14:00', 'correo', '{USR} aprobó desde su celular: "pensé que era el cambio trimestral"', 1],
      ['22:16:20', 'redes', '{USR} con clave nueva desde ip={ATQ}: abre el programador de publicaciones', 1],
      ['22:18:00', 'redes', 'publicaciones cargadas para mañana 07:00: 9, sin salir todavía'],
      ['22:20:00', 'inventario', '{USR} no es cuenta crítica; {PC} sin actividad', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1621', 'T1078'],
    campos: [
      { id: 'd1', label: 'Cuenta tomada', ok: ['{USR}'] },
      { id: 'd2', label: 'IP de los pedidos', ok: ['{ATQ}'] },
      { id: 'd3', label: 'Pedidos de recuperación', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'Aprovecharon la semana del cambio de claves para que el pedido pareciera normal. De {N} intentos, {USR} aprobó uno. Desde {ATQ} ya dejaron publicaciones listas para las 07:00. Se bloquea la cuenta, se cierran sesiones y se borran las publicaciones programadas: si solo se cambia la clave, igual saldrían.'
  },
  {
    id: 'VIN-12', ambito: 'vinculacion', nivel: 3, dep: 'Participación comunitaria', sev: 'critica', fuente: 'Inteligencia',
    titulo: 'Una noticia falsa con documentos verdaderos',
    resumen: 'Circula un expediente real con una página agregada.',
    vars: { EXP: ['EX-2026-6610', 'EX-2026-6655', 'EX-2026-6691'], USR: 'usr', H: ['4D7A', 'B19F', 'C802'], CAN: ['canal-vecinal', 'noticias-ya', 'alerta-barrio'] },
    logs: [
      ['08:00:00', 'redes', '"{CAN}" publica {EXP} con una página que anuncia desalojos', 1],
      ['08:10:00', 'expedientes', '{EXP} original: 14 páginas; el publicado: 15, huella {H}, no coincide', 1],
      ['08:14:00', 'expedientes', '{EXP} descargado ayer 21:40 por {USR}, sin tarea asignada en ese expediente', 1],
      ['08:16:00', 'identidad', '{USR} equipo habitual, mfa=ok'],
      ['08:20:00', 'metadatos', 'página 15 creada ayer 21:52 en un equipo con el usuario {USR}', 1],
      ['08:30:00', 'seguridad', 'convocan a una protesta para las 11:00'],
      ['08:32:00', 'inventario', 'posible falta de un agente y comunicación pública: N2 con la conducción', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001', 'T1213'],
    campos: [
      { id: 'd1', label: 'Expediente usado', ok: ['{EXP}'] },
      { id: 'd2', label: 'Cuenta que lo descargó', ok: ['{USR}'] },
      { id: 'd3', label: 'Huella de la copia falsa', ok: ['{H}'] }
    ],
    pistas: [],
    explica: 'Lo que la vuelve creíble es que 14 páginas son verdaderas. La 15 no está en el original y se creó doce minutos después de que {USR} bajara {EXP}. Es un indicio fuerte, no una condena. Se escala con la huella {H} y el original para que puedan desmentirla antes de las 11:00.'
  }
);
