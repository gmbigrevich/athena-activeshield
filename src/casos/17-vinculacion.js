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
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'provincia', mitre: ['T1656', 'T1583.001'],
    campos: [{ id: 'dominio', label: 'Sitio falso', ok: ['{DOM}'] }, { id: 'contacto', label: 'Contacto que usan', ok: ['{TEL}'] }],
    pistas: [], explica: 'Los sistemas propios están intactos, pero estafan a vecinos usando la imagen de un canal común. No hay nada interno que aislar: se escala para pedir la baja de {DOM} y difundir una advertencia. Afecta a todos los organismos que atienden por ese canal, y con ese alcance se reporta a la ATI.'
  }
);
