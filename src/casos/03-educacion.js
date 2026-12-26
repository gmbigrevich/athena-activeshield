/* Ministerio de Educación (escenarios ficticios) */
CASOS.push(
  {
    id: 'EDU-1', ambito: 'educacion', nivel: 1, dep: 'Escuelas', sev: 'media', fuente: 'Antivirus',
    titulo: 'Troyano detectado en veinte aulas al mismo tiempo',
    resumen: 'El antivirus marcó como troyano el instalador del programa de geometría que usan las escuelas.',
    vars: { ARCH: ['geoaula_5.2.exe', 'geoaula_5.3.exe', 'geoaula_5.4.exe'], AV: ['AV-20931', 'AV-21007', 'AV-21164'] },
    logs: [
      ['08:05:11', 'antivirus', 'detección Heur.Troyano.Gen archivo={ARCH} equipos=20 acción=cuarentena', 1],
      ['08:06:00', 'edr', 'archivo={ARCH} firma=válida editor="GeoAula Educativa" hash=igual al publicado por el editor', 1],
      ['08:20:45', 'antivirus', 'boletín {AV}: firma Heur.Troyano.Gen RETIRADA por detecciones erróneas en {ARCH}', 1],
      ['08:25:00', 'edr', 'equipos=20 sin procesos, conexiones ni cambios anómalos']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'archivo', label: 'Archivo marcado', ok: ['{ARCH}'] },
      { id: 'boletin', label: 'Boletín del fabricante', ok: ['{AV}'] }
    ],
    pistas: ['Comprobá si el archivo está firmado y si su hash es el oficial.', 'Los fabricantes avisan cuando retiran una firma equivocada.'],
    explica: 'El archivo es legítimo, tiene el hash oficial y el propio fabricante retiró la firma en {AV}. La detección fue un error: falso positivo. Se cierra, se libera la cuarentena y se actualizan las firmas.'
  },
  {
    id: 'EDU-2', ambito: 'educacion', nivel: 2, dep: 'Plantel docente', sev: 'alta', fuente: 'Correo',
    titulo: 'Una cuenta docente envía cientos de correos',
    resumen: 'La plataforma de correo limitó los envíos de una cuenta que superó su volumen normal.',
    vars: { USR: 'usr', ATQ: 'ip', N: [870, 930, 1120] },
    logs: [
      ['21:02:00', 'identidad', 'usuario={USR} ip={ATQ} solicitudes MFA=17 rechazadas=16 en 9m', 1],
      ['21:11:34', 'identidad', 'usuario={USR} ip={ATQ} solicitud MFA APROBADA login OK', 1],
      ['21:14:09', 'correo', "usuario={USR} ip={ATQ} regla nueva: mover respuestas a 'RSS'", 1],
      ['21:16:40', 'correo', "usuario={USR} enviados={N} asunto='Beca docente: complete sus datos'", 1],
      ['21:30:00', 'correo', 'límite de envío aplicado a {USR}; la sesión sigue activa']
    ],
    veredicto: 'vp', accion: 'contener', dp: null, rep: 'organismo', mitre: ['T1621'],
    campos: [
      { id: 'cuenta', label: 'Cuenta comprometida', ok: ['{USR}'] },
      { id: 'ip', label: 'IP que pidió los accesos', ok: ['{ATQ}'] }
    ],
    pistas: ['Contá cuántas solicitudes de segundo factor recibió antes del ingreso.', 'El límite de envío no expulsa a quien ya está adentro.'],
    explica: 'Le mandaron 17 solicitudes de segundo factor hasta que aceptó una: fatiga de MFA. Después usaron la cuenta para enviar phishing y ocultaron las respuestas. La sesión sigue abierta, así que se bloquea la cuenta y se revocan sus sesiones. Si se vieron datos personales es algo que N2 debe confirmar, por eso ese punto no resta.'
  },
  {
    id: 'EDU-3', ambito: 'educacion', nivel: 3, dep: 'Becas', sev: 'media', fuente: 'Nube',
    titulo: 'Una planilla compartida con todo Internet',
    resumen: 'El control de la nube avisa que un archivo interno tiene un enlace público.',
    vars: { USR: 'usr', F: ['becas_inclusion.xlsx', 'apoyos_escolares.xlsx', 'integracion_2026.xlsx'], N: [2140, 2875, 3320] },
    logs: [
      ['10:11:09', 'nube', 'usuario={USR} archivo={F} permiso="cualquiera con el enlace"', 1],
      ['10:12:30', 'nube', 'archivo={F} contenido: DNI, diagnóstico, escuela; filas={N}; menores de edad=si', 1],
      ['12:40:18', 'nube', 'archivo={F} descargas anónimas=64 desde 31 IP externas', 1],
      ['12:45:00', 'tickets', "pedido de {USR}: '¿cómo comparto la planilla con las escuelas?' sin responder"],
      ['12:46:00', 'nube', 'cambiar permisos de {F} requiere al propietario o al administrador N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['NA'],
    campos: [
      { id: 'archivo', label: 'Archivo expuesto', ok: ['{F}'] },
      { id: 'descargas', label: 'Descargas anónimas', ok: ['64'] }
    ],
    pistas: [], explica: 'No hay un atacante, pero sí un incidente real: datos de salud de menores quedaron públicos y se descargaron 64 veces. Un error humano también es un verdadero positivo, y por eso no hay técnica ATT&CK que asignar. El nivel 1 no puede cambiar el permiso: escala ya para que lo cierren y evalúen el aviso a las familias.'
  }
);
