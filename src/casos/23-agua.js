/* Instituto Provincial del Agua (IPA) (escenarios ficticios) */
CASOS.push(
  {
    id: 'IPA-1', ambito: 'agua', nivel: 1, dep: 'Red de monitoreo de ríos', sev: 'media', fuente: 'Telemetría',
    titulo: 'Un río que sube demasiado rápido',
    resumen: 'La regla de manipulación de sensores se activó por una suba brusca de caudal.',
    vars: { S: ['AFORO-03', 'AFORO-07', 'AFORO-11'], BOL: ['HIDRO-212', 'HIDRO-229', 'HIDRO-243'] },
    logs: [
      ['06:00:00', 'telemetría', 'regla=dato_manipulado sensor={S} caudal +140% en 5 h', 1],
      ['06:05:00', 'telemetría', 'sensores aguas arriba y aguas abajo de {S} muestran la misma suba, con retraso', 1],
      ['06:10:00', 'tickets', 'boletín {BOL}: deshielo y lluvia en cordillera, crecida prevista', 1],
      ['06:12:00', 'telemetría', '{S} sin accesos remotos ni cambios de configuración', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'sensor', label: 'Sensor que disparó la regla', ok: ['{S}'] }, { id: 'boletin', label: 'Boletín que lo explica', ok: ['{BOL}'] }],
    pistas: ['¿Los sensores vecinos cuentan la misma historia?', 'Buscá si alguien accedió al sensor.'],
    explica: 'El agua subió de verdad: lo confirman los sensores vecinos y {BOL}. Nadie manipuló {S}, que es lo que afirmaba la regla. Falso positivo. Conviene que la regla compare con las estaciones cercanas.'
  },
  {
    id: 'IPA-2', ambito: 'agua', nivel: 2, dep: 'Administración de recursos hídricos', sev: 'alta', fuente: 'VPN',
    titulo: 'Una cuenta que debería estar cerrada',
    resumen: 'Hubo un ingreso por VPN de una cuenta sin actividad en los últimos meses.',
    vars: { USR: 'usr', ATQ: 'ip', RES: ['RRHH-0615', 'RRHH-0648', 'RRHH-0671'] },
    logs: [
      ['22:14:09', 'vpn', 'login OK usuario={USR} ip={ATQ} último ingreso=hace 7 meses', 1],
      ['22:15:00', 'rrhh', '{RES} baja de {USR} por renuncia hace 7 meses', 1],
      ['22:19:30', 'archivos', 'usuario={USR} copia carpeta /permisos_de_agua archivos=940, con datos de titulares', 1],
      ['22:20:00', 'inventario', '{USR} sin funciones críticas; bloqueo de cuentas permitido a N1']
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1078'],
    campos: [{ id: 'cuenta', label: 'Cuenta usada', ok: ['{USR}'] }, { id: 'baja', label: 'Trámite de baja', ok: ['{RES}'] }],
    pistas: ['¿Qué dice Recursos Humanos de esa persona?', '¿La cuenta sigue activa en este momento?'],
    explica: 'La persona ya no trabaja allí y su cuenta seguía abierta. No se sabe si la usó ella u otra persona, y no hace falta saberlo para cortarla: nadie tiene derecho a ese acceso. Se bloquea {USR} y se revisan otras bajas pendientes.'
  },
  {
    id: 'IPA-3', ambito: 'agua', nivel: 3, dep: 'Infraestructura informática', sev: 'media', fuente: 'Respaldo',
    titulo: 'Once días sin copias de seguridad',
    resumen: 'El sistema de respaldo informa errores repetidos que nadie había revisado.',
    vars: { ADM: ['adm.backup1', 'adm.copias', 'adm.storage'], ATQ: 'pc', N: [31, 38, 46] },
    logs: [
      ['08:00:00', 'respaldo', 'tareas fallidas=11 días seguidos motivo=programación desactivada por {ADM}', 1],
      ['08:04:00', 'respaldo', '{ADM} desde {ATQ} borra {N} copias antiguas', 1],
      ['08:06:00', 'inventario', '{ADM} solo debe usarse desde SRV-RESPALDO', 1],
      ['08:08:00', 'inventario', 'el repositorio guarda también copias de otros organismos', 1],
      ['08:09:00', 'inventario', 'cambios en el repositorio: solo N2 con el proveedor', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: null, rep: 'provincia', mitre: ['T1490'],
    campos: [{ id: 'cuenta', label: 'Cuenta que desactivó las copias', ok: ['{ADM}'] }, { id: 'equipo', label: 'Equipo desde el que actuó', ok: ['{ATQ}'] }],
    pistas: [], explica: 'Borrar las copias suele ser el paso previo a un ransomware. Todavía no cifraron nada, y eso da tiempo para actuar. El repositorio es compartido y lo maneja N2: se escala con urgencia y se reporta a la ATI con alcance en varios organismos.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'IPA-4', ambito: 'agua', nivel: 1, dep: 'Riego', sev: 'media', fuente: 'EDR',
    titulo: 'Una planilla de turnos de riego sospechosa',
    resumen: 'El EDR vio un proceso extraño al abrir una planilla.',
    vars: { PC: 'pc', USR: 'usr', ATQ: 'ip', F: ['turnos_riego.xls', 'canales_valle.xls', 'cuotas_riego.xls'] },
    logs: [
      ['08:10:00', 'correo', 'entregado de=consorcio@riego-valle.example para={USR} adjunto={F} spf=fail'],
      ['08:14:20', 'edr', '{PC} {F} abre cmd.exe y baja un programa', 1],
      ['08:15:00', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:80 archivo descargado', 1],
      ['08:20:00', 'inventario', '{PC} puede aislarse']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1566.001', 'T1204.002'],
    campos: [
      { id: 'd1', label: 'Equipo afectado', ok: ['{PC}'] },
      { id: 'd2', label: 'Planilla', ok: ['{F}'] }
    ],
    pistas: ['¿Una planilla necesita bajar programas?', 'Buscá la conexión que siguió.'],
    explica: '{F} bajó un programa desde {ATQ}. El remitente falló la verificación. Se aísla {PC}.'
  },
  {
    id: 'IPA-5', ambito: 'agua', nivel: 1, dep: 'Perforaciones', sev: 'baja', fuente: 'WAF',
    titulo: 'Alguien busca archivos de respaldo en la web',
    resumen: 'Una dirección pidió nombres de archivos que suelen quedar olvidados.',
    vars: { ATQ: 'ip', N: [310, 365, 402] },
    logs: [
      ['02:10:10', 'waf', 'ip={ATQ} pide {N} rutas: /backup.zip, /.env, /old.sql', 1],
      ['02:11:00', 'web', '{N} respuestas 404, ninguna 200', 1],
      ['02:12:00', 'waf', '{ATQ} bloqueada por 48 h', 1],
      ['02:15:00', 'web', 'sin pedidos posteriores']
    ],
    veredicto: 'vp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['T1595.002', 'T1595', 'T1595.003'],
    campos: [
      { id: 'd1', label: 'IP que busca', ok: ['{ATQ}'] },
      { id: 'd2', label: 'Pedidos realizados', ok: ['{N}'] }
    ],
    pistas: ['Mirá los códigos de respuesta.', '¿Encontró algo?'],
    explica: 'Buscaban archivos olvidados y no encontraron ninguno: todo dio 404 y la dirección quedó bloqueada. Es un ataque real sin efecto. Se cierra y se documenta en el registro semanal.'
  },
  {
    id: 'IPA-6', ambito: 'agua', nivel: 2, dep: 'Red de monitoreo de ríos', sev: 'alta', fuente: 'Telemetría',
    titulo: 'Una estación habla con un acento distinto',
    resumen: 'Un sensor transmitió con un identificador repetido.',
    vars: { EST: ['RIO-CH-07', 'RIO-CH-12', 'RIO-CH-15'], TK: ['OT-4410', 'OT-4432', 'OT-4478'], TEC: ['g.campo', 'h.campo', 'i.campo'] },
    logs: [
      ['10:00:10', 'telemetria', '{EST} transmite desde dos equipos a la vez', 1],
      ['10:03:00', 'tickets', '{TK}: reemplazo de {EST}; 1 hora con los dos equipos para comparar, 10:00 a 11:00, {TEC}', 1],
      ['10:06:00', 'telemetria', 'valores de los dos equipos: diferencia menor a 1 %', 1],
      ['11:02:00', 'telemetria', 'queda solo el equipo nuevo', 1],
      ['11:05:00', 'inventario', 'número de serie actualizado']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Estación', ok: ['{EST}'] },
      { id: 'd2', label: 'Orden de trabajo', ok: ['{TK}'] }
    ],
    pistas: ['¿Por qué convendría tener dos equipos un rato?', 'Compará los valores de los dos.'],
    explica: 'Hubo dos equipos con el mismo nombre, y era lo planeado: {TK} pedía compararlos una hora antes de retirar el viejo. Coinciden horario y valores. Benigno.'
  },
  {
    id: 'IPA-7', ambito: 'agua', nivel: 2, dep: 'Administración de recursos hídricos', sev: 'media', fuente: 'Auditoría',
    titulo: 'Un permiso de agua sin estudio previo',
    resumen: 'Se otorgó un permiso de captación en un tiempo inusual.',
    vars: { PER: ['PH-2207', 'PH-2241', 'PH-2288'], USR: 'usr', Q: [140, 165, 190] },
    logs: [
      ['11:00:10', 'permisos', '{PER} por {Q} l/s aprobado en 6 minutos por {USR}', 1],
      ['11:03:00', 'permisos', 'estudio hidrológico adjunto: es el de otro río, con el nombre cambiado', 1],
      ['11:06:00', 'permisos', 'revisión técnica marcada "hecha" con la cuenta de un técnico jubilado', 1],
      ['11:09:00', 'inventario', 'anular permisos y revisar al agente: N2 con la Administración General', 1],
      ['11:12:00', 'identidad', '{USR} equipo habitual']
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001', 'T1078'],
    campos: [
      { id: 'd1', label: 'Permiso', ok: ['{PER}'] },
      { id: 'd2', label: 'Caudal otorgado en l/s', ok: ['{Q}'] }
    ],
    pistas: ['Abrí el estudio: ¿es de este río?', '¿Quién hizo la revisión técnica?'],
    explica: 'Usaron un estudio de otro río y la cuenta de una persona jubilada para simular la revisión. {USR} aprobó {Q} l/s en seis minutos. Hay una posible conducta interna: se escala. La cuenta del jubilado debió cerrarse al irse.'
  },
  {
    id: 'IPA-8', ambito: 'agua', nivel: 2, dep: 'Presas y defensas', sev: 'alta', fuente: 'Red',
    titulo: 'Una pantalla de compuertas a la vista',
    resumen: 'Un buscador de equipos conectados publicó una consola del Instituto.',
    vars: { IP: 'ip', PAN: ['HMI-Compuerta-2', 'HMI-Compuerta-5', 'HMI-Compuerta-6'], N: [14, 19, 23] },
    logs: [
      ['12:00:10', 'inteligencia', 'buscador público muestra {PAN} en {IP}, sin clave', 1],
      ['12:04:00', 'firewall', '{N} direcciones externas abrieron {PAN} esta semana, solo lectura', 1],
      ['12:07:00', 'red', 'módem instalado por una contratista para "ver desde el celular"', 1],
      ['12:10:00', 'operaciones', 'compuertas sin movimientos'],
      ['12:12:00', 'inventario', 'el módem y {PAN} son del área de presas: los toca solo Operaciones con N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1133'],
    campos: [
      { id: 'd1', label: 'Pantalla expuesta', ok: ['{PAN}'] },
      { id: 'd2', label: 'Direcciones que la abrieron', ok: ['{N}'] }
    ],
    pistas: ['Todavía no movieron nada: ¿es un incidente?', '¿A quién le corresponde tocar ese equipo?'],
    explica: '{PAN} quedó en Internet sin clave por un módem que nadie autorizó, y ya la vieron {N} direcciones. Que no hayan movido compuertas es suerte. Es un equipo de presas: N1 no lo toca. Se escala para que Operaciones retire el módem.'
  },
  {
    id: 'IPA-9', ambito: 'agua', nivel: 3, dep: 'Red de monitoreo de ríos', sev: 'critica', fuente: 'Telemetría',
    titulo: 'La crecida que solo ve una estación',
    resumen: 'Una estación aguas arriba informó un aumento rápido del nivel.',
    vars: { EST: ['RIO-SG-02', 'RIO-SG-04', 'RIO-SG-06'], CM: [182, 214, 197], DESH: ['DESH-Lago A', 'DESH-Lago B', 'DESH-Lago C'], BOL: ['HID-88', 'HID-93', 'HID-97'] },
    logs: [
      ['04:00:10', 'telemetria', '{EST} sube {CM} cm en 40 minutos; estaciones vecinas sin cambios', 1],
      ['04:02:00', 'telemetria', 'regla=dato manipulado severidad=alta'],
      ['04:05:00', 'telemetria', 'firma de los mensajes de {EST} válida; batería y sensor normales', 1],
      ['04:09:00', 'meteorologia', '{BOL}: temperatura récord y deshielo en {DESH}, aguas arriba de {EST}', 1],
      ['04:15:00', 'camaras', 'cámara de {EST}: agua sobre la marca de 2 metros', 1],
      ['04:45:00', 'telemetria', 'la estación siguiente empieza a subir', 1],
      ['04:50:00', 'tickets', 'el mes pasado {EST} tuvo una falla del sensor y dio valores altos']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Estación', ok: ['{EST}'] },
      { id: 'd2', label: 'Aumento en cm', ok: ['{CM}'] },
      { id: 'd3', label: 'Boletín', ok: ['{BOL}'] }
    ],
    pistas: [],
    explica: 'La falla del mes pasado invita a cerrar rápido, y sería un error grave. La firma es válida, la cámara muestra el agua, {BOL} explica el deshielo y la estación siguiente ya sube. El dato es real: desde seguridad informática no hay incidente y se cierra como benigno. Pero hay una crecida, y hay que confirmar que Defensa Civil recibió la alerta.'
  },
  {
    id: 'IPA-10', ambito: 'agua', nivel: 3, dep: 'Riego', sev: 'alta', fuente: 'SIEM',
    titulo: 'Un canal que se abre cuando nadie mira',
    resumen: 'Un sistema de riego recibió órdenes fuera del cronograma.',
    vars: { CAN: ['Canal-Norte', 'Canal-Sur', 'Canal-Drofa'], USR: 'usr', REG: ['turno_extra', 'prueba_b', 'ajuste_z'], EMP: ['TIT-771', 'TIT-804', 'TIT-829'], N: [12, 15, 18] },
    logs: [
      ['06:00:00', 'riego', 'cronograma semanal cargado por {USR}, aprobado'],
      ['06:12:10', 'riego', '{CAN} abierto 02:00 a 04:00, {N} noches, por la regla "{REG}"', 1],
      ['06:14:00', 'riego', '"{REG}" creada por {USR}, oculta en el tablero, borra su propio registro', 1],
      ['06:17:00', 'riego', 'agua entregada a {EMP}, con deuda y turno suspendido', 1],
      ['06:20:00', 'sensores', 'caudalímetro de {CAN}: coincide con {N} aperturas', 1],
      ['06:24:00', 'inventario', 'equipo industrial y posible falta de un agente: N2 con la Intendencia de Riego', 1],
      ['06:26:00', 'tickets', 'otros regantes reclaman por poca presión']
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T0831', 'T1692.001'],
    campos: [
      { id: 'd1', label: 'Canal', ok: ['{CAN}'] },
      { id: 'd2', label: 'Regla oculta', ok: ['{REG}'] },
      { id: 'd3', label: 'Titular beneficiado', ok: ['{EMP}'] }
    ],
    pistas: [],
    explica: 'El cronograma visible está bien. La trampa es «{REG}», que abre {CAN} de madrugada y borra su registro. La delató el caudalímetro, que mide agua y no depende del sistema. {USR} la creó y {EMP} se benefició. Es un equipo industrial con una persona interna involucrada: se escala con los datos del sensor.'
  },
  {
    id: 'IPA-11', ambito: 'agua', nivel: 3, dep: 'Infraestructura informática', sev: 'alta', fuente: 'DNS',
    titulo: 'Consultas diminutas que nunca terminan',
    resumen: 'Un servidor realizó una cantidad inusual de consultas de nombres.',
    vars: { SRV: ['SRV-HIDRO1', 'SRV-HIDRO3', 'SRV-HIDRO4'], DOM: ['cdn-metricas.example', 'estado-nube.example', 'sync-tiempo.example'], N: [410000, 385000, 452000], F: ['agente_ntp.exe', 'agente_log.exe', 'agente_upd.exe'] },
    logs: [
      ['07:00:00', 'dns', 'antivirus corporativo hace muchas consultas TXT: comportamiento conocido'],
      ['07:10:10', 'dns', '{SRV} {N} consultas TXT a *.{DOM} en 5 días; nombres de 60 letras al azar', 1],
      ['07:12:00', 'dns', 'el antivirus consulta otro dominio y nombres de 12 letras', 1],
      ['07:15:00', 'edr', '{SRV} proceso={F} firma=ninguna lee /permisos y consulta {DOM}', 1],
      ['07:19:00', 'dns', 'tamaño estimado de lo enviado: 1,9 GB', 1],
      ['07:22:00', 'inventario', '{SRV} tiene copia activa: N1 puede aislarlo y bloquear {DOM}', 1],
      ['07:24:00', 'firewall', 'sin conexiones directas de {SRV} hacia afuera']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1048', 'T1071.004', 'T1048.003'],
    campos: [
      { id: 'd1', label: 'Servidor', ok: ['{SRV}'] },
      { id: 'd2', label: 'Dominio usado como canal', ok: ['{DOM}'] },
      { id: 'd3', label: 'Programa que envía', ok: ['{F}'] }
    ],
    pistas: [],
    explica: 'El firewall no ve conexiones porque los datos salen escondidos en preguntas al DNS. El antivirus hace algo parecido, pero a otro dominio y con nombres cortos. {F} leyó los permisos y sacó casi 2 GB por {DOM}. Se aísla {SRV}, que tiene copia, y se bloquea el dominio en toda la red.'
  },
  {
    id: 'IPA-12', ambito: 'agua', nivel: 3, dep: 'Presas y defensas', sev: 'critica', fuente: 'Monitoreo OT',
    titulo: 'Un sensor de presión demasiado tranquilo',
    resumen: 'Un instrumento de seguridad de una presa dejó de variar.',
    vars: { PZ: ['PIEZ-14', 'PIEZ-22', 'PIEZ-27'], CTRL: ['CTRL-P2', 'CTRL-P4', 'CTRL-P5'], EXT: ['ext.instrumentos', 'ext.auscultacion', 'ext.medicion'], ATQ: 'ip' },
    logs: [
      ['09:00:00', 'tickets', 'calibración de instrumentos: prevista para el mes próximo'],
      ['09:10:10', 'scada', '{PZ} informa 3,20 exacto desde hace 6 días; antes variaba con el nivel del lago', 1],
      ['09:13:00', 'scada', '{CTRL} tiene un programa cargado hace 6 días que responde un valor fijo', 1],
      ['09:16:00', 'scada', 'carga hecha por {EXT} desde ip={ATQ}, 01:40', 1],
      ['09:19:00', 'operadores', 'lectura manual en {PZ}: 4,85, por encima del límite de aviso', 1],
      ['09:22:00', 'scada', 'alarmas: 0; el tablero está todo en verde'],
      ['09:25:00', 'inventario', 'seguridad de presas: cualquier acción es del responsable de la presa, con N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T0843', 'T1565.003', 'T0859'],
    campos: [
      { id: 'd1', label: 'Instrumento falseado', ok: ['{PZ}'] },
      { id: 'd2', label: 'Controlador modificado', ok: ['{CTRL}'] },
      { id: 'd3', label: 'Cuenta que cargó el programa', ok: ['{EXT}'] }
    ],
    pistas: [],
    explica: 'El tablero está en verde porque {CTRL} miente. Hace seis días, con la cuenta {EXT} y desde {ATQ}, le cargaron un programa que siempre contesta 3,20. A mano, {PZ} marca 4,85, por encima del límite. Primero está la seguridad de la presa: se escala por teléfono con el valor real, y los controladores no se tocan desde N1.'
  }
);
