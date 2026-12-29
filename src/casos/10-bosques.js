/* Secretaría de Bosques (escenarios ficticios) */
CASOS.push(
  {
    id: 'BOS-1', ambito: 'bosques', nivel: 1, dep: 'Servicio Provincial de Manejo del Fuego', sev: 'media', fuente: 'Red',
    titulo: 'Un equipo desconocido en una base de incendios',
    resumen: 'La red de una base cordillerana detectó un dispositivo que no figuraba en el inventario.',
    vars: { EQ: ['EST-METEO-04', 'EST-METEO-06', 'EST-METEO-09'], REQ: ['REQ-5021', 'REQ-5077', 'REQ-5093'] },
    logs: [
      ['09:15:00', 'red', 'dispositivo nuevo nombre={EQ} base=Cordillera', 1],
      ['09:17:20', 'tickets', '{REQ} instalación de estación meteorológica {EQ} técnico=autorizado fecha=hoy', 1],
      ['09:20:00', 'red', '{EQ} se comunica solo con SRV-CLIMA, puerto previsto', 1],
      ['09:40:00', 'inventario', 'alta pendiente de {EQ} por {REQ}']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'equipo', label: 'Equipo detectado', ok: ['{EQ}'] }, { id: 'req', label: 'Pedido que lo explica', ok: ['{REQ}'] }],
    pistas: ['¿Había una instalación prevista para hoy?', 'Revisá con quién se comunica.'],
    explica: 'El equipo es nuevo de verdad, y su instalación estaba autorizada en {REQ}. Solo habla con el servidor previsto. Se cierra como benigno y se pide completar el alta en el inventario.'
  },
  {
    id: 'BOS-2', ambito: 'bosques', nivel: 2, dep: 'Parques forestales', sev: 'alta', fuente: 'Red',
    titulo: 'Una cámara que ataca a otros sitios',
    resumen: 'Una cámara de un parque forestal genera miles de conexiones salientes.',
    vars: { CAM: ['CAM-PARQUE-02', 'CAM-PARQUE-05', 'CAM-PARQUE-08'], ATQ: 'ip', N: [31000, 38500, 44200] },
    logs: [
      ['22:01:00', 'red', '{CAM} acceso telnet desde {ATQ} usuario=admin clave=de fábrica', 1],
      ['22:03:30', 'firewall', '{CAM} conexiones salientes={N} en 5 min a destinos variados puerto=23', 1],
      ['22:05:00', 'red', '{CAM} recibe órdenes de {ATQ} cada 15 s', 1],
      ['22:06:00', 'inventario', '{CAM} vigilancia de ingreso, no interviene en detección de incendios; se puede desconectar', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1078.001'],
    campos: [{ id: 'camara', label: 'Cámara comprometida', ok: ['{CAM}'] }, { id: 'ip', label: 'IP que la controla', ok: ['{ATQ}'] }],
    pistas: ['¿Con qué clave entraron?', 'Antes de desconectar, averiguá para qué se usa la cámara.'],
    explica: 'La cámara conservaba la clave de fábrica y la sumaron a una red de equipos zombis. El inventario confirma que no participa en la detección de incendios, así que se desconecta. Hay que revisar las demás cámaras con la misma clave.'
  },
  {
    id: 'BOS-3', ambito: 'bosques', nivel: 3, dep: 'Servicio Provincial de Manejo del Fuego', sev: 'critica', fuente: 'EDR',
    titulo: 'Un gusano llega al despacho de brigadas',
    resumen: 'El servidor que coordina brigadas recibió un archivo que se copia solo por la red.',
    vars: { ATQ: 'pc', F: ['spool32.exe', 'updsvc.exe', 'winhlp64.exe'] },
    logs: [
      ['15:20:12', 'edr', 'equipo=SRV-DESPACHO recibe {F} por carpeta administrativa desde {ATQ}', 1],
      ['15:21:00', 'edr', 'equipo=SRV-DESPACHO ejecuta {F} firma=ninguna', 1],
      ['15:22:30', 'red', '{F} visto también en equipos de Ambiente e Infraestructura por la red provincial', 1],
      ['15:23:00', 'operaciones', 'incendio activo: 4 brigadas en terreno dependen de SRV-DESPACHO', 1],
      ['15:23:30', 'inventario', 'SRV-DESPACHO: durante una emergencia no se aísla sin el jefe de operaciones', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1021.002'],
    campos: [{ id: 'archivo', label: 'Archivo que se propaga', ok: ['{F}'] }, { id: 'origen', label: 'Equipo desde el que llegó', ok: ['{ATQ}'] }],
    pistas: [], explica: 'El servidor está comprometido, pero hay brigadas en el fuego que dependen de él. Se escala por teléfono para que N2 y el jefe de operaciones pasen a un medio alternativo antes de aislar. Como {F} ya está en otros organismos, hay efecto dominó: se contiene en cada uno y se reporta a la ATI.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'BOS-4', ambito: 'bosques', nivel: 1, dep: 'Guías forestales', sev: 'media', fuente: 'Correo',
    titulo: 'Una guía forestal con adjunto rechazado',
    resumen: 'El filtro eliminó un archivo y entregó el resto del mensaje.',
    vars: { USR: 'usr', F: ['guia_madera.js', 'guia_flete.js', 'guia_lenga.js'], REM: ['aserradero@maderas-sur.example', 'ventas@forestal-andina.example', 'guias@tablas-sur.example'] },
    logs: [
      ['08:20:10', 'correo', 'de={REM} para={USR} adjunto={F} acción=ELIMINADO mensaje entregado sin archivo', 1],
      ['08:25:00', 'edr', 'búsqueda de {F}: 0 equipos', 1],
      ['08:30:00', 'correo', 'otros mensajes de {REM}: 0', 1],
      ['08:35:00', 'tickets', '{USR} pregunta por qué falta el adjunto']
    ],
    veredicto: 'vp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['T1566.001'],
    campos: [
      { id: 'd1', label: 'Archivo eliminado', ok: ['{F}'] },
      { id: 'd2', label: 'Remitente', ok: ['{REM}'] }
    ],
    pistas: ['El mensaje llegó, pero ¿llegó el archivo?', 'Buscá si algún equipo lo tiene.'],
    explica: 'Un archivo .js no es una guía forestal: era un intento real de infectar el equipo. El filtro lo eliminó antes de entregar y no está en ningún lado. Se cierra y va al registro semanal.'
  },
  {
    id: 'BOS-5', ambito: 'bosques', nivel: 1, dep: 'Viveros', sev: 'alta', fuente: 'Identidad',
    titulo: 'La cuenta del vivero se conecta de madrugada',
    resumen: 'Hubo un ingreso con una cuenta compartida fuera de hora.',
    vars: { CTA: ['vivero.esquel', 'vivero.epuyen', 'vivero.corcovado'], ATQ: 'ip', N: [3, 5, 8] },
    logs: [
      ['03:12:40', 'identidad', 'login OK usuario={CTA} ip={ATQ} pais=desconocido mfa=no_requerido', 1],
      ['03:15:10', 'correo', '{CTA} envía {N} presupuestos falsos a proveedores', 1],
      ['03:20:00', 'inventario', '{CTA} se usa solo de 07:00 a 15:00 en el vivero', 1],
      ['03:25:00', 'tickets', 'sin tareas nocturnas']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1078'],
    campos: [
      { id: 'd1', label: 'Cuenta usada', ok: ['{CTA}'] },
      { id: 'd2', label: 'IP de ingreso', ok: ['{ATQ}'] }
    ],
    pistas: ['¿Quién estaría en un vivero a las tres de la mañana?', 'Mirá qué hicieron con el correo.'],
    explica: 'Entraron desde {ATQ} con la cuenta {CTA} y ya mandaron {N} presupuestos falsos. Se bloquea la cuenta y se avisa a los proveedores. Las cuentas compartidas sin segundo factor son un riesgo que conviene eliminar.'
  },
  {
    id: 'BOS-6', ambito: 'bosques', nivel: 2, dep: 'Servicio Provincial de Manejo del Fuego', sev: 'alta', fuente: 'Monitoreo',
    titulo: 'Un satélite informa decenas de focos nuevos',
    resumen: 'El sistema recibió una cantidad inusual de focos de calor.',
    vars: { N: [80, 92, 76], ZONA: ['Meseta central', 'Valle inferior', 'Costa sur'], SAT: ['SAT-B', 'SAT-D', 'SAT-F'] },
    logs: [
      ['13:40:10', 'focos', '{N} focos de calor en {ZONA} informados por {SAT} en un solo paso', 1],
      ['13:42:00', 'focos', 'los {N} con confianza=baja y sobre suelo sin vegetación', 1],
      ['13:45:00', 'meteorologia', '{ZONA} 41 grados; reflejo solar alto a esa hora', 1],
      ['13:50:00', 'focos', '{SAT} siguiente paso: 0 focos', 1],
      ['13:55:00', 'brigadas', 'sin humo a la vista en {ZONA}']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Satélite que informó', ok: ['{SAT}'] },
      { id: 'd2', label: 'Focos informados', ok: ['{N}'] }
    ],
    pistas: ['Mirá la confianza y el tipo de suelo.', '¿Qué vio el satélite en el paso siguiente?'],
    explica: 'No hubo ni incendios ni datos falsificados: el sol reflejó sobre suelo caliente y {SAT} lo tomó por fuego. El paso siguiente dio cero. Falso positivo.'
  },
  {
    id: 'BOS-7', ambito: 'bosques', nivel: 2, dep: 'Aprovechamiento forestal', sev: 'media', fuente: 'Auditoría',
    titulo: 'El cupo de corte se agrandó solo',
    resumen: 'Cambió el volumen autorizado de un permiso de aprovechamiento.',
    vars: { PER: ['PF-3310', 'PF-3348', 'PF-3392'], USR: 'usr', PC: 'pc', M: [1800, 2100, 2400] },
    logs: [
      ['11:00:12', 'forestal', '{PER} volumen 180 a {M} m3 por {USR} desde {PC}', 1],
      ['11:02:00', 'forestal', 'motivo="error de tipeo"; inspección adjunta indica 180 m3', 1],
      ['11:05:00', 'forestal', '14 guías emitidas con el volumen nuevo en 2 horas', 1],
      ['11:10:00', 'inventario', 'anular guías requiere a la Dirección; {USR} las autoriza habitualmente', 1],
      ['11:15:00', 'identidad', '{USR} equipo habitual, mfa=ok']
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001'],
    campos: [
      { id: 'd1', label: 'Permiso alterado', ok: ['{PER}'] },
      { id: 'd2', label: 'Volumen cargado', ok: ['{M}'] }
    ],
    pistas: ['Compará el volumen con lo que vio la inspección.', '¿Qué se hizo enseguida con el volumen nuevo?'],
    explica: 'La inspección dice 180 m3 y {USR} cargó {M}. No es un tipeo: enseguida salieron 14 guías con madera que nadie autorizó. Hay una persona del organismo involucrada y anular guías le toca a la Dirección. Se escala.'
  },
  {
    id: 'BOS-8', ambito: 'bosques', nivel: 2, dep: 'Parques forestales', sev: 'alta', fuente: 'Red',
    titulo: 'La torre de vigilancia tiene un visitante',
    resumen: 'El equipo de una torre abrió una sesión de administración inesperada.',
    vars: { TOR: ['TORRE-03', 'TORRE-06', 'TORRE-08'], ATQ: 'ip', USU: ['mantenimiento', 'respaldo_radio', 'tecnico_tmp'] },
    logs: [
      ['19:05:00', 'inventario', '{TOR} se administra solo desde la base, red 10.40.60.0', 1],
      ['19:11:14', 'radioenlace', '{TOR} login OK usuario=admin origen={ATQ} por el módem de respaldo', 1],
      ['19:12:40', 'radioenlace', '{TOR} crea usuario "{USU}" con permisos totales', 1],
      ['19:20:00', 'radioenlace', '{TOR} transmite video y clima con normalidad'],
      ['19:25:00', 'inventario', 'N1 puede apagar el módem de respaldo; la torre sigue por radio', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1133', 'T1078', 'T1136'],
    campos: [
      { id: 'd1', label: 'Torre afectada', ok: ['{TOR}'] },
      { id: 'd2', label: 'Usuario creado', ok: ['{USU}'] }
    ],
    pistas: ['La torre tiene dos caminos de conexión.', '¿Se puede cortar uno sin dejarla ciega?'],
    explica: 'Entraron por el módem de respaldo desde {ATQ} y crearon «{USU}» para volver. La torre también se conecta por radio, así que se puede apagar el módem sin dejar de vigilar. Después se borra el usuario y se cambian las claves.'
  },
  {
    id: 'BOS-9', ambito: 'bosques', nivel: 3, dep: 'Servicio Provincial de Manejo del Fuego', sev: 'critica', fuente: 'Mensajería',
    titulo: 'Coordenadas distintas para la misma brigada',
    resumen: 'Una brigada recibió dos ubicaciones de encuentro.',
    vars: { BR: ['Brigada-Ñire', 'Brigada-Lenga', 'Brigada-Maitén'], USR: 'usr', IP: 'ip', ORD: ['ORD-701', 'ORD-718', 'ORD-733'] },
    logs: [
      ['16:00:00', 'despacho', '{ORD} envía a {BR} al punto A, 15:58'],
      ['16:07:10', 'despacho', '{ORD} modificada: punto B; usuario={USR} ip={IP}', 1],
      ['16:08:00', 'inventario', '{IP} es el enlace del puesto de comando móvil, en uso hoy', 1],
      ['16:09:20', 'radio', 'jefe de operaciones ordena por radio: "{BR} al punto B, cambió el viento"', 1],
      ['16:10:00', 'identidad', '{USR} es el jefe de operaciones de turno, mfa=ok, tableta asignada', 1],
      ['16:12:00', 'meteorologia', 'viento rota al oeste a las 16:05'],
      ['16:15:00', 'brigadas', '{BR} pide confirmar cuál vale']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Orden modificada', ok: ['{ORD}'] },
      { id: 'd2', label: 'Cuenta que la cambió', ok: ['{USR}'] },
      { id: 'd3', label: 'Dirección del puesto móvil', ok: ['{IP}'] }
    ],
    pistas: [],
    explica: 'La orden cambió de verdad y la dirección es nueva, pero todo cierra: la orden por radio, el cambio del viento, el puesto móvil y la persona de turno. Es benigno. Antes de cerrar, hay que confirmarle a {BR} el punto B, porque hay gente en el terreno.'
  },
  {
    id: 'BOS-10', ambito: 'bosques', nivel: 3, dep: 'Servicio Provincial de Manejo del Fuego', sev: 'critica', fuente: 'EDR',
    titulo: 'El mapa de incendios no abre',
    resumen: 'Fallaron varios puestos del centro de operaciones durante un incendio.',
    vars: { PC: 'pc', EXT: ['.fuego', '.lckd', '.humo'], USR: 'usr', SRV: ['SRV-MAPAFUEGO', 'SRV-DESPACHO'] },
    logs: [
      ['17:00:00', 'tickets', 'lentitud en los mapas desde el mediodía por exceso de usuarios'],
      ['17:21:05', 'edr', '{PC} usuario={USR} modifica 900 archivos por minuto en la carpeta compartida, extensión {EXT}', 1],
      ['17:21:30', 'edr', '{SRV} comparte esa carpeta; mapas dañados: 40 %', 1],
      ['17:23:00', 'respaldo', 'copia de {SRV} de las 12:00 verificada y desconectada', 1],
      ['17:24:00', 'inventario', '{PC} es una estación de estadísticas, sin función en la emergencia: N1 puede aislarla', 1],
      ['17:25:00', 'inventario', '{SRV} es crítico durante incendios: no se apaga'],
      ['17:26:00', 'edr', 'sin procesos sospechosos en {SRV} ni en otros puestos', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1486'],
    campos: [
      { id: 'd1', label: 'Equipo que cifra', ok: ['{PC}'] },
      { id: 'd2', label: 'Extensión que agrega', ok: ['{EXT}'] },
      { id: 'd3', label: 'Servidor con los mapas', ok: ['{SRV}'] }
    ],
    pistas: [],
    explica: 'Lo primero es distinguir quién cifra y quién sufre el daño. El proceso corre en {PC}, una estación de estadísticas que se puede aislar ya. {SRV} es crítico y no se apaga: al cortar {PC} el daño se detiene, y los mapas se recuperan de la copia del mediodía. Esperar a N2 costaría 900 archivos por minuto.'
  },
  {
    id: 'BOS-11', ambito: 'bosques', nivel: 3, dep: 'Guías forestales', sev: 'media', fuente: 'Auditoría',
    titulo: 'Una firma perfecta en un camión equivocado',
    resumen: 'Un control de ruta encontró una guía válida que no correspondía a la carga.',
    vars: { GUI: ['GF-70114', 'GF-70188', 'GF-70231'], USR: 'usr', IP: 'ip', N: [26, 31, 35] },
    logs: [
      ['10:00:00', 'control', 'camión con lenga presenta {GUI}: válida, pero emitida para pino', 1],
      ['10:10:00', 'guias', '{GUI} descargada {N} veces en 2 días desde ip={IP}', 1],
      ['10:12:00', 'guias', 'el código QR de {GUI} responde "válida" siempre, sin marcar uso', 1],
      ['10:15:00', 'guias', 'emitida por {USR} con expediente completo, trámite normal'],
      ['10:20:00', 'control', 'otros 4 camiones mostraron {GUI} esta semana', 1],
      ['10:25:00', 'inventario', 'cambiar la verificación o anular guías depende de la Dirección y del área de sistemas', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1684', 'T1036'],
    campos: [
      { id: 'd1', label: 'Guía reutilizada', ok: ['{GUI}'] },
      { id: 'd2', label: 'Descargas de la guía', ok: ['{N}'] },
      { id: 'd3', label: 'IP que la descargó', ok: ['{IP}'] }
    ],
    pistas: [],
    explica: '{USR} hizo bien su trabajo y la firma es auténtica. El problema es que la verificación no avisa si una guía ya se usó, y con {GUI} pasaron por lo menos cinco camiones. Bloquear una dirección no lo arregla. Se escala para anular la guía y cambiar el control.'
  },
  {
    id: 'BOS-12', ambito: 'bosques', nivel: 3, dep: 'Aprovechamiento forestal', sev: 'alta', fuente: 'SIEM',
    titulo: 'El inventario del bosque, vendido por partes',
    resumen: 'Varias consultas pequeñas suman casi toda la base.',
    vars: { USR: 'usr', ATQ: 'ip', APP: ['visor-campo', 'mapa-movil', 'app-relevar'], N: [48000, 51500, 46200] },
    logs: [
      ['09:00:00', 'inventario', '{APP} es la aplicación de relevamiento; límite 500 registros por consulta'],
      ['09:10:00', 'api', 'cuenta de {USR} en {APP}: 499 registros por consulta, cada 11 minutos, 24 h, 9 días', 1],
      ['09:12:00', 'api', 'total descargado={N} de 52000 parcelas con titulares', 1],
      ['09:14:00', 'identidad', 'origen de las consultas ip={ATQ}; el equipo de {USR} estuvo apagado de noche', 1],
      ['09:16:00', 'edr', 'clave de {APP} guardada en texto simple en el celular perdido de {USR}, sin reportar', 1],
      ['09:20:00', 'waf', 'sin alertas: cada consulta respeta el límite'],
      ['09:22:00', 'inventario', 'N1 puede revocar claves de {APP} por usuario', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1552.001', 'T1213'],
    campos: [
      { id: 'd1', label: 'Cuenta usada', ok: ['{USR}'] },
      { id: 'd2', label: 'IP de las consultas', ok: ['{ATQ}'] },
      { id: 'd3', label: 'Parcelas descargadas', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'Cada consulta por separado es normal, y por eso ningún control saltó. Sumadas, bajaron {N} parcelas con sus titulares. Un trabajo que no duerme nueve días lo hace un programa. La clave salió del celular perdido de {USR}: se revoca ahora, y el celular se reporta y se borra a distancia.'
  }
);
