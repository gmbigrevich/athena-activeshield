/* Ministerio de Gobierno (escenarios ficticios) */
CASOS.push(
  {
    id: 'GOB-1', ambito: 'gobierno', nivel: 1, dep: 'Registro Civil', sev: 'baja', fuente: 'Firewall',
    titulo: 'Una IP externa recorre los puertos del Registro Civil',
    resumen: 'El firewall perimetral registró cientos de conexiones rechazadas desde una misma dirección.',
    vars: { ATQ: 'ip', N: [860, 940, 1015] },
    logs: [
      ['04:10:02', 'firewall', 'BLOQUEADO origen={ATQ} destino=perímetro conexiones={N} puertos_distintos={N}', 1],
      ['04:12:40', 'firewall', '{ATQ} permitidas=0 bloqueadas={N}', 1],
      ['04:15:00', 'firewall', '{ATQ} agregado a lista de bloqueo automática por 24 h', 1],
      ['04:20:00', 'ids', 'sin actividad posterior de {ATQ}']
    ],
    veredicto: 'vp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['T1595.001', 'T1595'],
    campos: [
      { id: 'ip', label: 'IP que hace el barrido', ok: ['{ATQ}'] },
      { id: 'cant', label: 'Conexiones bloqueadas', ok: ['{N}'] }
    ],
    pistas: ['Compará conexiones permitidas y bloqueadas.', 'Un ataque real que no logró nada sigue siendo real, pero no siempre se escala.'],
    explica: 'Es reconocimiento hostil real, así que el veredicto es verdadero positivo. Como el firewall bloqueó todo y no hubo actividad posterior, se cierra y se documenta en el registro semanal: escalar cada barrido de Internet satura al nivel 2.'
  },
  {
    id: 'GOB-2', ambito: 'gobierno', nivel: 2, dep: 'Registro Civil', sev: 'alta', fuente: 'EDR',
    titulo: 'El servidor web de partidas ejecuta comandos',
    resumen: 'El proceso del servidor web lanzó una consola en el portal de partidas digitales.',
    vars: { ATQ: 'ip', F: ['partida_scan.php', 'dni_frente.php', 'adjunto_77.php'], N: [1240, 1875, 2310] },
    logs: [
      ['13:02:17', 'web', '{ATQ} POST /tramites/adjuntar 200 archivo={F} tipo_declarado=image/jpeg', 1],
      ['13:04:51', 'web', '{ATQ} GET /adjuntos/{F}?c=whoami 200', 1],
      ['13:04:51', 'edr', 'equipo=SRV-PARTIDAS proceso=sh padre=php-fpm args="whoami" usuario=www-data', 1],
      ['13:11:26', 'base', 'origen=SRV-PARTIDAS usuario=app_partidas SELECT partidas filas={N}', 1],
      ['13:12:00', 'inventario', 'SRV-PARTIDAS tiene réplica: puede aislarse. Comparte datos con Educación, Salud y Desarrollo Humano', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'provincia', mitre: ['T1505.003'],
    campos: [
      { id: 'archivo', label: 'Archivo malicioso subido', ok: ['{F}'] },
      { id: 'ip', label: 'IP del atacante', ok: ['{ATQ}'] }
    ],
    pistas: ['Mirá qué subieron poco antes y con qué extensión.', 'Revisá en el inventario si el servidor puede aislarse.'],
    explica: 'Subieron {F} haciéndolo pasar por una imagen y lo usan como consola remota: es una web shell. Ya leyeron {N} partidas. El servidor tiene réplica, así que se aísla sin cortar el trámite. Comparte datos con otros organismos: hay que contener en cada uno y reportarlo a la ATI con ese alcance.'
  },
  {
    id: 'GOB-3', ambito: 'gobierno', nivel: 3, dep: 'Registro Civil, oficina móvil', sev: 'alta', fuente: 'Identidad',
    titulo: 'La misma cuenta, en dos lugares a la vez',
    resumen: 'La regla de viaje imposible detectó dos ingresos separados por 1100 km en doce minutos.',
    vars: { USR: 'usr', IP: 'ip', REQ: ['REQ-3391', 'REQ-3427', 'REQ-3480'], PC: 'pc' },
    logs: [
      ['09:30:12', 'identidad', 'login OK usuario={USR} equipo={PC} ip=10.40.4.18 lugar=Sede central mfa=ok'],
      ['09:42:05', 'identidad', 'login OK usuario={USR} equipo=MOVIL-REG-01 ip={IP} lugar=Buenos Aires mfa=ok certificado=válido', 1],
      ['09:43:00', 'inventario', 'MOVIL-REG-01 oficina móvil, enlace satelital con salida a Internet en Buenos Aires ({IP})', 1],
      ['09:44:10', 'tickets', '{REQ} "Operativo de documentación rural" equipo=MOVIL-REG-01 responsable={USR} fecha=hoy estado=APROBADO', 1],
      ['09:50:31', 'registro', 'usuario={USR} equipo=MOVIL-REG-01 trámites=4 tipo=habitual']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'req', label: 'Pedido que lo explica', ok: ['{REQ}'] },
      { id: 'ip', label: 'IP de salida del enlace satelital', ok: ['{IP}'] }
    ],
    pistas: [], explica: 'La geolocalización ubica la IP donde el enlace satelital sale a Internet, no donde está la camioneta. El equipo es del organismo, el certificado y el segundo factor son válidos, y {REQ} lo respalda. Los ingresos ocurrieron: es benigno, no un error de la regla.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'GOB-4', ambito: 'gobierno', nivel: 1, dep: 'Personas jurídicas', sev: 'media', fuente: 'Antivirus',
    titulo: 'Un modelo de estatuto marcado como virus',
    resumen: 'El antivirus puso en cuarentena un documento del área.',
    vars: { F: ['estatuto_modelo.docx', 'acta_tipo.docx', 'nota_modelo.docx'], USR: 'usr' },
    logs: [
      ['09:40:10', 'antivirus', 'cuarentena {F} usuario={USR} detección=genérica confianza=baja', 1],
      ['09:42:00', 'antivirus', 'análisis en laboratorio aislado de {F}: sin macros, sin enlaces, sin procesos', 1],
      ['09:50:00', 'inventario', '{F} publicado en la intranet desde 2023 con la misma huella', 1],
      ['09:55:00', 'antivirus', 'boletín del fabricante: firma genérica corregida en la versión de hoy']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Documento en cuarentena', ok: ['{F}'] },
      { id: 'd2', label: 'Cuenta que lo abrió', ok: ['{USR}'] }
    ],
    pistas: ['Fijate qué encontró el laboratorio aislado.', 'Compará la huella con la de la intranet.'],
    explica: '{F} no tiene macros ni enlaces y es el mismo archivo publicado desde 2023. El fabricante reconoció la firma defectuosa. Lo que la regla dice que pasó no pasó: falso positivo.'
  },
  {
    id: 'GOB-5', ambito: 'gobierno', nivel: 1, dep: 'Asuntos municipales', sev: 'alta', fuente: 'Correo',
    titulo: 'Un correo que se copia solo',
    resumen: 'Una cuenta interna reenvía todo su correo hacia afuera.',
    vars: { USR: 'usr', ATQ: 'ip', EXT: ['copia.mails@buzon-libre.example', 'archivo.oficial@buzon-libre.example', 'respaldo77@buzon-libre.example'] },
    logs: [
      ['10:05:30', 'identidad', 'login OK usuario={USR} ip={ATQ} pais=desconocido mfa=no_requerido', 1],
      ['10:07:12', 'correo', '{USR} crea reenvío automático a {EXT}', 1],
      ['10:30:00', 'correo', 'reenviados a {EXT}: 64 mensajes, 11 con datos de vecinos', 1],
      ['10:35:00', 'tickets', '{USR} dice que no configuró ningún reenvío']
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1114.003', 'T1078'],
    campos: [
      { id: 'd1', label: 'Cuenta afectada', ok: ['{USR}'] },
      { id: 'd2', label: 'Dirección que recibe las copias', ok: ['{EXT}'] }
    ],
    pistas: ['Revisá quién creó el reenvío y desde dónde.', 'Mientras el reenvío siga activo, los datos siguen saliendo.'],
    explica: 'Entraron desde {ATQ} y dejaron un reenvío hacia {EXT}. Ya salieron 64 mensajes. Se bloquea la cuenta, se borra la regla y se cierran las sesiones.'
  },
  {
    id: 'GOB-6', ambito: 'gobierno', nivel: 2, dep: 'Registro Civil', sev: 'media', fuente: 'Auditoría',
    titulo: 'Una partida consultada cien veces',
    resumen: 'El mismo documento se abrió muchas veces en un día.',
    vars: { PAR: ['ACTA-4471', 'ACTA-4519', 'ACTA-4602'], OR: ['OFICIO-820', 'OFICIO-847', 'OFICIO-869'], N: [104, 117, 98] },
    logs: [
      ['12:00:05', 'partidas', '{PAR} consultas={N} usuarios distintos=1 usuario=svc_verifica', 1],
      ['12:02:00', 'inventario', 'svc_verifica controla la validez de una partida cada vez que un organismo la pide', 1],
      ['12:05:40', 'tickets', '{OR}: el juzgado y tres organismos tramitan hoy un expediente con {PAR}', 1],
      ['12:08:00', 'partidas', '{PAR} sin cambios ni impresiones'],
      ['12:10:00', 'partidas', '{N} respuestas "válida", sin envío de contenido', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Partida consultada', ok: ['{PAR}'] },
      { id: 'd2', label: 'Oficio que lo explica', ok: ['{OR}'] }
    ],
    pistas: ['¿Consultó una persona o un sistema?', 'Mirá qué contenido se devolvió en cada consulta.'],
    explica: 'Las {N} consultas ocurrieron, pero las hizo el verificador automático porque {OR} mueve ese expediente entre varios lugares. Solo respondió «válida», sin mostrar el contenido. Benigno.'
  },
  {
    id: 'GOB-7', ambito: 'gobierno', nivel: 2, dep: 'Asuntos electorales', sev: 'alta', fuente: 'Web',
    titulo: 'Una página de padrón que no figura en el menú',
    resumen: 'Se detectaron visitas a una dirección interna del portal.',
    vars: { IP: 'ip', RUTA: ['padron_tmp', 'copia_padron', 'exportar_viejo'], N: [5210, 6044, 4870] },
    logs: [
      ['16:10:21', 'web', '{IP} GET /{RUTA}/ 200 listado de archivos visible', 1],
      ['16:12:50', 'web', '{IP} descarga {RUTA}/padron.csv filas={N} con DNI y domicilio', 1],
      ['16:20:00', 'inventario', '{RUTA} quedó de una migración; la publicación del portal la maneja el área web, no N1', 1],
      ['16:22:00', 'web', 'otras 3 direcciones externas pidieron /{RUTA}/ esta semana'],
      ['16:25:00', 'tickets', 'sin pedidos para publicar esa carpeta', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1190'],
    campos: [
      { id: 'd1', label: 'Carpeta expuesta', ok: ['{RUTA}'] },
      { id: 'd2', label: 'Registros descargados', ok: ['{N}'] }
    ],
    pistas: ['Nadie rompió nada: la carpeta estaba abierta.', '¿Quién puede quitar una carpeta del portal?'],
    explica: 'La carpeta {RUTA} quedó publicada después de una migración y ya bajaron {N} registros. Bloquear una IP no sirve, porque cualquiera puede entrar. Quitarla depende del área web: se escala ya, y se conservan los registros de quién la descargó.'
  },
  {
    id: 'GOB-8', ambito: 'gobierno', nivel: 2, dep: 'Registro Civil', sev: 'alta', fuente: 'EDR',
    titulo: 'El lector de huellas instala un programa',
    resumen: 'Un puesto de documentación instaló un controlador nuevo.',
    vars: { PC: 'pc', ATQ: 'ip', F: ['lector_huella_v9.exe', 'biometria_fix.exe', 'driver_captura.exe'] },
    logs: [
      ['08:30:00', 'tickets', 'pedido abierto: el lector de huellas falla en {PC}'],
      ['08:44:19', 'proxy', '{PC} descarga {F} desde controladores-gratis.example', 1],
      ['08:45:02', 'edr', '{PC} proceso={F} firma=ninguna captura imágenes del lector y las guarda en temp', 1],
      ['08:49:33', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:443 bytes_salida=48200000 proceso={F}', 1],
      ['08:55:00', 'inventario', 'el controlador oficial se instala solo desde el repositorio interno; {PC} puede aislarse, hay otro puesto', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1204.002', 'T1041'],
    campos: [
      { id: 'd1', label: 'Puesto afectado', ok: ['{PC}'] },
      { id: 'd2', label: 'Falso controlador', ok: ['{F}'] }
    ],
    pistas: ['El pedido de soporte es real, pero ¿de dónde salió el programa?', 'Mirá qué guarda y cuánto envía.'],
    explica: 'Por resolver una falla real bajaron {F} de un sitio cualquiera. El programa guarda huellas y ya envió 48 MB a {ATQ}. Una huella no se puede cambiar como una clave, así que el dato es muy delicado. Se aísla el puesto: hay otro para atender.'
  },
  {
    id: 'GOB-9', ambito: 'gobierno', nivel: 3, dep: 'Registro Civil', sev: 'media', fuente: 'Auditoría',
    titulo: 'Partidas corregidas por una jefa de licencia',
    resumen: 'Se rectificaron partidas con la cuenta de una persona ausente.',
    vars: { USR: 'usr', PC: 'pc', DEL: ['ACTA-5120', 'ACTA-5177', 'ACTA-5204'], DISP: ['DISP-066', 'DISP-071', 'DISP-079'] },
    logs: [
      ['09:00:00', 'rrhh', '{USR} de licencia del 1 al 30'],
      ['09:05:00', 'tickets', '{DISP} delega la firma de {USR} en m.subrogante; prohíbe usar la cuenta de {USR}', 1],
      ['10:14:12', 'identidad', 'login OK usuario={USR} equipo={PC} mfa=ok con la llave física de {USR}', 1],
      ['10:20:45', 'partidas', 'usuario={USR} cambia la fecha de nacimiento en {DEL} sin documento de respaldo', 1],
      ['10:22:00', 'partidas', 'm.subrogante rectifica 6 partidas con respaldo'],
      ['10:30:00', 'inventario', '{PC} está en la misma oficina; la llave de {USR} se guardaba en un cajón', 1],
      ['10:35:00', 'partidas', '{DEL} pedida para un trámite previsional hoy']
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1078', 'T1565.001'],
    campos: [
      { id: 'd1', label: 'Cuenta usada durante la licencia', ok: ['{USR}'] },
      { id: 'd2', label: 'Partida alterada', ok: ['{DEL}'] },
      { id: 'd3', label: 'Equipo desde donde se usó', ok: ['{PC}'] }
    ],
    pistas: [],
    explica: 'La delegación de {DISP} cubre a la persona subrogante con su propia cuenta y prohíbe usar la de {USR}. Alguien de la oficina tomó la llave del cajón y cambió {DEL} sin respaldo, justo antes de un trámite. Hay una posible conducta interna: se preserva y se escala, sin preguntar en la oficina.'
  },
  {
    id: 'GOB-10', ambito: 'gobierno', nivel: 3, dep: 'Asuntos municipales', sev: 'media', fuente: 'Firewall',
    titulo: 'Tráfico constante hacia una dirección sin nombre',
    resumen: 'Un servidor envía datos cada cinco minutos a una dirección externa.',
    vars: { IP: 'ip', CV: ['CONV-1190', 'CONV-1214', 'CONV-1238'], MU: ['Trevelin', 'Sarmiento', 'Rada Tilly'] },
    logs: [
      ['11:00:00', 'firewall', 'SRV-MUNI -> {IP}:443 cada 5m bytes_salida=1200 constante, 24 h', 1],
      ['11:02:00', 'dns', '{IP} sin nombre asociado'],
      ['11:10:00', 'edr', 'SRV-MUNI proceso=sincroniza.exe firma=válida instalado en 2025', 1],
      ['11:15:00', 'inventario', '{IP} es la salida de la Municipalidad de {MU}, según {CV}', 1],
      ['11:18:00', 'tickets', '{CV} define sincronizar padrones de obras cada 5 minutos con {MU}', 1],
      ['11:20:00', 'dlp', 'contenido: número de obra y estado, sin datos de personas', 1],
      ['11:30:00', 'inteligencia', '{IP} sin antecedentes']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Dirección de destino', ok: ['{IP}'] },
      { id: 'd2', label: 'Convenio que lo respalda', ok: ['{CV}'] },
      { id: 'd3', label: 'Municipio', ok: ['{MU}'] }
    ],
    pistas: [],
    explica: 'Un envío regular a una dirección sin nombre se parece mucho a un programa que espera órdenes. Pero el proceso está firmado, {CV} describe ese intercambio con {MU} cada cinco minutos y el contenido son datos de obras. El tráfico existe y está autorizado: benigno.'
  },
  {
    id: 'GOB-11', ambito: 'gobierno', nivel: 3, dep: 'Registro Civil', sev: 'critica', fuente: 'SIEM',
    titulo: 'Tres organismos validan la misma identidad',
    resumen: 'El servicio que confirma identidades respondió de forma extraña.',
    vars: { ATQ: 'ip', DNI: ['ID-77120', 'ID-77184', 'ID-77239'], TK: ['token_salud', 'token_social', 'token_becas'], N: [2140, 1985, 2366] },
    logs: [
      ['03:02:00', 'inventario', 'el servicio de identidad responde a todos los organismos; suspender una clave de integración lo decide N2', 1],
      ['03:10:15', 'api', '{TK} usado desde ip={ATQ}; origen esperado 10.40.12.6', 1],
      ['03:12:40', 'api', '{TK} consulta {N} identidades en 20m, ritmo normal=30 por hora', 1],
      ['03:14:00', 'repositorio', '{TK} visible en un archivo de configuración compartido desde el lunes', 1],
      ['03:20:33', 'api', '{DNI} consultada desde Salud, Vivienda y Economía en 1 minuto: trámite único digital, normal'],
      ['03:25:00', 'api', 'respuestas=200 con nombre, domicilio y foto']
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'provincia', mitre: ['T1552.001', 'T1550.001'],
    campos: [
      { id: 'd1', label: 'Clave de integración robada', ok: ['{TK}'] },
      { id: 'd2', label: 'IP que la usa', ok: ['{ATQ}'] },
      { id: 'd3', label: 'Identidades consultadas', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'La consulta triple de {DNI} es un trámite normal y distrae. El problema es {TK}: estaba en un archivo compartido y {ATQ} la usó para bajar {N} identidades. El servicio lo usan todos los organismos, y suspender la clave corta trámites, por eso decide N2. Hay que escalar ya y con el nombre de la clave.'
  },
  {
    id: 'GOB-12', ambito: 'gobierno', nivel: 3, dep: 'Registro Civil', sev: 'alta', fuente: 'Red',
    titulo: 'Un equipo nuevo donde había una impresora',
    resumen: 'El tráfico de una delegación cambió de recorrido.',
    vars: { MAC: ['5C:0A:11', '5C:0A:47', '5C:0A:93'], PC: 'pc', USR: 'usr', DOM: ['ingreso.registro-interno.example', 'portal.registro-interno.example', 'turnos.registro-interno.example'] },
    logs: [
      ['12:00:00', 'tickets', 'ventana de mantenimiento del enlace de la delegación: ayer, cerrada sin novedades'],
      ['12:14:08', 'red', 'la puerta de enlace 10.40.8.1 ahora responde con placa {MAC}; la registrada es otra', 1],
      ['12:15:30', 'red', 'equipo con placa {MAC} conectado al puerto 14, donde figuraba una impresora', 1],
      ['12:18:44', 'dns', 'respuestas alteradas en la delegación: {DOM} apunta a 10.40.8.77', 1],
      ['12:25:10', 'identidad', '{USR} ingresa su clave en 10.40.8.77 desde {PC}', 1],
      ['12:30:00', 'identidad', 'sin ingresos nuevos con {USR} todavía'],
      ['12:32:00', 'inventario', 'N1 puede apagar puertos de red y bloquear cuentas en delegaciones', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1557', 'T1200'],
    campos: [
      { id: 'd1', label: 'Placa del equipo intruso', ok: ['{MAC}'] },
      { id: 'd2', label: 'Cuenta que entregó su clave', ok: ['{USR}'] },
      { id: 'd3', label: 'Dirección que falsificaron', ok: ['{DOM}'] }
    ],
    pistas: [],
    explica: 'Conectaron un aparato en el lugar de una impresora y se hizo pasar por la puerta de enlace. Con eso cambió las direcciones y {USR} escribió su clave en una copia de {DOM}. El mantenimiento terminó ayer y no lo explica. Todavía no usaron la clave: se apaga el puerto 14 y se bloquea la cuenta.'
  }
);
