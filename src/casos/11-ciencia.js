/* Secretaría de Ciencia y Tecnología (escenarios ficticios) */
CASOS.push(
  {
    id: 'CYT-1', ambito: 'ciencia', nivel: 1, dep: 'Proyectos de innovación', sev: 'alta', fuente: 'EDR',
    titulo: 'Una biblioteca de programación con sorpresa',
    resumen: 'Un equipo de desarrollo ejecutó código extraño al instalar un paquete.',
    vars: { PC: 'pc', USR: 'usr', ATQ: 'ip', PK: ['requets', 'numpi', 'pandsa'] },
    logs: [
      ['10:32:05', 'proxy', 'usuario={USR} equipo={PC} descarga paquete={PK} publicado=hace 2 días', 1],
      ['10:32:20', 'edr', 'equipo={PC} instalador de {PK} lanza sh y lee claves guardadas del usuario', 1],
      ['10:32:41', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:443 tras instalar {PK}', 1],
      ['10:35:00', 'inventario', '{PC} equipo de desarrollo; aislamiento permitido; sin datos personales']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1195.001', 'T1195.002'],
    campos: [{ id: 'paquete', label: 'Paquete malicioso', ok: ['{PK}'] }, { id: 'equipo', label: 'Equipo afectado', ok: ['{PC}'] }],
    pistas: ['Leé con cuidado el nombre del paquete.', '¿Qué hizo el instalador además de instalar?'],
    explica: '«{PK}» imita por un error de tipeo a una biblioteca conocida. Leyó las claves guardadas y se conectó a {ATQ}. Se aísla {PC} y se renuevan todas las claves que había en ese equipo.'
  },
  {
    id: 'CYT-2', ambito: 'ciencia', nivel: 2, dep: 'Laboratorio de datos', sev: 'media', fuente: 'Monitoreo',
    titulo: 'Cómputo al máximo durante toda la noche',
    resumen: 'La regla de minería avisa que un servidor con placas gráficas trabaja sin pausa.',
    vars: { USR: 'usr', PRY: ['PRY-IA-07', 'PRY-IA-11', 'PRY-IA-15'], P: ['entrenar_modelo.py', 'ajuste_suelos.py', 'clasificar_imagenes.py'] },
    logs: [
      ['23:00:04', 'monitoreo', 'SRV-GPU01 uso=99% proceso={P} usuario={USR}', 1],
      ['23:02:00', 'tickets', '{PRY} entrenamiento autorizado en SRV-GPU01 ejecutor={USR} script={P} lun-vie 23:00-06:00', 1],
      ['23:03:00', 'firewall', 'SRV-GPU01 sin conexiones externas', 1],
      ['23:05:00', 'edr', '{P} hash igual al del repositorio interno de {PRY}', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'proyecto', label: 'Proyecto que lo autoriza', ok: ['{PRY}'] }, { id: 'script', label: 'Programa en ejecución', ok: ['{P}'] }],
    pistas: ['Una minería necesita comunicarse con el exterior.', 'Compará usuario, programa y horario con lo autorizado.'],
    explica: 'El uso intensivo existe y es el esperado: un entrenamiento de {PRY}, con el programa, la persona y el horario aprobados, y sin tráfico externo. Benigno. El mismo síntoma en un servidor común sería sospechoso.'
  },
  {
    id: 'CYT-3', ambito: 'ciencia', nivel: 3, dep: 'Innovación pública', sev: 'media', fuente: 'DLP',
    titulo: 'Datos de postulantes en una IA pública',
    resumen: 'El control de fuga de datos marcó un texto pegado en un sitio externo.',
    vars: { USR: 'usr', DOM: ['chat-ia-libre.example', 'resumidor-ia.example', 'asistente-gratis.example'], N: [184, 236, 291] },
    logs: [
      ['13:20:44', 'dlp', 'usuario={USR} pega texto en {DOM}: {N} filas con DNI, ingresos y salud', 1],
      ['13:21:00', 'proxy', '{DOM} servicio no autorizado; conserva los textos para entrenar', 1],
      ['13:22:00', 'tickets', 'sin autorización de {USR} para usar {DOM}', 1],
      ['13:25:00', 'inventario', 'uso indebido de datos por un agente: interviene N2 con el área legal', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['NA', 'T1567'],
    campos: [{ id: 'sitio', label: 'Sitio donde se pegaron los datos', ok: ['{DOM}'] }, { id: 'filas', label: 'Personas incluidas', ok: ['{N}'] }],
    pistas: [], explica: 'Probablemente quiso ahorrar tiempo, pero los datos de {N} personas salieron a un tercero que los conserva. Es una exposición real, sin atacante. Como interviene un agente, se escala; el nivel 1 no lo interpela ni le pide que borre nada.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'CYT-4', ambito: 'ciencia', nivel: 1, dep: 'Clubes de ciencia', sev: 'media', fuente: 'Antivirus',
    titulo: 'Un programa de robótica marcado como peligroso',
    resumen: 'El antivirus bloqueó una herramienta usada en los talleres.',
    vars: { F: ['robot_loader.exe', 'arduino_flash.exe', 'placa_serial.exe'], N: [12, 15, 18] },
    logs: [
      ['10:00:10', 'antivirus', '{F} bloqueado en {N} equipos detección=comportamiento "escribe en dispositivo"', 1],
      ['10:05:00', 'inventario', '{F} incluido en la lista de programas de los talleres, firma=válida', 1],
      ['10:07:00', 'laboratorio', 'análisis de {F}: graba programas en placas de robótica por USB; sin red', 1],
      ['10:10:00', 'tickets', 'docentes piden desbloquearlo']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Programa bloqueado', ok: ['{F}'] },
      { id: 'd2', label: 'Equipos con el bloqueo', ok: ['{N}'] }
    ],
    pistas: ['¿Qué dispositivo escribe el programa?', 'Buscá si está en la lista permitida.'],
    explica: '{F} escribe en placas de robótica, que es su función. Está firmado, aprobado y no usa la red. La regla lo tomó por malicioso: falso positivo.'
  },
  {
    id: 'CYT-5', ambito: 'ciencia', nivel: 1, dep: 'Becas de investigación', sev: 'alta', fuente: 'Correo',
    titulo: 'Un congreso ofrece publicar gratis',
    resumen: 'Un investigador entregó sus datos en una página de inscripción.',
    vars: { USR: 'usr', ATQ: 'ip', DOM: ['congreso-patagonico.example', 'revista-ciencias.example', 'simposio-austral.example'] },
    logs: [
      ['09:30:00', 'proxy', 'usuario={USR} POST https://{DOM}/registro con usuario y clave institucional', 1],
      ['09:41:10', 'identidad', 'login OK usuario={USR} ip={ATQ} pais=desconocido mfa=no_requerido', 1],
      ['09:45:00', 'nube', '{USR} ip={ATQ} descarga carpeta "evaluación de proyectos"', 1],
      ['09:50:00', 'tickets', '{USR} reporta que el congreso no existe']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1566.002', 'T1078'],
    campos: [
      { id: 'd1', label: 'Cuenta comprometida', ok: ['{USR}'] },
      { id: 'd2', label: 'Sitio falso', ok: ['{DOM}'] }
    ],
    pistas: ['¿Qué clave usó para registrarse?', 'Mirá qué pasó diez minutos después.'],
    explica: '{USR} usó su clave institucional en {DOM} y desde {ATQ} entraron a su cuenta para bajar evaluaciones. Se bloquea la cuenta y se cierran sesiones. Reportarlo rápido ayudó.'
  },
  {
    id: 'CYT-6', ambito: 'ciencia', nivel: 2, dep: 'Laboratorio de datos', sev: 'alta', fuente: 'Nube',
    titulo: 'La factura de la nube se multiplicó',
    resumen: 'El gasto en servidores alquilados subió de golpe.',
    vars: { KEY: ['clave-lab-2', 'clave-ndv-1', 'clave-gen-4'], N: [40, 64, 52], REG: ['Asia-3', 'África-1', 'Oceanía-2'] },
    logs: [
      ['07:00:00', 'nube', '{N} servidores con placa gráfica creados en la región {REG} con {KEY}', 1],
      ['07:02:00', 'inventario', 'el laboratorio usa solo la región Sudamérica', 1],
      ['07:05:10', 'repositorio', '{KEY} publicada en un proyecto de código abierto hace 9 horas', 1],
      ['07:08:00', 'nube', 'proceso en los {N} servidores: minería', 1],
      ['07:10:00', 'inventario', 'N1 puede anular claves y apagar servidores de esa cuenta', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1552.001', 'T1496', 'T1078.004'],
    campos: [
      { id: 'd1', label: 'Clave usada', ok: ['{KEY}'] },
      { id: 'd2', label: 'Servidores creados', ok: ['{N}'] }
    ],
    pistas: ['¿Dónde pudieron encontrar esa clave?', 'Compará la región con la habitual.'],
    explica: 'Subieron {KEY} por descuido a un proyecto público y alguien la encontró. Con ella crearon {N} servidores para minar en {REG}. Se anula la clave y se apagan: cada hora cuesta dinero. Borrar la clave del proyecto no alcanza.'
  },
  {
    id: 'CYT-7', ambito: 'ciencia', nivel: 2, dep: 'Proyectos de innovación', sev: 'media', fuente: 'Auditoría',
    titulo: 'Un evaluador cambia su dictamen',
    resumen: 'Se modificó un puntaje después de cerrada la evaluación.',
    vars: { PRY: ['PRY-441', 'PRY-468', 'PRY-490'], EV: ['eval.externo2', 'eval.externo5', 'eval.externo7'], AC: ['ACTA-31', 'ACTA-38', 'ACTA-44'] },
    logs: [
      ['12:00:00', 'evaluacion', '{PRY} puntaje 62 a 71 por {EV}, un día después del cierre', 1],
      ['12:03:00', 'tickets', '{AC}: el comité reabre {PRY} por 48 horas tras una reconsideración aprobada', 1],
      ['12:05:00', 'evaluacion', '{EV} adjunta fundamentos nuevos; los otros dos evaluadores también revisaron', 1],
      ['12:10:00', 'identidad', '{EV} mfa=ok equipo registrado'],
      ['12:12:00', 'evaluacion', 'resultados finales sin publicar']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Proyecto reevaluado', ok: ['{PRY}'] },
      { id: 'd2', label: 'Acta que lo reabre', ok: ['{AC}'] }
    ],
    pistas: ['¿Quién puede reabrir una evaluación cerrada?', 'Mirá si revisó una sola persona.'],
    explica: 'El cambio después del cierre ocurrió, y {AC} lo permitió: el comité reabrió {PRY} por 48 horas y revisaron los tres evaluadores. Benigno.'
  },
  {
    id: 'CYT-8', ambito: 'ciencia', nivel: 2, dep: 'Laboratorio de datos', sev: 'alta', fuente: 'Red',
    titulo: 'Un cuaderno de cálculo abierto al mundo',
    resumen: 'Un servidor de análisis aceptó órdenes sin pedir usuario.',
    vars: { SRV: ['SRV-NOTAS01', 'SRV-NOTAS03', 'SRV-NOTAS04'], ATQ: 'ip', F: ['setup.sh', 'run.sh', 'boot.sh'] },
    logs: [
      ['01:40:00', 'firewall', '{SRV} puerto 8888 accesible desde Internet desde ayer', 1],
      ['01:44:20', 'notas', '{SRV} sesión sin clave desde ip={ATQ}, ejecuta "curl .../{F} | sh"', 1],
      ['01:45:02', 'edr', '{SRV} {F} agrega una llave de acceso remoto y una tarea cada hora', 1],
      ['01:50:00', 'inventario', '{SRV} usa datos públicos; tiene copia y puede aislarse', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1190', 'T1133'],
    campos: [
      { id: 'd1', label: 'Servidor expuesto', ok: ['{SRV}'] },
      { id: 'd2', label: 'Archivo que ejecutaron', ok: ['{F}'] }
    ],
    pistas: ['¿Hizo falta romper algo para entrar?', 'Fijate qué dejaron para poder volver.'],
    explica: '{SRV} quedó abierto sin clave y desde {ATQ} ejecutaron {F}, que agregó una llave y una tarea para regresar. Se aísla y se reconstruye desde la copia: cerrar el puerto no saca lo que ya instalaron.'
  },
  {
    id: 'CYT-9', ambito: 'ciencia', nivel: 3, dep: 'Innovación pública', sev: 'alta', fuente: 'SIEM',
    titulo: 'Un prototipo pregunta demasiado',
    resumen: 'Una aplicación en prueba hizo consultas fuera de lo previsto.',
    vars: { APP: ['proto-turnos', 'proto-boleto', 'proto-trámites'], IP: 'ip', PLAN: ['ENS-14', 'ENS-19', 'ENS-23'], N: [90000, 75000, 120000] },
    logs: [
      ['14:00:10', 'api', '{APP} hace {N} consultas en 10 minutos al servicio de personas de prueba', 1],
      ['14:01:00', 'waf', 'regla=extracción masiva severidad=alta origen={IP}'],
      ['14:03:00', 'tickets', '{PLAN} prueba de carga de {APP}, hoy 14:00 a 14:30, hasta 150000 consultas desde {IP}', 1],
      ['14:05:00', 'inventario', 'el servicio de personas de prueba contiene identidades inventadas', 1],
      ['14:07:00', 'api', 'todas las respuestas marcadas como datos sintéticos', 1],
      ['14:12:00', 'monitoreo', 'servicio real de personas: consumo normal'],
      ['14:35:00', 'api', '{APP} sin consultas desde 14:29']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Aplicación en prueba', ok: ['{APP}'] },
      { id: 'd2', label: 'Plan de ensayo', ok: ['{PLAN}'] },
      { id: 'd3', label: 'Consultas realizadas', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'La extracción masiva ocurrió, pero era el objetivo de {PLAN}: probar cuánto resiste {APP}. Coinciden origen, horario y límite, y los datos son inventados. Benigno. Lo importante es que verificaste que no tocó el servicio real.'
  },
  {
    id: 'CYT-10', ambito: 'ciencia', nivel: 3, dep: 'Proyectos de innovación', sev: 'media', fuente: 'Repositorio',
    titulo: 'Un colaborador muy servicial',
    resumen: 'Un cambio pequeño en un programa compartido pasó la revisión.',
    vars: { COL: ['dev-sur88', 'ana-codigo7', 'patch-lover3'], VER: ['2.4.7', '2.5.1', '2.6.3'], ATQ: 'ip' },
    logs: [
      ['09:00:00', 'repositorio', '{COL} aportó 31 correcciones menores en 5 meses, todas buenas'],
      ['09:05:10', 'repositorio', '{COL} agrega un archivo de prueba binario en la versión {VER}', 1],
      ['09:07:00', 'repositorio', 'el instalador extrae código de ese archivo solo al compilar para producción', 1],
      ['09:12:40', 'edr', '3 servidores con {VER} abren conexión a {ATQ} al iniciar', 1],
      ['09:15:00', 'inventario', 'el programa corre en Ciencia y también en Salud, Economía y Educación', 1],
      ['09:18:00', 'repositorio', 'revisión aprobada por una sola persona, un viernes 23:50'],
      ['09:20:00', 'inventario', 'retirar la versión en producción lo coordina N2 con cada área', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1195.002', 'T1195.001'],
    campos: [
      { id: 'd1', label: 'Versión alterada', ok: ['{VER}'] },
      { id: 'd2', label: 'Colaborador que la envió', ok: ['{COL}'] },
      { id: 'd3', label: 'IP contactada', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: 'Cinco meses de aportes buenos eran para ganar confianza. En {VER} escondieron código que solo aparece en producción, y por eso las pruebas no lo mostraron. Corre en varios organismos: se escala para volver a la versión anterior en todos al mismo tiempo y bloquear {ATQ}.'
  },
  {
    id: 'CYT-11', ambito: 'ciencia', nivel: 3, dep: 'Becas de investigación', sev: 'media', fuente: 'DLP',
    titulo: 'La tesis que no debía salir',
    resumen: 'Un becario subió archivos a un sitio universitario.',
    vars: { USR: 'usr', F: ['anexo_genetico.csv', 'anexo_clinico.csv', 'anexo_social.csv'], N: [2310, 1870, 2045], REP: ['repositorio-tesis.example', 'archivo-unv.example', 'tesis-abiertas.example'] },
    logs: [
      ['17:00:00', 'tickets', '{USR} autorizado a publicar su tesis en {REP}, sin anexos con datos de personas', 1],
      ['17:20:14', 'proxy', 'usuario={USR} PUT https://{REP}/tesis.pdf 201'],
      ['17:22:40', 'dlp', 'usuario={USR} PUT https://{REP}/{F} 201 filas={N}', 1],
      ['17:23:00', 'dlp', '{F}: iniciales, fecha de nacimiento, localidad y diagnóstico', 1],
      ['17:30:00', 'web', '{REP} muestra {F} como descarga pública'],
      ['17:35:00', 'inventario', 'retirar archivos de {REP} lo pide la Secretaría a la universidad', 1],
      ['17:40:00', 'tickets', '{USR}: "saqué los nombres, así que es anónimo"']
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1567', 'NA'],
    campos: [
      { id: 'd1', label: 'Archivo publicado', ok: ['{F}'] },
      { id: 'd2', label: 'Filas con datos de personas', ok: ['{N}'] },
      { id: 'd3', label: 'Sitio donde quedó', ok: ['{REP}'] }
    ],
    pistas: [],
    explica: 'La autorización era para la tesis, sin anexos. Sacar los nombres no alcanza: fecha de nacimiento, localidad y diagnóstico permiten reconocer a alguien en un pueblo chico. Son datos de salud y están a la vista. Retirarlos depende de la universidad, así que se escala con urgencia. No parece mala intención, y eso no cambia la medida.'
  },
  {
    id: 'CYT-12', ambito: 'ciencia', nivel: 3, dep: 'Laboratorio de datos', sev: 'alta', fuente: 'Identidad',
    titulo: 'Una sesión que no caduca',
    resumen: 'Una cuenta del laboratorio sigue activa después de cambiar la clave.',
    vars: { USR: 'usr', ATQ: 'ip', APP: ['Sincronizador Lab', 'Conector Datos', 'Agenda Científica'], PC: 'pc' },
    logs: [
      ['08:00:00', 'tickets', 'ayer: phishing contra {USR}; clave cambiada y {PC} reinstalado, caso cerrado'],
      ['08:30:12', 'nube', 'cuenta de {USR} lee archivos cada hora desde ip={ATQ}', 1],
      ['08:32:00', 'identidad', 'sin ingresos nuevos de {USR} fuera de su equipo'],
      ['08:34:10', 'nube', 'acceso mediante "{APP}", autorizada por {USR} ayer a las 11:02, durante el phishing', 1],
      ['08:36:00', 'nube', 'permisos de "{APP}": leer todo, sin vencimiento', 1],
      ['08:38:00', 'inventario', '"{APP}" no está homologada; N1 puede quitar autorizaciones de aplicaciones', 1],
      ['08:40:00', 'edr', '{PC} limpio']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1528', 'T1550.001'],
    campos: [
      { id: 'd1', label: 'Aplicación que conserva el acceso', ok: ['{APP}'] },
      { id: 'd2', label: 'Cuenta afectada', ok: ['{USR}'] },
      { id: 'd3', label: 'IP que lee los archivos', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: 'Ayer se hizo casi todo bien: clave nueva y equipo reinstalado. Faltó «{APP}», que la persona autorizó durante el engaño y que no necesita la clave para entrar. Por eso no hay ingresos nuevos y los archivos igual se siguen leyendo desde {ATQ}. Se quita la autorización y se reabre el caso.'
  }
);
