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
