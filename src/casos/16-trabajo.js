/* Secretaría de Trabajo (escenarios ficticios) */
CASOS.push(
  {
    id: 'TRA-1', ambito: 'trabajo', nivel: 1, dep: 'Conciliación laboral', sev: 'alta', fuente: 'SIEM',
    titulo: 'Fuerza bruta contra el servidor de audiencias',
    resumen: 'Hay cientos de fallos de escritorio remoto contra el servidor que administra las audiencias.',
    vars: { ATQ: 'ip', N: [312, 377, 455], USR: ['audiencias', 'conciliacion', 'ventanilla'] },
    logs: [
      ['05:10:00', 'windows', 'SRV-AUDIENCIAS EventID=4625 fallos={N} usuario={USR} ip={ATQ} tipo=10', 1],
      ['05:38:27', 'windows', 'SRV-AUDIENCIAS EventID=4624 login OK usuario={USR} ip={ATQ} tipo=10', 1],
      ['05:40:11', 'edr', 'equipo=SRV-AUDIENCIAS usuario={USR} proceso=netscan.exe firma=ninguna', 1],
      ['05:41:00', 'inventario', 'SRV-AUDIENCIAS atención al público desde las 08:00; aislamiento permitido']
    ],
    veredicto: 'vp', accion: 'contener', dp: null, rep: 'organismo', mitre: ['T1110.001', 'T1110'],
    campos: [
      { id: 'cuenta', label: 'Cuenta vulnerada', ok: ['{USR}'] },
      { id: 'ip', label: 'IP de origen', ok: ['{ATQ}'] }
    ],
    pistas: ['Un 4625 es un fallo. ¿Hay algún 4624 después?', 'Mirá qué se ejecutó luego del ingreso.'],
    explica: 'Después de {N} fallos hubo un ingreso correcto desde la misma IP y enseguida un escáner de red. El atacante está adentro: se aísla SRV-AUDIENCIAS y se bloquea la cuenta «{USR}». Además, el escritorio remoto no debería estar expuesto a Internet.'
  },
  {
    id: 'TRA-2', ambito: 'trabajo', nivel: 2, dep: 'Higiene y seguridad', sev: 'media', fuente: 'Auditoría',
    titulo: 'Dos mil expedientes abiertos en una noche',
    resumen: 'Una cuenta abrió expedientes a una velocidad imposible para una persona.',
    vars: { BOT: ['bot.digital01', 'bot.digital02', 'bot.digital03'], CHG: ['CHG-6110', 'CHG-6145', 'CHG-6192'], N: [2040, 2210, 2385] },
    logs: [
      ['01:00:00', 'expedientes', 'usuario={BOT} abre {N} expedientes en 3 h', 1],
      ['01:01:00', 'inventario', '{BOT} proceso automático de digitalización, corre en SRV-AUTOM01', 1],
      ['01:02:00', 'tickets', '{CHG} reindexado de expedientes ejecutor={BOT} cantidad={N} ventana=01:00-05:00 APROBADO', 1],
      ['04:01:00', 'expedientes', '{BOT} origen=SRV-AUTOM01 modificaciones=solo índice, descargas=0', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'cuenta', label: 'Cuenta que abrió los expedientes', ok: ['{BOT}'] }, { id: 'cambio', label: 'Cambio aprobado', ok: ['{CHG}'] }],
    pistas: ['¿La cuenta es de una persona?', 'Compará cantidad y horario con el cambio.'],
    explica: 'Es un proceso automático que trabajó dentro de {CHG}, desde su servidor y con la cantidad prevista. Benigno. En las cuentas automáticas conviene mirar siempre el equipo de origen: usada desde un puesto común, sería grave.'
  },
  {
    id: 'TRA-3', ambito: 'trabajo', nivel: 3, dep: 'Conciliación laboral', sev: 'media', fuente: 'EDR',
    titulo: 'El equipo que ya se había limpiado',
    resumen: 'Un equipo desinfectado la semana pasada volvió a generar una alerta menor.',
    vars: { PC: 'pc', ATQ: 'ip', T: ['ActualizadorGrafico', 'ServicioImpresion2', 'SincronizaHora'] },
    logs: [
      ['07:59:00', 'tickets', 'equipo={PC} malware eliminado hace 6 días, ticket cerrado'],
      ['08:00:01', 'windows', 'equipo={PC} EventID=4698 tarea programada={T} repetición=diaria 08:00', 1],
      ['08:00:03', 'edr', 'equipo={PC} tarea={T} lanza powershell.exe oculto', 1],
      ['08:00:10', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:8443 misma IP del incidente anterior', 1],
      ['08:05:00', 'inventario', '{PC} puesto de atención; aislamiento permitido']
    ],
    veredicto: 'vp', accion: 'contener', dp: null, rep: 'organismo', mitre: ['T1053.005'],
    campos: [{ id: 'tarea', label: 'Tarea que lo reactiva', ok: ['{T}'] }, { id: 'ip', label: 'IP con la que se comunica', ok: ['{ATQ}'] }],
    pistas: [], explica: 'La limpieza anterior quitó el programa, pero dejó la tarea «{T}», que lo vuelve a traer cada mañana. Se aísla {PC} y se pide reinstalarlo. Una alerta «menor» en un equipo con antecedentes no es menor.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'TRA-4', ambito: 'trabajo', nivel: 1, dep: 'Registro de empleadores', sev: 'alta', fuente: 'Portal',
    titulo: 'Una empresa carga archivos con doble extensión',
    resumen: 'El portal aceptó un archivo que no es un documento.',
    vars: { ATQ: 'ip', F: ['balance.pdf.exe', 'nomina.pdf.exe', 'acta.pdf.exe'], PC: 'pc' },
    logs: [
      ['10:00:10', 'portal', 'archivo {F} subido desde ip={ATQ}'],
      ['10:20:40', 'edr', '{PC} abre {F} desde la bandeja de trámites, firma=ninguna', 1],
      ['10:21:10', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:443 proceso={F}', 1],
      ['10:30:00', 'inventario', '{PC} puede aislarse']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1204.002'],
    campos: [
      { id: 'd1', label: 'Equipo que lo abrió', ok: ['{PC}'] },
      { id: 'd2', label: 'Archivo', ok: ['{F}'] }
    ],
    pistas: ['Mirá con qué termina el nombre del archivo.', '¿Con quién se conectó al abrirlo?'],
    explica: '{F} parece un PDF y es un programa. Al abrirlo, {PC} quedó conectado con {ATQ}. Se aísla el equipo y se pide que el portal rechace ese tipo de archivos.'
  },
  {
    id: 'TRA-5', ambito: 'trabajo', nivel: 1, dep: 'Delegaciones', sev: 'media', fuente: 'Identidad',
    titulo: 'Una cuenta nueva con muchos permisos',
    resumen: 'Se creó una cuenta con acceso a todos los expedientes.',
    vars: { CTA: ['c.inspectora', 'r.delegado', 'p.auditor'], AL: ['ALTA-330', 'ALTA-352', 'ALTA-371'] },
    logs: [
      ['08:30:10', 'directorio', 'cuenta {CTA} creada con grupo "Expedientes-Todos" por mesa de altas', 1],
      ['08:32:00', 'tickets', '{AL}: {CTA} asume la Delegación, permiso "Expedientes-Todos" aprobado por la Secretaría', 1],
      ['08:35:00', 'rrhh', 'designación de {CTA} vigente desde hoy', 1],
      ['08:40:00', 'identidad', '{CTA} primer ingreso, cambia su clave, mfa=ok']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Cuenta creada', ok: ['{CTA}'] },
      { id: 'd2', label: 'Pedido de alta', ok: ['{AL}'] }
    ],
    pistas: ['Buscá quién pidió la cuenta.', '¿El permiso coincide con el puesto?'],
    explica: 'La cuenta existe y tiene mucho acceso, tal como pide {AL} para quien asume la Delegación. Recursos Humanos confirma la designación. Benigno.'
  },
  {
    id: 'TRA-6', ambito: 'trabajo', nivel: 2, dep: 'Conciliación laboral', sev: 'media', fuente: 'Correo',
    titulo: 'Una audiencia que cambió de enlace',
    resumen: 'Las partes de un conflicto recibieron dos enlaces de videollamada.',
    vars: { AUD: ['AUD-1140', 'AUD-1177', 'AUD-1193'], DOM: ['sala-audiencias.example', 'video-conciliacion.example', 'audiencia-virtual.example'], USR: 'usr' },
    logs: [
      ['09:00:00', 'agenda', '{AUD} hoy 11:00, enlace oficial enviado ayer'],
      ['09:20:15', 'correo', 'de="Conciliación" <avisos@{DOM}> a las partes de {AUD}: "nuevo enlace, ingresá con tu DNI y clave fiscal"', 1],
      ['09:24:00', 'tickets', '3 personas consultan; una ya completó sus datos', 1],
      ['09:26:00', 'correo', '{USR} no envió cambios; {DOM} creado ayer', 1],
      ['09:30:00', 'inventario', 'avisar a las partes y pedir la baja de {DOM}: N2 con Conciliación', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1598.003', 'T1566.002', 'T1583.001'],
    campos: [
      { id: 'd1', label: 'Audiencia usada como excusa', ok: ['{AUD}'] },
      { id: 'd2', label: 'Dominio falso', ok: ['{DOM}'] }
    ],
    pistas: ['¿Una audiencia necesita tu clave fiscal?', 'Las víctimas son externas: ¿qué puede aislar N1?'],
    explica: 'Alguien conocía {AUD} y mandó un enlace falso para robar claves fiscales. Las víctimas son personas de afuera, no hay cuentas propias que bloquear. Se escala para avisarles antes de las 11:00 y pedir la baja de {DOM}. También hay que averiguar cómo supieron de la audiencia.'
  },
  {
    id: 'TRA-7', ambito: 'trabajo', nivel: 2, dep: 'Empleo y capacitación', sev: 'alta', fuente: 'Base de datos',
    titulo: 'Los inscriptos se duplicaron de noche',
    resumen: 'La cantidad de inscriptos a un programa creció el doble.',
    vars: { PRG: ['Oficios-Sur', 'Primer Empleo', 'Soldadura-26'], IMP: ['CARGA-77', 'CARGA-81', 'CARGA-90'], N: [6200, 5800, 7100] },
    logs: [
      ['06:00:10', 'base', '{PRG}: inscriptos pasan de {N} al doble a las 03:00', 1],
      ['06:03:00', 'base', '{IMP} insertó {N} filas; clave única desactivada durante la carga', 1],
      ['06:06:00', 'base', 'filas nuevas idénticas a las existentes; vista pública: {N} personas distintas', 1],
      ['06:09:00', 'tickets', '{IMP}: reproceso programado; paso final "quitar repetidos" previsto 07:00', 1],
      ['07:05:00', 'base', '{PRG}: {N} inscriptos', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Programa', ok: ['{PRG}'] },
      { id: 'd2', label: 'Carga que lo provocó', ok: ['{IMP}'] }
    ],
    pistas: ['¿Hay más personas o las mismas dos veces?', 'Mirá qué paso falta en la carga.'],
    explica: 'No hubo inscripciones falsas: {IMP} volvió a cargar a las mismas {N} personas y el paso que quita repetidos corría a las 07:00. Falso positivo. La regla debería contar personas distintas o esperar al final del proceso.'
  },
  {
    id: 'TRA-8', ambito: 'trabajo', nivel: 2, dep: 'Higiene y seguridad', sev: 'alta', fuente: 'VPN',
    titulo: 'Un inspector trabaja desde su equipo de juegos',
    resumen: 'Una conexión remota llegó desde un equipo personal.',
    vars: { USR: 'usr', ATQ: 'ip', PCX: ['GAMER-RX', 'PC-LIVING', 'NOTE-CASA'], N: [11, 15, 18] },
    logs: [
      ['20:00:00', 'vpn', '{USR} conecta desde {PCX}, equipo no institucional', 1],
      ['20:05:00', 'tickets', '{USR} tiene permiso para trabajar desde casa con su notebook oficial'],
      ['20:12:20', 'edr', 'sesión de {USR}: carpeta de actas copia {N} archivos ejecutables con nombre de actas', 1],
      ['20:14:00', 'ids', '{PCX} busca otras carpetas con permiso de escritura', 1],
      ['20:18:00', 'inteligencia', '{PCX} visto conectado a {ATQ}, red de equipos infectados', 1],
      ['20:20:00', 'inventario', 'N1 puede cortar VPN y poner en cuarentena archivos de esa carpeta', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1080', 'T1133'],
    campos: [
      { id: 'd1', label: 'Equipo personal', ok: ['{PCX}'] },
      { id: 'd2', label: 'Archivos dejados en la carpeta', ok: ['{N}'] }
    ],
    pistas: ['¿El permiso es para cualquier equipo?', 'Mirá qué dejó en la carpeta compartida.'],
    explica: '{USR} podía trabajar desde casa, pero con la notebook oficial. {PCX} estaba infectado y dejó {N} programas con nombre de actas para que otros los abran. Se corta la VPN y se ponen los archivos en cuarentena antes de que alguien haga clic.'
  },
  {
    id: 'TRA-9', ambito: 'trabajo', nivel: 3, dep: 'Conciliación laboral', sev: 'alta', fuente: 'Auditoría',
    titulo: 'La oferta secreta que la otra parte ya conocía',
    resumen: 'Una negociación salarial avanzó con datos filtrados.',
    vars: { NEG: ['PAR-51', 'PAR-58', 'PAR-63'], USR: 'usr', IMP: ['IMPRESORA-3P', 'IMPRESORA-PB', 'IMPRESORA-2P'], ATQ: 'ip' },
    logs: [
      ['10:00:00', 'conciliacion', '{NEG}: una parte cita la oferta reservada de la otra', 1],
      ['10:10:00', 'documentos', '{USR} y otras 3 personas abrieron la oferta: las 4 autorizadas'],
      ['10:14:00', 'dlp', 'sin envíos de la oferta por correo ni nube'],
      ['10:20:30', 'firewall', '{IMP} -> {ATQ}:9100 cada vez que alguien imprime', 1],
      ['10:22:00', 'impresion', '{IMP} guarda copia de cada trabajo y la reenvía; ajuste hecho hace 30 días con clave de fábrica', 1],
      ['10:25:00', 'impresion', 'oferta de {NEG} impresa ayer en {IMP}', 1],
      ['10:28:00', 'inventario', '{IMP} puede desconectarse: hay otra en el piso', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1078.001', 'T1041', 'T1020'],
    campos: [
      { id: 'd1', label: 'Impresora que filtra', ok: ['{IMP}'] },
      { id: 'd2', label: 'Negociación afectada', ok: ['{NEG}'] },
      { id: 'd3', label: 'IP que recibe las copias', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: 'Era fácil sospechar de las cuatro personas que leyeron la oferta, pero ninguna la envió. La filtración sale de {IMP}: con la clave de fábrica la configuraron para mandar a {ATQ} una copia de cada hoja. Se desconecta y se revisa qué se imprimió en los últimos 30 días.'
  },
  {
    id: 'TRA-10', ambito: 'trabajo', nivel: 3, dep: 'Registro de empleadores', sev: 'media', fuente: 'SIEM',
    titulo: 'Cientos de expedientes cerrados en veinte minutos',
    resumen: 'Un sistema automático contestó expedientes sin intervención humana.',
    vars: { BOT: ['robot-tramites', 'auto-respuesta', 'gestor-lotes'], DISP: ['DISP-210', 'DISP-226', 'DISP-241'], N: [412, 388, 436], USR: 'usr' },
    logs: [
      ['08:00:00', 'expedientes', '{BOT} cierra {N} expedientes entre 02:00 y 02:20', 1],
      ['08:01:00', 'siem', 'regla=actividad no humana severidad=media'],
      ['08:05:00', 'tickets', '{DISP} autoriza a {BOT} a archivar expedientes con más de 5 años sin movimiento', 1],
      ['08:08:00', 'expedientes', 'los {N} sin movimiento desde antes de 2021', 1],
      ['08:10:00', 'expedientes', '{USR} revisó una muestra de 40 y firmó el lote antes de ejecutar', 1],
      ['08:14:00', 'inventario', '{BOT} usa cuenta propia, sin permiso para borrar', 1],
      ['08:20:00', 'tickets', 'un abogado reclama por un expediente: tenía movimiento en papel']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Proceso automático', ok: ['{BOT}'] },
      { id: 'd2', label: 'Disposición que lo autoriza', ok: ['{DISP}'] },
      { id: 'd3', label: 'Expedientes archivados', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'No los cerró una persona, y así estaba previsto: {DISP} autoriza a {BOT}, los {N} cumplen la condición y {USR} firmó el lote. Archivar no es borrar. Benigno. El reclamo del abogado es un caso para reabrir por la vía común, y avisa que el papel no siempre llega al sistema.'
  },
  {
    id: 'TRA-11', ambito: 'trabajo', nivel: 3, dep: 'Higiene y seguridad', sev: 'media', fuente: 'Auditoría',
    titulo: 'Una empresa siempre sabe cuándo la inspeccionan',
    resumen: 'Una firma aprobó diez inspecciones sorpresa seguidas.',
    vars: { EMP: ['EMPL-2207', 'EMPL-2245', 'EMPL-2281'], USR: 'usr', REG: ['Agenda-X', 'Copias-Z', 'Interno-Q'], ATQ: 'ip' },
    logs: [
      ['16:00:00', 'inspecciones', '{EMP}: 10 visitas sorpresa sin observaciones; el resto del rubro promedia 6', 1],
      ['16:05:00', 'calendario', 'agenda de inspecciones compartida por enlace "{REG}", creado por {USR} hace 1 año', 1],
      ['16:07:30', 'calendario', '"{REG}" leído todos los lunes desde ip={ATQ}', 1],
      ['16:09:00', 'inteligencia', '{ATQ} es la salida a Internet de {EMP}', 1],
      ['16:12:00', 'tickets', '{USR} creó el enlace para ver la agenda en su celular, con aviso a su jefe'],
      ['16:15:00', 'calendario', 'el enlace permite leer sin ingresar usuario'],
      ['16:18:00', 'inventario', 'no se sabe si {USR} lo entregó: preservar, y que N2 defina; no cortar el enlace sin su indicación', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1213', 'T1530'],
    campos: [
      { id: 'd1', label: 'Empresa que se enteraba', ok: ['{EMP}'] },
      { id: 'd2', label: 'Enlace usado', ok: ['{REG}'] },
      { id: 'd3', label: 'IP que lo leía', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: 'Diez visitas perfectas no prueban nada, pero que {EMP} lea la agenda cada lunes sí. El enlace «{REG}» era abierto: pudo filtrarse o pudo entregarlo {USR}. Cortarlo ya avisaría a la empresa y perdería evidencia, y el inventario pide esperar a N2. Se escala con los registros de lectura.'
  },
  {
    id: 'TRA-12', ambito: 'trabajo', nivel: 3, dep: 'Empleo y capacitación', sev: 'critica', fuente: 'Identidad',
    titulo: 'Pagos de becas con rostros prestados',
    resumen: 'La verificación por rostro aprobó a muchas personas parecidas.',
    vars: { PRG: ['BECA-Oficios', 'BECA-Joven', 'BECA-Campo'], N: [73, 81, 66], MOD: ['CAM-VIRT-9', 'CAM-VIRT-4', 'CAM-VIRT-6'], CBU: ['CBU-final-3301', 'CBU-final-5528', 'CBU-final-7714'] },
    logs: [
      ['11:00:00', 'identidad', '{PRG}: campaña de alta esta semana, 9000 verificaciones, se esperaban picos'],
      ['11:10:20', 'biometria', '{N} altas con cámara "{MOD}" y el mismo fondo; parpadeo idéntico', 1],
      ['11:12:00', 'biometria', 'resultado de las {N}: rostro válido 98 %'],
      ['11:15:00', 'personas', 'los {N} titulares existen; 12 contactados dicen que no se anotaron', 1],
      ['11:18:00', 'pagos', '{N} becas de {PRG} cobran en 3 cuentas, principal {CBU}, mañana 08:00', 1],
      ['11:20:00', 'inventario', 'el mismo verificador lo usan otros organismos: Desarrollo Humano y Vivienda', 1],
      ['11:24:00', 'inventario', 'retener pagos y cambiar el verificador: N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'provincia', mitre: ['T1684.001', 'T1657'],
    campos: [
      { id: 'd1', label: 'Cámara simulada', ok: ['{MOD}'] },
      { id: 'd2', label: 'Altas falsas', ok: ['{N}'] },
      { id: 'd3', label: 'Cuenta principal de cobro', ok: ['{CBU}'] }
    ],
    pistas: [],
    explica: 'El verificador dice «98 %» porque el video falso está bien hecho. La cámara simulada {MOD}, el mismo parpadeo y el mismo fondo muestran que no hay nadie adelante. Usaron la identidad de {N} personas reales para cobrar en {CBU}. Otros organismos confían en ese verificador: se escala para retener los pagos y revisar sus altas.'
  }
);
