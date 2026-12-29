/* Asesoría General de Gobierno (escenarios ficticios) */
CASOS.push(
  {
    id: 'ASE-1', ambito: 'asesoria', nivel: 1, dep: 'Dictámenes', sev: 'alta', fuente: 'EDR',
    titulo: 'Una cédula de notificación que abre PowerShell',
    resumen: 'Un documento de Word recibido por correo lanzó una consola oculta en la asesoría.',
    vars: { USR: 'usr', PC: 'pc', ATQ: 'ip' },
    logs: [
      ['08:31:02', 'correo', "entregado de=notificaciones@cedulas-judiciales.example para={USR} adjunto=cedula_urgente.docm"],
      ['08:36:44', 'edr', 'equipo={PC} proceso=powershell.exe args="-w hidden -enc ..." padre=WINWORD.EXE usuario={USR}', 1],
      ['08:36:49', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:443', 1],
      ['08:37:20', 'edr', 'equipo={PC} archivo nuevo C:\\Users\\Public\\srv.dll origen={ATQ}', 1],
      ['08:42:00', 'firewall', 'tcp {PC} -> {ATQ}:443 conexiones cada 60 s']
    ],
    veredicto: 'vp', accion: 'contener', dp: null, rep: 'organismo', mitre: ['T1566.001', 'T1059.001'],
    campos: [
      { id: 'equipo', label: 'Equipo infectado', ok: ['{PC}'] },
      { id: 'ip', label: 'IP con la que se comunica', ok: ['{ATQ}'] }
    ],
    pistas: ['Word no necesita abrir PowerShell: mirá la relación entre proceso y padre.', 'Una conexión que se repite cada minuto indica que el control remoto sigue activo.'],
    explica: 'El documento ejecutó PowerShell oculto, descargó una biblioteca y quedó conectándose cada minuto a {ATQ}. Es un compromiso activo en un puesto de trabajo común: se aísla {PC} y se bloquea la IP.'
  },
  {
    id: 'ASE-2', ambito: 'asesoria', nivel: 2, dep: 'Dirección de Sumarios', sev: 'alta', fuente: 'Auditoría',
    titulo: 'Acceso a un sumario reservado',
    resumen: 'Una cuenta que nunca había trabajado en sumarios abrió un expediente reservado.',
    vars: { USR: 'usr', SUM: ['SUM-0418', 'SUM-0452', 'SUM-0489'], DISP: ['DISP-77', 'DISP-83', 'DISP-91'] },
    logs: [
      ['09:20:00', 'expedientes', 'usuario={USR} abre {SUM} clasificación=reservado primer acceso', 1],
      ['09:21:00', 'expedientes', '{DISP} designa a {USR} instructor de {SUM} desde hoy', 1],
      ['09:22:00', 'identidad', 'permiso sobre {SUM} otorgado a {USR} por Dirección de Sumarios según {DISP}', 1],
      ['10:05:00', 'expedientes', '{USR} no abrió otros sumarios; descargas=0', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'sumario', label: 'Sumario consultado', ok: ['{SUM}'] }, { id: 'disp', label: 'Disposición que lo habilita', ok: ['{DISP}'] }],
    pistas: ['¿Quién le dio el permiso y cuándo?', 'Comprobá que no haya abierto otros sumarios.'],
    explica: 'Es el primer acceso porque {USR} fue designado hoy instructor por {DISP}. Solo abrió su sumario. Benigno. En material reservado, la clave es verificar que el acceso no excedió lo asignado.'
  },
  {
    id: 'ASE-3', ambito: 'asesoria', nivel: 3, dep: 'Dirección de Sumarios', sev: 'media', fuente: 'DLP',
    titulo: 'Un sumario viaja a un correo personal',
    resumen: 'Un documento reservado salió por correo a una cuenta particular.',
    vars: { USR: 'usr', SUM: ['SUM-0511', 'SUM-0536', 'SUM-0570'], DOM: ['correo-personal.example', 'mibuzon.example', 'webmail-libre.example'] },
    logs: [
      ['18:50:00', 'expedientes', 'usuario={USR} descarga {SUM} completo; no figura como instructor', 1],
      ['18:56:20', 'dlp', 'usuario={USR} envía {SUM}.pdf a una casilla de {DOM}', 1],
      ['18:57:00', 'dlp', '{SUM} contiene declaraciones, DNI y datos médicos', 1],
      ['19:00:00', 'inventario', 'posible falta de un agente: no bloquear ni contactar; preservar y dar aviso a N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1048', 'T1567'],
    campos: [{ id: 'sumario', label: 'Sumario enviado', ok: ['{SUM}'] }, { id: 'destino', label: 'Dominio de destino', ok: ['{DOM}'] }],
    pistas: [], explica: 'Una persona sin asignación descargó un sumario reservado y lo sacó a {DOM}. Contactarla podría hacer que borre rastros. Se preservan los registros y se escala: la investigación interna no es tarea del nivel 1.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'ASE-4', ambito: 'asesoria', nivel: 1, dep: 'Biblioteca jurídica', sev: 'media', fuente: 'Proxy',
    titulo: 'Una base de fallos pide instalar un complemento',
    resumen: 'El navegador intentó bajar un complemento desde una página de consulta.',
    vars: { USR: 'usr', PC: 'pc', DOM: ['fallos-gratis.example', 'jurisprudencia-ya.example', 'digesto-libre.example'] },
    logs: [
      ['09:10:10', 'proxy', 'usuario={USR} equipo={PC} descarga desde {DOM} BLOQUEADA motivo=complemento malicioso', 1],
      ['09:11:00', 'edr', '{PC} sin complementos nuevos en el navegador', 1],
      ['09:12:00', 'proxy', '{USR} sin envíos de formularios a {DOM}', 1],
      ['09:15:00', 'biblioteca', 'la base oficial de fallos funciona con normalidad']
    ],
    veredicto: 'vp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['T1176', 'T1189'],
    campos: [
      { id: 'd1', label: 'Sitio que lo ofrecía', ok: ['{DOM}'] },
      { id: 'd2', label: 'Equipo', ok: ['{PC}'] }
    ],
    pistas: ['¿El complemento llegó a instalarse?', 'Mirá si escribió algún dato en esa página.'],
    explica: '{DOM} quiso instalar un complemento malicioso y el proxy lo frenó. No se instaló nada ni se enviaron datos. Se cierra y va al registro semanal.'
  },
  {
    id: 'ASE-5', ambito: 'asesoria', nivel: 1, dep: 'Mesa de entradas', sev: 'alta', fuente: 'Identidad',
    titulo: 'Una cuenta entra y sale de dos países',
    resumen: 'La misma cuenta se usó en dos lugares con pocos minutos de diferencia.',
    vars: { USR: 'usr', PC: 'pc', ATQ: 'ip', N: [17, 23, 29] },
    logs: [
      ['10:00:10', 'identidad', 'login OK usuario={USR} equipo={PC} lugar=Rawson', 1],
      ['10:09:30', 'identidad', 'login OK usuario={USR} ip={ATQ} pais=desconocido mfa=no_requerido', 1],
      ['10:14:00', 'expedientes', '{USR} ip={ATQ} descarga {N} dictámenes sin firmar', 1],
      ['10:20:00', 'tickets', '{USR} dice que está en su escritorio']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1078'],
    campos: [
      { id: 'd1', label: 'Cuenta comprometida', ok: ['{USR}'] },
      { id: 'd2', label: 'Dictámenes descargados', ok: ['{N}'] }
    ],
    pistas: ['¿Puede estar en dos lugares en nueve minutos?', 'Mirá qué hizo la segunda sesión.'],
    explica: '{USR} estaba en Rawson mientras otra persona usaba su cuenta desde {ATQ} y bajaba {N} dictámenes sin firmar. Se bloquea la cuenta y se cierran las sesiones.'
  },
  {
    id: 'ASE-6', ambito: 'asesoria', nivel: 2, dep: 'Dictámenes', sev: 'media', fuente: 'Nube',
    titulo: 'Un traductor que se queda con los textos',
    resumen: 'Se detectó el envío de documentos a un servicio de traducción.',
    vars: { SRV: ['TraduceYa', 'IdiomaFácil', 'LenguaExpress'], USR: 'usr', DIC: ['DICT-880', 'DICT-914', 'DICT-937'] },
    logs: [
      ['11:00:10', 'dlp', '{USR} sube {DIC} a {SRV} para traducir', 1],
      ['11:02:00', 'inventario', '{SRV} contratado por la Asesoría: servidor propio, borra los textos a las 24 h', 1],
      ['11:04:00', 'tickets', '{DIC} marcado público; pedido de traducción para un organismo extranjero, a cargo de {USR}', 1],
      ['11:06:00', 'firewall', '{SRV} responde desde la dirección del contrato']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Dictamen', ok: ['{DIC}'] },
      { id: 'd2', label: 'Servicio de traducción', ok: ['{SRV}'] }
    ],
    pistas: ['¿El servicio es cualquiera o está contratado?', 'Mirá si el dictamen era reservado.'],
    explica: '{USR} subió {DIC} de verdad, pero a {SRV}, que está contratado y borra los textos. Además el dictamen es público y la tarea estaba asignada. Benigno.'
  },
  {
    id: 'ASE-7', ambito: 'asesoria', nivel: 2, dep: 'Dirección de Sumarios', sev: 'alta', fuente: 'Correo',
    titulo: 'Un testigo recibe una citación con premio',
    resumen: 'Personas citadas en sumarios recibieron correos falsos.',
    vars: { SUM: ['SUM-311', 'SUM-327', 'SUM-345'], DOM: ['citaciones-gob.example', 'sumarios-online.example', 'notifica-ya.example'], N: [6, 8, 9] },
    logs: [
      ['12:00:10', 'correo', '{N} testigos de {SUM} reciben un correo de {DOM}: "pagá la tasa para declarar"', 1],
      ['12:05:00', 'sumarios', 'la lista de testigos de {SUM} es reservada', 1],
      ['12:10:20', 'sumarios', '{SUM} abierto ayer por una sesión de atención al público dejada sin cerrar', 1],
      ['12:15:00', 'inventario', 'avisar a testigos y revisar el puesto de atención: N2 con la Dirección', 1],
      ['12:18:00', 'tickets', '2 testigos pagaron']
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1598.003', 'T1566.002', 'T1657'],
    campos: [
      { id: 'd1', label: 'Sumario comprometido', ok: ['{SUM}'] },
      { id: 'd2', label: 'Dominio de los correos', ok: ['{DOM}'] }
    ],
    pistas: ['¿Cómo consiguieron la lista de testigos?', 'Las personas afectadas están afuera del organismo.'],
    explica: 'Los correos son una estafa, pero lo grave es que sabían quiénes declaran en {SUM}. La lista salió de una sesión abierta en un puesto de atención. Hay testigos que proteger y dos que pagaron. No hay nada que aislar desde N1: se escala.'
  },
  {
    id: 'ASE-8', ambito: 'asesoria', nivel: 2, dep: 'Dictámenes', sev: 'alta', fuente: 'EDR',
    titulo: 'La notebook del viaje vuelve distinta',
    resumen: 'Un equipo presentó cambios en el arranque después de un viaje.',
    vars: { PC: 'pc', USR: 'usr', ATQ: 'ip', F: ['boot_aux.efi', 'start_ext.efi', 'firm_x.efi'] },
    logs: [
      ['08:00:00', 'tickets', '{USR} regresó de un congreso; {PC} quedó una noche en la recepción del hotel'],
      ['08:10:15', 'edr', '{PC} arranque seguro desactivado; archivo {F} agregado al arranque', 1],
      ['08:12:00', 'edr', '{PC} disco sin cifrar desde ayer 03:14', 1],
      ['08:16:40', 'firewall', '{PC} -> {ATQ}:443 antes de iniciar Windows', 1],
      ['08:20:00', 'inventario', '{PC} portátil sin funciones críticas', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1542'],
    campos: [
      { id: 'd1', label: 'Equipo alterado', ok: ['{PC}'] },
      { id: 'd2', label: 'Archivo agregado al arranque', ok: ['{F}'] }
    ],
    pistas: ['¿Dónde estuvo el equipo anoche?', 'Algo se conecta antes de que arranque el sistema.'],
    explica: 'Alguien tuvo {PC} en sus manos y agregó {F} al arranque, así que se activa antes que el antivirus. Se aísla y no alcanza con reinstalar el sistema: hay que revisar el arranque o reemplazar el equipo.'
  },
  {
    id: 'ASE-9', ambito: 'asesoria', nivel: 3, dep: 'Dirección de Sumarios', sev: 'media', fuente: 'Auditoría',
    titulo: 'Un sumario con dos finales',
    resumen: 'Existen dos versiones de la conclusión de un sumario.',
    vars: { SUM: ['SUM-402', 'SUM-419', 'SUM-436'], USR: 'usr', PC: 'pc', H: ['E11C', '5D92', '08BF'] },
    logs: [
      ['17:00:00', 'sumarios', '{SUM} conclusión firmada ayer: "sanción"'],
      ['17:12:20', 'sumarios', 'conclusión de {SUM} reemplazada por "archivo"; usuario={USR} equipo={PC}', 1],
      ['17:13:00', 'sumarios', 'huella del archivo firmado {H}; la del publicado es otra', 1],
      ['17:15:00', 'tickets', '{USR} con permiso para reemplazar archivos "ilegibles"; el original se lee bien', 1],
      ['17:18:00', 'rrhh', '{USR} figura como testigo en {SUM}', 1],
      ['17:22:00', 'agenda', 'notificación al sumariado mañana 08:00'],
      ['17:25:00', 'inventario', 'conflicto de interés: preservar e intervenir N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001'],
    campos: [
      { id: 'd1', label: 'Sumario alterado', ok: ['{SUM}'] },
      { id: 'd2', label: 'Cuenta que lo reemplazó', ok: ['{USR}'] },
      { id: 'd3', label: 'Huella del documento firmado', ok: ['{H}'] }
    ],
    pistas: [],
    explica: 'El permiso de {USR} era para archivos ilegibles, y el original se leía bien. Además es testigo en {SUM}, así que no debía tocarlo. Cambió «sanción» por «archivo» horas antes de notificar. Se preserva, se señala la huella {H} y se escala, sin hablar con {USR}.'
  },
  {
    id: 'ASE-10', ambito: 'asesoria', nivel: 3, dep: 'Mesa de entradas', sev: 'alta', fuente: 'Correo',
    titulo: 'Doscientos correos por minuto a una sola persona',
    resumen: 'Un buzón se llenó de suscripciones que nadie pidió.',
    vars: { USR: 'usr', PC: 'pc', ATQ: 'ip', N: [4100, 3700, 4600] },
    logs: [
      ['10:00:10', 'correo', '{USR} recibe {N} correos de altas y boletines en 20 minutos, todos de sitios reales', 1],
      ['10:03:00', 'correo', 'cada mensaje pasa los controles: spf=pass'],
      ['10:21:30', 'mensajeria', '"Soporte IT" externo escribe a {USR}: "veo que tenés un problema con el correo, te ayudo"', 1],
      ['10:26:10', 'edr', '{PC} usuario={USR} abre asistencia remota con {ATQ}', 1],
      ['10:29:00', 'edr', '{ATQ} abre una consola y busca carpetas de red', 1],
      ['10:31:00', 'inventario', '{PC} puede aislarse', 1],
      ['10:33:00', 'tickets', 'Soporte propio no contactó a {USR}']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1667', 'T1219'],
    campos: [
      { id: 'd1', label: 'Persona atacada', ok: ['{USR}'] },
      { id: 'd2', label: 'Equipo controlado', ok: ['{PC}'] },
      { id: 'd3', label: 'IP de la asistencia remota', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: 'Los {N} correos eran inofensivos uno por uno. Servían para crear un problema y que la ayuda pareciera oportuna. El falso soporte consiguió entrar a {PC} desde {ATQ}. Se aísla ahora. Limpiar el buzón es lo último, no lo primero.'
  },
  {
    id: 'ASE-11', ambito: 'asesoria', nivel: 3, dep: 'Dictámenes', sev: 'media', fuente: 'SIEM',
    titulo: 'Un dictamen citado antes de existir',
    resumen: 'Un medio publicó frases de un documento reservado.',
    vars: { DIC: ['DICT-1002', 'DICT-1025', 'DICT-1048'], USR: 'usr', N: [5, 6, 7], HR: ['12:10', '12:14', '12:18'] },
    logs: [
      ['12:00:00', 'dictamenes', '{DIC} pasa a público, 12:00, firmado por la Asesoría', 1],
      ['12:20:00', 'siem', 'medio digital publica frases de {DIC}; regla=filtración de reservado', 1],
      ['12:22:00', 'siem', 'la regla lee la clasificación una vez por día, 00:00: "reservado"', 1],
      ['12:25:00', 'web', '{DIC} publicado en el sitio oficial 12:05, {N} descargas externas', 1],
      ['12:28:00', 'dictamenes', '{USR} hizo el cambio de clasificación con el acta correspondiente'],
      ['12:30:00', 'medios', 'nota publicada {HR}, con enlace al sitio oficial', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Dictamen', ok: ['{DIC}'] },
      { id: 'd2', label: 'Cuenta que lo publicó', ok: ['{USR}'] },
      { id: 'd3', label: 'Hora de la nota', ok: ['{HR}'] }
    ],
    pistas: [],
    explica: 'La regla afirma que se filtró un documento reservado. {DIC} ya era público desde las 12:00 y la nota salió {HR}, con enlace al sitio oficial. El SIEM trabajaba con la clasificación de la medianoche. Falso positivo: hay que actualizar ese dato cuando cambia, no una vez por día.'
  },
  {
    id: 'ASE-12', ambito: 'asesoria', nivel: 3, dep: 'Dictámenes', sev: 'critica', fuente: 'Identidad',
    titulo: 'La firma del Asesor en un borrador ajeno',
    resumen: 'Un organismo recibió un dictamen que la Asesoría no registró.',
    vars: { DIC: ['DICT-1101', 'DICT-1126', 'DICT-1153'], USR: 'usr', ATQ: 'ip', CERT: ['CF-20', 'CF-26', 'CF-31'] },
    logs: [
      ['09:00:00', 'tickets', 'un ministerio pide confirmar {DIC}; el número no existe en el registro', 1],
      ['09:06:00', 'firma', '{DIC} firmado con {CERT}, válido, a nombre del Asesor', 1],
      ['09:09:30', 'firma', '{CERT} emitido anteayer; pedido hecho por {USR} desde ip={ATQ} con poder adjunto', 1],
      ['09:12:00', 'identidad', '{USR} es personal administrativo; su cuenta se abrió con un código enviado a un número nuevo', 1],
      ['09:15:00', 'firma', 'el certificado habitual del Asesor sigue en su llave física'],
      ['09:18:00', 'firma', '{CERT} también a la vista en documentos enviados a otros organismos: Vivienda y Pesca', 1],
      ['09:20:00', 'inventario', 'revocar certificados y avisar a quienes los recibieron: N2 con Firma Digital', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1649', 'T1078'],
    campos: [
      { id: 'd1', label: 'Certificado fraudulento', ok: ['{CERT}'] },
      { id: 'd2', label: 'Dictamen inexistente', ok: ['{DIC}'] },
      { id: 'd3', label: 'Cuenta usada para pedirlo', ok: ['{USR}'] }
    ],
    pistas: [],
    explica: 'La firma es técnicamente válida, por eso engaña. Pero {CERT} lo pidieron desde {ATQ} con la cuenta tomada de {USR}, y {DIC} no existe en el registro. Ya circula en otros organismos. Solo N2 puede revocarlo y hay que avisar a quienes recibieron documentos: se escala con el número del certificado.'
  }
);
