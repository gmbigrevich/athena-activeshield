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
