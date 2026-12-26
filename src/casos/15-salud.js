/* Secretaría de Salud (escenarios ficticios) */
CASOS.push(
  {
    id: 'SAL-1', ambito: 'salud', nivel: 1, dep: 'Admisión hospitalaria', sev: 'critica', fuente: 'EDR',
    titulo: 'Archivos que cambian de extensión en Admisión',
    resumen: 'El EDR avisa que un equipo de Admisión está modificando cientos de archivos de la carpeta compartida.',
    vars: { USR: 'usr', PC: 'pc', EXT: ['.bloqueado', '.cifrado', '.rescate'], N: [412, 538, 677] },
    logs: [
      ['07:41:10', 'correo', "entregado de=turnos@obras-sociales-avisos.example para={USR} asunto='Padrón actualizado' adjunto=padron.zip"],
      ['07:44:32', 'edr', 'equipo={PC} usuario={USR} proceso=padron.exe padre=explorer.exe firma=ninguna', 1],
      ['07:45:03', 'edr', 'equipo={PC} proceso=vssadmin.exe args="delete shadows /all /quiet" padre=padron.exe', 1],
      ['07:45:20', 'archivos', 'SRV-ARCHIVOS equipo={PC} usuario={USR} renombrados={N} extension={EXT} carpeta=/admision/pacientes', 1],
      ['07:46:02', 'archivos', 'SRV-ARCHIVOS nuevo archivo LEEME_RECUPERAR.txt en /admision/pacientes creado por {USR}']
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1486'],
    campos: [
      { id: 'equipo', label: 'Equipo que cifra los archivos', ok: ['{PC}'] },
      { id: 'ext', label: 'Extensión que agrega', ok: ['{EXT}'] }
    ],
    pistas: ['Buscá qué proceso borra las copias de respaldo y quién lo lanzó.', 'Si el daño sigue avanzando, cada minuto cuenta: mirá el playbook de contención.'],
    explica: 'Un ejecutable sin firma borra las copias de sombra y renombra archivos en masa: es ransomware activo. Se aísla {PC} de inmediato y recién después se investiga. La carpeta afectada tiene datos de pacientes, que son datos sensibles según la Ley 25.326; perder su disponibilidad también es un incidente sobre esos datos.'
  },
  {
    id: 'SAL-2', ambito: 'salud', nivel: 2, dep: 'Auditoría médica', sev: 'alta', fuente: 'Auditoría HCE',
    titulo: 'Una sola cuenta abrió casi doscientas historias clínicas',
    resumen: 'La regla de acceso masivo a la historia clínica electrónica saltó por una cuenta que superó el umbral de 50 pacientes por hora.',
    vars: { USR: 'usr', PC: 'pc', N: [174, 186, 193], EXP: ['EX-2026-4471', 'EX-2026-5120', 'EX-2026-3968'] },
    logs: [
      ['14:02:11', 'identidad', 'login OK usuario={USR} equipo={PC} mfa=ok rol=auditoria_medica'],
      ['14:05:40', 'hce', 'usuario={USR} modo=solo_lectura consulta historias={N} filtro="egresos julio" motivo={EXP}', 1],
      ['14:06:15', 'tickets', '{EXP} "Auditoría de egresos, julio" solicitante=Dirección Médica ejecutor={USR} vigencia=hoy estado=APROBADO', 1],
      ['15:10:02', 'hce', 'usuario={USR} exportaciones=0 impresiones=0 sesión cerrada', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'cuenta', label: 'Cuenta que hizo las consultas', ok: ['{USR}'] },
      { id: 'exp', label: 'Expediente que lo autoriza', ok: ['{EXP}'] }
    ],
    pistas: ['El sistema de historia clínica pide un motivo para cada consulta.', 'Compará el ejecutor, la fecha y el alcance del expediente con lo que se hizo.'],
    explica: 'El acceso existió, pero coincide en persona, fecha y alcance con {EXP}, y no hubo exportaciones ni impresiones. Es actividad autorizada: se cierra citando el expediente. No alcanza con que exista una autorización; hay que comprobar que cubra lo que pasó.'
  },
  {
    id: 'SAL-3', ambito: 'salud', nivel: 3, dep: 'Diagnóstico por imágenes', sev: 'media', fuente: 'Firewall',
    titulo: 'El tomógrafo se comunica con Internet',
    resumen: 'Un equipo de Diagnóstico por Imágenes abrió conexiones salientes que no figuran en su línea base.',
    vars: { ATQ: 'ip', EQ: ['TOMO-02', 'TOMO-03', 'RESO-01'], GB: ['2,1', '3,4', '4,7'] },
    logs: [
      ['02:12:08', 'firewall', 'PERMITIDO tcp {EQ} -> {ATQ}:443 bytes_salida=48211'],
      ['02:14:55', 'pacs', '{EQ} lectura masiva de estudios DICOM pacientes=1320 cuenta=svc_modalidad', 1],
      ['02:31:40', 'firewall', 'PERMITIDO tcp {EQ} -> {ATQ}:443 salida={GB} GB duracion=16m', 1],
      ['02:32:10', 'inteligencia', '{ATQ} sin relación con proveedores registrados; visto en campaña de robo de datos médicos', 1],
      ['02:33:00', 'inventario', '{EQ} equipo clínico EN USO por guardia. No aislar sin acuerdo de Ingeniería Clínica', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1041', 'T1071.001'],
    campos: [
      { id: 'equipo', label: 'Equipo clínico afectado', ok: ['{EQ}'] },
      { id: 'destino', label: 'IP de destino', ok: ['{ATQ}'] }
    ],
    pistas: [], explica: 'Hay salida de estudios médicos hacia un destino malicioso. El reflejo es aislar, pero el inventario lo prohíbe sin Ingeniería Clínica: cortar un equipo en uso puede afectar a un paciente. El nivel 1 escala ya, con el destino {ATQ} identificado, para que N2 coordine el corte.'
  }
);
