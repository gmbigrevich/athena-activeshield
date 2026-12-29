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
// Segunda serie
CASOS.push(
  {
    id: 'SAL-4', ambito: 'salud', nivel: 1, dep: 'Turnos', sev: 'media', fuente: 'Mensajería',
    titulo: 'Cinco mil recordatorios en una hora',
    resumen: 'El sistema de turnos superó su límite de mensajes.',
    vars: { CAMP: ['VAC-Otoño', 'VAC-Escolar', 'VAC-Mayores'], N: [5120, 4870, 5344] },
    logs: [
      ['09:00:10', 'mensajeria', 'svc_turnos envía {N} mensajes en 55 minutos', 1],
      ['09:02:00', 'tickets', 'campaña {CAMP}: aviso a {N} personas, hoy 09:00, aprobada', 1],
      ['09:05:00', 'mensajeria', 'texto: "Te esperamos en tu centro de salud", sin enlaces', 1],
      ['09:08:00', 'inventario', 'svc_turnos es la cuenta de avisos']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Campaña', ok: ['{CAMP}'] },
      { id: 'd2', label: 'Mensajes enviados', ok: ['{N}'] }
    ],
    pistas: ['Buscá si hay una campaña para hoy.', 'Leé el texto: ¿pide algo?'],
    explica: 'Salieron muchos mensajes porque empezó la campaña {CAMP}, aprobada para hoy y con la misma cantidad de personas. El texto no pide datos ni tiene enlaces. Benigno.'
  },
  {
    id: 'SAL-5', ambito: 'salud', nivel: 1, dep: 'Farmacia hospitalaria', sev: 'alta', fuente: 'Identidad',
    titulo: 'Recetas con la firma de un médico ausente',
    resumen: 'Se cargaron recetas con la cuenta de un profesional que no estaba.',
    vars: { USR: 'usr', ATQ: 'ip', N: [16, 21, 19] },
    logs: [
      ['02:10:00', 'rrhh', '{USR} sin guardia hoy; última salida ayer 14:00', 1],
      ['02:14:30', 'identidad', 'login OK usuario={USR} ip={ATQ} pais=desconocido mfa=no_requerido', 1],
      ['02:20:00', 'farmacia', '{USR} carga {N} recetas de psicofármacos a pacientes reales', 1],
      ['02:25:00', 'tickets', 'sin pedidos de {USR}']
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1078'],
    campos: [
      { id: 'd1', label: 'Cuenta usada', ok: ['{USR}'] },
      { id: 'd2', label: 'Recetas cargadas', ok: ['{N}'] }
    ],
    pistas: ['¿La persona estaba trabajando?', '¿Desde dónde se conectó la cuenta?'],
    explica: 'Usaron la cuenta de {USR} desde {ATQ} para cargar {N} recetas a nombre de pacientes reales. Se bloquea la cuenta y se pide a Farmacia que no entregue esos medicamentos.'
  },
  {
    id: 'SAL-6', ambito: 'salud', nivel: 2, dep: 'Laboratorio central', sev: 'alta', fuente: 'Archivos',
    titulo: 'Resultados que se leen al revés',
    resumen: 'Un control detectó resultados cambiados entre dos sistemas.',
    vars: { LOTE: ['LAB-2207', 'LAB-2239', 'LAB-2254'], N: [34, 41, 28], V: ['7.3', '7.5', '8.0'] },
    logs: [
      ['08:00:00', 'laboratorio', '{LOTE}: {N} resultados "negativo" figuran "positivo" en la historia clínica', 1],
      ['08:04:00', 'laboratorio', 'equipo analizador: resultados originales correctos', 1],
      ['08:07:00', 'inventario', 'conexión entre sistemas actualizada anoche a la versión {V}; la mantiene N2 con el proveedor', 1],
      ['08:09:00', 'edr', 'sin accesos ni procesos ajenos en los dos sistemas'],
      ['08:12:00', 'inventario', 'sistema clínico: N1 no puede detenerlo', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Lote afectado', ok: ['{LOTE}'] },
      { id: 'd2', label: 'Resultados invertidos', ok: ['{N}'] }
    ],
    pistas: ['No hay intruso, pero ¿hay daño posible?', '¿Qué cambió anoche?'],
    explica: 'La versión {V} invirtió {N} resultados. Nadie atacó, pero hay pacientes que podrían recibir un tratamiento equivocado: la integridad de los datos también es seguridad. Es un sistema clínico, así que se escala como urgente y se avisa al laboratorio.'
  },
  {
    id: 'SAL-7', ambito: 'salud', nivel: 2, dep: 'Telemedicina', sev: 'media', fuente: 'WAF',
    titulo: 'Un paciente escribe símbolos raros',
    resumen: 'El WAF detectó un posible intento de ejecutar órdenes.',
    vars: { IP: 'ip', TX: ['dolor; ls agudo', 'tos; cat 2 veces', 'fiebre; id 39'], TUR: ['TUR-9912', 'TUR-9948', 'TUR-9983'] },
    logs: [
      ['10:30:05', 'waf', 'regla=ejecución-de-comandos ip={IP} campo=motivo valor="{TX}"', 1],
      ['10:30:06', 'telemedicina', '{TUR} creado, motivo guardado como texto', 1],
      ['10:32:00', 'edr', 'servidor de telemedicina: sin procesos nuevos', 1],
      ['10:35:00', 'telemedicina', '{TUR} atendido; la médica confirma los síntomas', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Texto que disparó la regla', ok: ['{TX}'] },
      { id: 'd2', label: 'Turno', ok: ['{TUR}'] }
    ],
    pistas: ['Leé la frase completa.', '¿El servidor ejecutó algo?'],
    explica: 'El paciente describió sus síntomas y puso un punto y coma. La regla vio «{TX}» y creyó que era una orden. El servidor lo guardó como texto y la médica confirmó el turno {TUR}. Falso positivo.'
  },
  {
    id: 'SAL-8', ambito: 'salud', nivel: 2, dep: 'Emergencias sanitarias', sev: 'critica', fuente: 'EDR',
    titulo: 'Una ambulancia con el mapa en blanco',
    resumen: 'El programa de despacho dejó de responder en un puesto.',
    vars: { PC: 'pc', F: ['despacho_fix.exe', 'gps_update.exe', 'mapa_parche.exe'], ATQ: 'ip' },
    logs: [
      ['23:10:00', 'tickets', 'llamado de "soporte": pidieron al operador bajar {F} en {PC}', 1],
      ['23:12:20', 'edr', '{PC} ejecuta {F}: abre control remoto con {ATQ}', 1],
      ['23:14:00', 'edr', '{ATQ} mueve el cursor y abre la lista de domicilios de pacientes', 1],
      ['23:16:00', 'inventario', 'hay 3 puestos de despacho y dos alcanzan para operar: N1 puede aislar {PC}', 1],
      ['23:18:00', 'tickets', 'soporte real confirma que no llamó', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1219', 'T1566.004'],
    campos: [
      { id: 'd1', label: 'Puesto afectado', ok: ['{PC}'] },
      { id: 'd2', label: 'Programa instalado', ok: ['{F}'] }
    ],
    pistas: ['¿Quién llamó al operador?', 'Es un área crítica: leé cuántos puestos hacen falta.'],
    explica: 'Un falso técnico hizo instalar {F} y tomó el control de {PC} desde {ATQ}. Es un servicio crítico, pero con dos puestos alcanza: el inventario permite aislar el tercero. Se corta ya y se avisa a la guardia.'
  },
  {
    id: 'SAL-9', ambito: 'salud', nivel: 3, dep: 'Epidemiología', sev: 'media', fuente: 'DLP',
    titulo: 'Un informe sanitario con nombres escondidos',
    resumen: 'Se envió un archivo de estadísticas a varios municipios.',
    vars: { F: ['dengue_semana50.xlsx', 'gripe_semana27.xlsx', 'triquinosis_mayo.xlsx'], USR: 'usr', N: [1240, 980, 1410], M: [9, 11, 7] },
    logs: [
      ['14:00:00', 'correo', "{USR} envía {F} a {M} municipios, asunto='Informe semanal'"],
      ['14:01:00', 'tickets', 'envío semanal autorizado: solo totales por localidad', 1],
      ['14:03:10', 'dlp', '{F} hoja visible: totales; hoja oculta "base": {N} filas con nombre, DNI y diagnóstico', 1],
      ['14:05:00', 'correo', '4 de los {M} municipios ya abrieron el archivo', 1],
      ['14:08:00', 'correo', '{USR} pregunta si hizo algo mal'],
      ['14:10:00', 'inventario', 'retirar mensajes externos: lo hace N2; el contacto con municipios es de la Secretaría', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Archivo enviado', ok: ['{F}'] },
      { id: 'd2', label: 'Filas con pacientes', ok: ['{N}'] },
      { id: 'd3', label: 'Municipios que lo recibieron', ok: ['{M}'] }
    ],
    pistas: [],
    explica: 'El envío estaba autorizado, pero solo con totales. Una hoja oculta llevaba {N} pacientes con su diagnóstico, que son datos sensibles. Los destinatarios son conocidos, y eso ayuda a pedir que lo borren, no a cerrar el caso. Retirar los correos y hablar con los municipios excede a N1: se escala.'
  },
  {
    id: 'SAL-10', ambito: 'salud', nivel: 3, dep: 'Historia clínica', sev: 'alta', fuente: 'Auditoría HCE',
    titulo: 'Una médica abre la historia de su vecino',
    resumen: 'Hubo un acceso de emergencia a una historia clínica bloqueada.',
    vars: { USR: 'usr', PAC: ['PAC-70411', 'PAC-70458', 'PAC-70492'], GUA: ['GUARDIA-118', 'GUARDIA-127', 'GUARDIA-133'] },
    logs: [
      ['03:20:10', 'hce', '{USR} usa "acceso de emergencia" en {PAC}, historia restringida', 1],
      ['03:21:00', 'hce', 'regla=acceso sin vínculo asistencial severidad=alta'],
      ['03:23:00', 'guardia', '{GUA}: {PAC} ingresó inconsciente 03:12, sin acompañante', 1],
      ['03:25:00', 'rrhh', '{USR} médica de guardia de 20:00 a 08:00', 1],
      ['03:30:00', 'inventario', '{USR} y {PAC} viven en la misma cuadra'],
      ['03:41:00', 'hce', '{USR} leyó alergias y medicación; escribió la evolución 03:40', 1],
      ['03:45:00', 'hce', 'motivo registrado: "riesgo de vida", con segunda firma', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Paciente', ok: ['{PAC}'] },
      { id: 'd2', label: 'Registro de guardia', ok: ['{GUA}'] },
      { id: 'd3', label: 'Profesional que accedió', ok: ['{USR}'] }
    ],
    pistas: [],
    explica: 'Que sean vecinos llama la atención, pero {PAC} llegó inconsciente según {GUA} y {USR} estaba de guardia. Leyó lo necesario para atender, dejó el motivo y tuvo segunda firma. Para eso existe el acceso de emergencia: benigno.'
  },
  {
    id: 'SAL-11', ambito: 'salud', nivel: 3, dep: 'Terapia intensiva', sev: 'critica', fuente: 'Red',
    titulo: 'Las bombas de infusión piden permiso',
    resumen: 'Equipos médicos intentaron conectarse con una dirección nueva.',
    vars: { SRV: ['SRV-BOMBAS', 'SRV-INFUSION', 'SRV-UTI'], ATQ: 'ip', N: [14, 18, 16], LIB: ['farmacos_v2', 'dosis_2027', 'biblio_uti'] },
    logs: [
      ['04:00:00', 'tickets', 'actualización de la lista de fármacos: aprobada para el próximo jueves'],
      ['04:11:20', 'biomedica', '{SRV} ofrece a {N} bombas la lista "{LIB}" con límites de dosis más altos', 1],
      ['04:12:00', 'biomedica', '{N} bombas la descargaron; se aplica al reiniciar cada una', 1],
      ['04:14:40', 'edr', '"{LIB}" subida a {SRV} desde sesión remota de {ATQ} con cuenta del proveedor', 1],
      ['04:16:00', 'proveedor', 'el proveedor no tiene trabajos hoy', 1],
      ['04:18:00', 'inventario', 'equipos conectados a pacientes: ni N1 ni N2 los tocan sin Bioingeniería y el jefe de terapia', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001', 'T1078'],
    campos: [
      { id: 'd1', label: 'Lista alterada', ok: ['{LIB}'] },
      { id: 'd2', label: 'Servidor que la distribuye', ok: ['{SRV}'] },
      { id: 'd3', label: 'Bombas que la descargaron', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'La actualización aprobada es el jueves, y esta la subieron desde {ATQ} con la cuenta del proveedor. Permite dosis peligrosas y se aplica al reiniciar. Aislar o apagar bombas con pacientes conectados puede ser peor. Se escala por teléfono con un mensaje concreto: no reiniciar ninguna de las {N} hasta que Bioingeniería las revise.'
  },
  {
    id: 'SAL-12', ambito: 'salud', nivel: 3, dep: 'Historia clínica', sev: 'critica', fuente: 'SIEM',
    titulo: 'Fichas médicas ofrecidas en Internet',
    resumen: 'Aparecieron a la venta datos que parecen de hospitales provinciales.',
    vars: { PRV: ['lab-externo2', 'imagen-ext4', 'turnos-ext1'], TK: ['token_hce_lab', 'token_hce_img', 'token_hce_tur'], N: [88000, 94000, 79000], ATQ: 'ip' },
    logs: [
      ['09:00:00', 'inteligencia', 'publicación ofrece {N} fichas; muestra de 20: datos reales de pacientes', 1],
      ['09:10:00', 'hce', 'sin accesos masivos de usuarios en 90 días'],
      ['09:15:30', 'api', '{TK} de {PRV} leyó {N} fichas en 6 semanas, de noche, desde ip={ATQ}', 1],
      ['09:18:00', 'inventario', '{PRV} debería usar 10.40.70.9; contrato por 300 fichas al mes', 1],
      ['09:20:00', 'correo', '{PRV} avisó hace 7 semanas "un problema informático menor"'],
      ['09:25:00', 'api', '{TK} sigue activo; lo usan también en ISSyS y Desarrollo Humano para autorizar prácticas', 1],
      ['09:28:00', 'inventario', 'cortar {TK} detiene autorizaciones: decide N2 con las tres áreas', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'provincia', mitre: ['T1199', 'T1550.001'],
    campos: [
      { id: 'd1', label: 'Proveedor comprometido', ok: ['{PRV}'] },
      { id: 'd2', label: 'Clave de integración usada', ok: ['{TK}'] },
      { id: 'd3', label: 'Fichas extraídas', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'Buscar en los accesos de usuarios no muestra nada, porque salió por la integración de {PRV}. Aquel «problema menor» de hace siete semanas fue el robo de {TK}. El contrato preveía 300 fichas al mes y se fueron {N}. La clave sigue activa y sirve a tres organismos: se escala para reemplazarla en forma coordinada y preparar el aviso a las personas afectadas.'
  }
);
