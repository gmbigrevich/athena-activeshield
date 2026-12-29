/* Ministerio de Educación (escenarios ficticios) */
CASOS.push(
  {
    id: 'EDU-1', ambito: 'educacion', nivel: 1, dep: 'Escuelas', sev: 'media', fuente: 'Antivirus',
    titulo: 'Troyano detectado en veinte aulas al mismo tiempo',
    resumen: 'El antivirus marcó como troyano el instalador del programa de geometría que usan las escuelas.',
    vars: { ARCH: ['geoaula_5.2.exe', 'geoaula_5.3.exe', 'geoaula_5.4.exe'], AV: ['AV-20931', 'AV-21007', 'AV-21164'] },
    logs: [
      ['08:05:11', 'antivirus', 'detección Heur.Troyano.Gen archivo={ARCH} equipos=20 acción=cuarentena', 1],
      ['08:06:00', 'edr', 'archivo={ARCH} firma=válida editor="GeoAula Educativa" hash=igual al publicado por el editor', 1],
      ['08:20:45', 'antivirus', 'boletín {AV}: firma Heur.Troyano.Gen RETIRADA por detecciones erróneas en {ARCH}', 1],
      ['08:25:00', 'edr', 'equipos=20 sin procesos, conexiones ni cambios anómalos']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'archivo', label: 'Archivo marcado', ok: ['{ARCH}'] },
      { id: 'boletin', label: 'Boletín del fabricante', ok: ['{AV}'] }
    ],
    pistas: ['Comprobá si el archivo está firmado y si su hash es el oficial.', 'Los fabricantes avisan cuando retiran una firma equivocada.'],
    explica: 'El archivo es legítimo, tiene el hash oficial y el propio fabricante retiró la firma en {AV}. La detección fue un error: falso positivo. Se cierra, se libera la cuarentena y se actualizan las firmas.'
  },
  {
    id: 'EDU-2', ambito: 'educacion', nivel: 2, dep: 'Plantel docente', sev: 'alta', fuente: 'Correo',
    titulo: 'Una cuenta docente envía cientos de correos',
    resumen: 'La plataforma de correo limitó los envíos de una cuenta que superó su volumen normal.',
    vars: { USR: 'usr', ATQ: 'ip', N: [870, 930, 1120] },
    logs: [
      ['21:02:00', 'identidad', 'usuario={USR} ip={ATQ} solicitudes MFA=17 rechazadas=16 en 9m', 1],
      ['21:11:34', 'identidad', 'usuario={USR} ip={ATQ} solicitud MFA APROBADA login OK', 1],
      ['21:14:09', 'correo', "usuario={USR} ip={ATQ} regla nueva: mover respuestas a 'RSS'", 1],
      ['21:16:40', 'correo', "usuario={USR} enviados={N} asunto='Beca docente: complete sus datos'", 1],
      ['21:30:00', 'correo', 'límite de envío aplicado a {USR}; la sesión sigue activa']
    ],
    veredicto: 'vp', accion: 'contener', dp: null, rep: 'organismo', mitre: ['T1621'],
    campos: [
      { id: 'cuenta', label: 'Cuenta comprometida', ok: ['{USR}'] },
      { id: 'ip', label: 'IP que pidió los accesos', ok: ['{ATQ}'] }
    ],
    pistas: ['Contá cuántas solicitudes de segundo factor recibió antes del ingreso.', 'El límite de envío no expulsa a quien ya está adentro.'],
    explica: 'Le mandaron 17 solicitudes de segundo factor hasta que aceptó una: fatiga de MFA. Después usaron la cuenta para enviar phishing y ocultaron las respuestas. La sesión sigue abierta, así que se bloquea la cuenta y se revocan sus sesiones. Si se vieron datos personales es algo que N2 debe confirmar, por eso ese punto no resta.'
  },
  {
    id: 'EDU-3', ambito: 'educacion', nivel: 3, dep: 'Becas', sev: 'media', fuente: 'Nube',
    titulo: 'Una planilla compartida con todo Internet',
    resumen: 'El control de la nube avisa que un archivo interno tiene un enlace público.',
    vars: { USR: 'usr', F: ['becas_inclusion.xlsx', 'apoyos_escolares.xlsx', 'integracion_2026.xlsx'], N: [2140, 2875, 3320] },
    logs: [
      ['10:11:09', 'nube', 'usuario={USR} archivo={F} permiso="cualquiera con el enlace"', 1],
      ['10:12:30', 'nube', 'archivo={F} contenido: DNI, diagnóstico, escuela; filas={N}; menores de edad=si', 1],
      ['12:40:18', 'nube', 'archivo={F} descargas anónimas=64 desde 31 IP externas', 1],
      ['12:45:00', 'tickets', "pedido de {USR}: '¿cómo comparto la planilla con las escuelas?' sin responder"],
      ['12:46:00', 'nube', 'cambiar permisos de {F} requiere al propietario o al administrador N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['NA'],
    campos: [
      { id: 'archivo', label: 'Archivo expuesto', ok: ['{F}'] },
      { id: 'descargas', label: 'Descargas anónimas', ok: ['64'] }
    ],
    pistas: [], explica: 'No hay un atacante, pero sí un incidente real: datos de salud de menores quedaron públicos y se descargaron 64 veces. Un error humano también es un verdadero positivo, y por eso no hay técnica ATT&CK que asignar. El nivel 1 no puede cambiar el permiso: escala ya para que lo cierren y evalúen el aviso a las familias.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'EDU-4', ambito: 'educacion', nivel: 1, dep: 'Escuelas secundarias', sev: 'media', fuente: 'Proxy',
    titulo: 'Cincuenta alumnos usan un túnel',
    resumen: 'El proxy detectó una aplicación para saltear filtros en una escuela.',
    vars: { APP: ['TúnelLibre', 'PasoRápido', 'RedAbierta'], ESC: ['Escuela 7701', 'Escuela 7718', 'Escuela 7733'] },
    logs: [
      ['09:15:00', 'proxy', 'sitio de descarga de "{APP}" pedido por 50 equipos de {ESC} acción=BLOQUEADO', 1],
      ['09:15:20', 'proxy', 'conexiones establecidas con "{APP}": 0', 1],
      ['09:30:00', 'inventario', '{ESC} usa la red de alumnos, separada de la administrativa'],
      ['09:35:00', 'edr', 'sin instalaciones de "{APP}" en {ESC}', 1]
    ],
    veredicto: 'vp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['T1090'],
    campos: [
      { id: 'd1', label: 'Aplicación que intentaron usar', ok: ['{APP}'] },
      { id: 'd2', label: 'Escuela', ok: ['{ESC}'] }
    ],
    pistas: ['Mirá si la descarga llegó a completarse.', 'Un intento no autorizado que el filtro frenó no tuvo efecto.'],
    explica: 'Quisieron usar {APP} para saltear el filtro y el proxy bloqueó todos los pedidos. Fue actividad no autorizada, sin efecto: se cierra y queda en el registro semanal. Vale la pena que la escuela lo converse en clase.'
  },
  {
    id: 'EDU-5', ambito: 'educacion', nivel: 1, dep: 'Plantel docente', sev: 'alta', fuente: 'Correo',
    titulo: 'Una encuesta docente pide la contraseña',
    resumen: 'Una docente reportó un formulario que imita al Ministerio.',
    vars: { USR: 'usr', ATQ: 'ip', DOM: ['encuesta-docente.example', 'censo-escuelas.example', 'licencias-docentes.example'] },
    logs: [
      ['10:20:11', 'correo', "entregado de=encuestas@{DOM} para={USR} asunto='Encuesta obligatoria' spf=pass"],
      ['10:24:50', 'proxy', 'usuario={USR} POST https://{DOM}/ingresar 200', 1],
      ['10:31:02', 'identidad', 'login OK usuario={USR} ip={ATQ} pais=desconocido mfa=no_requerido', 1],
      ['10:33:20', 'identidad', '{USR} agrega un método de recuperación nuevo desde ip={ATQ}', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1566.002', 'T1078'],
    campos: [
      { id: 'd1', label: 'Cuenta comprometida', ok: ['{USR}'] },
      { id: 'd2', label: 'Dominio del formulario', ok: ['{DOM}'] }
    ],
    pistas: ['Seguí a la persona después de que envió el formulario.', 'Si cambiaron la recuperación, van a poder volver a entrar.'],
    explica: '{USR} entregó su clave en {DOM} y a los pocos minutos alguien entró desde {ATQ} y agregó su propia recuperación. Se bloquea la cuenta, se cierran sesiones y se borra ese método antes de devolverla.'
  },
  {
    id: 'EDU-6', ambito: 'educacion', nivel: 2, dep: 'Títulos y equivalencias', sev: 'alta', fuente: 'Auditoría',
    titulo: 'Un título aparece sin expediente',
    resumen: 'El sistema de títulos registró una inscripción sin número de trámite.',
    vars: { USR: 'usr', TIT: ['TIT-60412', 'TIT-60455', 'TIT-60498'], EXP: ['EX-1998-114', 'EX-1997-208', 'EX-1999-076'] },
    logs: [
      ['11:10:30', 'titulos', 'usuario={USR} inscribe {TIT} expediente=(vacío)', 1],
      ['11:11:05', 'titulos', 'observación de {TIT}: "digitalización de libro histórico, folio original {EXP}"', 1],
      ['11:15:00', 'tickets', 'proyecto de digitalización: carga títulos de 1990 a 2002 sin expediente electrónico; cargador {USR}; vigente', 1],
      ['11:20:00', 'archivo', 'folio {EXP} escaneado y coincidente en nombre, fecha y escuela con {TIT}', 1],
      ['11:25:00', 'titulos', '{USR} cargó 38 títulos hoy, todos anteriores a 2002']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Título inscripto', ok: ['{TIT}'] },
      { id: 'd2', label: 'Folio original', ok: ['{EXP}'] }
    ],
    pistas: ['Un campo vacío puede tener explicación en las observaciones.', 'Compará el título con el folio escaneado.'],
    explica: '{TIT} se inscribió sin expediente electrónico porque el original es de papel. El proyecto autoriza a {USR} a cargarlos y el folio {EXP} coincide. Ocurrió y estaba autorizado: benigno.'
  },
  {
    id: 'EDU-7', ambito: 'educacion', nivel: 2, dep: 'Escuelas rurales', sev: 'media', fuente: 'EDR',
    titulo: 'La computadora del aula escanea a las demás',
    resumen: 'Un equipo de una escuela intentó conectarse con toda la red.',
    vars: { PC: 'pc', ATQ: 'ip', F: ['juego_mapas.exe', 'tablas_ya.exe', 'atlas_facil.exe'] },
    logs: [
      ['08:40:12', 'edr', 'equipo={PC} descarga {F} desde un sitio de juegos'],
      ['08:41:30', 'edr', 'equipo={PC} proceso={F} firma=ninguna agrega inicio automático', 1],
      ['08:52:00', 'ids', '{PC} prueba el puerto 445 en 240 direcciones de la red escolar', 1],
      ['08:55:18', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:443 proceso={F}', 1],
      ['09:00:00', 'inventario', '{PC} es de uso común del aula, sin sistemas críticos']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1046', 'T1547.001'],
    campos: [
      { id: 'd1', label: 'Equipo que inició el barrido', ok: ['{PC}'] },
      { id: 'd2', label: 'Programa que lo provocó', ok: ['{F}'] }
    ],
    pistas: ['Buscá qué se instaló justo antes del barrido.', 'Ese equipo, ¿se puede desconectar sin cortar un servicio?'],
    explica: '{F} se presentaba como material del aula, pero se instaló para arrancar solo, buscó otros equipos y se conectó con {ATQ}. {PC} no es crítico: se aísla. Después hay que revisar los equipos que respondieron en el puerto 445.'
  },
  {
    id: 'EDU-8', ambito: 'educacion', nivel: 2, dep: 'Becas', sev: 'alta', fuente: 'Portal',
    titulo: 'Becas pedidas desde una misma conexión',
    resumen: 'Decenas de solicitudes de beca llegaron desde una sola dirección.',
    vars: { IP: 'ip', ESC: ['Escuela 7702', 'Escuela 7725', 'Escuela 7741'], N: [86, 93, 78] },
    logs: [
      ['15:00:10', 'becas', 'ip={IP} solicitudes={N} en 3h regla=posible automatización', 1],
      ['15:05:00', 'becas', 'tiempo medio por formulario=7m; correos y teléfonos distintos en las {N}', 1],
      ['15:10:00', 'inventario', '{IP} es la salida a Internet de {ESC}', 1],
      ['15:12:00', 'becas', '{ESC} avisó en su cartelera una jornada para ayudar a completar el formulario'],
      ['15:15:00', 'becas', '{N} solicitantes figuran como alumnos regulares de {ESC}', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Escuela que comparte la conexión', ok: ['{ESC}'] },
      { id: 'd2', label: 'Solicitudes recibidas', ok: ['{N}'] }
    ],
    pistas: ['¿Siete minutos por formulario parece un programa?', 'Muchas personas pueden salir a Internet con la misma dirección.'],
    explica: 'La regla dice que hubo automatización, y no la hubo: {N} estudiantes de {ESC} completaron su pedido desde la red de la escuela. Los tiempos y los datos son de personas distintas. Falso positivo.'
  },
  {
    id: 'EDU-9', ambito: 'educacion', nivel: 3, dep: 'Junta de clasificación', sev: 'media', fuente: 'Auditoría',
    titulo: 'Puntajes corregidos antes del concurso',
    resumen: 'Se modificaron antecedentes docentes durante el período de reclamos.',
    vars: { USR: 'usr', PC: 'pc', LEG: ['LEG-20418', 'LEG-20477', 'LEG-20531'], RCL: ['REC-311', 'REC-327', 'REC-340'] },
    logs: [
      ['17:10:00', 'junta', 'período de reclamos abierto: solo se corrige con número de reclamo', 1],
      ['17:22:40', 'junta', 'usuario={USR} equipo={PC} corrige 12 legajos, 12 reclamos citados'],
      ['17:31:05', 'junta', 'usuario={USR} sube 9 puntos a {LEG} citando {RCL}', 1],
      ['17:33:00', 'tickets', '{RCL} pertenece a otra docente y fue rechazado', 1],
      ['17:35:10', 'inventario', '{LEG} y {USR} comparten domicilio declarado: posible conflicto de interés, dar intervención a N2', 1],
      ['17:40:00', 'junta', 'orden de mérito se publica mañana 09:00']
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001'],
    campos: [
      { id: 'd1', label: 'Legajo beneficiado', ok: ['{LEG}'] },
      { id: 'd2', label: 'Reclamo citado sin corresponder', ok: ['{RCL}'] },
      { id: 'd3', label: 'Cuenta que hizo el cambio', ok: ['{USR}'] }
    ],
    pistas: [],
    explica: 'Doce correcciones están bien y ocultan la que no. {USR} subió {LEG} citando {RCL}, un reclamo ajeno y rechazado. Puede estar involucrada una persona del organismo, así que no se la contacta: se preserva el registro y se escala antes de la publicación de mañana.'
  },
  {
    id: 'EDU-10', ambito: 'educacion', nivel: 3, dep: 'Plataforma educativa', sev: 'alta', fuente: 'Nube',
    titulo: 'Una aplicación nueva en todas las aulas virtuales',
    resumen: 'Una integración obtuvo permisos sobre todos los cursos.',
    vars: { APP: ['Asistente Pizarra', 'Corrector Aula', 'Notas Fácil'], AC: ['ACTA-119', 'ACTA-126', 'ACTA-133'], IP: 'ip' },
    logs: [
      ['10:00:12', 'nube', 'administrador adm.aulas autoriza "{APP}" permisos=cursos, listas de alumnos, calificaciones', 1],
      ['10:02:00', 'nube', 'editor de "{APP}"=verificado huella igual a la homologada', 1],
      ['10:05:00', 'tickets', '{AC} aprueba "{APP}" para todos los cursos desde hoy, con esos tres permisos; ejecuta adm.aulas', 1],
      ['10:06:30', 'identidad', 'adm.aulas ingreso con llave física desde equipo de administración'],
      ['10:20:00', 'nube', '"{APP}" ip={IP} lee listas de 312 cursos'],
      ['10:22:00', 'inventario', '{IP} registrada como servidor de "{APP}" en el convenio', 1],
      ['10:40:00', 'tickets', 'docente pregunta: "¿quién es {APP} y por qué ve a mis alumnos?"']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Aplicación autorizada', ok: ['{APP}'] },
      { id: 'd2', label: 'Acta que la aprueba', ok: ['{AC}'] },
      { id: 'd3', label: 'Dirección desde la que lee', ok: ['{IP}'] }
    ],
    pistas: [],
    explica: 'El acceso es amplio y es real, pero {AC} aprueba esa aplicación, esos permisos y esa fecha. El editor, la huella y la dirección {IP} coinciden con lo homologado. Es benigno. La queja docente muestra que faltó comunicarlo.'
  },
  {
    id: 'EDU-11', ambito: 'educacion', nivel: 3, dep: 'Plataforma educativa', sev: 'critica', fuente: 'Nube',
    titulo: 'Un administrador que no estaba en la lista',
    resumen: 'Cambió la cantidad de cuentas con permisos totales.',
    vars: { USR: 'usr', ATQ: 'ip', NVA: ['soporte.aulas', 'ayuda.campus', 'mesa.plataforma'] },
    logs: [
      ['02:05:00', 'inventario', 'cuentas con permisos totales: 2 (adm.aulas y adm.respaldo)', 1],
      ['02:11:40', 'identidad', 'adm.respaldo ingreso desde ip={ATQ} mfa=código de respaldo usado por primera vez', 1],
      ['02:14:02', 'directorio', 'adm.respaldo crea {NVA} con permisos totales', 1],
      ['02:16:30', 'directorio', '{NVA} registra un dispositivo propio para el segundo factor', 1],
      ['02:20:15', 'nube', '{NVA} exporta listas de alumnos con domicilio de 40 escuelas', 1],
      ['02:26:00', 'correo', 'código de respaldo hallado en un correo de {USR} del año pasado'],
      ['02:30:00', 'inventario', 'las cuentas de administración de la plataforma las gestiona solo N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1136', 'T1098.005'],
    campos: [
      { id: 'd1', label: 'Cuenta creada por el atacante', ok: ['{NVA}'] },
      { id: 'd2', label: 'IP de ingreso', ok: ['{ATQ}'] },
      { id: 'd3', label: 'Persona que tenía el código en su correo', ok: ['{USR}'] }
    ],
    pistas: [],
    explica: 'Usaron un código de respaldo guardado en un correo de {USR} para entrar como adm.respaldo desde {ATQ}. Después crearon {NVA} con su propio segundo factor para no depender de la primera cuenta. N1 no puede tocar cuentas de administración: se escala indicando las dos, porque cerrar una sola no alcanza.'
  },
  {
    id: 'EDU-12', ambito: 'educacion', nivel: 3, dep: 'Infraestructura escolar', sev: 'alta', fuente: 'SIEM',
    titulo: 'El corte de luz que apagó también las alarmas',
    resumen: 'Se perdieron los registros de una sede durante dos horas.',
    vars: { PC: 'pc', USR: 'usr', SRV: ['SRV-ESC-NORTE', 'SRV-ESC-VALLE', 'SRV-ESC-COSTA'], ATQ: 'ip' },
    logs: [
      ['14:00:00', 'tickets', 'corte de energía programado en la sede, 14:00 a 16:00'],
      ['14:00:40', 'monitoreo', 'la sede deja de enviar registros'],
      ['14:52:10', 'energia', 'tablero de la sede: energía repuesta 14:35', 1],
      ['15:04:25', 'edr', 'equipo={SRV} servicio de registros detenido por {USR} a las 14:41', 1],
      ['15:06:00', 'edr', 'equipo={SRV} proceso=volcado.exe lee la memoria de lsass.exe a las 14:44', 1],
      ['15:07:30', 'identidad', '{USR} ingresó a {SRV} desde {PC} a las 14:39', 1],
      ['15:12:00', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:443 sesión de 31 minutos', 1],
      ['15:15:00', 'inventario', '{SRV} y {PC} pueden aislarse: la sede trabaja con el sistema central', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1003.001', 'T1685'],
    campos: [
      { id: 'd1', label: 'Servidor al que le leyeron la memoria', ok: ['{SRV}'] },
      { id: 'd2', label: 'Equipo de origen', ok: ['{PC}'] },
      { id: 'd3', label: 'IP de control', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: 'El corte era cierto, pero la luz volvió a las 14:35. Los registros faltaron porque alguien detuvo el servicio a las 14:41 para copiar contraseñas de la memoria de {SRV}. Se aíslan {SRV} y {PC}, y se cambian las claves que hayan pasado por el servidor. Un corte programado no explica lo que pasa cuando terminó.'
  }
);
