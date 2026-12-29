/* Secretaría de Infraestructura, Energía y Planificación (escenarios ficticios) */
CASOS.push(
  {
    id: 'INF-1', ambito: 'infraestructura', nivel: 1, dep: 'Proyectos de obra', sev: 'alta', fuente: 'EDR',
    titulo: 'Una extensión del navegador que mira todo',
    resumen: 'Un equipo instaló un complemento con permisos sobre todas las páginas.',
    vars: { USR: 'usr', PC: 'pc', EXT: ['Visor de Planos Gratis', 'Conversor DWG Facil', 'Medidor de Mapas Pro'], ATQ: 'ip' },
    logs: [
      ['09:40:00', 'edr', 'equipo={PC} usuario={USR} instala extensión "{EXT}" permisos=leer todas las páginas', 1],
      ['09:48:00', 'proxy', '"{EXT}" envía cookies de sesión a {ATQ}', 1],
      ['09:52:00', 'inteligencia', '"{EXT}" retirada de la tienda oficial por robo de datos', 1],
      ['09:55:00', 'inventario', '{PC} puesto común; N1 puede aislarlo y quitar extensiones']
    ],
    veredicto: 'vp', accion: 'contener', dp: null, rep: 'organismo', mitre: ['T1176', 'T1539'],
    campos: [{ id: 'extension', label: 'Extensión maliciosa', ok: ['{EXT}'] }, { id: 'ip', label: 'IP que recibe los datos', ok: ['{ATQ}'] }],
    pistas: ['¿Qué envía la extensión y adónde?', 'Con las cookies no hace falta la contraseña.'],
    explica: '«{EXT}» copiaba las sesiones abiertas de {USR}. Se aísla el equipo, se quita la extensión y se cierran todas las sesiones: quien tenga las cookies puede entrar sin clave.'
  },
  {
    id: 'INF-2', ambito: 'infraestructura', nivel: 2, dep: 'Licitaciones de obra', sev: 'alta', fuente: 'Auditoría',
    titulo: 'Ofertas abiertas tres horas antes',
    resumen: 'La regla de apertura anticipada marcó una licitación de obra.',
    vars: { LIC: ['OBRA-0144', 'OBRA-0162', 'OBRA-0189'], SRV: ['SRV-LICIT-01', 'SRV-LICIT-02', 'SRV-LICIT-03'] },
    logs: [
      ['10:01:00', 'licitaciones', 'regla=apertura_anticipada {LIC} hora prevista=10:00 -03:00 hora registrada=13:00 UTC', 1],
      ['10:03:00', 'inventario', '{SRV} migrado ayer; registra en hora universal (UTC)', 1],
      ['10:05:00', 'licitaciones', '{LIC} acta de apertura 10:00 hora local, con 6 oferentes presentes', 1],
      ['10:06:00', 'licitaciones', 'claves de los sobres de {LIC} usadas una sola vez', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'licitacion', label: 'Licitación marcada', ok: ['{LIC}'] }, { id: 'servidor', label: 'Servidor migrado', ok: ['{SRV}'] }],
    pistas: ['¿Qué significa UTC y qué hora era en Chubut?', '¿Qué cambió ayer?'],
    explica: 'Las 13:00 UTC son las 10:00 en Chubut: la apertura fue puntual. La regla comparó horarios de zonas distintas desde que {SRV} registra en UTC. Falso positivo. Comprobar la zona horaria es un hábito básico al leer registros.'
  },
  {
    id: 'INF-3', ambito: 'infraestructura', nivel: 3, dep: 'Certificación de obra', sev: 'media', fuente: 'Auditoría',
    titulo: 'Un certificado de obra que creció después de aprobado',
    resumen: 'El control de versiones encontró un cambio en un certificado ya firmado.',
    vars: { USR: 'usr', CO: ['CERT-OBRA-51', 'CERT-OBRA-58', 'CERT-OBRA-67'], PC: 'pc' },
    logs: [
      ['19:30:00', 'obras', 'usuario={USR} equipo={PC} modifica {CO}: hormigón 120 -> 210 m3, estado=aprobado', 1],
      ['19:32:00', 'obras', '{CO} parte de inspección original=120 m3', 1],
      ['19:33:00', 'identidad', '{USR} con licencia médica desde ayer', 1],
      ['19:35:00', 'agenda', 'pago de {CO} mañana 11:00; retenerlo requiere a N2 y Administración', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001', 'T1078'],
    campos: [{ id: 'certificado', label: 'Certificado modificado', ok: ['{CO}'] }, { id: 'equipo', label: 'Equipo usado', ok: ['{PC}'] }],
    pistas: [], explica: 'Aumentaron una cantidad ya aprobada con la cuenta de alguien que está de licencia. Puede ser una clave robada o una maniobra interna; el nivel 1 no tiene cómo saberlo. Hay un pago mañana: se escala para retener {CO} y se conserva el registro de {PC}.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'INF-4', ambito: 'infraestructura', nivel: 1, dep: 'Mesa de entradas', sev: 'media', fuente: 'Proxy',
    titulo: 'Una descarga frenada a mitad de camino',
    resumen: 'El proxy cortó la bajada de un programa.',
    vars: { USR: 'usr', PC: 'pc', F: ['autocad_gratis.exe', 'visor_planos_full.exe', 'render_pro.exe'] },
    logs: [
      ['10:12:10', 'proxy', 'usuario={USR} equipo={PC} descarga {F} BLOQUEADA al 12 % motivo=malware conocido', 1],
      ['10:13:00', 'edr', '{PC}: {F} no existe en disco; sin procesos nuevos', 1],
      ['10:15:00', 'edr', 'análisis completo de {PC}: limpio', 1],
      ['10:20:00', 'tickets', '{USR} pedía un visor de planos']
    ],
    veredicto: 'vp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['T1204.002'],
    campos: [
      { id: 'd1', label: 'Archivo bloqueado', ok: ['{F}'] },
      { id: 'd2', label: 'Equipo', ok: ['{PC}'] }
    ],
    pistas: ['¿El archivo llegó al disco?', 'Si nada se ejecutó, no hay qué contener.'],
    explica: 'El programa era malicioso, pero el proxy lo frenó y {PC} está limpio. Se cierra y se documenta en el registro semanal. También conviene ofrecerle a {USR} el visor oficial.'
  },
  {
    id: 'INF-5', ambito: 'infraestructura', nivel: 1, dep: 'Planificación', sev: 'alta', fuente: 'EDR',
    titulo: 'Un asistente de planos instala otra cosa',
    resumen: 'Un equipo descargó un segundo programa sin que nadie lo pida.',
    vars: { PC: 'pc', ATQ: 'ip', F: ['svcplan.exe', 'taskmapa.exe', 'hostobra.exe'] },
    logs: [
      ['09:40:10', 'edr', '{PC} instala conversor_dwg.exe descargado de un sitio de avisos'],
      ['09:41:22', 'edr', '{PC} conversor_dwg.exe crea {F} con inicio automático, firma=ninguna', 1],
      ['09:43:00', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:443 proceso={F} cada 30 s', 1],
      ['09:50:00', 'inventario', '{PC} puede aislarse']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1204.002', 'T1547.001'],
    campos: [
      { id: 'd1', label: 'Equipo afectado', ok: ['{PC}'] },
      { id: 'd2', label: 'Programa oculto', ok: ['{F}'] }
    ],
    pistas: ['Mirá qué creó el instalador.', 'Una conexión cada 30 segundos no la hace un conversor.'],
    explica: 'El conversor trajo de regalo {F}, que arranca solo y espera órdenes de {ATQ}. Se aísla {PC}.'
  },
  {
    id: 'INF-6', ambito: 'infraestructura', nivel: 2, dep: 'Energía', sev: 'alta', fuente: 'Monitoreo OT',
    titulo: 'Una subestación cambia de operador',
    resumen: 'La consola eléctrica registró el control desde otro puesto.',
    vars: { SUB: ['SE-Valle', 'SE-Golfo', 'SE-Meseta'], OP: ['op.turno2', 'op.turno4', 'op.turno6'], OT: ['OT-3120', 'OT-3155', 'OT-3181'] },
    logs: [
      ['22:00:05', 'scada', 'control de {SUB} pasa a {OP} en la consola de respaldo', 1],
      ['22:01:00', 'tickets', '{OT} prueba semestral de la consola de respaldo, 22:00 a 23:00, a cargo de {OP}', 1],
      ['22:03:00', 'accesos', '{OP} en la sala de respaldo desde 21:50', 1],
      ['22:05:00', 'scada', 'órdenes enviadas a {SUB}: 0; solo lectura', 1],
      ['23:00:10', 'scada', 'control de {SUB} vuelve a la consola principal']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Subestación', ok: ['{SUB}'] },
      { id: 'd2', label: 'Orden de la prueba', ok: ['{OT}'] }
    ],
    pistas: ['¿Se enviaron órdenes al equipo?', 'Fijate si había una prueba prevista.'],
    explica: 'El control cambió de puesto porque {OT} probaba la consola de respaldo. {OP} estaba en la sala, no envió órdenes y devolvió el control en hora. Benigno.'
  },
  {
    id: 'INF-7', ambito: 'infraestructura', nivel: 2, dep: 'Certificación de obra', sev: 'media', fuente: 'Nube',
    titulo: 'Fotos de obra que no son de la obra',
    resumen: 'Un control automático encontró imágenes repetidas.',
    vars: { OBR: ['OBRA-551', 'OBRA-578', 'OBRA-593'], USR: 'usr', N: [18, 24, 21] },
    logs: [
      ['11:00:00', 'fotos', '{OBR}: {N} fotos con huella igual a las de otra obra de 2024', 1],
      ['11:03:00', 'certificados', '{USR} aprobó el avance de {OBR} al 80 % con esas fotos', 1],
      ['11:05:00', 'satelite', 'imagen de ayer: terreno de {OBR} sin construcción', 1],
      ['11:08:00', 'pagos', 'certificado de {OBR} a pagar mañana', 1],
      ['11:10:00', 'inventario', 'retener pagos: N2 con Administración', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001', 'T1657'],
    campos: [
      { id: 'd1', label: 'Obra observada', ok: ['{OBR}'] },
      { id: 'd2', label: 'Fotos repetidas', ok: ['{N}'] }
    ],
    pistas: ['Compará las fotos con la imagen del satélite.', 'Hay una fecha de pago: ¿quién la puede frenar?'],
    explica: 'Certificaron un 80 % de {OBR} con {N} fotos de otra obra, y en el terreno no hay nada. {USR} lo aprobó y el pago sale mañana. Hay dinero por salir y una persona del organismo involucrada: se escala.'
  },
  {
    id: 'INF-8', ambito: 'infraestructura', nivel: 2, dep: 'Proyectos de obra', sev: 'alta', fuente: 'Archivos',
    titulo: 'El servidor de planos amanece vacío',
    resumen: 'Desapareció el contenido de una carpeta compartida.',
    vars: { CAR: ['Planos-Ruta', 'Planos-Escuelas', 'Planos-Hospital'], SRV: ['SRV-PLANOS2', 'SRV-PLANOS5'], CHG: ['CHG-5510', 'CHG-5533', 'CHG-5568'] },
    logs: [
      ['08:00:10', 'archivos', '{SRV} carpeta {CAR}: 0 archivos; ayer 6200', 1],
      ['08:02:00', 'archivos', 'regla=borrado masivo'],
      ['08:05:00', 'tickets', '{CHG} mueve {CAR} a un servidor nuevo, anoche 23:00', 1],
      ['08:07:00', 'archivos', 'servidor nuevo: {CAR} 6200 archivos, huellas iguales', 1],
      ['08:09:00', 'archivos', '{SRV} registra 6200 "mover", 0 "eliminar"', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Carpeta observada', ok: ['{CAR}'] },
      { id: 'd2', label: 'Cambio que lo explica', ok: ['{CHG}'] }
    ],
    pistas: ['¿Se borró o se movió?', 'Buscá los 6200 archivos en otro lugar.'],
    explica: 'La regla dice «borrado masivo» y no se borró nada: {CHG} mudó {CAR} a otro servidor con los 6200 archivos intactos. Falso positivo. Faltó dejar un acceso directo y avisarle al monitoreo.'
  },
  {
    id: 'INF-9', ambito: 'infraestructura', nivel: 3, dep: 'Licitaciones de obra', sev: 'alta', fuente: 'Auditoría',
    titulo: 'Tres empresas con el mismo error de ortografía',
    resumen: 'Un control cruzado encontró semejanzas entre ofertas.',
    vars: { LIC: ['LIC-0411', 'LIC-0427', 'LIC-0438'], EMP: ['Constructora A y C', 'Constructora B y D', 'Constructora C y E'], USR: 'usr', PC: 'pc' },
    logs: [
      ['12:00:00', 'ofertas', '{LIC}: ofertas de {EMP} creadas en el mismo equipo, mismo autor de archivo', 1],
      ['12:04:00', 'ofertas', 'ambas citan un presupuesto oficial que aún no era público', 1],
      ['12:08:20', 'repositorio', 'presupuesto reservado de {LIC} abierto por {USR} desde {PC} y enviado a imprimir hace 15 días', 1],
      ['12:10:00', 'repositorio', '{USR} integra la comisión: podía abrirlo'],
      ['12:15:00', 'accesos', 'sin acta para imprimir el presupuesto reservado', 1],
      ['12:20:00', 'agenda', 'adjudicación prevista en 2 días'],
      ['12:25:00', 'inventario', 'contrataciones en curso: interviene N2 con Asuntos Legales; no avisar a las partes', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1213'],
    campos: [
      { id: 'd1', label: 'Licitación comprometida', ok: ['{LIC}'] },
      { id: 'd2', label: 'Integrante que imprimió', ok: ['{USR}'] },
      { id: 'd3', label: 'Empresas con ofertas iguales', ok: ['{EMP}'] }
    ],
    pistas: [],
    explica: 'Dos ofertas nacidas en el mismo equipo ya son un problema. Que citen un presupuesto reservado indica que alguien se los pasó. {USR} podía leerlo, pero no imprimirlo sin acta. No está probado quién lo entregó, y no le toca a N1 averiguarlo: se preserva y se escala antes de la adjudicación.'
  },
  {
    id: 'INF-10', ambito: 'infraestructura', nivel: 3, dep: 'Energía', sev: 'critica', fuente: 'Red',
    titulo: 'Una laptop en el lugar equivocado',
    resumen: 'Un equipo de oficina apareció en la red de control eléctrico.',
    vars: { PC: 'pc', USR: 'usr', EQ: ['PLC-12', 'PLC-17', 'PLC-21'], ATQ: 'ip' },
    logs: [
      ['15:00:00', 'inventario', 'la red de control no se conecta con oficinas ni con Internet', 1],
      ['15:12:30', 'red', '{PC} conectado a la vez a la red de oficinas y a la de control', 1],
      ['15:14:00', 'tickets', '{USR} pidió ayuda para "bajar datos más rápido" de {EQ}'],
      ['15:18:44', 'edr', '{PC} con programa de acceso remoto activo; sesión entrante de {ATQ}', 1],
      ['15:21:10', 'ids', '{PC} lee la configuración de {EQ} y de 6 controladores más', 1],
      ['15:23:00', 'scada', 'sin cambios de operación hasta ahora'],
      ['15:25:00', 'inventario', '{PC} es una laptop de oficina: desconectarla no afecta el servicio eléctrico', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1219', 'T1133'],
    campos: [
      { id: 'd1', label: 'Equipo que hizo de puente', ok: ['{PC}'] },
      { id: 'd2', label: 'Controlador consultado primero', ok: ['{EQ}'] },
      { id: 'd3', label: 'IP con acceso remoto', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: '{USR} unió dos redes para trabajar más rápido y, sin querer, abrió una puerta: desde {ATQ} ya leen la configuración de {EQ}. Asusta porque hay equipos eléctricos, pero lo que se corta es una laptop. Desconectarla no afecta el servicio y quita el puente. Se contiene ahora y se informa a operaciones.'
  },
  {
    id: 'INF-11', ambito: 'infraestructura', nivel: 3, dep: 'Planificación', sev: 'media', fuente: 'SIEM',
    titulo: 'El cambio de hora que descuadró todo',
    resumen: 'Hubo accesos registrados antes de que las cuentas existieran.',
    vars: { SRV: ['SRV-GIS01', 'SRV-GIS03', 'SRV-GIS06'], USR: 'usr', MIN: [187, 203, 214] },
    logs: [
      ['09:00:10', 'siem', '{USR} usa un archivo en {SRV} varias horas antes de que se cree su cuenta', 1],
      ['09:01:00', 'siem', 'regla=manipulación de registros severidad=alta'],
      ['09:05:00', 'hora', '{SRV} reloj atrasado {MIN} minutos; no sincroniza desde el corte de energía', 1],
      ['09:07:00', 'hora', 'demás servidores en hora', 1],
      ['09:10:20', 'directorio', 'cuenta de {USR} creada hoy 08:20, alta aprobada'],
      ['09:12:00', 'siem', 'corregida la hora de {SRV}, el acceso queda 35 minutos después del alta', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Servidor con el reloj atrasado', ok: ['{SRV}'] },
      { id: 'd2', label: 'Minutos de atraso', ok: ['{MIN}'] },
      { id: 'd3', label: 'Cuenta involucrada', ok: ['{USR}'] }
    ],
    pistas: [],
    explica: 'Nadie alteró registros. {SRV} quedó {MIN} minutos atrasado después de un corte de luz, y sus eventos parecen anteriores. Corregida la hora, el acceso es posterior al alta. Falso positivo. Conviene vigilar la sincronización: con relojes distintos no se puede investigar nada.'
  },
  {
    id: 'INF-12', ambito: 'infraestructura', nivel: 3, dep: 'Certificación de obra', sev: 'critica', fuente: 'EDR',
    titulo: 'La contratista usa nuestra propia herramienta',
    resumen: 'La consola de administración instaló un paquete en muchos equipos.',
    vars: { PKG: ['ajuste_red', 'parche_office', 'mejora_vpn'], USR: 'usr', ATQ: 'ip', N: [64, 82, 71] },
    logs: [
      ['19:00:00', 'tickets', 'distribución mensual de actualizaciones: hoy 19:00, paquete "actualizacion_mensual"'],
      ['19:06:10', 'consola', 'paquete "{PKG}" enviado a {N} equipos por {USR}', 1],
      ['19:07:00', 'consola', '"{PKG}" no figura en el calendario; desactiva el antivirus', 1],
      ['19:09:30', 'identidad', '{USR} ingreso a la consola desde ip={ATQ}, sesión robada', 1],
      ['19:12:00', 'edr', 'en 5 equipos aparece un programa de cifrado, sin ejecutarse, con hora 03:00', 1],
      ['19:15:00', 'inventario', 'la consola administra también a otros organismos: detenerla es una medida de N2', 1],
      ['19:18:00', 'respaldo', 'copias de hoy en curso']
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1072', 'T1685', 'T1486'],
    campos: [
      { id: 'd1', label: 'Paquete malicioso', ok: ['{PKG}'] },
      { id: 'd2', label: 'Cuenta de administración usada', ok: ['{USR}'] },
      { id: 'd3', label: 'Equipos alcanzados', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'Aprovecharon el día de las actualizaciones para pasar inadvertidos. «{PKG}» apaga el antivirus y deja un cifrador programado para las 03:00. Hay unas ocho horas para evitar el daño. La consola maneja también otros organismos y N1 no puede detenerla: se escala por teléfono ya, con los {N} equipos y la hora prevista.'
  }
);
