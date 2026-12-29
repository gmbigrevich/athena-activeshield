/* Secretaría de Coordinación de Gabinete (escenarios ficticios) */
CASOS.push(
  {
    id: 'GAB-1', ambito: 'gabinete', nivel: 1, dep: 'Planificación estratégica', sev: 'media', fuente: 'SIEM',
    titulo: 'Decenas de fallos contra una misma cuenta',
    resumen: 'La regla de fuerza bruta contó decenas de fallos contra una misma cuenta.',
    vars: { USR: 'usr', TEL: ['MOVIL-118', 'MOVIL-126', 'MOVIL-139'], N: [44, 52, 61] },
    logs: [
      ['08:10:00', 'identidad', '{USR} cambió su contraseña por vencimiento', 1],
      ['08:12:00', 'siem', 'regla=fuerza_bruta usuario={USR} fallos={N} origen={TEL}', 1],
      ['08:13:00', 'inventario', '{TEL} teléfono asignado a {USR}', 1],
      ['08:14:20', 'identidad', '{TEL} un intento por minuto, siempre con la misma clave anterior', 1],
      ['08:40:00', 'identidad', '{TEL} login OK usuario={USR} tras actualizar la clave en el correo']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'origen', label: 'Origen de los fallos', ok: ['{TEL}'] }, { id: 'cuenta', label: 'Cuenta afectada', ok: ['{USR}'] }],
    pistas: ['¿Qué pasó dos minutos antes del primer fallo?', 'Una fuerza bruta prueba claves distintas.'],
    explica: 'El teléfono de {USR} seguía probando la contraseña vieja. Nadie intentó adivinar nada, así que la regla se equivocó: falso positivo. Se puede ajustar para que cuente claves distintas.'
  },
  {
    id: 'GAB-2', ambito: 'gabinete', nivel: 2, dep: 'Reuniones de gabinete', sev: 'alta', fuente: 'Identidad',
    titulo: 'Un código QR para confirmar asistencia',
    resumen: 'La misma sesión de una cuenta aparece activa desde dos direcciones.',
    vars: { USR: 'usr', ATQ: 'ip', DOM: ['agenda-gabinete.example', 'confirmar-reunion.example', 'asistencia-gob.example'] },
    logs: [
      ['17:05:00', 'correo', "entregado de=agenda@{DOM} para={USR} asunto='Confirme asistencia' imagen=QR"],
      ['17:09:12', 'proxy', 'teléfono de {USR} visita {DOM}, copia del ingreso oficial', 1],
      ['17:09:40', 'identidad', 'login OK usuario={USR} mfa=ok a través de {DOM}', 1],
      ['17:12:03', 'identidad', 'misma sesión de {USR} usada desde ip={ATQ} sin nuevo ingreso', 1],
      ['17:14:00', 'inventario', 'cuenta {USR} común; N1 puede revocar sesiones']
    ],
    veredicto: 'vp', accion: 'contener', dp: null, rep: 'organismo', mitre: ['T1539', 'T1566.002'],
    campos: [{ id: 'cuenta', label: 'Cuenta comprometida', ok: ['{USR}'] }, { id: 'ip', label: 'IP que reutiliza la sesión', ok: ['{ATQ}'] }],
    pistas: ['El segundo factor salió bien: ¿por qué hay otra IP?', 'Lo que se robaron no fue la contraseña.'],
    explica: 'La página falsa actuó de intermediaria: {USR} pasó el segundo factor y el atacante se quedó con la sesión ya abierta. Cambiar la clave no alcanza, hay que revocar las sesiones. El QR sirvió para llevar el ataque al teléfono, con menos controles.'
  },
  {
    id: 'GAB-3', ambito: 'gabinete', nivel: 3, dep: 'Plan General de Gobierno', sev: 'media', fuente: 'Reporte de usuario',
    titulo: 'Una llamada con la voz del secretario',
    resumen: 'Un agente reporta que envió un documento tras un pedido telefónico urgente.',
    vars: { USR: 'usr', DOM: ['despacho-secretaria.example', 'privada-gabinete.example', 'urgente-gob.example'], DOC: ['plan_obras_v3.docx', 'plan_2027_borrador.docx', 'prioridades_v5.docx'] },
    logs: [
      ['18:02:00', 'telefonía', 'llamada de número oculto a {USR}, 3 min'],
      ['18:10:25', 'correo', 'usuario={USR} envía {DOC} a despacho@{DOM}', 1],
      ['18:25:00', 'tickets', '{USR}: "la voz era igual, pero el secretario dice que no llamó"', 1],
      ['18:30:00', 'correo', '{DOM} creado hoy; escribió también a Economía, Salud y Pesca', 1],
      ['18:31:00', 'correo', 'el mensaje ya fue leído por el destinatario; no se puede recuperar', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1684.001'],
    campos: [{ id: 'dominio', label: 'Dominio que recibió el documento', ok: ['{DOM}'] }, { id: 'documento', label: 'Documento enviado', ok: ['{DOC}'] }],
    pistas: [], explica: 'Clonaron o imitaron la voz de una autoridad para sacar {DOC}. No hay cuenta ni equipo que aislar, y ya lo leyeron. Se escala para que la conducción valore el impacto y se reporta a la ATI, porque hubo otros organismos contactados. Quien reporta a tiempo ayuda: no se lo sanciona en el ticket.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'GAB-4', ambito: 'gabinete', nivel: 1, dep: 'Secretaría privada', sev: 'alta', fuente: 'Correo',
    titulo: 'Una invitación oficial con archivo de calendario',
    resumen: 'Un correo invitó a una reunión y pidió confirmar con la clave.',
    vars: { USR: 'usr', ATQ: 'ip', DOM: ['agenda-gabinete.example', 'reunion-oficial.example', 'protocolo-actos.example'] },
    logs: [
      ['08:40:00', 'correo', 'entregado de=protocolo@{DOM} para={USR} adjunto=reunion.ics'],
      ['08:44:12', 'proxy', 'usuario={USR} POST https://{DOM}/confirmar 200', 1],
      ['08:52:30', 'identidad', 'login OK usuario={USR} ip={ATQ} pais=desconocido mfa=no_requerido', 1],
      ['08:55:00', 'agenda', 'ip={ATQ} lee la agenda de {USR} completa', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1566.002', 'T1078'],
    campos: [
      { id: 'd1', label: 'Cuenta comprometida', ok: ['{USR}'] },
      { id: 'd2', label: 'IP que lee la agenda', ok: ['{ATQ}'] }
    ],
    pistas: ['¿Hace falta una clave para confirmar una reunión?', 'Mirá quién entró minutos después.'],
    explica: 'La invitación llevaba a {DOM}, que pidió la clave. Desde {ATQ} ya leyeron la agenda de {USR}. Se bloquea la cuenta y se cierran las sesiones.'
  },
  {
    id: 'GAB-5', ambito: 'gabinete', nivel: 1, dep: 'Coordinación administrativa', sev: 'media', fuente: 'Impresión',
    titulo: 'Mil hojas a las siete de la mañana',
    resumen: 'Una impresora trabajó antes de que abra la oficina.',
    vars: { USR: 'usr', TK: ['INC-5520', 'INC-5548', 'INC-5571'], N: [1040, 980, 1120] },
    logs: [
      ['07:02:10', 'impresion', 'usuario={USR} páginas={N} documento="Presupuesto para la Legislatura"', 1],
      ['07:05:00', 'tickets', '{TK} pide {N} páginas para las 08:00, responsable {USR}', 1],
      ['07:06:00', 'accesos', '{USR} ingresó al edificio 06:48 con su tarjeta', 1],
      ['07:10:00', 'impresion', 'documento marcado como público']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Pedido que lo explica', ok: ['{TK}'] },
      { id: 'd2', label: 'Cuenta que imprimió', ok: ['{USR}'] }
    ],
    pistas: ['Fijate si la persona estaba en el edificio.', 'Leé qué se imprimió y si alguien lo pidió.'],
    explica: '{USR} imprimió temprano porque {TK} lo pedía para las 08:00. Estaba en el edificio y el documento es público. Benigno.'
  },
  {
    id: 'GAB-6', ambito: 'gabinete', nivel: 2, dep: 'Plan General de Gobierno', sev: 'alta', fuente: 'Nube',
    titulo: 'Un borrador con un comentario de más',
    resumen: 'Una persona ajena comentó un documento interno.',
    vars: { EXT: ['lector.anonimo@buzon-libre.example', 'copia.plan@buzon-libre.example', 'revisor7@buzon-libre.example'], USR: 'usr', DOC: ['Plan-2027', 'Metas-2027', 'Obras-2027'] },
    logs: [
      ['12:00:15', 'nube', '{EXT} comenta en "{DOC}": "gracias por el envío"', 1],
      ['12:01:00', 'nube', '{USR} agregó a {EXT} como editor ayer 23:12', 1],
      ['12:03:00', 'correo', '{USR} explica: "me lo mandé a mi casilla para seguir en casa"', 1],
      ['12:05:00', 'inventario', '"{DOC}" reservado hasta su presentación; prohibido usar casillas personales', 1],
      ['12:08:00', 'nube', '{EXT} reenviado a 3 direcciones desconocidas', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1567', 'T1537'],
    campos: [
      { id: 'd1', label: 'Casilla externa', ok: ['{EXT}'] },
      { id: 'd2', label: 'Documento compartido', ok: ['{DOC}'] }
    ],
    pistas: ['La persona da una explicación: ¿alcanza?', 'Mirá si el documento siguió viaje.'],
    explica: '{USR} compartió «{DOC}» con su casilla personal, algo prohibido, y de ahí salió a tres direcciones más. Quitar el permiso ayuda, pero ya hay copias afuera y una persona del organismo involucrada. Se escala para definir cómo tratarlo.'
  },
  {
    id: 'GAB-7', ambito: 'gabinete', nivel: 2, dep: 'Coordinación de gabinete', sev: 'media', fuente: 'Identidad',
    titulo: 'Cinco ministros ingresan desde el mismo lugar',
    resumen: 'Varias cuentas importantes usaron una única dirección.',
    vars: { IP: 'ip', NT: ['NOTA-3310', 'NOTA-3342', 'NOTA-3377'], LOC: ['Puerto Madryn', 'Esquel', 'Comodoro Rivadavia'] },
    logs: [
      ['09:30:00', 'identidad', '5 cuentas de ministros login OK desde ip={IP} en 12 minutos, mfa=ok', 1],
      ['09:32:00', 'inventario', '{IP} enlace del salón de reuniones de {LOC}', 1],
      ['09:35:00', 'tickets', '{NT} reunión de gabinete ampliado hoy en {LOC}, 09:00 a 13:00', 1],
      ['09:37:00', 'identidad', 'los 5 desde sus equipos registrados', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Nota de la reunión', ok: ['{NT}'] },
      { id: 'd2', label: 'Lugar', ok: ['{LOC}'] }
    ],
    pistas: ['¿Qué podrían tener en común cinco ministros una mañana?', 'Verificá los equipos, además de la dirección.'],
    explica: 'Los ingresos fueron reales y desde un solo lugar, porque {NT} convocó a una reunión en {LOC}. Cada persona usó su equipo registrado. Benigno.'
  },
  {
    id: 'GAB-8', ambito: 'gabinete', nivel: 2, dep: 'Secretaría privada', sev: 'alta', fuente: 'EDR',
    titulo: 'El teléfono del asesor se calienta solo',
    resumen: 'La gestión de celulares informó un perfil desconocido.',
    vars: { USR: 'usr', CEL: ['CEL-0311', 'CEL-0347', 'CEL-0382'], ATQ: 'ip' },
    logs: [
      ['18:10:00', 'moviles', '{CEL} de {USR}: perfil de administración ajeno instalado hoy 11:20', 1],
      ['18:12:00', 'mensajeria', 'mensaje recibido 11:18: "Actualizá tu línea oficial" con enlace'],
      ['18:14:30', 'moviles', '{CEL} micrófono activo 5 horas en segundo plano', 1],
      ['18:16:00', 'firewall', '{CEL} -> {ATQ}:443 bytes_salida=640000000', 1],
      ['18:20:00', 'inventario', 'N1 puede bloquear y borrar a distancia los celulares institucionales', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1123', 'T1204.002'],
    campos: [
      { id: 'd1', label: 'Celular afectado', ok: ['{CEL}'] },
      { id: 'd2', label: 'IP que recibe los datos', ok: ['{ATQ}'] }
    ],
    pistas: ['¿Qué se instaló a las 11:20?', 'Un micrófono activo tantas horas no es normal.'],
    explica: 'Un enlace falso instaló un perfil que controla {CEL} y graba el ambiente: ya enviaron 640 MB a {ATQ}. Se bloquea el celular y se avisa a {USR} por otro medio, no por ese teléfono.'
  },
  {
    id: 'GAB-9', ambito: 'gabinete', nivel: 3, dep: 'Reuniones de gabinete', sev: 'alta', fuente: 'Videollamada',
    titulo: 'Un participante que nunca habló',
    resumen: 'Una reunión reservada tuvo un asistente más que los invitados.',
    vars: { INV: ['Transcriptor Fácil', 'NotaBot', 'Resumen Vivo'], USR: 'usr', REU: ['REU-88', 'REU-93', 'REU-97'] },
    logs: [
      ['10:00:00', 'video', '{REU} invitados=8 conectados=9', 1],
      ['10:02:10', 'video', 'noveno participante "{INV}" admitido por la cuenta de {USR}', 1],
      ['10:03:00', 'calendario', '"{INV}" conectado al calendario de {USR} desde hace 20 días, autorizado por la persona', 1],
      ['10:05:00', 'video', '"{INV}" estuvo en otras 14 reuniones, 3 con otros organismos: Economía, Salud y Seguridad', 1],
      ['10:10:00', 'proveedor', 'condiciones de "{INV}": guarda audio 2 años y lo usa para mejorar el producto', 1],
      ['10:15:00', 'nube', '"{INV}" envía resúmenes solo a {USR}'],
      ['10:20:00', 'inventario', 'programa no homologado; reclamar el borrado al proveedor lo hace N2 con Asuntos Legales', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Programa que grabó', ok: ['{INV}'] },
      { id: 'd2', label: 'Reunión reservada', ok: ['{REU}'] },
      { id: 'd3', label: 'Cuenta que lo autorizó', ok: ['{USR}'] }
    ],
    pistas: [],
    explica: 'No es un espía, pero el resultado se parece: «{INV}» grabó {REU} y otras 14 reuniones, algunas con más organismos, y guarda el audio dos años. {USR} lo instaló para ahorrar trabajo. Quitarlo no borra lo ya grabado: hay que reclamarlo al proveedor, y eso va por N2. Una exposición sin mala intención también se reporta.'
  },
  {
    id: 'GAB-10', ambito: 'gabinete', nivel: 3, dep: 'Coordinación administrativa', sev: 'media', fuente: 'SIEM',
    titulo: 'Una cuenta borra sus propios rastros',
    resumen: 'Se eliminaron registros en un servidor de gabinete.',
    vars: { SRV: ['SRV-GAB02', 'SRV-GAB04', 'SRV-GAB07'], CHG: ['CHG-7003', 'CHG-7041', 'CHG-7088'], USR: 'usr', GB: [41, 55, 63] },
    logs: [
      ['02:00:11', 'edr', '{SRV} usuario={USR} elimina registros por {GB} GB', 1],
      ['02:01:00', 'edr', 'regla=borrado de evidencias severidad=alta'],
      ['02:03:00', 'tickets', '{CHG} libera disco en {SRV}: borrar registros de más de 24 meses, hoy 02:00, ejecuta {USR}', 1],
      ['02:05:00', 'archivo', 'copia de los {GB} GB en el archivo central, huella verificada', 1],
      ['02:07:20', 'edr', 'archivos eliminados: todos anteriores a 24 meses', 1],
      ['02:10:00', 'monitoreo', '{SRV} disco 97 % antes, 58 % después'],
      ['02:12:00', 'identidad', '{USR} mfa=ok, equipo de administración']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Servidor', ok: ['{SRV}'] },
      { id: 'd2', label: 'Cambio aprobado', ok: ['{CHG}'] },
      { id: 'd3', label: 'Volumen eliminado en GB', ok: ['{GB}'] }
    ],
    pistas: [],
    explica: 'Borrar registros es lo que haría un intruso, así que vale revisar en serio. {CHG} lo autoriza, {USR} es quien debía hacerlo, solo se borraron los de más de 24 meses y hay copia verificada de los {GB} GB. Benigno. La clave fue comprobar qué se borró, no solo que había un permiso.'
  },
  {
    id: 'GAB-11', ambito: 'gabinete', nivel: 3, dep: 'Secretaría privada', sev: 'critica', fuente: 'Correo',
    titulo: 'Dos correos idénticos con un firmante imposible',
    resumen: 'Dos áreas recibieron una instrucción urgente del mismo funcionario.',
    vars: { USR: 'usr', ATQ: 'ip', EXP: ['EX-2026-4410', 'EX-2026-4452', 'EX-2026-4490'], BEN: ['Servicios Integrales Sur', 'Logística Andina Total', 'Consultora del Este'] },
    logs: [
      ['11:00:00', 'agenda', '{USR} en vuelo de 10:30 a 13:00, sin conexión'],
      ['11:20:15', 'correo', 'de {USR} a Economía y a Infraestructura: "pagar hoy {EXP} a {BEN}", firma y estilo correctos', 1],
      ['11:21:00', 'correo', 'enviado desde la cuenta real, sesión ip={ATQ} abierta anoche', 1],
      ['11:24:00', 'correo', '{ATQ} leyó 6 meses de mensajes enviados antes de escribir', 1],
      ['11:30:00', 'tesoreria', 'Economía cargó el pago: sale 12:30', 1],
      ['11:33:00', 'inventario', 'el pedido llegó a otros organismos; frenar un pago cargado requiere a N2 y Tesorería', 1],
      ['11:35:00', 'proveedores', '{BEN} dado de alta hace 4 días']
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1684.001', 'T1657', 'T1078'],
    campos: [
      { id: 'd1', label: 'Cuenta usada para dar la orden', ok: ['{USR}'] },
      { id: 'd2', label: 'Expediente del pago', ok: ['{EXP}'] },
      { id: 'd3', label: 'Beneficiario', ok: ['{BEN}'] }
    ],
    pistas: [],
    explica: 'La cuenta es la real y el estilo también, porque leyeron seis meses de correos para imitarlo. Pero {USR} estaba en un avión sin conexión y {BEN} existe hace cuatro días. El pago sale a las 12:30. Bloquear la cuenta no lo frena: primero se escala por teléfono con {EXP}, y en paralelo N2 cierra la sesión.'
  },
  {
    id: 'GAB-12', ambito: 'gabinete', nivel: 3, dep: 'Plan General de Gobierno', sev: 'critica', fuente: 'SIEM',
    titulo: 'El enlace que une a todos los ministerios',
    resumen: 'Un servidor central presentó una tarea que no figura en su lista.',
    vars: { SRV: ['SRV-TABLERO-GRAL', 'SRV-METAS', 'SRV-GESTION'], TA: ['actualiza_kpi', 'sincro_metas', 'envio_tablas'], ATQ: 'ip', EXT: ['dev.tableros', 'ext.tableros', 'sop.tableros'] },
    logs: [
      ['01:00:00', 'inventario', '{SRV} recibe datos de cada ministerio con una cuenta por área'],
      ['01:12:20', 'edr', '{SRV} tarea "{TA}" creada por {EXT}, firma=válida del proveedor', 1],
      ['01:15:00', 'proveedor', 'el proveedor publicó hoy: "nos robaron el certificado de firma"', 1],
      ['01:18:40', 'firewall', '"{TA}" -> {ATQ}:443 envía un listado de cuentas y claves de conexión', 1],
      ['01:22:00', 'identidad', 'cuentas de conexión usadas también en Economía, Educación y Salud con origen {ATQ}', 1],
      ['01:25:00', 'tickets', 'mantenimiento de {EXT} previsto para la semana próxima'],
      ['01:28:00', 'inventario', '{SRV} es crítico y une a todos los organismos: lo corta N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1199', 'T1195.002', 'T1078'],
    campos: [
      { id: 'd1', label: 'Tarea maliciosa', ok: ['{TA}'] },
      { id: 'd2', label: 'Cuenta del proveedor', ok: ['{EXT}'] },
      { id: 'd3', label: 'IP que recibe las claves', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: 'Que la firma sea válida no alcanza cuando el proveedor avisa que le robaron el certificado. Con {EXT} dejaron «{TA}», que mandó a {ATQ} las claves de conexión de cada ministerio, y ya las usan. Es efecto dominó: aislar {SRV} no alcanza y además es crítico. Se escala con la lista de cuentas para cambiarlas todas a la vez.'
  }
);
