/* Ministerio de Hidrocarburos (escenarios ficticios) */
CASOS.push(
  {
    id: 'HID-1', ambito: 'hidrocarburos', nivel: 1, dep: 'Catastro minero', sev: 'alta', fuente: 'Monitoreo web',
    titulo: 'El certificado del portal cambió sin aviso',
    resumen: 'La regla de intercepción detectó que el portal de catastro minero presenta un certificado distinto.',
    vars: { CHG: ['CHG-4102', 'CHG-4138', 'CHG-4171'], S: ['7A:91:C4', '3F:08:DE', 'B2:55:19'] },
    logs: [
      ['08:00:10', 'monitoreo', 'regla=intercepcion_tls portal=catastro huella anterior distinta de la actual={S}', 1],
      ['08:02:00', 'certificados', 'emisión huella={S} autoridad=habitual solicitante=Infraestructura IT', 1],
      ['08:03:15', 'tickets', '{CHG} "Renovación anual del certificado de catastro" huella={S} estado=CERRADO', 1],
      ['08:05:00', 'monitoreo', 'misma huella={S} vista desde 5 puntos de control distintos', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'huella', label: 'Huella del certificado nuevo', ok: ['{S}'] }, { id: 'cambio', label: 'Cambio que lo explica', ok: ['{CHG}'] }],
    pistas: ['¿Quién emitió el certificado nuevo?', 'Una intercepción suele verse desde un solo lugar de la red.'],
    explica: 'La regla dijo «intercepción» y no la hubo: el certificado se renovó con la autoridad de siempre y se ve igual desde todos lados. Falso positivo. La mejora es avisar al monitoreo antes de cada renovación.'
  },
  {
    id: 'HID-2', ambito: 'hidrocarburos', nivel: 2, dep: 'Concesiones', sev: 'alta', fuente: 'Portal',
    titulo: 'Un oferente mira ofertas que no son suyas',
    resumen: 'El portal de licitaciones muestra a una cuenta externa abriendo documentos en serie.',
    vars: { ATQ: 'ip', EXT: ['ext.oferente07', 'ext.oferente12', 'ext.oferente19'], LIC: ['LIC-0214', 'LIC-0231', 'LIC-0250'] },
    logs: [
      ['19:20:02', 'portal', 'login OK usuario={EXT} ip={ATQ} mfa=ok'],
      ['19:24:11', 'portal', 'usuario={EXT} GET /ofertas/ver?id=881 200 propietario=otro oferente', 1],
      ['19:24:13', 'portal', 'usuario={EXT} GET /ofertas/ver?id=882..909 200 propietario=otros licitacion={LIC}', 1],
      ['19:30:00', 'tickets', '{LIC} apertura de sobres mañana 10:00; ofertas secretas hasta entonces', 1],
      ['19:31:00', 'inventario', 'suspender el portal de licitaciones: decide Concesiones a pedido de N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1190'],
    campos: [{ id: 'cuenta', label: 'Cuenta que accede', ok: ['{EXT}'] }, { id: 'lic', label: 'Licitación afectada', ok: ['{LIC}'] }],
    pistas: ['Compará quién pide el documento y quién es su propietario.', '¿Quién puede frenar el portal y qué vence mañana?'],
    explica: 'Cambiando el número de la dirección, {EXT} ve ofertas ajenas: es una falla de control de acceso del portal. Bloquear la cuenta no cierra la falla. Hay un procedimiento de contratación en juego, así que se escala para que suspendan el portal y evalúen {LIC}.'
  },
  {
    id: 'HID-3', ambito: 'hidrocarburos', nivel: 3, dep: 'Información geológica', sev: 'alta', fuente: 'DLP',
    titulo: 'Salen 60 GB de datos de subsuelo',
    resumen: 'Una cuenta interna envió un volumen inusual de archivos técnicos a un destino externo.',
    vars: { USR: 'usr', IP: 'ip', NOTA: ['NOTA-1180', 'NOTA-1216', 'NOTA-1263'], AREA: ['Area-14', 'Area-22', 'Area-37'] },
    logs: [
      ['20:02:00', 'dlp', 'usuario={USR} transferencia SFTP destino={IP} 60 GB carpeta=/sismica/{AREA}', 1],
      ['20:03:10', 'inventario', '{IP} registrada como servidor de la operadora concesionaria de {AREA}', 1],
      ['20:04:00', 'tickets', '{NOTA} autoriza a {USR} a entregar sísmica de {AREA} a la concesionaria, hoy desde 20:00', 1],
      ['20:05:30', 'dlp', 'contenido: solo /sismica/{AREA}; sin otras áreas ni datos de personas', 1],
      ['23:40:00', 'dlp', 'fin de transferencia; usuario={USR} sesión cerrada']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'nota', label: 'Nota que lo autoriza', ok: ['{NOTA}'] }, { id: 'area', label: 'Área entregada', ok: ['{AREA}'] }],
    pistas: [], explica: 'La entrega ocurrió y coincide en persona, destino, horario y contenido con {NOTA}. El punto fino es el alcance: si hubiera salido una sola carpeta de otra área, la autorización ya no alcanzaba y correspondía escalar.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'HID-4', ambito: 'hidrocarburos', nivel: 1, dep: 'Regalías', sev: 'alta', fuente: 'EDR',
    titulo: 'Una planilla de regalías que pide habilitar contenido',
    resumen: 'El EDR detectó un proceso inesperado al abrir una planilla.',
    vars: { USR: 'usr', PC: 'pc', ATQ: 'ip' },
    logs: [
      ['09:12:20', 'correo', 'entregado de=regalias@operadora-sur.example para={USR} adjunto=regalias.xlsm spf=fail'],
      ['09:16:02', 'edr', 'equipo={PC} usuario={USR} excel.exe ejecuta powershell.exe oculto', 1],
      ['09:16:20', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:443 proceso=powershell.exe', 1],
      ['09:30:00', 'inventario', '{PC} puesto administrativo, puede aislarse']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1566.001', 'T1059.001'],
    campos: [
      { id: 'd1', label: 'Equipo afectado', ok: ['{PC}'] },
      { id: 'd2', label: 'IP contactada por PowerShell', ok: ['{ATQ}'] }
    ],
    pistas: ['Una planilla no debería abrir PowerShell.', 'Buscá con qué dirección habló ese proceso.'],
    explica: 'La planilla ejecutó PowerShell oculto y se conectó con {ATQ}. Es un compromiso activo en un puesto que se puede aislar: se contiene {PC}.'
  },
  {
    id: 'HID-5', ambito: 'hidrocarburos', nivel: 1, dep: 'Inspección de yacimientos', sev: 'baja', fuente: 'Firewall',
    titulo: 'Alguien prueba claves en el acceso remoto',
    resumen: 'El acceso remoto recibió cientos de intentos desde una dirección.',
    vars: { IP: 'ip', N: [640, 812, 735] },
    logs: [
      ['02:10:00', 'vpn', '{IP} intentos={N} usuarios inexistentes={N} correctos=0', 1],
      ['02:15:00', 'firewall', '{IP} bloqueada automáticamente por 72 h', 1],
      ['02:20:00', 'vpn', 'sin sesiones abiertas desde {IP}', 1],
      ['02:30:00', 'inteligencia', '{IP} figura en listas de atacantes conocidos']
    ],
    veredicto: 'vp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['T1110.001', 'T1110', 'T1110.003'],
    campos: [
      { id: 'd1', label: 'IP que hizo los intentos', ok: ['{IP}'] },
      { id: 'd2', label: 'Cantidad de intentos', ok: ['{N}'] }
    ],
    pistas: ['¿Alguno de los intentos funcionó?', 'Fijate si después del bloqueo hubo actividad.'],
    explica: 'El ataque fue real, pero usó cuentas que no existen, no entró y la dirección quedó bloqueada. Se cierra y se documenta en el registro semanal.'
  },
  {
    id: 'HID-6', ambito: 'hidrocarburos', nivel: 2, dep: 'Medición fiscal', sev: 'alta', fuente: 'Monitoreo OT',
    titulo: 'Un medidor de petróleo marca de menos',
    resumen: 'El volumen informado por un punto de medición bajó de golpe.',
    vars: { PM: ['PM-114', 'PM-127', 'PM-139'], OT: ['OT-7710', 'OT-7742', 'OT-7785'], TEC: ['Metrología Austral', 'Calibra Sur', 'Mediciones del Golfo'] },
    logs: [
      ['10:00:00', 'medicion', '{PM} caudal informado baja 38 % desde las 09:40', 1],
      ['10:05:00', 'medicion', 'presión y temperatura de {PM} estables'],
      ['10:10:00', 'tickets', '{OT} calibración de {PM} con caudal reducido, hoy 09:30 a 11:30, a cargo de {TEC}', 1],
      ['10:12:20', 'accesos', 'técnico de {TEC} registrado en el predio 09:22', 1],
      ['11:35:00', 'medicion', '{PM} vuelve al caudal normal al cerrar {OT}', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Punto de medición', ok: ['{PM}'] },
      { id: 'd2', label: 'Orden de trabajo', ok: ['{OT}'] }
    ],
    pistas: ['Un valor bajo no siempre es manipulación: ¿había trabajos?', 'Compará el horario de la orden con el de la baja.'],
    explica: 'El caudal bajó de verdad, porque {TEC} estaba calibrando {PM} según {OT}. Coinciden lugar, horario y empresa, y el valor se recuperó al terminar. Benigno.'
  },
  {
    id: 'HID-7', ambito: 'hidrocarburos', nivel: 2, dep: 'Concesiones', sev: 'media', fuente: 'DLP',
    titulo: 'Un contrato sale por la impresora',
    resumen: 'Se imprimieron contratos reservados fuera del horario de oficina.',
    vars: { USR: 'usr', PC: 'pc', N: [212, 187, 240], CON: ['CON-Golfo-04', 'CON-Valle-11', 'CON-Meseta-07'] },
    logs: [
      ['19:30:00', 'inventario', 'contratos {CON}: impresión permitida solo con acta de la Dirección', 1],
      ['19:42:10', 'impresion', 'usuario={USR} equipo={PC} documento={CON} páginas={N}', 1],
      ['19:50:00', 'tickets', 'sin acta para imprimir {CON}', 1],
      ['19:58:00', 'accesos', '{USR} sale del edificio', 1],
      ['20:00:00', 'rrhh', '{USR} presentó la renuncia, último día viernes']
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Cuenta que imprimió', ok: ['{USR}'] },
      { id: 'd2', label: 'Contrato impreso', ok: ['{CON}'] }
    ],
    pistas: ['¿Existe el permiso que pide el inventario?', 'Hay una persona del organismo involucrada: pensá quién debe tratarlo.'],
    explica: '{USR} imprimió {N} páginas de {CON} sin acta y se fue del edificio con la renuncia presentada. No hay equipo que aislar y puede haber una conducta interna. Se escala con los registros de impresión y de acceso, sin contactar a la persona.'
  },
  {
    id: 'HID-8', ambito: 'hidrocarburos', nivel: 2, dep: 'Información geológica', sev: 'alta', fuente: 'SIEM',
    titulo: 'Un servidor habla de noche con otro continente',
    resumen: 'Hubo conexiones nocturnas cifradas desde un servidor de mapas.',
    vars: { ATQ: 'ip', SRV: ['SRV-MAPAS', 'SRV-SISMICA', 'SRV-POZOS'], F: ['winupd.exe', 'geosync.exe', 'maphelp.exe'] },
    logs: [
      ['01:15:00', 'inventario', '{SRV} publica mapas; no necesita iniciar conexiones hacia afuera'],
      ['01:21:33', 'edr', 'equipo={SRV} proceso={F} ruta=C:\\Temp firma=ninguna', 1],
      ['01:22:00', 'firewall', 'PERMITIDO tcp {SRV} -> {ATQ}:443 bytes_salida=4100000000', 1],
      ['01:25:10', 'edr', '{F} comprime /pozos y la divide en 40 partes', 1],
      ['01:30:00', 'inventario', '{SRV} tiene copia de consulta: N1 puede aislarlo', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1041', 'T1074'],
    campos: [
      { id: 'd1', label: 'Servidor afectado', ok: ['{SRV}'] },
      { id: 'd2', label: 'Programa que envía los datos', ok: ['{F}'] }
    ],
    pistas: ['Ese servidor recibe visitas; no debería salir a buscarlas.', 'Mirá qué hizo el proceso antes de la salida de datos.'],
    explica: '{F} armó un paquete con la carpeta de pozos y lo está enviando a {ATQ}: ya salieron 4 GB. Hay copia de consulta, así que se aísla {SRV} sin cortar el servicio.'
  },
  {
    id: 'HID-9', ambito: 'hidrocarburos', nivel: 3, dep: 'Catastro minero', sev: 'media', fuente: 'Auditoría',
    titulo: 'Una solicitud que llegó antes que las otras',
    resumen: 'Dos empresas pidieron la misma área con segundos de diferencia.',
    vars: { AREA: ['Cateo-311', 'Cateo-327', 'Cateo-340'], USR: 'usr', EXP: ['EX-2026-9014', 'EX-2026-9052', 'EX-2026-9088'] },
    logs: [
      ['08:00:00', 'catastro', '{AREA} se libera hoy a las 08:00'],
      ['08:00:02', 'catastro', 'empresa A solicita {AREA}'],
      ['08:00:05', 'catastro', 'empresa B solicita {AREA}'],
      ['08:40:11', 'catastro', 'usuario={USR} edita la hora de ingreso de {EXP}: de 08:00:05 a 07:59:58', 1],
      ['08:41:00', 'catastro', 'regla: la hora de ingreso es automática y no se edita', 1],
      ['08:45:00', 'base', 'cambio hecho con herramienta de administración, sin pasar por la aplicación', 1],
      ['08:50:00', 'tickets', '{USR} pidió ayer "acceso temporal para corregir direcciones": aprobado, solo campo domicilio', 1],
      ['08:55:00', 'inventario', 'prioridad entre empresas en juego: interviene N2 con Asuntos Legales', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001'],
    campos: [
      { id: 'd1', label: 'Expediente alterado', ok: ['{EXP}'] },
      { id: 'd2', label: 'Cuenta que editó la hora', ok: ['{USR}'] },
      { id: 'd3', label: 'Área en disputa', ok: ['{AREA}'] }
    ],
    pistas: [],
    explica: 'Que dos empresas pidan {AREA} con segundos de diferencia es normal. Lo que no puede pasar es que alguien edite la hora. {USR} tenía permiso solo para domicilios y lo usó para adelantar {EXP}. Hay derechos de terceros y una posible conducta interna: se escala.'
  },
  {
    id: 'HID-10', ambito: 'hidrocarburos', nivel: 3, dep: 'Medición fiscal', sev: 'alta', fuente: 'Monitoreo OT',
    titulo: 'Valores imposibles en seis tanques',
    resumen: 'Seis tanques informaron un nivel negativo al mismo tiempo.',
    vars: { GW: ['GW-TK-03', 'GW-TK-05', 'GW-TK-08'], VER: ['4.2.1', '4.2.3', '4.3.0'], BOL: ['BT-118', 'BT-124', 'BT-131'] },
    logs: [
      ['05:00:10', 'telemetria', '6 tanques informan nivel=-3276.8 al mismo instante', 1],
      ['05:01:00', 'telemetria', 'los 6 dependen de {GW}; sensores vecinos normales', 1],
      ['05:05:00', 'inventario', '{GW} actualizado ayer a la versión {VER} por el área OT, cambio aprobado', 1],
      ['05:10:00', 'proveedor', '{BOL}: la versión {VER} informa -3276.8 cuando el sensor no contesta', 1],
      ['05:15:00', 'operadores', 'lectura manual con varilla: niveles normales'],
      ['05:20:00', 'firewall', 'sin accesos externos a {GW} en 30 días'],
      ['05:25:00', 'ids', 'regla=manipulación de medición severidad=alta']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Concentrador que comparten los tanques', ok: ['{GW}'] },
      { id: 'd2', label: 'Versión con el defecto', ok: ['{VER}'] },
      { id: 'd3', label: 'Boletín del proveedor', ok: ['{BOL}'] }
    ],
    pistas: [],
    explica: 'La regla habla de manipulación y no la hubo. Los seis tanques cuelgan de {GW}, la lectura manual es normal y {BOL} explica que la versión {VER} muestra -3276,8 cuando un sensor no contesta. Falso positivo por un defecto conocido: se pide la corrección al proveedor.'
  },
  {
    id: 'HID-11', ambito: 'hidrocarburos', nivel: 3, dep: 'Regalías', sev: 'critica', fuente: 'Nube',
    titulo: 'La declaración jurada que cambió de dueño',
    resumen: 'Una operadora no puede entrar a su cuenta de declaraciones.',
    vars: { OPE: ['OPE-Cañadón', 'OPE-Bahía', 'OPE-Lomas'], ATQ: 'ip', USR: 'usr', TK: ['INC-7712', 'INC-7745', 'INC-7790'] },
    logs: [
      ['09:00:00', 'tickets', '{TK}: llamado pide cambiar el correo de la cuenta {OPE}; "es urgente, vence hoy"'],
      ['09:08:20', 'portal', '{USR} de mesa de ayuda cambia el correo de {OPE} sin devolver la llamada', 1],
      ['09:15:42', 'portal', '{OPE} restablece la clave desde ip={ATQ}', 1],
      ['09:31:10', 'portal', '{OPE} rectifica 3 declaraciones y pide saldo a favor de 212000000', 1],
      ['09:50:00', 'tickets', 'la operadora real avisa que no puede ingresar y que no llamó', 1],
      ['09:55:00', 'inventario', 'la devolución la frena Tesorería a pedido de N2; {OPE} figura en trámites de otros organismos con el mismo usuario', 1],
      ['10:00:00', 'identidad', '{USR} actividad habitual, equipo propio']
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1684.001', 'T1657'],
    campos: [
      { id: 'd1', label: 'Cuenta de la operadora tomada', ok: ['{OPE}'] },
      { id: 'd2', label: 'Ticket del engaño', ok: ['{TK}'] },
      { id: 'd3', label: 'IP que restableció la clave', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: 'No atacaron al sistema sino a la mesa de ayuda: con {TK} lograron que cambiaran el correo de {OPE} sin verificar. Desde {ATQ} pidieron un saldo de 212 millones. {USR} fue víctima del engaño. El mismo usuario sirve en otros organismos y hay dinero por salir: se escala para frenar la devolución y revisar cada acceso.'
  },
  {
    id: 'HID-12', ambito: 'hidrocarburos', nivel: 3, dep: 'Información geológica', sev: 'alta', fuente: 'SIEM',
    titulo: 'Un consultor con todas las autorizaciones en regla',
    resumen: 'La cuenta de un consultor accedió a datos de subsuelo un sábado.',
    vars: { EXT: ['ext.geologo03', 'ext.geologo08', 'ext.geologo14'], ATQ: 'ip', CTR: ['CTR-508', 'CTR-522', 'CTR-541'], H: ['AF-771', 'AF-804', 'AF-826'] },
    logs: [
      ['10:00:00', 'tickets', '{CTR}: {EXT} puede consultar la cuenca San Jorge, todos los días, desde su equipo registrado', 1],
      ['10:12:05', 'vpn', '{EXT} ingreso ip={ATQ} mfa=ok equipo con huella {H}', 1],
      ['10:13:00', 'inventario', 'equipo registrado de {EXT}: huella AF-210', 1],
      ['10:20:44', 'geodatos', '{EXT} consulta cuenca San Jorge 12 capas'],
      ['10:41:30', 'geodatos', '{EXT} consulta cuenca Cañadón Asfalto 88 capas; fuera de {CTR}', 1],
      ['10:50:00', 'vpn', '{EXT} registró el equipo {H} ayer con un enlace de alta enviado por correo', 1],
      ['10:55:00', 'inventario', 'cuenta externa no crítica: N1 puede suspenderla', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1098.005', 'T1078'],
    campos: [
      { id: 'd1', label: 'Cuenta del consultor', ok: ['{EXT}'] },
      { id: 'd2', label: 'Huella del equipo intruso', ok: ['{H}'] },
      { id: 'd3', label: 'Contrato que fija el alcance', ok: ['{CTR}'] }
    ],
    pistas: [],
    explica: 'Horario, segundo factor y contrato parecen correctos. Pero el equipo {H} no es el registrado y se dio de alta ayer con un enlace que alguien interceptó en el correo. Además consultó una cuenca que {CTR} no incluye. Es una cuenta externa y no crítica: se suspende y se borra el equipo {H}.'
  }
);
