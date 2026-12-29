/* Secretaría de Pesca (escenarios ficticios) */
CASOS.push(
  {
    id: 'PES-1', ambito: 'pesca', nivel: 1, dep: 'Permisos de pesca', sev: 'media', fuente: 'WAF',
    titulo: 'Un intento de explotación contra el portal de permisos',
    resumen: 'El WAF vio una cadena de ataque conocida en las peticiones al portal.',
    vars: { ATQ: 'ip', N: [36, 48, 57] },
    logs: [
      ['05:30:00', 'waf', 'origen={ATQ} patrón=jndi:ldap peticiones={N} acción=BLOQUEADO', 1],
      ['05:31:00', 'web', '{ATQ} respuestas 403={N} respuestas 200=0', 1],
      ['05:32:00', 'inventario', 'portal de permisos no usa Java ni Log4j', 1],
      ['05:33:00', 'firewall', 'servidor del portal sin conexiones salientes nuevas', 1]
    ],
    veredicto: 'vp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['T1190'],
    campos: [{ id: 'ip', label: 'IP de origen', ok: ['{ATQ}'] }, { id: 'cant', label: 'Peticiones bloqueadas', ok: ['{N}'] }],
    pistas: ['¿Alguna petición recibió una respuesta 200?', '¿El portal usa el producto que atacan?'],
    explica: 'Es un ataque real y automático, bloqueado por completo y contra un producto que el portal no usa. Verdadero positivo sin efecto: se cierra y se documenta en el registro semanal. No es falso positivo, porque la regla detectó bien.'
  },
  {
    id: 'PES-2', ambito: 'pesca', nivel: 2, dep: 'Permisos de pesca', sev: 'alta', fuente: 'DLP',
    titulo: 'Cuatrocientas tarjetas de crédito en una planilla',
    resumen: 'El control de fuga de datos encontró números de 16 dígitos en un correo saliente.',
    vars: { USR: 'usr', F: ['permisos_costeros.xlsx', 'temporada_langostino.xlsx', 'permisos_vigentes.xlsx'], N: [402, 417, 438] },
    logs: [
      ['12:10:08', 'dlp', 'regla=tarjetas archivo={F} coincidencias={N} usuario={USR}', 1],
      ['12:11:00', 'dlp', 'columna="N° de permiso" formato=16 dígitos, comienza en 2026', 1],
      ['12:12:00', 'dlp', 'validación de dígito verificador de tarjeta: 0 de {N} válidos', 1],
      ['12:14:00', 'correo', '{F} enviado a la lista interna de inspectores; contiene solo número de permiso y zona', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'archivo', label: 'Archivo marcado', ok: ['{F}'] }, { id: 'cant', label: 'Coincidencias de la regla', ok: ['{N}'] }],
    pistas: ['¿Qué dice el título de la columna?', 'Las tarjetas reales cumplen un dígito verificador.'],
    explica: 'Son números de permiso de 16 dígitos: ninguno cumple la validación de una tarjeta. Falso positivo. La regla mejora si exige el dígito verificador antes de avisar.'
  },
  {
    id: 'PES-3', ambito: 'pesca', nivel: 3, dep: 'Control y vedas', sev: 'media', fuente: 'Inteligencia',
    titulo: 'Una clave del sistema, a la vista de todos',
    resumen: 'Un servicio de vigilancia encontró una clave de acceso en un repositorio público.',
    vars: { K: ['key-pes-71', 'key-pes-84', 'key-pes-96'], ATQ: 'ip', N: [2600, 3150, 3900] },
    logs: [
      ['09:00:00', 'inteligencia', 'clave {K} publicada por el proveedor en un repositorio público hace 6 días', 1],
      ['09:04:00', 'api', 'clave={K} ip={ATQ} fuera del proveedor consultas={N} titulares de permisos con CUIT y domicilio', 1],
      ['09:06:00', 'inventario', '{K} la usan los puertos para emitir partes de pesca; cambiarla los detiene. Coordina N2 con el proveedor', 1],
      ['09:07:00', 'operaciones', '14 buques en descarga esperan partes']
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1552.001'],
    campos: [{ id: 'clave', label: 'Clave expuesta', ok: ['{K}'] }, { id: 'ip', label: 'IP ajena que la usó', ok: ['{ATQ}'] }],
    pistas: [], explica: 'La clave estuvo seis días a la vista y {ATQ} ya consultó datos con ella. Revocarla de golpe frena los puertos: se escala con prioridad para coordinar el reemplazo. Borrar el repositorio no resuelve nada, porque la clave ya se conoce.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'PES-4', ambito: 'pesca', nivel: 1, dep: 'Permisos de pesca', sev: 'alta', fuente: 'Correo',
    titulo: 'Un armador responde desde otra casilla',
    resumen: 'Una empleada abrió un documento enviado por un supuesto armador.',
    vars: { USR: 'usr', PC: 'pc', ATQ: 'ip', F: ['permiso_buque.exe', 'rol_tripulacion.exe', 'parte_captura.exe'] },
    logs: [
      ['11:00:10', 'correo', 'entregado de=armador@flota-sur.example para={USR} adjunto={F} spf=fail'],
      ['11:04:20', 'edr', '{PC} usuario={USR} ejecuta {F} firma=ninguna', 1],
      ['11:05:00', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:4443 proceso={F}', 1],
      ['11:10:00', 'inventario', '{PC} puede aislarse']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1566.001', 'T1204.002'],
    campos: [
      { id: 'd1', label: 'Equipo afectado', ok: ['{PC}'] },
      { id: 'd2', label: 'Archivo ejecutado', ok: ['{F}'] }
    ],
    pistas: ['¿Un permiso es un programa?', 'Buscá la conexión que hizo el archivo.'],
    explica: '{F} era un programa disfrazado de documento y se conectó con {ATQ}. Se aísla {PC} y se busca si alguien más lo recibió.'
  },
  {
    id: 'PES-5', ambito: 'pesca', nivel: 1, dep: 'Control y vedas', sev: 'media', fuente: 'Monitoreo satelital',
    titulo: 'Un barco deja de informar su posición',
    resumen: 'Un pesquero no transmite desde hace seis horas.',
    vars: { BUQ: ['Buque Austral II', 'Buque Don Mareo', 'Buque Viento Norte'], AV: ['AVISO-41', 'AVISO-57', 'AVISO-63'] },
    logs: [
      ['05:00:10', 'satelital', '{BUQ} sin posición desde 23:00', 1],
      ['05:03:00', 'puerto', '{BUQ} amarrado en Rawson desde 22:40', 1],
      ['05:05:00', 'tickets', '{AV}: {BUQ} apaga el equipo por cambio de batería en puerto, 23:00 a 08:00', 1],
      ['05:08:00', 'camaras', '{BUQ} a la vista en el muelle']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Buque', ok: ['{BUQ}'] },
      { id: 'd2', label: 'Aviso presentado', ok: ['{AV}'] }
    ],
    pistas: ['¿Dónde está el barco?', 'Buscá si avisaron el corte.'],
    explica: 'El equipo dejó de transmitir de verdad, con {AV} presentado y el buque amarrado a la vista. Está permitido apagarlo en puerto para mantenimiento. Benigno.'
  },
  {
    id: 'PES-6', ambito: 'pesca', nivel: 2, dep: 'Control y vedas', sev: 'alta', fuente: 'Monitoreo satelital',
    titulo: 'Un buque pesca a cien kilómetros por hora',
    resumen: 'La posición de un pesquero dio saltos imposibles.',
    vars: { BUQ: ['Buque Austral II', 'Buque Mar Manso', 'Buque Tres Marías'], Z: ['Veda-Isla Escondida', 'Veda-Golfo', 'Veda-Camarones'], N: [6, 8, 9] },
    logs: [
      ['02:00:00', 'satelital', '{BUQ} salta 90 km en 20 minutos y vuelve, {N} veces en la noche', 1],
      ['02:03:00', 'satelital', 'posiciones enviadas con formato distinto al equipo registrado', 1],
      ['02:05:00', 'radar', 'eco sin identificar dentro de {Z} en los mismos horarios', 1],
      ['02:08:00', 'satelital', 'otros buques de la zona: posiciones normales', 1],
      ['02:15:00', 'inventario', 'la intervención en el mar la decide la autoridad de control a pedido de N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.002'],
    campos: [
      { id: 'd1', label: 'Buque con posición alterada', ok: ['{BUQ}'] },
      { id: 'd2', label: 'Zona donde aparece el eco', ok: ['{Z}'] }
    ],
    pistas: ['Si fuera una falla del satélite, ¿afectaría a uno solo?', 'Cruzá la posición informada con el radar.'],
    explica: 'Un barco no recorre 90 km en 20 minutos. {BUQ} envía posiciones inventadas mientras el radar ve un eco dentro de {Z}. Los demás informan bien, así que no es una falla. No hay equipo propio que aislar: se escala para que intervenga la autoridad de control.'
  },
  {
    id: 'PES-7', ambito: 'pesca', nivel: 2, dep: 'Permisos de pesca', sev: 'media', fuente: 'Web',
    titulo: 'El portal respondió con el nombre de otro',
    resumen: 'Un usuario vio por un momento los datos de otra persona.',
    vars: { TK: ['INC-6110', 'INC-6143', 'INC-6188'], VER: ['v5.12', 'v5.14', 'v5.17'], N: [31, 44, 27] },
    logs: [
      ['10:00:00', 'tickets', '{TK}: "entré y me saludó con otro nombre"', 1],
      ['10:06:00', 'web', 'versión {VER} publicada 09:40; la memoria temporal guarda páginas personales', 1],
      ['10:09:00', 'web', '{N} personas recibieron la página de otra entre 09:40 y 10:08, con DNI y permisos', 1],
      ['10:12:00', 'waf', 'sin ataques en ese horario'],
      ['10:14:00', 'inventario', 'volver a la versión anterior lo autoriza el área de sistemas, no N1', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Versión con la falla', ok: ['{VER}'] },
      { id: 'd2', label: 'Personas afectadas', ok: ['{N}'] }
    ],
    pistas: ['Que no haya atacante, ¿significa que no hay incidente?', 'Fijate desde cuándo pasa.'],
    explica: 'Nadie atacó: {VER} guardó páginas personales y las mostró a {N} personas equivocadas. Es una exposición real de datos. Quitar esa versión depende de sistemas, por eso se escala. No corresponde ninguna técnica ATT&CK.'
  },
  {
    id: 'PES-8', ambito: 'pesca', nivel: 2, dep: 'Estadística pesquera', sev: 'alta', fuente: 'Identidad',
    titulo: 'Una cuenta que acertó a la primera',
    resumen: 'Una cuenta ingresó al primer intento desde una dirección nueva.',
    vars: { USR: 'usr', ATQ: 'ip', N: [2, 3, 4] },
    logs: [
      ['12:00:00', 'tickets', '{USR} avisa que una tienda en línea le pidió cambiar la clave por un robo de datos', 1],
      ['12:14:20', 'identidad', 'login OK usuario={USR} ip={ATQ} al primer intento, mfa=no_requerido', 1],
      ['12:16:00', 'estadistica', '{USR} ip={ATQ} exporta {N} planillas de capturas por empresa', 1],
      ['12:20:00', 'tickets', '{USR} confirma que usa la misma clave en todos lados', 1],
      ['12:22:00', 'inventario', 'cuenta no crítica']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1078', 'T1110.004'],
    campos: [
      { id: 'd1', label: 'Cuenta usada', ok: ['{USR}'] },
      { id: 'd2', label: 'IP de ingreso', ok: ['{ATQ}'] }
    ],
    pistas: ['Entró al primer intento: ¿cómo sabía la clave?', '¿Qué se llevaron?'],
    explica: '{USR} repetía la clave y la robaron en otro sitio. Desde {ATQ} entraron al primer intento y sacaron {N} planillas. Se bloquea la cuenta y se cambia la clave en todos los lugares donde la repetía.'
  },
  {
    id: 'PES-9', ambito: 'pesca', nivel: 3, dep: 'Control y vedas', sev: 'media', fuente: 'Auditoría',
    titulo: 'El inspector que estaba en dos muelles',
    resumen: 'Dos actas de inspección se superponen en horario.',
    vars: { USR: 'usr', ACA: ['ACTA-801', 'ACTA-834', 'ACTA-867'], ACB: ['ACTA-802', 'ACTA-835', 'ACTA-868'], MIN: [14, 18, 22] },
    logs: [
      ['15:00:00', 'actas', '{ACA} Rawson 07:30 y {ACB} Camarones 07:{MIN}, ambas de {USR}', 1],
      ['15:02:00', 'inventario', 'distancia entre muelles: 3 horas'],
      ['15:05:00', 'tabletas', '{ACA} y {ACB} creadas en la misma tableta, sin señal, y sincronizadas a las 13:10', 1],
      ['15:08:00', 'tabletas', 'reloj de la tableta reiniciado por batería agotada; {ACB} tomó la hora de fábrica, 07:00, más {MIN} minutos', 1],
      ['15:10:00', 'camaras', '{USR} en Rawson 07:25 y en Camarones 11:02', 1],
      ['15:12:00', 'actas', 'fotos de {ACB} con hora del satélite: 11:05', 1],
      ['15:15:00', 'siem', 'regla=acta falsa severidad=media']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Acta con la hora equivocada', ok: ['{ACB}'] },
      { id: 'd2', label: 'Inspector', ok: ['{USR}'] },
      { id: 'd3', label: 'Minutos que muestra el reloj reiniciado', ok: ['{MIN}'] }
    ],
    pistas: [],
    explica: 'La regla supone un acta falsa. Las cámaras y las fotos muestran que {USR} estuvo en los dos muelles, a las 07:25 y a las 11:05. La tableta se quedó sin batería y puso mal la hora de {ACB}. Falso positivo: se corrige el horario con constancia, y conviene tomar la hora del satélite.'
  },
  {
    id: 'PES-10', ambito: 'pesca', nivel: 3, dep: 'Permisos de pesca', sev: 'critica', fuente: 'SIEM',
    titulo: 'Un cupo que se vende en el mercado negro',
    resumen: 'Se transfirieron cuotas de captura fuera del circuito normal.',
    vars: { CUP: ['CUOTA-118', 'CUOTA-126', 'CUOTA-139'], USR: 'usr', PC: 'pc', TON: [420, 510, 385] },
    logs: [
      ['18:00:00', 'cuotas', 'transferencia de {CUP}, {TON} toneladas, aprobada por {USR} 17:58', 1],
      ['18:02:00', 'cuotas', 'la empresa cedente informa que no firmó ninguna cesión', 1],
      ['18:04:30', 'firma', 'firma de la cedente: certificado válido emitido hoy 16:10 con documento falso', 1],
      ['18:06:00', 'identidad', '{USR} equipo={PC} habitual, mfa=ok'],
      ['18:08:00', 'correo', '{USR} recibió 17:40 un mensaje externo: "ya está el certificado, avanzá"', 1],
      ['18:12:00', 'inventario', 'registro con valor económico: revertir y denunciar es de N2 con Asuntos Legales', 1],
      ['18:15:00', 'cuotas', 'comprador zarpa mañana 04:00']
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1649', 'T1565.001'],
    campos: [
      { id: 'd1', label: 'Cuota transferida', ok: ['{CUP}'] },
      { id: 'd2', label: 'Cuenta que aprobó', ok: ['{USR}'] },
      { id: 'd3', label: 'Toneladas', ok: ['{TON}'] }
    ],
    pistas: [],
    explica: 'La cesión está firmada con un certificado válido, pero lo sacaron hoy con un documento falso. El correo de las 17:40 sugiere que {USR} lo sabía. No hay certeza y no la busca N1. Se preservan el correo y la firma y se escala antes de las 04:00, cuando el barco sale a pescar {TON} toneladas.'
  },
  {
    id: 'PES-11', ambito: 'pesca', nivel: 3, dep: 'Estadística pesquera', sev: 'alta', fuente: 'Base de datos',
    titulo: 'La planilla que consulta de más',
    resumen: 'Una planilla de cálculo generó consultas pesadas a la base.',
    vars: { PC: 'pc', USR: 'usr', PRY: ['INF-Anual-26', 'INF-Langostino', 'INF-Merluza'], N: [2100000, 1850000, 2430000] },
    logs: [
      ['11:00:10', 'base', 'origen={PC} usuario=lectura_est SELECT capturas filas={N} programa=excel.exe', 1],
      ['11:01:00', 'base', 'regla=volcado de base severidad=alta'],
      ['11:03:00', 'tickets', '{PRY}: {USR} autorizado a consultar la serie completa con lectura_est, esta semana, desde {PC}', 1],
      ['11:05:00', 'base', 'columnas pedidas: fecha, especie, puerto, toneladas; sin empresas ni personas', 1],
      ['11:08:00', 'edr', 'excel.exe firma=válida; archivo {PRY}.xlsx en la carpeta del área', 1],
      ['11:10:00', 'dlp', '{PC} sin envíos externos en 7 días', 1],
      ['11:15:00', 'base', 'lentitud para otros usuarios durante 4 minutos']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Informe que lo justifica', ok: ['{PRY}'] },
      { id: 'd2', label: 'Equipo que consultó', ok: ['{PC}'] },
      { id: 'd3', label: 'Filas leídas', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'Se leyeron {N} filas de una vez, y eso es real. {PRY} lo autoriza para {USR}, desde {PC} y esta semana. No pidió columnas con empresas ni personas y nada salió del equipo. Benigno. Se le puede sugerir correr la consulta de noche.'
  },
  {
    id: 'PES-12', ambito: 'pesca', nivel: 3, dep: 'Permisos de pesca', sev: 'critica', fuente: 'EDR',
    titulo: 'El respaldo también estaba enfermo',
    resumen: 'Un servidor volvió a fallar después de restaurarlo.',
    vars: { SRV: ['SRV-PERMISOS', 'SRV-CUOTAS', 'SRV-FLOTA'], F: ['mssync.dll', 'netcache.dll', 'wintime.dll'], ATQ: 'ip', DIA: [9, 12, 15] },
    logs: [
      ['06:00:00', 'tickets', 'ayer: {SRV} restaurado por ransomware con la copia de hace 2 días; caso cerrado'],
      ['06:20:10', 'edr', '{SRV} carga {F} desde una carpeta temporal, firma=ninguna', 1],
      ['06:21:00', 'firewall', '{SRV} -> {ATQ}:443 cada 10 minutos', 1],
      ['06:25:00', 'respaldo', '{F} presente en las copias de los últimos {DIA} días; ausente en las anteriores', 1],
      ['06:28:00', 'edr', '{SRV} sin cifrado en curso; se enumeran carpetas compartidas', 1],
      ['06:30:00', 'inventario', 'el portal puede funcionar con formularios en papel: N1 puede aislar {SRV}', 1],
      ['06:32:00', 'identidad', 'cuentas de {SRV} con claves cambiadas ayer']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1071.001', 'T1543'],
    campos: [
      { id: 'd1', label: 'Servidor reinfectado', ok: ['{SRV}'] },
      { id: 'd2', label: 'Archivo que quedó en las copias', ok: ['{F}'] },
      { id: 'd3', label: 'Días de copias contaminadas', ok: ['{DIA}'] }
    ],
    pistas: [],
    explica: 'Restauraron una copia que ya traía {F}: el intruso había entrado {DIA} días antes de cifrar. Por eso {SRV} volvió a hablar con {ATQ} y está buscando a quién más atacar. Se aísla y se restaura con una copia anterior a esos {DIA} días. La fecha de entrada importa más que la del daño.'
  }
);
