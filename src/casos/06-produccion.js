/* Ministerio de Producción (escenarios ficticios) */
CASOS.push(
  {
    id: 'PRO-1', ambito: 'produccion', nivel: 1, dep: 'Certificados de origen', sev: 'media', fuente: 'EDR',
    titulo: 'Un servidor al 100 % en plena madrugada',
    resumen: 'El servidor de certificados de origen usa toda su capacidad de cálculo sin tareas programadas.',
    vars: { ATQ: 'ip', P: ['kworkerd', 'sysupd8', 'netsvcx'] },
    logs: [
      ['03:10:00', 'edr', 'equipo=SRV-ORIGEN cpu=100% proceso={P} ruta=/tmp/.x firma=ninguna', 1],
      ['03:11:20', 'firewall', 'PERMITIDO tcp SRV-ORIGEN -> {ATQ}:3333 protocolo=stratum (minería)', 1],
      ['03:12:00', 'tickets', 'sin tareas ni cambios programados para SRV-ORIGEN', 1],
      ['03:13:00', 'inventario', 'SRV-ORIGEN con servidor de reemplazo; no guarda datos personales']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1496'],
    campos: [{ id: 'proc', label: 'Proceso que consume la CPU', ok: ['{P}'] }, { id: 'ip', label: 'IP con la que se comunica', ok: ['{ATQ}'] }],
    pistas: ['Fijate desde qué carpeta corre el proceso.', 'El protocolo de la conexión dice para qué usan el equipo.'],
    explica: '«{P}» corre oculto en /tmp y habla un protocolo de minería de criptomonedas con {ATQ}. El consumo es lo de menos: alguien pudo ejecutar código en el servidor. Hay reemplazo, así que se aísla.'
  },
  {
    id: 'PRO-2', ambito: 'produccion', nivel: 2, dep: 'Parques industriales', sev: 'media', fuente: 'Identidad',
    titulo: 'Ingreso desde un país no permitido',
    resumen: 'La regla de geolocalización ubicó en el exterior el ingreso de una cuenta del ministerio.',
    vars: { USR: 'usr', IP: 'ip', PC: 'pc', BASE: ['GEO-55', 'GEO-61', 'GEO-68'] },
    logs: [
      ['09:00:14', 'identidad', 'regla=pais_no_permitido usuario={USR} ip={IP} pais=Estonia equipo={PC} mfa=ok', 1],
      ['09:02:00', 'inventario', '{IP} enlace contratado para la oficina de Trelew, proveedor local', 1],
      ['09:03:30', 'identidad', '{USR} mismo equipo {PC} e IP {IP} en los últimos 90 días, con pais=Argentina', 1],
      ['09:06:00', 'inteligencia', 'boletín {BASE}: la base de geolocalización asignó mal el bloque de {IP}; corregido', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'ip', label: 'IP mal ubicada', ok: ['{IP}'] }, { id: 'boletin', label: 'Boletín que lo corrige', ok: ['{BASE}'] }],
    pistas: ['Averiguá de quién es la IP.', '¿Qué cambió: el lugar de la persona o la base que lo calcula?'],
    explica: 'Nadie ingresó desde el exterior: {IP} es el enlace de la oficina y la base de geolocalización la ubicó mal, como reconoce {BASE}. Lo que afirma la regla no pasó, por eso es falso positivo y no benigno.'
  },
  {
    id: 'PRO-3', ambito: 'produccion', nivel: 3, dep: 'Comercio exterior', sev: 'media', fuente: 'Nube',
    titulo: 'Una aplicación pide leer todo el correo',
    resumen: 'Una cuenta autorizó una aplicación externa con permisos amplios.',
    vars: { USR: 'usr', APP: ['Conversor PDF Plus', 'Firma Rápida 365', 'Agenda Export'], ATQ: 'ip' },
    logs: [
      ['11:30:22', 'correo', "entregado de=documentos@visor-aduana.example para={USR} asunto='Documento de embarque'"],
      ['11:33:40', 'nube', 'usuario={USR} autoriza app="{APP}" permisos=leer correo, leer archivos, acceso sin conexión editor=no verificado', 1],
      ['11:36:02', 'nube', 'app="{APP}" ip={ATQ} descarga 2100 mensajes de {USR}, con DNI y domicilios de exportadores', 1],
      ['11:38:00', 'identidad', '{USR} cambió su contraseña; app="{APP}" sigue con acceso', 1],
      ['11:40:00', 'nube', 'app="{APP}" también autorizada en Pesca y en Turismo; N1 puede revocar aplicaciones', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'provincia', mitre: ['T1528', 'T1566.002'],
    campos: [{ id: 'app', label: 'Aplicación maliciosa', ok: ['{APP}'] }, { id: 'ip', label: 'IP desde la que descarga', ok: ['{ATQ}'] }],
    pistas: [], explica: 'No robaron la contraseña: la persona le dio permiso a «{APP}», y por eso cambiar la clave no la expulsa. Se revoca la autorización. Como la misma aplicación entró en otros dos organismos, se contiene en cada uno y se reporta a la ATI con ese alcance.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'PRO-4', ambito: 'produccion', nivel: 1, dep: 'Ganadería', sev: 'media', fuente: 'Proxy',
    titulo: 'Un sitio de precios de hacienda bloqueado',
    resumen: 'El proxy bloqueó una página por contenido peligroso.',
    vars: { DOM: ['precios-hacienda.example', 'mercado-lanar.example', 'remates-sur.example'], USR: 'usr' },
    logs: [
      ['08:50:12', 'proxy', 'usuario={USR} GET https://{DOM}/ BLOQUEADO categoría=malicioso', 1],
      ['08:55:00', 'inteligencia', '{DOM} reclasificado hoy como "comercio agropecuario"; la categoría anterior fue un error del proveedor', 1],
      ['09:00:00', 'laboratorio', 'visita aislada a {DOM}: sin descargas ni código sospechoso', 1],
      ['09:05:00', 'proxy', '{USR} visita {DOM} cada semana desde 2024']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Sitio bloqueado', ok: ['{DOM}'] },
      { id: 'd2', label: 'Cuenta que lo visitó', ok: ['{USR}'] }
    ],
    pistas: ['La categoría del sitio pudo estar mal puesta.', 'Mirá qué encontró el laboratorio.'],
    explica: 'El proveedor del filtro clasificó mal a {DOM} y ya lo corrigió. La visita aislada no encontró nada peligroso. La regla se equivocó: falso positivo.'
  },
  {
    id: 'PRO-5', ambito: 'produccion', nivel: 1, dep: 'Comercio exterior', sev: 'alta', fuente: 'Correo',
    titulo: 'Una cuenta pide contraseñas a sus compañeros',
    resumen: 'Varios empleados recibieron un correo interno con un enlace raro.',
    vars: { USR: 'usr', ATQ: 'ip', DOM: ['firma-exporta.example', 'visor-embarque.example', 'aduana-docs.example'] },
    logs: [
      ['10:10:02', 'identidad', 'login OK usuario={USR} ip={ATQ} pais=desconocido mfa=no_requerido', 1],
      ['10:14:30', 'correo', "{USR} envía a 130 compañeros enlace=https://{DOM}/ver asunto='Firmá este documento'", 1],
      ['10:20:00', 'proxy', 'visitas a {DOM}: 4, formularios enviados: 0', 1],
      ['10:25:00', 'tickets', '{USR} dice que no envió nada']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1534', 'T1078'],
    campos: [
      { id: 'd1', label: 'Cuenta que envía los correos', ok: ['{USR}'] },
      { id: 'd2', label: 'Dominio del enlace', ok: ['{DOM}'] }
    ],
    pistas: ['Que venga de adentro no lo vuelve confiable.', 'Fijate desde dónde se usó la cuenta.'],
    explica: 'Entraron a la cuenta de {USR} desde {ATQ} y la usaron para engañar a sus compañeros. Nadie completó el formulario. Se bloquea la cuenta, se cierran sesiones y se retiran los 130 correos.'
  },
  {
    id: 'PRO-6', ambito: 'produccion', nivel: 2, dep: 'Sanidad animal', sev: 'media', fuente: 'Base de datos',
    titulo: 'Guías de traslado con numeración repetida',
    resumen: 'El control detectó números de guía duplicados.',
    vars: { GUI: ['GUIA-30211', 'GUIA-30288', 'GUIA-30342'], IMP: ['IMP-81', 'IMP-94', 'IMP-107'] },
    logs: [
      ['13:00:10', 'guias', 'regla=numeración duplicada; {GUI} y 59 guías más aparecen dos veces', 1],
      ['13:05:00', 'guias', 'segunda aparición creada por la importación {IMP}, estado=borrador de prueba', 1],
      ['13:10:00', 'tickets', '{IMP}: prueba de migración, aprobada; los borradores no son guías emitidas', 1],
      ['13:12:00', 'guias', 'guías emitidas con número repetido: 0'],
      ['13:15:00', 'guias', '{IMP} borradores eliminados por el proceso al terminar', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Primera guía observada', ok: ['{GUI}'] },
      { id: 'd2', label: 'Importación que la repitió', ok: ['{IMP}'] }
    ],
    pistas: ['Fijate en qué estado está cada copia.', '¿Existen dos guías emitidas con el mismo número?'],
    explica: 'No hubo guías duplicadas. La regla contó borradores que creó {IMP} durante una prueba y que se borraron solos. Falso positivo: conviene que mire solo guías emitidas.'
  },
  {
    id: 'PRO-7', ambito: 'produccion', nivel: 2, dep: 'Parques industriales', sev: 'alta', fuente: 'VPN',
    titulo: 'Una empresa instalada entra a la red del Ministerio',
    resumen: 'Una conexión entre redes mostró tráfico que no estaba previsto.',
    vars: { EMP: ['Hilados del Valle', 'Envases Patagonia', 'Aluminios del Golfo'], SRV: ['SRV-PARQUE', 'SRV-LOTES', 'SRV-PLANOS'] },
    logs: [
      ['14:00:00', 'inventario', 'enlace con {EMP}: solo puerto 443 hacia el portal de habilitaciones', 1],
      ['14:11:25', 'firewall', 'enlace {EMP} -> {SRV}:3389 PERMITIDO por regla vieja "temporal 2023"', 1],
      ['14:13:02', 'identidad', '{SRV} login OK usuario=operador.local tipo=remoto origen=enlace {EMP}', 1],
      ['14:16:40', 'edr', '{SRV} crea usuario local "soporte9"', 1],
      ['14:25:00', 'correo', '{EMP} avisó ayer que sufrió un ransomware'],
      ['14:30:00', 'inventario', 'N1 puede cortar el enlace y aislar {SRV}', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1199', 'T1136.001'],
    campos: [
      { id: 'd1', label: 'Empresa de origen', ok: ['{EMP}'] },
      { id: 'd2', label: 'Servidor al que entraron', ok: ['{SRV}'] }
    ],
    pistas: ['La empresa también puede ser una víctima.', 'Compará lo que permitía el enlace con lo que pasó.'],
    explica: 'Atacaron a {EMP} y usaron el enlace para saltar al Ministerio, gracias a una regla temporal que nadie borró. Entraron a {SRV} y crearon un usuario propio. Se corta el enlace y se aísla el servidor.'
  },
  {
    id: 'PRO-8', ambito: 'produccion', nivel: 2, dep: 'Certificados de origen', sev: 'alta', fuente: 'Firma digital',
    titulo: 'Un certificado emitido desde el celular',
    resumen: 'Se firmó un certificado desde un dispositivo que no es de escritorio.',
    vars: { USR: 'usr', CER: ['CO-11820', 'CO-11874', 'CO-11931'], DIS: ['DISP-104', 'DISP-117', 'DISP-129'] },
    logs: [
      ['18:20:15', 'firma', 'usuario={USR} firma {CER} dispositivo=celular institucional', 1],
      ['18:22:00', 'inventario', 'celular a nombre de {USR}, administrado, cifrado, alta 2025', 1],
      ['18:25:00', 'tickets', '{DIS}: {USR} de guardia, autorizado a firmar desde el celular de 18:00 a 22:00 hoy', 1],
      ['18:27:10', 'firma', '{CER} corresponde a un embarque que zarpa 20:00, expediente completo', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Certificado firmado', ok: ['{CER}'] },
      { id: 'd2', label: 'Disposición que lo autoriza', ok: ['{DIS}'] }
    ],
    pistas: ['Lo raro puede ser raro y estar permitido.', 'Chequeá persona, dispositivo y horario contra la disposición.'],
    explica: 'La firma desde un celular ocurrió, y {DIS} la autoriza para {USR}, en ese horario y con ese equipo. El expediente de {CER} está completo. Benigno.'
  },
  {
    id: 'PRO-9', ambito: 'produccion', nivel: 3, dep: 'Comercio exterior', sev: 'alta', fuente: 'EDR',
    titulo: 'Un analista copia y pega para resolver un error',
    resumen: 'Un equipo ejecutó una orden desde la ventana de Windows.',
    vars: { USR: 'usr', PC: 'pc', ATQ: 'ip', DOM: ['verificar-navegador.example', 'captcha-seguro.example', 'no-soy-robot.example'] },
    logs: [
      ['11:02:00', 'tickets', '{USR} avisó que una página le pedía "arreglar el navegador"'],
      ['11:03:18', 'proxy', '{USR} visita https://{DOM}/ desde un buscador', 1],
      ['11:04:02', 'edr', '{PC} usuario={USR} explorer.exe ejecuta powershell.exe con texto copiado del portapapeles', 1],
      ['11:04:30', 'edr', '{PC} lee cookies y claves guardadas del navegador', 1],
      ['11:05:11', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:443 bytes_salida=2300000', 1],
      ['11:20:00', 'antivirus', '{PC} análisis completo: 0 amenazas'],
      ['11:25:00', 'identidad', 'sesión de {USR} en el portal de comercio abierta desde ip={ATQ}', 1],
      ['11:30:00', 'inventario', '{PC} y la cuenta de {USR} no son críticos', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1204.004', 'T1555.003', 'T1539'],
    campos: [
      { id: 'd1', label: 'Página que dio la instrucción', ok: ['{DOM}'] },
      { id: 'd2', label: 'Equipo afectado', ok: ['{PC}'] },
      { id: 'd3', label: 'IP que usa la sesión robada', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: '{DOM} convenció a la persona de pegar una orden que robó claves y sesiones. El antivirus no encuentra nada porque no quedó ningún archivo, y eso no significa que esté limpio. Ya usan la sesión desde {ATQ}: se aísla {PC}, se cierran sesiones y se cambian las claves guardadas.'
  },
  {
    id: 'PRO-10', ambito: 'produccion', nivel: 3, dep: 'Parques industriales', sev: 'media', fuente: 'Auditoría',
    titulo: 'Un lote industrial adjudicado dos veces',
    resumen: 'El sistema muestra dos adjudicaciones para el mismo lote.',
    vars: { LOT: ['Lote-B14', 'Lote-C07', 'Lote-D21'], USR: 'usr', RES: ['RES-1180', 'RES-1214', 'RES-1239'] },
    logs: [
      ['09:30:00', 'parques', '{LOT} adjudicado a empresa A por {USR}'],
      ['10:10:20', 'parques', '{LOT} adjudicación de empresa A revocada, motivo="falta de garantía", {RES}', 1],
      ['10:12:00', 'parques', '{LOT} adjudicado a empresa B, segunda en el orden de mérito, {RES}', 1],
      ['10:15:00', 'tickets', '{RES} firmada por el Ministerio ordena revocar y adjudicar a la siguiente; ejecuta {USR}', 1],
      ['10:20:00', 'parques', 'orden de mérito sin cambios desde la apertura'],
      ['10:30:00', 'correo', 'empresa A reclama: "nos sacaron el lote sin avisar"'],
      ['10:40:00', 'parques', 'garantía de empresa A: vencida hace 12 días', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Lote observado', ok: ['{LOT}'] },
      { id: 'd2', label: 'Resolución que lo ordena', ok: ['{RES}'] },
      { id: 'd3', label: 'Cuenta que ejecutó el cambio', ok: ['{USR}'] }
    ],
    pistas: [],
    explica: 'El cambio existió y el reclamo lo hace sospechoso. Pero {RES} ordena revocar y adjudicar a la siguiente empresa, la garantía estaba vencida y el orden de mérito no se tocó. {USR} hizo lo que decía la resolución. Es benigno: el reclamo sigue la vía administrativa.'
  },
  {
    id: 'PRO-11', ambito: 'produccion', nivel: 3, dep: 'Certificados de origen', sev: 'critica', fuente: 'SIEM',
    titulo: 'El sistema firma algo que nadie pidió',
    resumen: 'El servidor de certificados emitió documentos sin solicitudes asociadas.',
    vars: { SV: ['svc_certif', 'svc_origen', 'svc_exporta'], ATQ: 'ip', N: [16, 21, 18], SRV: ['SRV-ORIGEN', 'SRV-CERTIF'] },
    logs: [
      ['22:00:00', 'tickets', 'copia de seguridad de {SRV} de 22:00 a 22:30'],
      ['22:08:14', 'firma', '{SV} emite {N} certificados sin solicitud, destino=empresa sin registro', 1],
      ['22:09:00', 'edr', '{SRV} respaldo.exe usa mucho disco: esperado'],
      ['22:12:35', 'identidad', '{SV} pidió 40 credenciales de servicio en 1 minuto desde PC-PRO-INV', 1],
      ['22:15:50', 'vpn', 'PC-PRO-INV conectado desde ip={ATQ}', 1],
      ['22:20:00', 'inventario', '{SV} firma también a otros organismos: Pesca y Economía dependen de ella; suspenderla lo decide N2', 1],
      ['22:25:00', 'aduana', 'los certificados ya emitidos son válidos hasta que se revoquen']
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1558.003', 'T1078'],
    campos: [
      { id: 'd1', label: 'Cuenta de servicio usada', ok: ['{SV}'] },
      { id: 'd2', label: 'Certificados emitidos sin solicitud', ok: ['{N}'] },
      { id: 'd3', label: 'IP de origen', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: 'La copia de seguridad no tiene relación. Desde {ATQ} pidieron credenciales de servicio en masa, descifraron la de {SV} y emitieron {N} certificados falsos que parecen auténticos. {SV} también firma para otros organismos, así que suspenderla es decisión de N2. Se escala con la lista para revocarlos.'
  },
  {
    id: 'PRO-12', ambito: 'produccion', nivel: 3, dep: 'Ganadería', sev: 'alta', fuente: 'Correo',
    titulo: 'Un hilo de correo real con un final falso',
    resumen: 'Una respuesta dentro de una conversación conocida incluyó un archivo.',
    vars: { USR: 'usr', PC: 'pc', ATQ: 'ip', F: ['contrato_lana.html', 'planilla_esquila.html', 'acuerdo_flete.html'] },
    logs: [
      ['15:00:00', 'correo', 'hilo de 8 mensajes entre {USR} y una cooperativa, desde hace 2 semanas'],
      ['15:12:44', 'correo', 'noveno mensaje del hilo: mismo asunto, spf=pass, servidor de la cooperativa, adjunto={F}', 1],
      ['15:13:00', 'correo', 'dirección de respuesta del noveno mensaje distinta de los ocho anteriores', 1],
      ['15:16:20', 'edr', '{PC} usuario={USR} abre {F}, que descarga un .iso y ejecuta rundll32.exe', 1],
      ['15:17:05', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:443 cada 45 s', 1],
      ['15:30:00', 'tickets', 'la cooperativa confirma que le robaron una casilla'],
      ['15:32:00', 'edr', 'sin movimiento hacia otros equipos hasta ahora'],
      ['15:33:00', 'inventario', '{PC} puede aislarse', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1566.001', 'T1218'],
    campos: [
      { id: 'd1', label: 'Archivo que inició todo', ok: ['{F}'] },
      { id: 'd2', label: 'Equipo afectado', ok: ['{PC}'] },
      { id: 'd3', label: 'IP de control', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: 'El mensaje pasó todos los controles porque salió de una casilla real robada a la cooperativa. La pista es la dirección de respuesta distinta. {F} terminó ejecutando un programa que contacta a {ATQ} cada 45 segundos. Se aísla {PC} ahora, antes de que se mueva a otros equipos.'
  }
);
