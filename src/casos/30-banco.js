/* Banco del Chubut S.A. (escenarios ficticios) */
CASOS.push(
  {
    id: 'BAN-1', ambito: 'banco', nivel: 1, dep: 'Sucursales', sev: 'alta', fuente: 'EDR',
    titulo: 'Un equipo descarga una actualización del navegador',
    resumen: 'Un equipo de sucursal ejecutó un archivo bajado de un sitio de noticias.',
    vars: { USR: 'usr', PC: 'pc', ATQ: 'ip', F: ['actualizar_navegador.js', 'update_browser.js', 'version_nueva.js'] },
    logs: [
      ['11:20:00', 'proxy', 'usuario={USR} visita un sitio de noticias que muestra "Actualice su navegador"'],
      ['11:21:10', 'edr', 'equipo={PC} usuario={USR} abre {F}, que lanza wscript.exe', 1],
      ['11:21:40', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:443 descarga=640 KB', 1],
      ['11:23:00', 'edr', 'equipo={PC} consulta usuarios y servidores del dominio', 1],
      ['11:24:00', 'inventario', '{PC} puesto de atención sin claves de clientes; aislamiento permitido']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1189', 'T1204.002'],
    campos: [{ id: 'archivo', label: 'Archivo ejecutado', ok: ['{F}'] }, { id: 'equipo', label: 'Equipo afectado', ok: ['{PC}'] }],
    pistas: ['Los navegadores no se actualizan con un archivo .js.', '¿Qué empezó a consultar el equipo?'],
    explica: 'El sitio de noticias estaba comprometido y ofrecía una actualización falsa. El equipo ya explora el dominio, señal de que preparan el paso siguiente. Se aísla {PC} antes de que lleguen a un servidor.'
  },
  {
    id: 'BAN-2', ambito: 'banco', nivel: 2, dep: 'Capacitación interna', sev: 'alta', fuente: 'Proxy',
    titulo: 'Ciento cuarenta empleados en una página que imita al banco',
    resumen: 'Muchas personas del banco visitaron un sitio que imita el ingreso interno.',
    vars: { DOM: ['portal-empleados.example', 'beneficios-interno.example', 'recibo-digital.example'], EJ: ['SIMULACRO-14', 'SIMULACRO-17', 'SIMULACRO-22'], IP: 'ip' },
    logs: [
      ['10:00:00', 'correo', "envío a 600 empleados asunto='Nuevo recibo digital' enlace={DOM}"],
      ['10:30:00', 'proxy', 'visitas a {DOM}=140 desde equipos del banco', 1],
      ['10:32:00', 'inventario', '{DOM} e {IP} registrados por Seguridad del Banco para ejercicios', 1],
      ['10:33:00', 'tickets', '{EJ} simulacro de phishing aprobado: hoy 10:00, 600 destinatarios, dominio {DOM}', 1],
      ['10:35:00', 'proxy', '{DOM} no guarda contraseñas; redirige a un curso', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'ejercicio', label: 'Ejercicio aprobado', ok: ['{EJ}'] }, { id: 'dominio', label: 'Dominio usado', ok: ['{DOM}'] }],
    pistas: ['¿Quién registró el dominio?', 'Compará fecha, cantidad y dominio con lo aprobado.'],
    explica: 'Es un simulacro propio, aprobado en {EJ} con ese dominio y esa cantidad. Benigno. No conviene anunciarlo a los empleados que consultan: se agradece el reporte y se registra, porque avisar es justo lo que el ejercicio busca.'
  },
  {
    id: 'BAN-3', ambito: 'banco', nivel: 3, dep: 'Cuentas oficiales', sev: 'critica', fuente: 'Antifraude',
    titulo: 'Transferencias desde cuentas públicas a última hora',
    resumen: 'El control antifraude marcó varias transferencias a destinatarios nuevos.',
    vars: { TR: ['TRF-90112', 'TRF-90348', 'TRF-90577'], ATQ: 'ip', TEL: ['linea-reasignada-22', 'linea-reasignada-37', 'linea-reasignada-54'] },
    logs: [
      ['17:30:00', 'telefonía', '{TEL} del firmante pasó a otra tarjeta SIM hoy 16:50', 1],
      ['17:42:00', 'banca', 'login OK firmante ip={ATQ} segundo factor por SMS a {TEL}', 1],
      ['17:48:00', 'banca', 'lote {TR} a 5 destinatarios nuevos, en proceso de acreditación', 1],
      ['17:49:00', 'banca', 'el lote incluye fondos de cuentas de otros organismos', 1],
      ['17:50:00', 'inventario', 'frenar un lote: solo Antifraude, a pedido de N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: null, rep: 'provincia', mitre: ['T1657', 'T1078'],
    campos: [{ id: 'lote', label: 'Lote de transferencias', ok: ['{TR}'] }, { id: 'ip', label: 'IP que operó', ok: ['{ATQ}'] }],
    pistas: [], explica: 'Duplicaron la línea telefónica del firmante para recibir el código por SMS y vaciar cuentas públicas. El lote {TR} todavía puede frenarse, pero solo Antifraude puede hacerlo. Se escala por teléfono en el acto. El SMS no es un segundo factor adecuado para estas cuentas.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'BAN-4', ambito: 'banco', nivel: 1, dep: 'Banca electrónica', sev: 'alta', fuente: 'Reporte ciudadano',
    titulo: 'Un aviso de bloqueo con un enlace corto',
    resumen: 'Clientes recibieron un mensaje que imita al Banco.',
    vars: { DOM: ['chubut-bank-seguro.example', 'desbloquea-cuenta.example', 'token-clientes.example'], N: [12, 15, 19] },
    logs: [
      ['10:00:10', 'reportes', '{N} clientes: "Tu cuenta fue bloqueada, entrá en {DOM}"', 1],
      ['10:04:00', 'inventario', '{DOM} no es del Banco; creado ayer', 1],
      ['10:07:00', 'reportes', '3 clientes ingresaron su clave y su token', 1],
      ['10:10:00', 'inventario', 'bajas de sitios y freno de transferencias de clientes: N2 con Antifraude', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1684.001', 'T1566.002', 'T1583.001'],
    campos: [
      { id: 'd1', label: 'Sitio falso', ok: ['{DOM}'] },
      { id: 'd2', label: 'Clientes que avisaron', ok: ['{N}'] }
    ],
    pistas: ['Compará el sitio con el del Banco.', '¿Hay dinero de clientes en riesgo?'],
    explica: '{DOM} imita al Banco para robar claves y tokens, y tres clientes ya los entregaron. El freno de transferencias y la baja del sitio los maneja N2 con Antifraude. Se escala enseguida.'
  },
  {
    id: 'BAN-5', ambito: 'banco', nivel: 1, dep: 'Cajeros automáticos', sev: 'media', fuente: 'Monitoreo',
    titulo: 'Un cajero abierto a las seis de la mañana',
    resumen: 'Un cajero informó que se abrió su compartimiento.',
    vars: { CAJ: ['ATM-0117', 'ATM-0142', 'ATM-0168'], OT: ['OT-9102', 'OT-9137', 'OT-9176'], TR: ['transporte A', 'transporte B', 'transporte C'] },
    logs: [
      ['06:00:10', 'cajeros', '{CAJ} bóveda abierta; regla=apertura no prevista', 1],
      ['06:02:00', 'tickets', '{OT}: recarga de {CAJ}, 05:45 a 06:30, {TR}', 1],
      ['06:04:00', 'camaras', 'dos personas de {TR} con credencial, camión en la puerta', 1],
      ['06:12:00', 'cajeros', '{CAJ} cerrado; efectivo cargado = {OT}', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Cajero', ok: ['{CAJ}'] },
      { id: 'd2', label: 'Orden de recarga', ok: ['{OT}'] }
    ],
    pistas: ['¿Había una recarga prevista?', 'Mirá quién aparece en la cámara.'],
    explica: 'La bóveda se abrió de verdad para recargar {CAJ}, según {OT}. Coinciden horario, empresa y monto. Benigno.'
  },
  {
    id: 'BAN-6', ambito: 'banco', nivel: 2, dep: 'Banca empresa', sev: 'alta', fuente: 'Antifraude',
    titulo: 'Una empresa agrega un firmante nuevo',
    resumen: 'Se modificó el esquema de firmas de una cuenta de empresa.',
    vars: { EMP: ['EMPR-3310', 'EMPR-3358', 'EMPR-3391'], ATQ: 'ip', CU: ['firmante.nuevo1', 'firmante.nuevo4', 'firmante.nuevo7'] },
    logs: [
      ['11:00:10', 'banca', '{EMP} agrega a {CU} como firmante, ip={ATQ}, dispositivo nuevo', 1],
      ['11:03:00', 'banca', '{EMP} baja de dos firmas a una, 11:02', 1],
      ['11:05:00', 'banca', '{CU} registra 4 destinatarios nuevos; transferencias=0', 1],
      ['11:08:00', 'tickets', 'el tesorero de {EMP} recibió avisos y no reconoce los cambios', 1],
      ['11:10:00', 'inventario', 'N1 puede poner la banca de una empresa en "solo consulta"', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1098', 'T1078'],
    campos: [
      { id: 'd1', label: 'Empresa afectada', ok: ['{EMP}'] },
      { id: 'd2', label: 'Firmante agregado', ok: ['{CU}'] }
    ],
    pistas: ['¿Ya salió dinero o están preparando el terreno?', '¿Qué puede activar N1?'],
    explica: 'Desde {ATQ} agregaron a {CU} y redujeron las firmas de dos a una: preparan transferencias que aún no hicieron. N1 puede dejar a {EMP} en «solo consulta», y con eso se frena a tiempo. Después se revierten firmantes y destinatarios.'
  },
  {
    id: 'BAN-7', ambito: 'banco', nivel: 2, dep: 'Tarjetas', sev: 'media', fuente: 'Antifraude',
    titulo: 'Una tarjeta compra en dos continentes',
    resumen: 'La misma tarjeta se usó en lugares muy lejanos el mismo día.',
    vars: { TAR: ['TARJ-final-4410', 'TARJ-final-4482', 'TARJ-final-4497'], COM: ['TiendaMúsica', 'CineEnCasa', 'NubeFotos'], N: [14, 18, 22] },
    logs: [
      ['12:00:10', 'antifraude', '{TAR}: compra en Trelew 11:50 y en Irlanda 11:58; regla=viaje imposible', 1],
      ['12:03:00', 'tarjetas', 'la de Irlanda: "{COM}", suscripción mensual, sin tarjeta presente', 1],
      ['12:06:00', 'tarjetas', '{COM} cobra a {TAR} el mismo día de cada mes desde hace {N} meses', 1],
      ['12:09:00', 'tarjetas', 'la de Trelew: con chip y clave, comercio habitual']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Tarjeta', ok: ['{TAR}'] },
      { id: 'd2', label: 'Comercio del exterior', ok: ['{COM}'] }
    ],
    pistas: ['¿Hace falta viajar para pagar una suscripción?', 'Mirá los meses anteriores.'],
    explica: 'Nadie viajó: {COM} cobra una suscripción desde Irlanda todos los meses, hace {N}. La regla comparó una compra presencial con un débito automático. Falso positivo.'
  },
  {
    id: 'BAN-8', ambito: 'banco', nivel: 2, dep: 'Créditos', sev: 'alta', fuente: 'Auditoría',
    titulo: 'Préstamos otorgados en el almuerzo',
    resumen: 'Se aprobaron créditos personales con poca diferencia de tiempo.',
    vars: { USR: 'usr', PC: 'pc', N: [13, 16, 18], SUC: ['SUC-Trevelin', 'SUC-Sarmiento', 'SUC-Dolavon'] },
    logs: [
      ['13:00:10', 'creditos', '{USR} aprueba {N} préstamos en 25 minutos desde {PC}, {SUC}', 1],
      ['13:04:00', 'creditos', 'los {N} al límite que no exige segunda firma', 1],
      ['13:07:00', 'creditos', 'recibos de sueldo adjuntos: mismo archivo, cambia solo el nombre', 1],
      ['13:10:00', 'creditos', 'acreditación automática 15:00', 1],
      ['13:13:00', 'inventario', 'detener acreditaciones y tratar al agente: N2 con Auditoría Interna', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1657', 'T1565.001'],
    campos: [
      { id: 'd1', label: 'Cuenta que aprobó', ok: ['{USR}'] },
      { id: 'd2', label: 'Préstamos aprobados', ok: ['{N}'] }
    ],
    pistas: ['¿Por qué justo ese monto?', 'Abrí los recibos y comparalos.'],
    explica: '{USR} aprobó {N} préstamos con el mismo recibo retocado y siempre por debajo del monto que pide otra firma. A las 15:00 se acreditan solos. Hay dinero por salir y una posible conducta interna: se escala con la lista.'
  },
  {
    id: 'BAN-9', ambito: 'banco', nivel: 3, dep: 'Cajeros automáticos', sev: 'critica', fuente: 'SIEM',
    titulo: 'Tres cajeros entregan billetes de más',
    resumen: 'La cantidad de efectivo no coincide con las extracciones.',
    vars: { CAJ: ['ATM-0203', 'ATM-0219', 'ATM-0244'], ATQ: 'ip', F: ['dispensa.exe', 'xfs_test.exe', 'cashsvc.exe'], N: [3, 4, 5] },
    logs: [
      ['02:00:00', 'tickets', 'mantenimiento de software de cajeros: el domingo próximo'],
      ['02:10:10', 'cajeros', '{CAJ} entrega 40 billetes sin tarjeta, 02:06', 1],
      ['02:12:00', 'edr', '{CAJ} proceso={F} firma=ninguna, copiado por la red desde el servidor de distribución', 1],
      ['02:15:00', 'cajeros', '{F} presente en {N} cajeros; en los demás, no', 1],
      ['02:18:00', 'firewall', 'servidor de distribución con sesión abierta de {ATQ}', 1],
      ['02:20:00', 'camaras', 'una persona con capucha frente a {CAJ}'],
      ['02:23:00', 'inventario', 'N1 puede poner cajeros fuera de servicio y aislar el servidor de distribución', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1072', 'T1657'],
    campos: [
      { id: 'd1', label: 'Primer cajero afectado', ok: ['{CAJ}'] },
      { id: 'd2', label: 'Programa que entrega el dinero', ok: ['{F}'] },
      { id: 'd3', label: 'Cajeros con el programa', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'No forzaron el cajero: le dieron una orden. {F} llegó por el servidor que actualiza a todos, controlado desde {ATQ}. Hay dinero saliendo ahora, pero el inventario permite actuar: se ponen fuera de servicio los {N} cajeros y se aísla el servidor de distribución. Aislar solo {CAJ} dejaría a los demás listos para vaciarse.'
  },
  {
    id: 'BAN-10', ambito: 'banco', nivel: 3, dep: 'Cumplimiento', sev: 'alta', fuente: 'Antifraude',
    titulo: 'El productor que vendió toda la lana en un día',
    resumen: 'Una cuenta con poco movimiento recibió muchos depósitos.',
    vars: { CTA: ['CTA-final-6614', 'CTA-final-6652', 'CTA-final-6689'], N: [38, 42, 47], ACO: ['Acopio del Valle', 'Lanas Meseta', 'Barraca Sur'], LIQ: ['LIQ-7731', 'LIQ-7768', 'LIQ-7795'] },
    logs: [
      ['14:00:10', 'antifraude', '{CTA} recibe {N} depósitos en 4 horas; promedio habitual 2 por mes', 1],
      ['14:02:00', 'antifraude', 'regla=cuenta puente severidad=alta'],
      ['14:06:00', 'cuentas', 'titular: cooperativa ganadera, 41 socios o más, 18 años de antigüedad', 1],
      ['14:09:00', 'cuentas', 'depósitos de {ACO}, con referencia {LIQ} y un número de fardo cada uno', 1],
      ['14:13:00', 'cumplimiento', '{LIQ}: remate anual de lana, facturas presentadas ayer', 1],
      ['14:16:00', 'cuentas', 'salidas: a socios registrados, montos según fardos', 1],
      ['14:20:00', 'cuentas', 'el año pasado, misma semana: 44 depósitos']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Cuenta observada', ok: ['{CTA}'] },
      { id: 'd2', label: 'Liquidación', ok: ['{LIQ}'] },
      { id: 'd3', label: 'Depósitos recibidos', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'Muchos depósitos y salidas rápidas es la forma de una cuenta puente. Pero la titular es una cooperativa con años de antigüedad, {LIQ} documenta el remate anual, las salidas van a socios y el año pasado pasó lo mismo. El movimiento es real y está justificado: benigno.'
  },
  {
    id: 'BAN-11', ambito: 'banco', nivel: 3, dep: 'Tesorería del Banco', sev: 'critica', fuente: 'SIEM',
    titulo: 'La transferencia que esperó catorce días',
    resumen: 'Se programó un pago grande con mucha anticipación.',
    vars: { TRF: ['TRF-91120', 'TRF-91164', 'TRF-91187'], USR: 'usr', PC: 'pc', ATQ: 'ip', IMP: [380000000, 412000000, 365000000] },
    logs: [
      ['15:00:00', 'tesoreria', 'pagos programados con anticipación: práctica habitual'],
      ['15:10:10', 'tesoreria', '{TRF} por {IMP}, cargada hace 14 días, sale hoy 16:00, descripción "ajuste"', 1],
      ['15:12:00', 'tesoreria', 'cargada con la cuenta de {USR} desde {PC}, aprobada por la misma sesión', 1],
      ['15:15:00', 'edr', '{PC} acceso remoto oculto de {ATQ} hace 14 días; borró sus programas después', 1],
      ['15:18:00', 'edr', '{PC} hoy: limpio'],
      ['15:20:00', 'tesoreria', 'regla de dos personas desactivada durante 4 minutos aquel día', 1],
      ['15:24:00', 'inventario', 'sistema de pagos crítico: frenar {TRF} es de N2 con Tesorería', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1657', 'T1078'],
    campos: [
      { id: 'd1', label: 'Transferencia programada', ok: ['{TRF}'] },
      { id: 'd2', label: 'Equipo usado hace 14 días', ok: ['{PC}'] },
      { id: 'd3', label: 'IP del acceso remoto', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: 'Hoy {PC} está limpio porque el trabajo ya estaba hecho. Hace 14 días, desde {ATQ}, apagaron por cuatro minutos la regla de dos personas y dejaron {TRF} programada. Aislar el equipo ahora no cambia nada: el pago sale a las 16:00. Se escala por teléfono con el número de transferencia, que es lo único que importa en la próxima media hora.'
  },
  {
    id: 'BAN-12', ambito: 'banco', nivel: 3, dep: 'Cuentas oficiales', sev: 'critica', fuente: 'SIEM',
    titulo: 'El token que aprobó sin que nadie lo toque',
    resumen: 'Se validaron operaciones con dispositivos que estaban guardados.',
    vars: { N: [7, 9, 11], ATQ: 'ip', LOT: ['LOTE-TK-04', 'LOTE-TK-06', 'LOTE-TK-09'], USR: 'usr' },
    logs: [
      ['18:00:00', 'tickets', 'recambio de tokens por vencimiento: en curso, sin novedades'],
      ['18:10:10', 'banca', '{N} operaciones aprobadas con tokens de {LOT}; los tokens están en la caja fuerte', 1],
      ['18:13:00', 'inventario', '{LOT}: archivo de semillas recibido por correo hace 2 meses por {USR}, sin cifrar', 1],
      ['18:16:00', 'correo', 'buzón de {USR} leído desde ip={ATQ} aquella semana', 1],
      ['18:19:00', 'banca', 'operaciones de cuentas de varios clientes, entre ellos otros organismos: Salud, Educación e ISSyS', 1],
      ['18:22:00', 'banca', 'estado de las {N}: en espera hasta 20:00 por control de monto'],
      ['18:25:00', 'inventario', 'anular {LOT} deja a 300 clientes sin token: decide N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1111', 'T1552.001'],
    campos: [
      { id: 'd1', label: 'Lote de tokens comprometido', ok: ['{LOT}'] },
      { id: 'd2', label: 'Operaciones aprobadas', ok: ['{N}'] },
      { id: 'd3', label: 'Persona que recibió las semillas', ok: ['{USR}'] }
    ],
    pistas: [],
    explica: 'Un token puede copiarse si alguien tiene su semilla, y las de {LOT} viajaron por correo sin cifrar. Quien leyó el buzón de {USR} desde {ATQ} fabrica códigos válidos. Hay {N} operaciones en espera hasta las 20:00, de varios organismos. Anular el lote afecta a 300 clientes: se escala para frenar esas operaciones primero y reemplazar el lote después.'
  }
);
