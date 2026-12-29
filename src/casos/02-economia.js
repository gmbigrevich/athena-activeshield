/* Ministerio de Economía (escenarios ficticios) */
CASOS.push(
  {
    id: 'ECO-1', ambito: 'economia', nivel: 1, dep: 'Recaudación', sev: 'alta', fuente: 'Proxy',
    titulo: 'Un agente ingresó su clave en una página parecida a la oficial',
    resumen: 'El proxy registró el envío de un formulario a un dominio creado hace tres días.',
    vars: { USR: 'usr', ATQ: 'ip', DOM: ['rentas-provincia.example', 'mi-recaudacion.example', 'recaudacion-ingreso.example'] },
    logs: [
      ['09:12:04', 'correo', "entregado de=soporte@{DOM} para={USR} asunto='Su clave vence hoy' spf=fail"],
      ['09:15:37', 'proxy', 'usuario={USR} POST https://{DOM}/ingreso 200 dominio_creado=hace 3 días', 1],
      ['09:21:18', 'identidad', 'login OK usuario={USR} ip={ATQ} pais=desconocido mfa=no_requerido app=Correo', 1],
      ['09:24:50', 'correo', 'usuario={USR} ip={ATQ} descarga de 340 mensajes con constancias de CUIT y domicilio', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1566.002', 'T1078'],
    campos: [
      { id: 'cuenta', label: 'Cuenta comprometida', ok: ['{USR}'] },
      { id: 'ip', label: 'IP desde donde entró el atacante', ok: ['{ATQ}'] }
    ],
    pistas: ['Después del formulario, revisá los inicios de sesión de esa misma persona.', 'Si alguien más está usando la cuenta, el playbook te autoriza a bloquearla.'],
    explica: 'El agente entregó su clave y seis minutos después alguien entró desde {ATQ} y bajó mensajes con datos de contribuyentes. Se bloquea la cuenta y se cierran las sesiones. El efecto quedó dentro del organismo: se contiene ahí y se reporta a la ATI.'
  },
  {
    id: 'ECO-2', ambito: 'economia', nivel: 2, dep: 'Recaudación', sev: 'media', fuente: 'WAF',
    titulo: 'Posible inyección SQL en el alta de contribuyentes',
    resumen: 'El WAF detectó la firma UNION SELECT en el formulario de inscripción.',
    vars: { IP: 'ip', RS: ['UNION SELECTA SRL', 'UNION SELECTOS SA', 'UNION SELECTIVA SAS'], TR: ['TR-88214', 'TR-90377', 'TR-91542'] },
    logs: [
      ['11:03:20', 'waf', 'regla=sqli-union-select accion=solo_alerta POST /inscripcion ip={IP} campo=razon_social', 1],
      ['11:03:20', 'web', '{IP} POST /inscripcion 200 razon_social="{RS}" tramite={TR}', 1],
      ['11:03:21', 'base', 'INSERT parametrizado tabla=contribuyentes filas=1 tramite={TR} errores=0', 1],
      ['11:05:02', 'web', '{IP} GET /inscripcion/constancia?tramite={TR} 200']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'texto', label: 'Razón social que disparó la regla', ok: ['{RS}'] },
      { id: 'tramite', label: 'Número de trámite', ok: ['{TR}'] }
    ],
    pistas: ['Leé el valor completo del campo, no solo la firma.', 'Fijate qué recibió la base de datos: ¿una consulta alterada o un alta normal?'],
    explica: 'La empresa se llama «{RS}» y la firma busca «UNION SELECT» sin mirar dónde termina la palabra. La base recibió un alta parametrizada normal. La regla se equivocó: falso positivo, con propuesta de ajustar la firma a palabra completa.'
  },
  {
    id: 'ECO-3', ambito: 'economia', nivel: 3, dep: 'Liquidación de haberes', sev: 'media', fuente: 'Base de datos',
    titulo: 'La cuenta de liquidaciones trabaja fuera de hora',
    resumen: 'La cuenta de servicio que arma los pagos se conectó en un horario inusual.',
    vars: { PC: 'pc', LOTE: ['L-7741', 'L-7806', 'L-7852'], N: [37, 42, 58] },
    logs: [
      ['22:10:00', 'inventario', 'svc_liquida se usa solo desde SRV-PAGOS01, diario 04:00-05:00', 1],
      ['23:41:19', 'identidad', 'login OK usuario=svc_liquida tipo=interactivo equipo={PC}', 1],
      ['23:47:33', 'base', 'usuario=svc_liquida equipo={PC} UPDATE agentes SET cbu filas={N} lote={LOTE}', 1],
      ['23:49:02', 'tickets', 'sin cambios aprobados para svc_liquida ni para lote {LOTE}', 1],
      ['23:50:00', 'inventario', 'svc_liquida CRÍTICA: paga a todos los organismos; bloquearla detiene los haberes. Decide N2 con Operaciones', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'provincia', mitre: ['T1078', 'T1565.001'],
    campos: [
      { id: 'equipo', label: 'Equipo desde donde se usó la cuenta', ok: ['{PC}'] },
      { id: 'lote', label: 'Lote de pagos alterado', ok: ['{LOTE}'] }
    ],
    pistas: [], explica: 'Una cuenta de servicio no inicia sesión interactiva desde un puesto de trabajo, y nadie autorizó cambiar {N} CBU. Es un compromiso, pero bloquear svc_liquida frena el pago de haberes: el inventario deja esa decisión en N2. Se escala con urgencia, indicando el lote {LOTE} para que lo retengan. Como paga a toda la administración, el alcance es de varios organismos y así se reporta a la ATI.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'ECO-4', ambito: 'economia', nivel: 1, dep: 'Tesorería', sev: 'media', fuente: 'Correo',
    titulo: 'Una factura con el nombre de un proveedor conocido',
    resumen: 'El filtro retuvo un correo con un enlace a una factura.',
    vars: { USR: 'usr', DOM: ['facturas-insumos.example', 'proveedor-digital.example', 'cobros-express.example'] },
    logs: [
      ['10:01:20', 'correo', "retenido de=cobranzas@{DOM} para={USR} asunto='Factura vencida' spf=fail enlace=https://{DOM}/pagar", 1],
      ['10:01:21', 'correo', 'acción=cuarentena entregado=no', 1],
      ['10:20:00', 'proxy', 'búsqueda de {DOM}: 0 visitas en toda la red', 1],
      ['10:25:00', 'correo', 'búsqueda por remitente: 1 solo mensaje']
    ],
    veredicto: 'vp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['T1566.002'],
    campos: [
      { id: 'd1', label: 'Dominio del enlace', ok: ['{DOM}'] },
      { id: 'd2', label: 'Cuenta que era el objetivo', ok: ['{USR}'] }
    ],
    pistas: ['Fijate si el mensaje llegó a la persona.', 'Si nadie visitó el enlace, no hay nada que contener.'],
    explica: 'El correo era un intento de phishing, pero quedó en cuarentena y nadie visitó {DOM}. Es verdadero positivo sin efecto: se cierra y se documenta en el registro semanal.'
  },
  {
    id: 'ECO-5', ambito: 'economia', nivel: 1, dep: 'Presupuesto', sev: 'alta', fuente: 'EDR',
    titulo: 'Una macro en la planilla del presupuesto',
    resumen: 'El EDR detectó una planilla que ejecuta código al abrirse.',
    vars: { USR: 'usr', F: ['presupuesto_2027.xlsm', 'proyeccion_gastos.xlsm', 'partidas_anual.xlsm'] },
    logs: [
      ['11:30:02', 'edr', 'equipo=PC-PRESU-01 usuario={USR} excel.exe abre {F} macro=sí firma=válida "Presupuesto Provincial"', 1],
      ['11:30:05', 'edr', '{F} acciones: suma hojas y ordena columnas; sin conexiones ni procesos nuevos', 1],
      ['11:35:00', 'inventario', '{F} es una planilla oficial del área, publicada en el repositorio interno con la misma huella', 1],
      ['11:40:00', 'firewall', 'sin tráfico fuera de lo habitual desde PC-PRESU-01']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Planilla que tiene la macro', ok: ['{F}'] },
      { id: 'd2', label: 'Cuenta que la abrió', ok: ['{USR}'] }
    ],
    pistas: ['Una macro no es mala por sí sola: mirá qué hizo.', 'Compará la firma y la huella con lo que dice el inventario.'],
    explica: 'La macro existe y se ejecutó, tal como dice la regla. Pero {F} está firmada por el área, coincide con la versión oficial y solo ordena columnas. Actividad autorizada: benigno.'
  },
  {
    id: 'ECO-6', ambito: 'economia', nivel: 2, dep: 'Recaudación', sev: 'alta', fuente: 'Portal',
    titulo: 'Un contribuyente consulta deudas ajenas',
    resumen: 'Una sola sesión pidió miles de constancias de deuda.',
    vars: { IP: 'ip', CU: ['CONT-88120', 'CONT-90412', 'CONT-91277'], N: [3180, 2744, 4015] },
    logs: [
      ['01:10:12', 'portal', 'sesión de {CU} ip={IP} GET /deuda?cuenta=... pedidos={N} cuentas_distintas={N} en 40m', 1],
      ['01:11:00', 'portal', 'respuestas=200 con nombre, CUIT y deuda de otros contribuyentes', 1],
      ['01:20:30', 'waf', 'acción=solo_alerta motivo=ritmo alto'],
      ['01:25:00', 'inventario', 'N1 puede suspender sesiones y bloquear direcciones en el portal', 1],
      ['01:26:10', 'portal', '{CU} registrada hace 2 días con correo temporal']
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1190'],
    campos: [
      { id: 'd1', label: 'Cuenta usada para consultar', ok: ['{CU}'] },
      { id: 'd2', label: 'Consultas realizadas', ok: ['{N}'] }
    ],
    pistas: ['¿La cuenta veía sus propias deudas o las de otras personas?', 'Mirá qué puede hacer el nivel 1 en el portal.'],
    explica: '{CU} aprovechó que el portal no controla de quién es cada deuda y bajó datos de {N} contribuyentes. Se suspende la cuenta y se bloquea {IP}. La falla sigue abierta, así que el ticket también pide corregirla.'
  },
  {
    id: 'ECO-7', ambito: 'economia', nivel: 2, dep: 'Contaduría', sev: 'media', fuente: 'Auditoría',
    titulo: 'Asientos contables anulados en cadena',
    resumen: 'Una cuenta anuló decenas de asientos en pocos minutos.',
    vars: { USR: 'usr', PC: 'pc', RES: ['RES-0412', 'RES-0438', 'RES-0455'], N: [64, 71, 58] },
    logs: [
      ['16:05:00', 'contable', 'usuario={USR} equipo={PC} anula {N} asientos en 9m', 1],
      ['16:06:12', 'contable', '{N} asientos nuevos con igual importe y partida corregida', 1],
      ['16:10:00', 'tickets', '{RES} ordena reclasificar {N} asientos por error de partida; responsable {USR}; plazo hoy', 1],
      ['16:12:00', 'contable', 'saldo general antes y después: idéntico'],
      ['16:15:00', 'identidad', '{USR} equipo={PC} sesión habitual mfa=ok']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Resolución que lo ordena', ok: ['{RES}'] },
      { id: 'd2', label: 'Asientos anulados', ok: ['{N}'] }
    ],
    pistas: ['Fijate si a cada anulación le sigue un asiento nuevo.', 'Compará el total antes y después.'],
    explica: 'Se anularon {N} asientos, pero cada uno volvió a cargarse con la partida correcta y el saldo no cambió. {RES} pide exactamente eso, a esa persona y para hoy. Es benigno.'
  },
  {
    id: 'ECO-8', ambito: 'economia', nivel: 2, dep: 'Crédito público', sev: 'alta', fuente: 'Identidad',
    titulo: 'Una sesión abierta que cambió de lugar',
    resumen: 'Una misma sesión se usó desde dos direcciones sin volver a pedir la clave.',
    vars: { USR: 'usr', PC: 'pc', ATQ: 'ip', DOM: ['bonos-acceso.example', 'deuda-publica.example', 'mercado-bonos.example'] },
    logs: [
      ['12:10:05', 'correo', "entregado de=mesa@{DOM} para={USR} asunto='Informe de vencimientos' spf=pass"],
      ['12:14:30', 'proxy', 'usuario={USR} equipo={PC} GET https://{DOM}/informe 200 redirige al ingreso institucional', 1],
      ['12:15:10', 'identidad', 'login OK usuario={USR} mfa=ok'],
      ['12:21:44', 'identidad', 'sesión de {USR} reutilizada desde ip={ATQ} sin nuevo ingreso ni mfa', 1],
      ['12:26:00', 'nube', 'usuario={USR} ip={ATQ} descarga 18 documentos de renegociación de deuda', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1557', 'T1539'],
    campos: [
      { id: 'd1', label: 'Sitio que hizo de intermediario', ok: ['{DOM}'] },
      { id: 'd2', label: 'IP que reutilizó la sesión', ok: ['{ATQ}'] }
    ],
    pistas: ['El segundo factor funcionó: entonces, ¿qué se llevaron?', 'Un sitio puede ponerse en el medio y pasar los datos al sitio real.'],
    explica: '{DOM} se puso entre la persona y el ingreso real. El segundo factor fue correcto, pero el sitio copió la sesión ya abierta y la usó desde {ATQ}. Cambiar la clave no alcanza: hay que cerrar todas las sesiones de {USR}.'
  },
  {
    id: 'ECO-9', ambito: 'economia', nivel: 3, dep: 'Tesorería', sev: 'alta', fuente: 'Banca electrónica',
    titulo: 'El mismo pago, dos veces',
    resumen: 'Se emitieron dos órdenes de pago iguales con minutos de diferencia.',
    vars: { OP: ['OP-55120', 'OP-55188', 'OP-55243'], USR: 'usr', PRV: ['Áridos del Valle SRL', 'Transporte Meseta SA', 'Insumos del Golfo SRL'] },
    logs: [
      ['13:02:10', 'tesoreria', 'usuario={USR} emite {OP} beneficiario="{PRV}" importe=8450000', 1],
      ['13:02:12', 'banca', 'error=tiempo de espera agotado; reintento automático'],
      ['13:02:44', 'tesoreria', 'segunda emisión {OP} beneficiario="{PRV}" importe=8450000 misma referencia interna', 1],
      ['13:03:00', 'banca', 'control de duplicados: segunda orden RECHAZADA; pagos acreditados=1', 1],
      ['13:20:00', 'proveedores', 'CBU de "{PRV}" sin cambios desde 2024'],
      ['13:25:00', 'inventario', 'reintento automático de banca activo desde 2025, cambio aprobado', 1],
      ['13:30:00', 'tickets', '{USR} pregunta por qué ve dos órdenes en pantalla']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Orden de pago observada', ok: ['{OP}'] },
      { id: 'd2', label: 'Beneficiario', ok: ['{PRV}'] },
      { id: 'd3', label: 'Cuenta que emitió la orden', ok: ['{USR}'] }
    ],
    pistas: [],
    explica: 'La regla afirma que hubo un pago duplicado, y no lo hubo: el sistema reintentó por una demora y el banco rechazó la segunda orden. El CBU de {PRV} no cambió y se acreditó un solo pago. Falso positivo. La regla debería mirar pagos acreditados y no órdenes emitidas.'
  },
  {
    id: 'ECO-10', ambito: 'economia', nivel: 3, dep: 'Liquidación de haberes', sev: 'critica', fuente: 'Base de datos',
    titulo: 'Un respaldo que se restauró en otro lugar',
    resumen: 'Apareció una copia de la base de haberes en un servidor de pruebas.',
    vars: { USR: 'usr', PC: 'pc', SRV: ['SRV-PRUEBAS02', 'SRV-PRUEBAS05', 'SRV-PRUEBAS07'], CHG: ['CHG-6120', 'CHG-6158', 'CHG-6203'] },
    logs: [
      ['20:05:00', 'tickets', '{CHG} aprueba restaurar haberes en {SRV} con datos ANONIMIZADOS, responsable {USR}', 1],
      ['20:40:18', 'base', '{SRV} restauración completa de haberes por {USR}', 1],
      ['20:41:00', 'base', '{SRV} tabla agentes: DNI y CBU legibles, anonimizado=no filas=61240', 1],
      ['20:55:12', 'firewall', '{SRV} puerto 1433 accesible desde la red de invitados', 1],
      ['21:10:40', 'base', '{SRV} lectura de agentes desde {PC} usuario=sa filas=61240', 1],
      ['21:15:00', 'inventario', '{SRV} alberga pruebas de otros organismos: apagarlo o aislarlo lo decide N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'provincia', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Servidor con la copia', ok: ['{SRV}'] },
      { id: 'd2', label: 'Cambio que se cumplió a medias', ok: ['{CHG}'] },
      { id: 'd3', label: 'Equipo que leyó la tabla completa', ok: ['{PC}'] }
    ],
    pistas: [],
    explica: '{CHG} existe, pero exigía datos anonimizados y se restauraron 61.240 registros reales en un servidor abierto a la red de invitados. Después {PC} leyó todo. La autorización no cubre lo que pasó. {SRV} lo usan otros organismos, así que la medida es de N2. Una exposición por error también es un incidente.'
  },
  {
    id: 'ECO-11', ambito: 'economia', nivel: 3, dep: 'Compras centralizadas', sev: 'alta', fuente: 'Correo',
    titulo: 'Una cotización que cambia en el camino',
    resumen: 'Un proveedor asegura que recibió instrucciones que nadie envió.',
    vars: { USR: 'usr', ATQ: 'ip', REG: ['Archivo 2019', 'Temas varios', 'Fuentes RSS'], EXP: ['EX-2026-7740', 'EX-2026-7781', 'EX-2026-7802'] },
    logs: [
      ['09:10:00', 'tickets', 'proveedor de {EXP} recibió de {USR} un pedido de cambio de cuenta de cobro; {USR} niega haberlo escrito', 1],
      ['09:22:31', 'correo', '{USR} regla oculta: respuestas de proveedores van a "{REG}" y se marcan leídas; creada hace 6 días', 1],
      ['09:23:10', 'identidad', '{USR} acceso por protocolo antiguo IMAP desde {ATQ}, 6 días seguidos, mfa=no aplica', 1],
      ['09:25:00', 'correo', 'enviados desde {ATQ}: 11 respuestas en hilos reales de compras'],
      ['09:30:00', 'identidad', '{USR} ingreso web habitual con mfa=ok desde su equipo'],
      ['09:33:00', 'inventario', 'el buzón de {USR} no es crítico: N1 puede bloquearlo y cerrar sesiones', 1],
      ['09:40:00', 'tesoreria', 'sin pagos emitidos con la cuenta nueva']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1564.008', 'T1078'],
    campos: [
      { id: 'd1', label: 'Cuenta tomada', ok: ['{USR}'] },
      { id: 'd2', label: 'IP que usa el buzón', ok: ['{ATQ}'] },
      { id: 'd3', label: 'Carpeta donde escondían las respuestas', ok: ['{REG}'] }
    ],
    pistas: [],
    explica: 'Hace seis días que alguien lee y responde como {USR} desde {ATQ}. Entró por un protocolo antiguo que no pide segundo factor y escondió las respuestas en «{REG}». Todavía no salió ningún pago, así que la prioridad es cortar el acceso: bloquear la cuenta, cerrar sesiones y borrar la regla.'
  },
  {
    id: 'ECO-12', ambito: 'economia', nivel: 3, dep: 'Recaudación', sev: 'critica', fuente: 'SIEM',
    titulo: 'Un cierre de ejercicio con demasiadas señales',
    resumen: 'Coincidieron un pico de consultas, un cambio de permisos y una tarea nueva.',
    vars: { USR: 'usr', PC: 'pc', GR: ['Operadores_Fiscal', 'Lectura_Total', 'Soporte_Rentas'], TA: ['cierre_aux', 'ajuste_fin', 'concilia_b'] },
    logs: [
      ['23:01:00', 'tickets', 'CHG-6410 cierre de ejercicio: pico de consultas esperado de 22:00 a 02:00, usuario svc_cierre'],
      ['23:05:10', 'base', 'svc_cierre lee 1.200.000 filas desde SRV-CIERRE'],
      ['23:18:22', 'directorio', '{USR} agrega su propia cuenta al grupo {GR}', 1],
      ['23:26:40', 'base', 'tarea nueva "{TA}" creada por {USR} desde {PC}: condona intereses en 14 cuentas', 1],
      ['23:27:05', 'base', 'auditoría de la tabla intereses desactivada por {USR} durante 6m', 1],
      ['23:40:00', 'tickets', 'CHG-6410 no incluye cambios de grupos, tareas nuevas ni condonaciones', 1],
      ['23:45:00', 'inventario', '{USR} administra la base de recaudación: posible falta de un agente, preservar y escalar a N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1098', 'T1565.001'],
    campos: [
      { id: 'd1', label: 'Cuenta que se dio permisos', ok: ['{USR}'] },
      { id: 'd2', label: 'Tarea agregada', ok: ['{TA}'] },
      { id: 'd3', label: 'Grupo usado', ok: ['{GR}'] }
    ],
    pistas: [],
    explica: 'El pico de consultas es el cierre autorizado y sirve de pantalla. Aparte, {USR} se sumó a {GR}, creó «{TA}» para condonar intereses y apagó la auditoría unos minutos. {USR} administra la base: bloquear la cuenta lo pondría sobre aviso y puede borrar rastros. Se preserva la evidencia y se escala.'
  }
);
