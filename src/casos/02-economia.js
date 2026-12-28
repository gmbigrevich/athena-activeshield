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
