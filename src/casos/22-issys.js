/* Instituto de Seguridad Social y Seguros (ISSyS) (escenarios ficticios) */
CASOS.push(
  {
    id: 'ISS-1', ambito: 'issys', nivel: 1, dep: 'Autorizaciones médicas', sev: 'alta', fuente: 'Correo',
    titulo: 'Una regla de correo que nadie recuerda haber creado',
    resumen: 'El correo de una cuenta del instituto se copia solo hacia una casilla externa.',
    vars: { USR: 'usr', ATQ: 'ip', DOM: ['archivo-copias.example', 'buzon-espejo.example', 'respaldo-correo.example'] },
    logs: [
      ['07:20:11', 'identidad', 'login OK usuario={USR} ip={ATQ} dispositivo=nuevo mfa=no', 1],
      ['07:22:40', 'correo', 'usuario={USR} ip={ATQ} regla nueva: reenviar todo a copia@{DOM}', 1],
      ['09:10:00', 'correo', 'reenviados=86 a {DOM}, con diagnósticos y DNI de afiliados', 1],
      ['09:12:00', 'tickets', '{USR} informa que no creó reglas ni cambió de equipo'],
      ['09:13:00', 'inventario', 'cuenta {USR} común; N1 puede bloquearla y quitar reglas']
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1114.003', 'T1078'],
    campos: [{ id: 'cuenta', label: 'Cuenta afectada', ok: ['{USR}'] }, { id: 'destino', label: 'Dominio que recibe las copias', ok: ['{DOM}'] }],
    pistas: ['¿Desde dónde se creó la regla?', 'Cambiar la clave no borra la regla.'],
    explica: 'Entraron desde {ATQ} y dejaron una regla que copia todo a {DOM}. Se bloquea la cuenta y se elimina la regla: si solo se cambia la clave, los datos médicos siguen saliendo.'
  },
  {
    id: 'ISS-2', ambito: 'issys', nivel: 2, dep: 'Pago de jubilaciones', sev: 'alta', fuente: 'DLP',
    titulo: 'Miles de jubilados en un archivo que sale a la red',
    resumen: 'Un proceso envió a un destino externo el padrón de haberes completo.',
    vars: { IP: 'ip', LOTE: ['HAB-1107', 'HAB-1131', 'HAB-1158'], N: [18240, 18612, 18975] },
    logs: [
      ['04:30:00', 'dlp', 'cuenta=svc_haberes envía {LOTE}.enc filas={N} destino={IP} por SFTP', 1],
      ['04:31:00', 'inventario', '{IP} servidor del banco pagador, canal cifrado con certificado válido', 1],
      ['04:32:00', 'tickets', '{LOTE} liquidación mensual aprobada, envío previsto hoy 04:30 filas={N}', 1],
      ['04:35:00', 'inventario', 'svc_haberes corre en SRV-HABERES, su equipo habitual', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'lote', label: 'Lote enviado', ok: ['{LOTE}'] }, { id: 'destino', label: 'IP de destino', ok: ['{IP}'] }],
    pistas: ['¿De quién es el servidor que recibe el archivo?', 'Compará cantidad de filas, horario y cuenta con lo aprobado.'],
    explica: 'Es el envío mensual al banco: coinciden el lote, la cantidad, el destino, la hora y la cuenta. Son datos personales, pero no están afectados: viajan cifrados a quien debe recibirlos. Benigno.'
  },
  {
    id: 'ISS-3', ambito: 'issys', nivel: 3, dep: 'Altas y bajas de beneficios', sev: 'media', fuente: 'Auditoría',
    titulo: 'Beneficios que vuelven a la vida',
    resumen: 'La auditoría encontró beneficios dados de baja por fallecimiento que se reactivaron.',
    vars: { USR: 'usr', N: [12, 16, 21], CTA: ['CBU-final-4471', 'CBU-final-5823', 'CBU-final-7096'] },
    logs: [
      ['19:05:00', 'previsional', 'usuario={USR} reactiva {N} beneficios con baja por fallecimiento', 1],
      ['19:08:00', 'previsional', 'usuario={USR} cambia los {N} beneficios a una misma cuenta {CTA}', 1],
      ['19:09:00', 'identidad', '{USR} equipo habitual mfa=ok'],
      ['19:10:00', 'tickets', 'sin expedientes de rehabilitación para esos beneficios', 1],
      ['19:12:00', 'agenda', 'próximo pago en 2 días; retenerlo requiere a N2 y Contabilidad', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1565.001'],
    campos: [{ id: 'cuenta', label: 'Usuario que los reactivó', ok: ['{USR}'] }, { id: 'cbu', label: 'Cuenta bancaria común', ok: ['{CTA}'] }],
    pistas: [], explica: '{N} beneficios de personas fallecidas apuntan a la misma cuenta {CTA}. Todo indica fraude con un acceso legítimo. Hay un agente posiblemente involucrado y dinero por salir: se preserva la evidencia y se escala, sin avisarle.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'ISS-4', ambito: 'issys', nivel: 1, dep: 'Atención al afiliado', sev: 'alta', fuente: 'Reporte ciudadano',
    titulo: 'Un mensaje avisa que se suspende la jubilación',
    resumen: 'Afiliados consultaron por un mensaje que pide datos bancarios.',
    vars: { DOM: ['issys-turnos.example', 'jubilados-chubut.example', 'haberes-ya.example'], N: [9, 13, 16] },
    logs: [
      ['09:00:10', 'reportes', '{N} afiliados recibieron: "Tu jubilación se suspende, validá en {DOM}"', 1],
      ['09:04:00', 'inventario', '{DOM} no pertenece al Instituto; creado hace 2 días', 1],
      ['09:08:00', 'reportes', '2 afiliados cargaron su tarjeta', 1],
      ['09:12:00', 'inventario', 'la baja del sitio y el aviso público los gestiona N2 con Comunicación', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1684.001', 'T1566.002', 'T1583.001'],
    campos: [
      { id: 'd1', label: 'Sitio falso', ok: ['{DOM}'] },
      { id: 'd2', label: 'Afiliados que avisaron', ok: ['{N}'] }
    ],
    pistas: ['Compará el sitio con los del Instituto.', '¿Hay un equipo propio para aislar?'],
    explica: '{DOM} se hace pasar por el Instituto para robar datos a jubilados, y dos ya cayeron. No hay nada interno que contener. Se escala para pedir la baja y avisar por los canales oficiales.'
  },
  {
    id: 'ISS-5', ambito: 'issys', nivel: 1, dep: 'Farmacias adheridas', sev: 'media', fuente: 'Portal',
    titulo: 'Una farmacia pide lo mismo treinta veces',
    resumen: 'Se repitió el mismo pedido de autorización muchas veces.',
    vars: { FAR: ['FARM-118', 'FARM-134', 'FARM-157'], REC: ['REC-60112', 'REC-60148', 'REC-60193'], N: [30, 34, 38] },
    logs: [
      ['10:00:10', 'autorizaciones', '{FAR} envía {REC} {N} veces en 3 minutos; regla=receta duplicada', 1],
      ['10:02:00', 'autorizaciones', '{N} pedidos con el mismo número interno; registrados=1', 1],
      ['10:04:00', 'monitoreo', 'respuesta lenta del servidor 10:00 a 10:03; el programa de farmacias reintenta solo', 1],
      ['10:06:00', 'autorizaciones', '{REC}: 1 entrega, 1 cobro', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Farmacia', ok: ['{FAR}'] },
      { id: 'd2', label: 'Receta', ok: ['{REC}'] }
    ],
    pistas: ['¿Cuántas entregas hubo en realidad?', 'Mirá cómo estaba el servidor a esa hora.'],
    explica: 'No hubo recetas duplicadas: el servidor respondía lento y el programa de {FAR} reintentó solo. {REC} se registró, entregó y cobró una vez. Falso positivo.'
  },
  {
    id: 'ISS-6', ambito: 'issys', nivel: 2, dep: 'Autorizaciones médicas', sev: 'alta', fuente: 'Identidad',
    titulo: 'Una auditora autoriza desde dos ventanas',
    resumen: 'Se aprobaron prácticas costosas con una cuenta activa en dos lugares.',
    vars: { USR: 'usr', ATQ: 'ip', PRE: ['PREST-3302', 'PREST-3341', 'PREST-3387'], N: [7, 9, 11] },
    logs: [
      ['11:00:10', 'identidad', '{USR} sesión activa en su equipo y otra en ip={ATQ}, misma sesión copiada', 1],
      ['11:06:00', 'autorizaciones', '{USR} ip={ATQ} aprueba {N} prácticas de {PRE} sin informe médico', 1],
      ['11:10:00', 'edr', 'equipo de {USR}: un programa leyó las sesiones del navegador anoche', 1],
      ['11:14:00', 'inventario', 'las autorizaciones pueden suspenderse 24 h desde N1; la cuenta no es crítica', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1539', 'T1078'],
    campos: [
      { id: 'd1', label: 'Cuenta usada', ok: ['{USR}'] },
      { id: 'd2', label: 'Prestador beneficiado', ok: ['{PRE}'] }
    ],
    pistas: ['¿Las dos sesiones son de la misma persona?', 'Fijate qué puede frenar el nivel 1.'],
    explica: 'Copiaron la sesión de {USR} y desde {ATQ} aprobaron {N} prácticas para {PRE}. Se cierran las sesiones, se bloquea la cuenta y se suspenden esas autorizaciones. También hay que revisar el equipo del que salió la sesión.'
  },
  {
    id: 'ISS-7', ambito: 'issys', nivel: 2, dep: 'Seguros', sev: 'media', fuente: 'Auditoría',
    titulo: 'Una póliza cambia de beneficiaria',
    resumen: 'Se modificó el beneficiario de un seguro de vida.',
    vars: { POL: ['POL-4480', 'POL-4519', 'POL-4563'], USR: 'usr', FOR: ['FORM-201', 'FORM-218', 'FORM-239'] },
    logs: [
      ['12:00:10', 'seguros', '{USR} cambia beneficiaria de {POL}', 1],
      ['12:02:00', 'seguros', 'regla=cambio con titular internado severidad=alta'],
      ['12:05:00', 'seguros', '{FOR} firmado por el titular hace 9 días, firma certificada, ingresado en mesa de entradas', 1],
      ['12:08:00', 'tickets', 'cola de trámites: demora habitual 8 días; {USR} procesó 40 formularios hoy', 1],
      ['12:11:00', 'seguros', 'titular confirma por teléfono con preguntas de seguridad', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Póliza', ok: ['{POL}'] },
      { id: 'd2', label: 'Formulario', ok: ['{FOR}'] }
    ],
    pistas: ['¿Cuándo se firmó el pedido?', 'Mirá si alguien lo confirmó con el titular.'],
    explica: 'El cambio coincide con una internación y eso alarma. Pero {FOR} se firmó nueve días antes, con firma certificada, y salió hoy por la demora normal. El titular lo confirmó. Benigno.'
  },
  {
    id: 'ISS-8', ambito: 'issys', nivel: 2, dep: 'Pago de jubilaciones', sev: 'alta', fuente: 'DLP',
    titulo: 'El archivo del banco no coincide',
    resumen: 'El archivo mensual de pagos llegó con un control distinto.',
    vars: { ARC: ['PAGO-ENE27', 'PAGO-SAC26', 'PAGO-DIC26'], N: [118, 126, 137], USR: 'usr' },
    logs: [
      ['15:00:10', 'pagos', '{ARC} generado 14:20, control 1; enviado al banco 15:00, control distinto', 1],
      ['15:03:00', 'pagos', 'diferencia: {N} jubilaciones con CBU cambiado entre 14:20 y 15:00', 1],
      ['15:06:00', 'archivos', '{ARC} editado en la carpeta de salida con la cuenta de {USR}', 1],
      ['15:10:00', 'pagos', 'acreditación mañana 00:00', 1],
      ['15:12:00', 'inventario', 'frenar un archivo enviado: solo Tesorería y el banco, a pedido de N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1565.002', 'T1565.001'],
    campos: [
      { id: 'd1', label: 'Archivo alterado', ok: ['{ARC}'] },
      { id: 'd2', label: 'Jubilaciones con cuenta cambiada', ok: ['{N}'] }
    ],
    pistas: ['¿Qué pasó entre la generación y el envío?', 'Hay una hora límite.'],
    explica: '{ARC} se cambió en la carpeta de salida: {N} jubilaciones cobrarían en otra cuenta. Se usó la cuenta de {USR}, sin saber todavía si fue esa persona. El banco acredita a medianoche y solo N2 puede pedir que lo frenen: se escala ahora.'
  },
  {
    id: 'ISS-9', ambito: 'issys', nivel: 3, dep: 'Autorizaciones médicas', sev: 'alta', fuente: 'SIEM',
    titulo: 'Una práctica cara que siempre se aprueba de noche',
    resumen: 'Un prestador obtuvo muchas autorizaciones en horario nocturno.',
    vars: { PRE: ['PREST-3410', 'PREST-3452', 'PREST-3488'], N: [96, 104, 88], RE: ['REGLA-NOCHE', 'REGLA-GUARDIA', 'REGLA-AUTO'], DISP: ['DISP-612', 'DISP-640', 'DISP-655'] },
    logs: [
      ['03:00:10', 'autorizaciones', '{N} aprobaciones a {PRE} entre 00:00 y 05:00 en 30 días, usuario=automático', 1],
      ['03:02:00', 'autorizaciones', 'regla=posible fraude severidad=alta'],
      ['03:06:00', 'tickets', '{DISP}: de noche, "{RE}" aprueba sin auditor los estudios de urgencia de centros de guardia', 1],
      ['03:09:00', 'inventario', '{PRE} es el único centro de guardia de su zona, habilitado 24 h', 1],
      ['03:13:00', 'autorizaciones', 'muestra de 30: ingreso por guardia, informe y estudio coinciden', 1],
      ['03:18:00', 'autorizaciones', 'auditoría posterior de las {N}: 0 observadas', 1],
      ['03:22:00', 'autorizaciones', 'otros centros de guardia: proporción parecida según población']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Prestador', ok: ['{PRE}'] },
      { id: 'd2', label: 'Disposición', ok: ['{DISP}'] },
      { id: 'd3', label: 'Autorizaciones nocturnas', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'El patrón existe: {N} aprobaciones nocturnas sin auditor. {DISP} lo ordena así para urgencias, {PRE} es la única guardia de la zona, la muestra coincide y la auditoría posterior no observó ninguna. Benigno. Que algo parezca fraude y no lo sea también hay que demostrarlo con datos.'
  },
  {
    id: 'ISS-10', ambito: 'issys', nivel: 3, dep: 'Altas y bajas de beneficios', sev: 'alta', fuente: 'Base de datos',
    titulo: 'Los afiliados que cumplieron años dos veces',
    resumen: 'Cambiaron fechas de nacimiento en el padrón de afiliados.',
    vars: { N: [41, 47, 52], USR: 'usr', PC: 'pc', GES: ['GEST-08', 'GEST-11', 'GEST-17'] },
    logs: [
      ['10:00:00', 'padron', 'corrección masiva aprobada: 900 fechas mal cargadas en 1998, esta semana'],
      ['10:20:10', 'padron', '{USR} desde {PC} cambia las 900 de la lista y {N} más que no figuran en ella', 1],
      ['10:23:00', 'padron', 'las {N}: afiliados que pasan a tener edad de jubilarse', 1],
      ['10:26:00', 'beneficios', 'las {N} jubilaciones pedidas por {GES} en 2 días', 1],
      ['10:29:00', 'personas', 'registro civil: las {N} fechas anteriores eran correctas', 1],
      ['10:33:00', 'inventario', 'posible falta y pagos por liquidar el viernes: N2 con la Presidencia; no contactar', 1],
      ['10:36:00', 'identidad', '{USR} mfa=ok, equipo habitual']
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1565.001', 'T1657'],
    campos: [
      { id: 'd1', label: 'Cuenta que hizo los cambios', ok: ['{USR}'] },
      { id: 'd2', label: 'Fechas cambiadas sin permiso', ok: ['{N}'] },
      { id: 'd3', label: 'Gestor beneficiado', ok: ['{GES}'] }
    ],
    pistas: [],
    explica: 'Metieron {N} cambios falsos entre 900 correcciones verdaderas. El Registro Civil confirma que esas fechas estaban bien y todas las jubilaciones las gestiona {GES}. Hay una persona del organismo involucrada y pagos cerca. Se preserva la lista y se escala antes del viernes.'
  },
  {
    id: 'ISS-11', ambito: 'issys', nivel: 3, dep: 'Afiliaciones', sev: 'alta', fuente: 'API',
    titulo: 'Un sistema que pregunta por quien no conoce',
    resumen: 'El servicio de afiliados respondió muchos «no encontrado».',
    vars: { ATQ: 'ip', N: [212000, 187000, 240000], OKN: [8100, 7400, 9250], K: ['clave-farmacias', 'clave-ópticas', 'clave-kinesio'] },
    logs: [
      ['22:00:00', 'monitoreo', 'servicio de afiliados: disponible, respuesta normal'],
      ['22:10:10', 'api', '{K} consulta {N} DNI seguidos en 9 horas desde ip={ATQ}; {OKN} responden "afiliado"', 1],
      ['22:12:00', 'api', 'la respuesta dice nombre, plan y si tiene tratamiento prolongado', 1],
      ['22:14:00', 'waf', 'ritmo por debajo del límite: 6 por segundo'],
      ['22:18:00', 'repositorio', '{K} incluida dentro de un programa que se descarga de la web del prestador', 1],
      ['22:22:00', 'inventario', 'N1 puede suspender {K}; las farmacias tienen validación por teléfono', 1],
      ['22:25:00', 'portal', 'intentos con otras claves: 0']
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1552.001', 'T1213'],
    campos: [
      { id: 'd1', label: 'Clave usada', ok: ['{K}'] },
      { id: 'd2', label: 'IP que consulta', ok: ['{ATQ}'] },
      { id: 'd3', label: 'Afiliados identificados', ok: ['{OKN}'] }
    ],
    pistas: [],
    explica: 'Probaron DNI uno tras otro para saber quién es afiliado y quién tiene un tratamiento prolongado, que es un dato de salud. Ya identificaron {OKN}. {K} venía dentro de un programa público: cualquiera podía sacarla. Hay validación por teléfono, así que se suspende la clave ahora. Bloquear solo {ATQ} dejaría la clave viva.'
  },
  {
    id: 'ISS-12', ambito: 'issys', nivel: 3, dep: 'Seguros', sev: 'critica', fuente: 'EDR',
    titulo: 'El proveedor que se conecta para ayudar demasiado',
    resumen: 'Una sesión de soporte autorizada duró más de lo previsto.',
    vars: { EXT: ['sop.polizas', 'sop.siniestros', 'sop.actuarial'], SRV: ['SRV-SEGUROS', 'SRV-POLIZAS', 'SRV-RIESGO'], ATQ: 'ip', OT: ['OT-6601', 'OT-6628', 'OT-6674'] },
    logs: [
      ['20:00:00', 'tickets', '{OT}: {EXT} corrige un informe en {SRV}, hoy 20:00 a 22:00, con acompañante', 1],
      ['20:02:00', 'vpn', '{EXT} mfa=ok ip del proveedor'],
      ['21:40:00', 'tickets', 'acompañante cierra {OT}: "listo, informe corregido"'],
      ['22:31:10', 'edr', '{SRV} sesión de {EXT} sigue abierta; crea un túnel hacia {ATQ}', 1],
      ['22:34:00', 'edr', 'por el túnel: consultas a SRV-HABERES y SRV-PADRON', 1],
      ['22:36:00', 'proveedor', '{EXT} dice que se desconectó 21:35 y dejó la notebook en el hotel', 1],
      ['22:40:00', 'inventario', '{SRV} no atiende de noche: N1 puede aislarlo y suspender cuentas de proveedores', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1572', 'T1199'],
    campos: [
      { id: 'd1', label: 'Cuenta del proveedor', ok: ['{EXT}'] },
      { id: 'd2', label: 'Servidor desde donde salió el túnel', ok: ['{SRV}'] },
      { id: 'd3', label: 'IP del túnel', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: 'Hasta las 22:00 todo estaba autorizado por {OT}. Después no: alguien usó la notebook olvidada, armó un túnel hacia {ATQ} y empezó a mirar haberes y padrón. Una autorización tiene hora de cierre y la sesión debía cerrarse con el trabajo. Se aísla {SRV} y se suspende {EXT}.'
  }
);
