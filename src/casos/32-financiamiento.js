/* Subsecretaría de Financiamiento y Comercio para la Producción (ex CORFO) (escenarios ficticios) */
CASOS.push(
  {
    id: 'SFC-1', ambito: 'financiamiento', nivel: 1, dep: 'Líneas de crédito', sev: 'alta', fuente: 'Nube',
    titulo: 'Una carpeta de créditos abierta a cualquiera',
    resumen: 'El control de la nube encontró un enlace público en una carpeta de solicitudes.',
    vars: { USR: 'usr', CAR: ['Creditos_Meseta', 'Creditos_Cordillera', 'Creditos_Valle'], N: [146, 172, 208] },
    logs: [
      ['15:00:00', 'nube', 'usuario={USR} carpeta={CAR} permiso="cualquiera con el enlace"', 1],
      ['15:02:00', 'nube', 'carpeta={CAR} solicitudes={N} con DNI, ingresos y CBU', 1],
      ['15:20:00', 'nube', 'carpeta={CAR} aperturas anónimas=7', 1],
      ['15:21:00', 'inventario', 'N1 puede revocar enlaces públicos en carpetas de esta área', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['NA'],
    campos: [{ id: 'carpeta', label: 'Carpeta expuesta', ok: ['{CAR}'] }, { id: 'solicitudes', label: 'Solicitudes expuestas', ok: ['{N}'] }],
    pistas: ['¿Qué datos contiene la carpeta?', 'Mirá qué podés hacer vos sobre ese enlace.'],
    explica: 'Un error dejó {N} solicitudes a la vista y hubo siete aperturas anónimas. En esta área el nivel 1 sí puede revocar el enlace: se corta primero y se investiga después. Lo que decide entre contener y escalar es tu permiso, no solo la gravedad.'
  },
  {
    id: 'SFC-2', ambito: 'financiamiento', nivel: 2, dep: 'Desembolsos', sev: 'alta', fuente: 'Antifraude',
    titulo: 'Doscientos pagos en media hora',
    resumen: 'Se emitieron muchas transferencias a personas que nunca habían cobrado.',
    vars: { USR: 'usr', LOT: ['LOTE-CR-31', 'LOTE-CR-36', 'LOTE-CR-42'], N: [204, 218, 233] },
    logs: [
      ['11:00:00', 'pagos', 'usuario={USR} emite {N} transferencias a cuentas nuevas lote={LOT}', 1],
      ['11:02:00', 'tickets', '{LOT} desembolso de créditos aprobados: {N} beneficiarios, emite {USR}', 1],
      ['11:03:00', 'pagos', 'cada CBU verificado con su titular; importes iguales al anexo de {LOT}', 1],
      ['11:05:00', 'pagos', 'segunda firma registrada a las 10:55', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'lote', label: 'Lote de pago', ok: ['{LOT}'] }, { id: 'cant', label: 'Transferencias emitidas', ok: ['{N}'] }],
    pistas: ['¿Por qué todas las cuentas serían nuevas?', 'Buscá titularidad, importes y segunda firma.'],
    explica: 'Son créditos nuevos, así que es lógico que las cuentas nunca hayan cobrado. El lote, los titulares, los importes y la segunda firma coinciden. Benigno.'
  },
  {
    id: 'SFC-3', ambito: 'financiamiento', nivel: 3, dep: 'Evaluación de solicitudes', sev: 'media', fuente: 'Antifraude',
    titulo: 'Catorce productores y un solo bolsillo',
    resumen: 'El cruce de datos encontró coincidencias entre solicitudes de personas distintas.',
    vars: { ATQ: 'ip', CTA: ['CBU-final-1180', 'CBU-final-2467', 'CBU-final-3951'], SOL: ['SOL-0600', 'SOL-0650', 'SOL-0700'] },
    logs: [
      ['09:00:00', 'créditos', '14 solicitudes desde {SOL} declaran la misma cuenta {CTA}', 1],
      ['09:05:00', 'web', 'las 14 se cargaron desde {ATQ} entre 02:10 y 02:55', 1],
      ['09:10:00', 'créditos', 'fotos de DNI con el mismo fondo; 3 titulares niegan haber solicitado', 1],
      ['09:15:00', 'inventario', 'suspender un trámite o denunciar: el área con N2; desembolso mañana', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1657', 'T1684.001'],
    campos: [{ id: 'cuenta', label: 'Cuenta repetida', ok: ['{CTA}'] }, { id: 'ip', label: 'IP de carga', ok: ['{ATQ}'] }],
    pistas: [], explica: 'Usan identidades de productores reales para cobrar créditos en {CTA}. No hay un sistema vulnerado que aislar, sino un pago que frenar y víctimas a las que avisar. Se escala antes del desembolso de mañana.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'SFC-4', ambito: 'financiamiento', nivel: 1, dep: 'Atención a productores', sev: 'alta', fuente: 'EDR',
    titulo: 'Una solicitud de crédito que se instala',
    resumen: 'Un equipo ejecutó un archivo recibido con una solicitud.',
    vars: { PC: 'pc', USR: 'usr', ATQ: 'ip', F: ['solicitud_credito.exe', 'flujo_fondos.exe', 'garantias.exe'] },
    logs: [
      ['09:30:00', 'correo', 'entregado de=productor@chacras-sur.example para={USR} adjunto=solicitud.zip'],
      ['09:36:10', 'edr', '{PC} usuario={USR} ejecuta {F} firma=ninguna', 1],
      ['09:37:00', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:443 proceso={F} cada 90 s', 1],
      ['09:42:00', 'inventario', '{PC} puede aislarse']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1204.002', 'T1566.001'],
    campos: [
      { id: 'd1', label: 'Equipo afectado', ok: ['{PC}'] },
      { id: 'd2', label: 'Programa', ok: ['{F}'] }
    ],
    pistas: ['¿Qué había dentro del archivo comprimido?', 'Mirá con quién habla cada 90 segundos.'],
    explica: 'Dentro de la solicitud venía {F}, que llama a {ATQ} cada 90 segundos. Se aísla {PC} y se busca si llegó a otros buzones.'
  },
  {
    id: 'SFC-5', ambito: 'financiamiento', nivel: 1, dep: 'Recupero de créditos', sev: 'media', fuente: 'Mensajería',
    titulo: 'Mil productores reciben un aviso de deuda',
    resumen: 'Un sistema mandó muchos mensajes con montos.',
    vars: { N: [1080, 1150, 1240], CAMP: ['VENC-ENE', 'VENC-FEB', 'VENC-MAR'] },
    logs: [
      ['10:00:10', 'mensajeria', 'svc_recupero envía {N} mensajes; regla=envío masivo con datos de deuda', 1],
      ['10:03:00', 'tickets', '{CAMP}: aviso de vencimiento a {N} productores, aprobado, hoy 10:00', 1],
      ['10:05:00', 'mensajeria', 'cada mensaje va al teléfono declarado por el titular; sin enlaces', 1],
      ['10:08:00', 'inventario', 'svc_recupero cuenta oficial de avisos']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Campaña', ok: ['{CAMP}'] },
      { id: 'd2', label: 'Mensajes enviados', ok: ['{N}'] }
    ],
    pistas: ['Buscá si había un envío previsto.', '¿A quién le llegó cada mensaje?'],
    explica: 'El envío existió y es {CAMP}, aprobado para hoy y para esas {N} personas. Cada una recibió solo su deuda, en su teléfono y sin enlaces. Benigno.'
  },
  {
    id: 'SFC-6', ambito: 'financiamiento', nivel: 2, dep: 'Líneas de crédito', sev: 'alta', fuente: 'Portal',
    titulo: 'Un simulador de cuotas muy consultado',
    resumen: 'El simulador de créditos recibió miles de pedidos.',
    vars: { IP: 'ip', N: [6400, 7200, 5900], MED: ['radio local', 'diario zonal', 'canal regional'] },
    logs: [
      ['12:00:10', 'portal', 'simulador: {N} pedidos en 2 horas desde ip={IP}; regla=ataque automatizado', 1],
      ['12:04:00', 'inventario', '{IP} salida compartida de una telefónica: miles de celulares usan esa dirección', 1],
      ['12:07:00', 'portal', '{N} pedidos de 2900 navegadores distintos, con montos variados', 1],
      ['12:10:00', 'prensa', 'anuncio de la línea de crédito en {MED}, 09:50', 1],
      ['12:14:00', 'portal', 'sin errores ni caída']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Dirección compartida', ok: ['{IP}'] },
      { id: 'd2', label: 'Pedidos recibidos', ok: ['{N}'] }
    ],
    pistas: ['¿Una dirección es siempre una persona?', '¿Qué pasó a las 09:50?'],
    explica: 'No fue un programa: anunciaron el crédito en {MED} y miles de personas entraron desde el celular, que comparten la dirección {IP}. Falso positivo. Bloquearla habría dejado afuera a los productores.'
  },
  {
    id: 'SFC-7', ambito: 'financiamiento', nivel: 2, dep: 'Desembolsos', sev: 'alta', fuente: 'Identidad',
    titulo: 'La misma huella digital en dos firmas',
    resumen: 'Dos personas aprobaron un pago desde un mismo navegador.',
    vars: { USR: 'usr', PC: 'pc', DES: ['DES-4401', 'DES-4438', 'DES-4476'], IMP: [26000000, 31000000, 28500000] },
    logs: [
      ['15:00:10', 'desembolsos', '{DES} por {IMP}: cargado y aprobado con 40 segundos de diferencia', 1],
      ['15:03:00', 'desembolsos', 'las dos firmas desde {PC}, mismo navegador', 1],
      ['15:06:00', 'accesos', 'la segunda firmante salió del edificio 14:20', 1],
      ['15:09:00', 'desembolsos', '{USR} tiene guardada la clave de la segunda firmante "para no molestarla"', 1],
      ['15:12:00', 'inventario', 'pago sale 17:00; detenerlo y tratar al agente: N2 con Tesorería', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1078', 'T1657'],
    campos: [
      { id: 'd1', label: 'Desembolso', ok: ['{DES}'] },
      { id: 'd2', label: 'Persona que usó las dos cuentas', ok: ['{USR}'] }
    ],
    pistas: ['¿Estaban las dos personas en el edificio?', '¿Para qué se piden dos firmas?'],
    explica: '{USR} cargó {DES} y lo aprobó con la clave de la otra persona, que ya se había ido. Aunque digan que era por comodidad, la segunda firma existe para evitar justo eso. El pago sale a las 17:00 y hay una conducta interna: se escala.'
  },
  {
    id: 'SFC-8', ambito: 'financiamiento', nivel: 2, dep: 'Comercio para la producción', sev: 'media', fuente: 'Nube',
    titulo: 'Un catálogo que cambió de vendedor',
    resumen: 'La vidriera de productos regionales mostró datos cambiados.',
    vars: { USR: 'usr', ATQ: 'ip', N: [23, 28, 34], TEL: ['280-555-0148', '280-555-0181', '280-555-0193'] },
    logs: [
      ['18:00:10', 'vidriera', '{N} productores con el mismo teléfono de ventas: {TEL}', 1],
      ['18:03:00', 'vidriera', 'cambio hecho por {USR} desde ip={ATQ}, 17:40', 1],
      ['18:06:00', 'identidad', '{USR}: sesión iniciada desde un enlace de "verificación" recibido 17:31', 1],
      ['18:09:00', 'reportes', '2 compradores pagaron a {TEL} y no recibieron nada', 1],
      ['18:12:00', 'inventario', 'N1 puede bloquear al editor y volver a la versión de las 17:00', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1078', 'T1565.001'],
    campos: [
      { id: 'd1', label: 'Teléfono falso', ok: ['{TEL}'] },
      { id: 'd2', label: 'Cuenta de edición usada', ok: ['{USR}'] }
    ],
    pistas: ['¿Por qué {N} productores tendrían un solo teléfono?', 'Se puede volver a una versión anterior.'],
    explica: 'Con la cuenta de {USR}, desde {ATQ}, pusieron {TEL} en {N} fichas para cobrar ventas ajenas. Se bloquea la cuenta y se vuelve a la versión de las 17:00. A los productores hay que avisarles, porque dos compradores ya pagaron.'
  },
  {
    id: 'SFC-9', ambito: 'financiamiento', nivel: 3, dep: 'Evaluación de solicitudes', sev: 'alta', fuente: 'Auditoría',
    titulo: 'Un puntaje de crédito con favoritos',
    resumen: 'Un modelo automático cambió la proporción de aprobados.',
    vars: { MOD: ['score-agro-3', 'score-agro-5', 'score-agro-6'], USR: 'usr', PC: 'pc', N: [19, 22, 26], VAR: ['cod_postal_ajuste', 'factor_zona_b', 'peso_ref_ext'] },
    logs: [
      ['11:00:00', 'evaluacion', 'sequía: más solicitudes y criterios más flexibles, aprobados por resolución'],
      ['11:10:10', 'modelo', '{MOD}: {N} solicitudes con puntaje bajo pasan a "aprobada" esta semana', 1],
      ['11:13:00', 'modelo', 'variable "{VAR}" agregada por {USR} desde {PC}; suma 400 puntos si el asesor es uno en particular', 1],
      ['11:16:00', 'evaluacion', 'las {N} presentadas por el mismo asesor privado', 1],
      ['11:19:00', 'repositorio', 'la resolución por sequía no incluye "{VAR}"', 1],
      ['11:22:00', 'desembolsos', '11 de las {N} cobran el lunes', 1],
      ['11:25:00', 'inventario', 'posible falta de un agente: preservar el modelo; N2 con la Subsecretaría', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001', 'T1657'],
    campos: [
      { id: 'd1', label: 'Modelo alterado', ok: ['{MOD}'] },
      { id: 'd2', label: 'Variable agregada', ok: ['{VAR}'] },
      { id: 'd3', label: 'Cuenta que la agregó', ok: ['{USR}'] }
    ],
    pistas: [],
    explica: 'La sequía justifica criterios más flexibles para todos, no 400 puntos para los clientes de un asesor. «{VAR}» la agregó {USR} y no está en la resolución. Un modelo automático también se puede manipular, y parece imparcial. Se preserva tal como está y se escala antes del lunes, cuando cobran once.'
  },
  {
    id: 'SFC-10', ambito: 'financiamiento', nivel: 3, dep: 'Desembolsos', sev: 'media', fuente: 'SIEM',
    titulo: 'Un pago que vuelve tres veces',
    resumen: 'Una misma transferencia salió y regresó varias veces.',
    vars: { DES: ['DES-5510', 'DES-5546', 'DES-5589'], COD: ['R-03', 'R-04', 'R-16'], CHG: ['CHG-4420', 'CHG-4457', 'CHG-4491'], BEN: ['BEN-3301', 'BEN-3348', 'BEN-3372'] },
    logs: [
      ['09:00:10', 'desembolsos', '{DES} enviado y devuelto 3 veces en 2 días; regla=lavado por ida y vuelta', 1],
      ['09:04:00', 'banco', 'devoluciones con código {COD}: cuenta de destino inexistente', 1],
      ['09:08:00', 'beneficiarios', '{BEN} cambió de banco; su CBU viejo quedó en la ficha', 1],
      ['09:12:00', 'desembolsos', 'reenvío automático cada 12 h, activado por {CHG}, aprobado', 1],
      ['09:16:00', 'desembolsos', 'saldo: el dinero nunca se acreditó; volvió completo las 3 veces', 1],
      ['09:20:00', 'tickets', '{BEN} reclama: "todavía no cobré"'],
      ['09:24:00', 'identidad', 'sin cambios manuales en {DES}']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Desembolso', ok: ['{DES}'] },
      { id: 'd2', label: 'Código de devolución', ok: ['{COD}'] },
      { id: 'd3', label: 'Beneficiario', ok: ['{BEN}'] }
    ],
    pistas: [],
    explica: 'La regla describe una maniobra para disfrazar dinero, y acá el dinero nunca llegó a nadie. El banco lo devolvió con {COD} porque el CBU de {BEN} era viejo, y el sistema reintentaba solo. Falso positivo. Hay que pedirle el CBU nuevo por un canal verificado, porque ese pedido también lo imitan los estafadores.'
  },
  {
    id: 'SFC-11', ambito: 'financiamiento', nivel: 3, dep: 'Líneas de crédito', sev: 'alta', fuente: 'Correo',
    titulo: 'El contador de los veinte productores',
    resumen: 'Muchas carpetas de crédito cambiaron a la vez su correo de contacto.',
    vars: { EST: ['estudio.contable3', 'estudio.contable6', 'estudio.contable8'], N: [20, 24, 27], ATQ: 'ip', DOM: ['estudio-c0ntable.example', 'estudio-contabie.example', 'estudio-contabIe.example'] },
    logs: [
      ['14:00:00', 'tickets', '{EST} avisó por teléfono que cambiaba de dominio de correo; pedido verificado'],
      ['14:10:10', 'carpetas', '{EST} cambia el contacto de {N} productores a @{DOM}', 1],
      ['14:13:00', 'carpetas', 'dominio verificado en el pedido: estudio-contable-sur.example; no es {DOM}', 1],
      ['14:16:00', 'identidad', '{EST} ingreso desde ip={ATQ}, distinta de la habitual', 1],
      ['14:19:00', 'correo', '6 avisos con código de firma ya enviados a @{DOM}', 1],
      ['14:22:00', 'desembolsos', 'créditos firmados con esos códigos: 0'],
      ['14:25:00', 'inventario', 'cuenta externa no crítica: N1 puede suspenderla y anular códigos', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1078', 'T1583.001'],
    campos: [
      { id: 'd1', label: 'Cuenta del estudio', ok: ['{EST}'] },
      { id: 'd2', label: 'Dominio parecido', ok: ['{DOM}'] },
      { id: 'd3', label: 'Carpetas cambiadas', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'El cambio de dominio era verdadero y por eso pasó sin sospechas. Pero {DOM} no es el verificado: cambia una letra. Desde {ATQ} aprovecharon el anuncio para recibir los códigos de firma de {N} productores. Todavía no firmaron nada: se suspende {EST}, se anulan los códigos y se restauran los contactos.'
  },
  {
    id: 'SFC-12', ambito: 'financiamiento', nivel: 3, dep: 'Desembolsos', sev: 'critica', fuente: 'SIEM',
    titulo: 'El día en que todo cerraba demasiado bien',
    resumen: 'La conciliación de pagos dio cero diferencias por primera vez.',
    vars: { SRV: ['SRV-CONCILIA', 'SRV-PAGOSF', 'SRV-CIERREF'], TA: ['ajuste_auto', 'cierra_dif', 'compensa'], ATQ: 'ip', IMP: [54000000, 61500000, 48700000] },
    logs: [
      ['17:00:00', 'tickets', 'versión nueva del conciliador: aprobada, "menos diferencias"'],
      ['17:10:10', 'conciliacion', 'diferencia=0,00 por primera vez en 4 años', 1],
      ['17:13:00', 'conciliacion', 'tarea "{TA}" crea asientos para compensar cualquier faltante; no está en la versión aprobada', 1],
      ['17:16:00', 'base', 'faltante oculto en 9 días: {IMP}', 1],
      ['17:19:00', 'edr', '"{TA}" instalada en {SRV} desde ip={ATQ} con la cuenta de actualización del proveedor', 1],
      ['17:22:00', 'inventario', 'el conciliador es compartido: cierra también a otros organismos, Producción y Economía', 1],
      ['17:25:00', 'inventario', 'detenerlo frena pagos provinciales: N2 con Tesorería', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1565.001', 'T1199'],
    campos: [
      { id: 'd1', label: 'Tarea agregada', ok: ['{TA}'] },
      { id: 'd2', label: 'Servidor', ok: ['{SRV}'] },
      { id: 'd3', label: 'Faltante oculto', ok: ['{IMP}'] }
    ],
    pistas: [],
    explica: 'Un resultado perfecto también es una señal. La versión nueva prometía menos diferencias, y «{TA}» hizo algo más: inventa asientos para tapar lo que falta. Entró con la cuenta del proveedor desde {ATQ} y ya ocultó {IMP}. El conciliador lo usan otros organismos, así que puede haber más faltantes. Se escala con la tarea y las fechas, sin detenerlo por cuenta propia.'
  }
);
