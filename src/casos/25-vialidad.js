/* Administración de Vialidad Provincial (escenarios ficticios) */
CASOS.push(
  {
    id: 'AVP-1', ambito: 'vialidad', nivel: 1, dep: 'Señalización de rutas', sev: 'alta', fuente: 'Reporte de usuario',
    titulo: 'Un cartel de ruta con un mensaje ajeno',
    resumen: 'Conductores avisan que un cartel electrónico muestra un texto que no es de Vialidad.',
    vars: { CAR: ['CARTEL-RP-02', 'CARTEL-RP-05', 'CARTEL-RP-09'], ATQ: 'ip' },
    logs: [
      ['18:20:00', 'tickets', 'reportes=9 texto ofensivo en {CAR}'],
      ['18:22:00', 'señalización', '{CAR} acceso desde {ATQ} usuario=admin clave=de fábrica', 1],
      ['18:22:40', 'señalización', '{CAR} mensaje cambiado por {ATQ}; no figura en la programación', 1],
      ['18:25:00', 'inventario', '{CAR} informativo, sin función de seguridad hoy; N1 puede apagarlo a distancia', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1078.001', 'T1491.002'],
    campos: [{ id: 'cartel', label: 'Cartel afectado', ok: ['{CAR}'] }, { id: 'ip', label: 'IP que lo modificó', ok: ['{ATQ}'] }],
    pistas: ['¿Con qué clave entraron?', 'Antes de apagarlo, comprobá si está avisando un peligro.'],
    explica: 'Entraron con la clave de fábrica. Parece una broma, pero el mismo acceso serviría para anunciar una ruta habilitada que está cortada. Como hoy no cumple una función de seguridad, se apaga y se cambian las claves de todos los carteles.'
  },
  {
    id: 'AVP-2', ambito: 'vialidad', nivel: 2, dep: 'Tesorería', sev: 'media', fuente: 'Correo',
    titulo: 'Un proveedor pide cambiar el CBU',
    resumen: 'Tesorería reporta un correo del proveedor de alumbrado con una cuenta bancaria nueva.',
    vars: { USR: 'usr', DOM: ['alumbrado-deisur.example', 'alumbrado-delsurr.example', 'alumbrad0-delsur.example'], OP: ['OP-6612', 'OP-6680', 'OP-6734'] },
    logs: [
      ['10:20:14', 'correo', "entregado de=cobros@{DOM} para={USR} asunto='Nuevo CBU para la próxima orden'", 1],
      ['10:21:00', 'compras', 'proveedor Alumbrado del Sur: dominio registrado=alumbrado-delsur.example', 1],
      ['11:05:39', 'compras', 'usuario={USR} modifica CBU del proveedor; orden {OP} programada para hoy 16:00', 1],
      ['11:20:00', 'proxy', 'usuario={USR} sin visitas ni descargas desde {DOM}'],
      ['11:25:00', 'compras', 'retener una orden de pago: solo Tesorería, a pedido de N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1684.001', 'T1566'],
    campos: [
      { id: 'dominio', label: 'Dominio falso', ok: ['{DOM}'] },
      { id: 'orden', label: 'Orden de pago en riesgo', ok: ['{OP}'] }
    ],
    pistas: ['Compará letra por letra el dominio con el del registro de proveedores.', '¿Quién puede frenar el pago antes de las 16:00?'],
    explica: '«{DOM}» imita al dominio real del proveedor. No hay equipo ni cuenta comprometidos que aislar: el riesgo es que salga {OP}. Se escala con urgencia para que N2 pida a Tesorería retener el pago y confirme el CBU por un teléfono ya conocido.'
  },
  {
    id: 'AVP-3', ambito: 'vialidad', nivel: 3, dep: 'Estado de rutas', sev: 'alta', fuente: 'Auditoría',
    titulo: 'Catorce rutas cortadas a las cuatro de la mañana',
    resumen: 'Una sola cuenta cambió el estado de muchas rutas desde un teléfono.',
    vars: { USR: 'usr', OPV: ['INVIERNO-21', 'INVIERNO-26', 'INVIERNO-33'], TEL: ['MOVIL-VIAL-04', 'MOVIL-VIAL-08', 'MOVIL-VIAL-13'] },
    logs: [
      ['04:02:00', 'rutas', 'usuario={USR} equipo={TEL} cambia 14 rutas a CORTADA', 1],
      ['04:03:00', 'tickets', '{OPV} operativo nevada: {USR} jefe de guardia 00:00-08:00, autorizado a cambiar estados', 1],
      ['04:04:00', 'inventario', '{TEL} asignado a la guardia vial, certificado válido', 1],
      ['04:06:00', 'rutas', 'partes de campamento informan nieve en las 14 rutas modificadas', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'operativo', label: 'Operativo que lo autoriza', ok: ['{OPV}'] }, { id: 'equipo', label: 'Teléfono usado', ok: ['{TEL}'] }],
    pistas: [], explica: 'La hora y el teléfono llaman la atención, pero es la guardia de {OPV}, con equipo propio y con nieve confirmada en esas mismas rutas. Benigno. Revertir el cambio por precaución habría puesto en peligro a los conductores.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'AVP-4', ambito: 'vialidad', nivel: 1, dep: 'Campamentos', sev: 'media', fuente: 'EDR',
    titulo: 'Una notebook de campamento pide rescate',
    resumen: 'Apareció una ventana que exige dinero en un equipo.',
    vars: { PC: 'pc', USR: 'usr', TEL: ['280-555-0139', '280-555-0157', '280-555-0172'], SIT: ['premio-ruta.example', 'clima-vial.example', 'repuestos-sur.example'] },
    logs: [
      ['09:00:10', 'proxy', '{USR} visita {SIT} desde un aviso'],
      ['09:01:20', 'edr', '{PC} navegador a pantalla completa: "Equipo bloqueado, llamá al {TEL}"', 1],
      ['09:03:00', 'edr', '{PC} sin archivos cifrados, sin procesos nuevos', 1],
      ['09:06:00', 'edr', 'al cerrar el navegador el mensaje desaparece', 1],
      ['09:08:00', 'tickets', '{USR} no llamó ni pagó', 1]
    ],
    veredicto: 'vp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['T1684.001', 'T1684', 'T1189'],
    campos: [
      { id: 'd1', label: 'Equipo', ok: ['{PC}'] },
      { id: 'd2', label: 'Teléfono del engaño', ok: ['{TEL}'] }
    ],
    pistas: ['¿Hay archivos dañados o es solo una ventana?', 'Mirá si la persona llegó a llamar.'],
    explica: 'Era una página que imita un bloqueo para que llames a {TEL}. No cifró nada, no se instaló nada y {USR} no llamó. Es un intento real sin efecto: se cierra, se bloquea el sitio y va al registro semanal.'
  },
  {
    id: 'AVP-5', ambito: 'vialidad', nivel: 1, dep: 'Equipos y maquinaria', sev: 'alta', fuente: 'Telemetría',
    titulo: 'Una motoniveladora fuera de recorrido',
    resumen: 'El rastreador mostró una máquina lejos de su obra.',
    vars: { MAQ: ['MOTO-14', 'MOTO-22', 'MOTO-31'], OT: ['OT-8810', 'OT-8841', 'OT-8877'], KM: [84, 112, 97] },
    logs: [
      ['07:30:10', 'rastreo', '{MAQ} a {KM} km de su obra; regla=posible robo', 1],
      ['07:33:00', 'tickets', '{OT}: traslado de {MAQ} al taller central, hoy, en camión propio', 1],
      ['07:36:00', 'rastreo', '{MAQ} se mueve a 70 km/h junto al camión asignado', 1],
      ['08:50:00', 'taller', 'ingreso de {MAQ}', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Máquina', ok: ['{MAQ}'] },
      { id: 'd2', label: 'Orden de traslado', ok: ['{OT}'] }
    ],
    pistas: ['¿Puede una motoniveladora ir a 70 km/h?', 'Buscá si había un traslado previsto.'],
    explica: '{MAQ} estaba lejos de verdad, arriba de un camión y camino al taller, como indica {OT}. Llegó a las 08:50. Benigno.'
  },
  {
    id: 'AVP-6', ambito: 'vialidad', nivel: 2, dep: 'Balanzas de rutas', sev: 'alta', fuente: 'Monitoreo OT',
    titulo: 'Todos los camiones pesan lo mismo',
    resumen: 'Una balanza registró valores idénticos durante horas.',
    vars: { BAL: ['BAL-R3', 'BAL-R25', 'BAL-R26'], KG: [41800, 42300, 43100], N: [66, 73, 79], USR: 'usr' },
    logs: [
      ['14:00:10', 'balanza', '{BAL}: {N} camiones seguidos, todos {KG} kg, justo bajo el límite', 1],
      ['14:04:00', 'camaras', 'camiones de tamaños muy distintos en ese lapso', 1],
      ['14:07:00', 'balanza', 'modo "valor manual" activado 08:05 con la cuenta de {USR}', 1],
      ['14:10:00', 'tickets', 'sin fallas informadas en {BAL}'],
      ['14:13:00', 'inventario', 'equipo de control y posible falta de un agente: N2 con la Dirección', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001', 'T0831'],
    campos: [
      { id: 'd1', label: 'Balanza', ok: ['{BAL}'] },
      { id: 'd2', label: 'Peso repetido', ok: ['{KG}'] }
    ],
    pistas: ['¿Es posible que todos pesen lo mismo?', 'Buscá quién cambió el modo y si había una falla.'],
    explica: 'Alguien puso {BAL} en modo manual con la cuenta de {USR} y anotó {KG} kg para {N} camiones, sin ninguna falla informada. Así pasan los excedidos sin multa. Hay una posible conducta interna y un equipo de control: se escala.'
  },
  {
    id: 'AVP-7', ambito: 'vialidad', nivel: 2, dep: 'Tesorería', sev: 'alta', fuente: 'Identidad',
    titulo: 'Un código que llega a otro teléfono',
    resumen: 'Cambió el celular asociado a una cuenta con firma de pagos.',
    vars: { USR: 'usr', ATQ: 'ip', TEL: ['280-555-0145', '280-555-0173', '280-555-0196'] },
    logs: [
      ['15:00:10', 'identidad', '{USR} cambia su celular a {TEL} desde ip={ATQ}', 1],
      ['15:02:00', 'identidad', 'ingreso previo desde {ATQ} con clave correcta y código de recuperación viejo', 1],
      ['15:05:00', 'tesoreria', '{USR} puede cargar pagos; aprobarlos requiere otra persona'],
      ['15:07:00', 'tesoreria', 'sin pagos cargados desde {ATQ}', 1],
      ['15:09:00', 'tickets', '{USR}: "mi celular sigue siendo el mismo"', 1],
      ['15:11:00', 'inventario', 'N1 puede bloquear esta cuenta: hay suplente', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1556', 'T1078'],
    campos: [
      { id: 'd1', label: 'Cuenta tomada', ok: ['{USR}'] },
      { id: 'd2', label: 'Teléfono agregado', ok: ['{TEL}'] }
    ],
    pistas: ['¿Ya salió dinero?', 'Mirá si la cuenta puede bloquearse sin frenar el área.'],
    explica: 'Desde {ATQ} cambiaron el celular de {USR} por {TEL} para recibir los códigos. No cargaron pagos todavía y hay suplente. Se bloquea la cuenta y se borra ese teléfono ahora, antes de que el dinero entre en juego.'
  },
  {
    id: 'AVP-8', ambito: 'vialidad', nivel: 2, dep: 'Licitaciones viales', sev: 'media', fuente: 'Nube',
    titulo: 'Un plano que se abrió en doce países',
    resumen: 'Un documento público tuvo lecturas desde muchos lugares.',
    vars: { LIC: ['LPI-04', 'LPI-07', 'LPI-09'], N: [212, 247, 198], P: [12, 14, 11] },
    logs: [
      ['10:00:10', 'nube', 'pliego de {LIC} abierto {N} veces desde {P} países; regla=fuga de documento', 1],
      ['10:03:00', 'licitaciones', '{LIC}: licitación internacional, pliego público desde el lunes', 1],
      ['10:06:00', 'nube', 'solo se abrió el pliego; presupuesto reservado: 0 accesos', 1],
      ['10:08:00', 'web', 'enlace publicado en el sitio oficial y en un boletín internacional']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Licitación', ok: ['{LIC}'] },
      { id: 'd2', label: 'Lecturas', ok: ['{N}'] }
    ],
    pistas: ['¿El documento era reservado?', 'Mirá qué archivos se abrieron y cuáles no.'],
    explica: 'No hubo fuga: el pliego de {LIC} es público y la licitación es internacional. El presupuesto reservado no tuvo accesos. Falso positivo. La regla debería mirar la clasificación del documento.'
  },
  {
    id: 'AVP-9', ambito: 'vialidad', nivel: 3, dep: 'Señalización de rutas', sev: 'critica', fuente: 'Mensajería',
    titulo: 'Una ruta abierta que está cortada',
    resumen: 'Los canales oficiales informaron estados distintos para una ruta.',
    vars: { RUT: ['Ruta Provincial 12', 'Ruta Provincial 17', 'Ruta Provincial 8'], USR: 'usr', IP: 'ip', PAR: ['PARTE-601', 'PARTE-633', 'PARTE-658'] },
    logs: [
      ['06:00:00', 'meteorologia', 'viento blanco en la zona desde las 04:00'],
      ['06:10:10', 'rutas', '{RUT}: "cortada" 05:10 y "transitable" 05:52, usuario={USR}', 1],
      ['06:12:00', 'identidad', '{USR} ip={IP}, mfa=ok, celular institucional, encargado de turno', 1],
      ['06:15:00', 'rutas', '{PAR}: encargado informa que la barredora abrió un carril, 05:49, con foto', 1],
      ['06:18:00', 'rutas', 'ubicación de la foto y del celular de {USR}: {RUT}', 1],
      ['06:21:00', 'mensajeria', 'el aviso de "cortada" sigue en una red social: se actualiza cada hora'],
      ['06:25:00', 'tickets', 'un camionero reclama: "¿está abierta o no?"']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Ruta', ok: ['{RUT}'] },
      { id: 'd2', label: 'Cuenta que cambió el estado', ok: ['{USR}'] },
      { id: 'd3', label: 'Parte de novedades', ok: ['{PAR}'] }
    ],
    pistas: [],
    explica: 'Un estado que cambia de cortada a transitable con mal tiempo puede costar vidas, así que vale verificarlo. {PAR} tiene foto y ubicación, y {USR} estaba en el lugar y de turno. El cambio es real: benigno. Lo que falló es la demora de la red social: hay que pedir que la actualicen ya.'
  },
  {
    id: 'AVP-10', ambito: 'vialidad', nivel: 3, dep: 'Certificación de obras viales', sev: 'alta', fuente: 'EDR',
    titulo: 'El contador de asfalto trabaja de noche',
    resumen: 'Un equipo de laboratorio cambió resultados de ensayos.',
    vars: { PC: 'pc', USR: 'usr', OB: ['RP-12-T3', 'RP-17-T1', 'RP-8-T2'], ATQ: 'ip', N: [14, 16, 21] },
    logs: [
      ['02:00:00', 'tickets', 'reproceso de ensayos aprobado: corrige unidades, 01:00 a 03:00, svc_ensayos'],
      ['02:10:10', 'laboratorio', 'svc_ensayos convierte 900 resultados: unidades correctas'],
      ['02:18:30', 'laboratorio', '{N} ensayos de {OB} pasan de "no cumple" a "cumple" desde {PC}, usuario={USR}', 1],
      ['02:20:00', 'identidad', '{USR} sesión en {PC} mediante control remoto de {ATQ}', 1],
      ['02:23:00', 'edr', '{PC} programa de control remoto instalado hace 2 días desde un correo', 1],
      ['02:26:00', 'laboratorio', 'planillas de campo de {OB}: "no cumple"'],
      ['02:30:00', 'inventario', '{PC} puede aislarse; los pagos de {OB} no vencen este mes', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1219', 'T1565.001'],
    campos: [
      { id: 'd1', label: 'Equipo controlado', ok: ['{PC}'] },
      { id: 'd2', label: 'Obra beneficiada', ok: ['{OB}'] },
      { id: 'd3', label: 'Ensayos cambiados', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'El reproceso autorizado corrige unidades, no resultados. Los {N} cambios de {OB} los hicieron desde {ATQ}, manejando a distancia el equipo de {USR}. Parece una persona interna y no lo es. Como no hay pagos inmediatos y {PC} se puede aislar, se contiene y se restauran los valores de campo.'
  },
  {
    id: 'AVP-11', ambito: 'vialidad', nivel: 3, dep: 'Equipos y maquinaria', sev: 'critica', fuente: 'Telemetría',
    titulo: 'Veinte máquinas frenan en el mismo segundo',
    resumen: 'La flota vial quedó detenida en distintos puntos.',
    vars: { N: [20, 23, 26], PLT: ['FlotaSur', 'RastreoMax', 'VialTrack'], ATQ: 'ip', USR: 'usr' },
    logs: [
      ['10:00:00', 'tickets', 'cobertura celular con cortes en la cordillera'],
      ['10:12:10', 'telemetria', '{N} máquinas detenidas 10:11:58 por orden remota "inmovilizar"', 1],
      ['10:14:00', 'telemetria', 'orden enviada desde la plataforma {PLT}, cuenta {USR}, ip={ATQ}', 1],
      ['10:16:00', 'correo', 'mensaje a Vialidad: "paguen o quedan paradas"', 1],
      ['10:18:00', 'proveedor', '{PLT} informa acceso indebido; clientes afectados también en Servicios Públicos y Bosques', 1],
      ['10:20:00', 'operaciones', '3 máquinas quedaron sobre la calzada'],
      ['10:23:00', 'inventario', '{PLT} es del proveedor: liberar máquinas requiere a N2 y a Equipos', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1199', 'T1489'],
    campos: [
      { id: 'd1', label: 'Plataforma comprometida', ok: ['{PLT}'] },
      { id: 'd2', label: 'Máquinas detenidas', ok: ['{N}'] },
      { id: 'd3', label: 'Cuenta que dio la orden', ok: ['{USR}'] }
    ],
    pistas: [],
    explica: 'Los cortes de señal no frenan {N} máquinas en el mismo segundo. Entraron a {PLT} y usaron la cuenta de {USR} para inmovilizarlas y pedir dinero. Afecta a otros organismos con el mismo proveedor. Primero la seguridad vial: tres quedaron en la calzada. Se escala para señalizar, liberar en forma manual y coordinar con el resto.'
  },
  {
    id: 'AVP-12', ambito: 'vialidad', nivel: 3, dep: 'Estado de rutas', sev: 'alta', fuente: 'SIEM',
    titulo: 'El puente que no soporta su propio dato',
    resumen: 'Cambió la carga máxima informada de un puente.',
    vars: { PTE: ['PTE-Chubut-3', 'PTE-Senguer-1', 'PTE-Tecka-2'], A: [18, 20, 22], B: [48, 52, 50], USR: 'usr', PC: 'pc', ACTA: ['INSP-711', 'INSP-738', 'INSP-764'] },
    logs: [
      ['11:00:00', 'rutas', 'actualización anual de puentes: 140 fichas, en curso'],
      ['11:10:10', 'rutas', '{PTE}: carga máxima de {A} a {B} toneladas, por {USR} desde {PC}', 1],
      ['11:12:00', 'rutas', '{ACTA}, última inspección: "límite {A} t, daño en un apoyo"', 1],
      ['11:14:00', 'transporte', 'permiso especial de 46 t pedido 11:02 para cruzar {PTE} hoy 15:00', 1],
      ['11:17:00', 'correo', '{USR} recibió 10:58 de la transportista: "ya podemos pasar, ¿no?"', 1],
      ['11:20:00', 'rutas', 'las otras 139 fichas citan su inspección'],
      ['11:22:00', 'inventario', 'cortar un puente y tratar a un agente: N2 con Conservación', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001'],
    campos: [
      { id: 'd1', label: 'Puente', ok: ['{PTE}'] },
      { id: 'd2', label: 'Inspección vigente', ok: ['{ACTA}'] },
      { id: 'd3', label: 'Cuenta que cambió la carga', ok: ['{USR}'] }
    ],
    pistas: [],
    explica: 'Entre 140 fichas bien hechas, la de {PTE} no cita ninguna inspección. {ACTA} dice {A} toneladas y daño en un apoyo. El correo de la transportista explica para qué cambió. Hoy a las 15:00 puede cruzar un camión que el puente no soporta: se escala por teléfono y se pide el corte antes de discutir quién fue.'
  }
);
