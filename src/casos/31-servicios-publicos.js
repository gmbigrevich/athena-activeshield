/* Dirección General de Servicios Públicos (escenarios ficticios) */
CASOS.push(
  {
    id: 'DGS-1', ambito: 'servicios-publicos', nivel: 1, dep: 'Delegaciones del interior', sev: 'alta', fuente: 'EDR',
    titulo: 'Un activador gratuito en una delegación',
    resumen: 'Se ejecutó un programa para activar software sin licencia en un puesto administrativo.',
    vars: { USR: 'usr', PC: 'pc', ATQ: 'ip', F: ['activador_total.exe', 'licencia_gratis.exe', 'kmsfacil.exe'] },
    logs: [
      ['13:05:00', 'edr', 'equipo={PC} usuario={USR} ejecuta {F} y desactiva el antivirus', 1],
      ['13:05:40', 'edr', 'equipo={PC} {F} instala un servicio oculto', 1],
      ['13:06:10', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:9001 conexión permanente', 1],
      ['13:10:00', 'inventario', '{PC} facturación, sin conexión con usinas ni bombeo; aislamiento permitido', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: null, rep: 'organismo', mitre: ['T1204.002'],
    campos: [{ id: 'archivo', label: 'Programa ejecutado', ok: ['{F}'] }, { id: 'ip', label: 'IP de la conexión permanente', ok: ['{ATQ}'] }],
    pistas: ['¿Qué hizo el programa con el antivirus?', 'Comprobá si el equipo se conecta con las usinas.'],
    explica: 'El activador traía una puerta trasera y dejó el equipo sin antivirus. Como {PC} no se conecta con usinas ni bombeo, se aísla. Conviene averiguar por qué faltaba la licencia: ahí empezó el problema.'
  },
  {
    id: 'DGS-2', ambito: 'servicios-publicos', nivel: 2, dep: 'Agua potable del interior', sev: 'alta', fuente: 'Monitoreo OT',
    titulo: 'Treinta sensores mudos al mismo tiempo',
    resumen: 'La regla de sabotaje se activó cuando dejaron de responder los sensores de una localidad.',
    vars: { LOC: ['Zona-Meseta-2', 'Zona-Meseta-4', 'Zona-Costa-3'], COR: ['CORTE-771', 'CORTE-785', 'CORTE-798'] },
    logs: [
      ['16:20:00', 'ot', 'regla=sabotaje sensores sin respuesta=30 en {LOC}', 1],
      ['16:21:00', 'energía', '{COR} línea eléctrica caída por viento en {LOC} 16:19', 1],
      ['16:25:00', 'ot', 'sin órdenes ni accesos a los sensores de {LOC} en las 24 h previas', 1],
      ['18:02:00', 'ot', 'energía repuesta: responden 30 de 30 sensores con valores normales', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'zona', label: 'Zona afectada', ok: ['{LOC}'] }, { id: 'corte', label: 'Corte que lo explica', ok: ['{COR}'] }],
    pistas: ['¿Qué pasó un minuto antes?', '¿Volvieron solos al regresar la energía?'],
    explica: 'Se cortó la luz por el viento y los sensores se apagaron con ella. No hubo sabotaje, que es lo que afirmaba la regla: falso positivo. Vale la pena proponer baterías, porque un corte también deja a ciegas a la guardia.'
  },
  {
    id: 'DGS-3', ambito: 'servicios-publicos', nivel: 3, dep: 'Usinas del interior', sev: 'critica', fuente: 'Monitoreo OT',
    titulo: 'Órdenes de escritura a un controlador de generación eléctrica',
    resumen: 'El monitoreo industrial detectó escrituras a un PLC desde un equipo que no es la consola de operación.',
    vars: { PC: 'pc', PLC: ['PLC-GENERADOR-01', 'PLC-GENERADOR-02', 'PLC-TABLERO-03'] },
    logs: [
      ['15:02:19', 'ot', 'Modbus función=16 (escritura) origen={PC} destino={PLC} registros=4', 1],
      ['15:02:40', 'inventario', '{PLC} solo acepta órdenes de HMI-PLANTA-01; {PC} no está autorizado', 1],
      ['15:03:05', 'ot', '{PLC} consigna modificada; valor dentro del límite de seguridad', 1],
      ['15:04:00', 'tickets', 'sin permisos de trabajo vigentes para {PLC}', 1],
      ['15:04:30', 'inventario', 'red de planta: toda acción la decide Operaciones con N2. N1 no aísla ni bloquea', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T0855'],
    campos: [
      { id: 'origen', label: 'Equipo que envía las órdenes', ok: ['{PC}'] },
      { id: 'plc', label: 'Controlador afectado', ok: ['{PLC}'] }
    ],
    pistas: [],
    explica: 'Un equipo no autorizado cambió la consigna de {PLC}, sin permiso de trabajo. En redes industriales la prioridad es la seguridad del proceso: aislar a ciegas puede dejar la planta sin control. Se escala de inmediato y por teléfono, y Operaciones pasa a control manual si hace falta.'
  }
);
