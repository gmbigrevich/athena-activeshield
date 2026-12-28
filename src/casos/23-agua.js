/* Instituto Provincial del Agua (IPA) (escenarios ficticios) */
CASOS.push(
  {
    id: 'IPA-1', ambito: 'agua', nivel: 1, dep: 'Red de monitoreo de ríos', sev: 'media', fuente: 'Telemetría',
    titulo: 'Un río que sube demasiado rápido',
    resumen: 'La regla de manipulación de sensores se activó por una suba brusca de caudal.',
    vars: { S: ['AFORO-03', 'AFORO-07', 'AFORO-11'], BOL: ['HIDRO-212', 'HIDRO-229', 'HIDRO-243'] },
    logs: [
      ['06:00:00', 'telemetría', 'regla=dato_manipulado sensor={S} caudal +140% en 5 h', 1],
      ['06:05:00', 'telemetría', 'sensores aguas arriba y aguas abajo de {S} muestran la misma suba, con retraso', 1],
      ['06:10:00', 'tickets', 'boletín {BOL}: deshielo y lluvia en cordillera, crecida prevista', 1],
      ['06:12:00', 'telemetría', '{S} sin accesos remotos ni cambios de configuración', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'sensor', label: 'Sensor que disparó la regla', ok: ['{S}'] }, { id: 'boletin', label: 'Boletín que lo explica', ok: ['{BOL}'] }],
    pistas: ['¿Los sensores vecinos cuentan la misma historia?', 'Buscá si alguien accedió al sensor.'],
    explica: 'El agua subió de verdad: lo confirman los sensores vecinos y {BOL}. Nadie manipuló {S}, que es lo que afirmaba la regla. Falso positivo. Conviene que la regla compare con las estaciones cercanas.'
  },
  {
    id: 'IPA-2', ambito: 'agua', nivel: 2, dep: 'Administración de recursos hídricos', sev: 'alta', fuente: 'VPN',
    titulo: 'Una cuenta que debería estar cerrada',
    resumen: 'Hubo un ingreso por VPN de una cuenta sin actividad en los últimos meses.',
    vars: { USR: 'usr', ATQ: 'ip', RES: ['RRHH-0615', 'RRHH-0648', 'RRHH-0671'] },
    logs: [
      ['22:14:09', 'vpn', 'login OK usuario={USR} ip={ATQ} último ingreso=hace 7 meses', 1],
      ['22:15:00', 'rrhh', '{RES} baja de {USR} por renuncia hace 7 meses', 1],
      ['22:19:30', 'archivos', 'usuario={USR} copia carpeta /permisos_de_agua archivos=940, con datos de titulares', 1],
      ['22:20:00', 'inventario', '{USR} sin funciones críticas; bloqueo de cuentas permitido a N1']
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1078'],
    campos: [{ id: 'cuenta', label: 'Cuenta usada', ok: ['{USR}'] }, { id: 'baja', label: 'Trámite de baja', ok: ['{RES}'] }],
    pistas: ['¿Qué dice Recursos Humanos de esa persona?', '¿La cuenta sigue activa en este momento?'],
    explica: 'La persona ya no trabaja allí y su cuenta seguía abierta. No se sabe si la usó ella u otra persona, y no hace falta saberlo para cortarla: nadie tiene derecho a ese acceso. Se bloquea {USR} y se revisan otras bajas pendientes.'
  },
  {
    id: 'IPA-3', ambito: 'agua', nivel: 3, dep: 'Infraestructura informática', sev: 'media', fuente: 'Respaldo',
    titulo: 'Once días sin copias de seguridad',
    resumen: 'El sistema de respaldo informa errores repetidos que nadie había revisado.',
    vars: { ADM: ['adm.backup1', 'adm.copias', 'adm.storage'], ATQ: 'pc', N: [31, 38, 46] },
    logs: [
      ['08:00:00', 'respaldo', 'tareas fallidas=11 días seguidos motivo=programación desactivada por {ADM}', 1],
      ['08:04:00', 'respaldo', '{ADM} desde {ATQ} borra {N} copias antiguas', 1],
      ['08:06:00', 'inventario', '{ADM} solo debe usarse desde SRV-RESPALDO', 1],
      ['08:08:00', 'inventario', 'el repositorio guarda también copias de otros organismos', 1],
      ['08:09:00', 'inventario', 'cambios en el repositorio: solo N2 con el proveedor', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: null, rep: 'provincia', mitre: ['T1490'],
    campos: [{ id: 'cuenta', label: 'Cuenta que desactivó las copias', ok: ['{ADM}'] }, { id: 'equipo', label: 'Equipo desde el que actuó', ok: ['{ATQ}'] }],
    pistas: [], explica: 'Borrar las copias suele ser el paso previo a un ransomware. Todavía no cifraron nada, y eso da tiempo para actuar. El repositorio es compartido y lo maneja N2: se escala con urgencia y se reporta a la ATI con alcance en varios organismos.'
  }
);
