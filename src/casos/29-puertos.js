/* Administraciones Portuarias (escenarios ficticios) */
CASOS.push(
  {
    id: 'POR-1', ambito: 'puertos', nivel: 1, dep: 'Puerto Madryn', sev: 'alta', fuente: 'VPN',
    titulo: 'El proveedor de grúas entra un domingo',
    resumen: 'La cuenta de mantenimiento de un proveedor se conectó fuera de su calendario.',
    vars: { ATQ: 'ip', EXT: ['ext.gruas01', 'ext.gruas02', 'ext.gruas03'], F: ['escaner_red.exe', 'mapa_lan.exe', 'sondeo.exe'] },
    logs: [
      ['03:40:00', 'vpn', 'login OK usuario={EXT} ip={ATQ} pais=no habitual', 1],
      ['03:42:00', 'tickets', 'sin tareas para {EXT}; el proveedor informa que no está trabajando', 1],
      ['03:47:00', 'edr', 'usuario={EXT} ejecuta {F} en SRV-SALTO-PUERTO', 1],
      ['03:50:00', 'inventario', '{EXT} acceso solo para mantenimiento; bloquearla no detiene grúas; N1 autorizado', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1133', 'T1078'],
    campos: [{ id: 'cuenta', label: 'Cuenta del proveedor', ok: ['{EXT}'] }, { id: 'programa', label: 'Programa que ejecutó', ok: ['{F}'] }],
    pistas: ['¿Qué dijo el proveedor?', 'Antes de bloquear, comprobá si afecta la operación.'],
    explica: 'Usan la cuenta del proveedor para reconocer la red del puerto. El inventario aclara que bloquearla no detiene la operación: se corta ya. Los accesos de terceros deberían habilitarse solo durante cada tarea.'
  },
  {
    id: 'POR-2', ambito: 'puertos', nivel: 2, dep: 'Puerto de Comodoro Rivadavia', sev: 'alta', fuente: 'Tráfico marítimo',
    titulo: 'Un buque en dos lugares',
    resumen: 'La regla de suplantación detectó la misma identificación en dos posiciones.',
    vars: { BUQ: ['BUQUE-317', 'BUQUE-342', 'BUQUE-368'], ANT: ['ANTENA-NORTE', 'ANTENA-SUR', 'ANTENA-MUELLE'] },
    logs: [
      ['17:30:00', 'marítimo', 'regla=señal_suplantada {BUQ} en dos posiciones, separadas 3 km', 1],
      ['17:32:00', 'marítimo', 'la segunda posición la entrega solo {ANT}, con 9 min de atraso', 1],
      ['17:34:00', 'marítimo', '{ANT} muestra el mismo atraso en todos los buques', 1],
      ['17:36:00', 'operaciones', 'radio y radar confirman a {BUQ} en una única posición', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'buque', label: 'Buque señalado', ok: ['{BUQ}'] }, { id: 'antena', label: 'Antena con atraso', ok: ['{ANT}'] }],
    pistas: ['¿Qué antena entrega cada posición?', '¿Le pasa a un solo buque?'],
    explica: 'Nadie suplantó la señal: {ANT} entrega posiciones viejas y el buque parece duplicado. Falso positivo. Se cierra y se pide corregir el reloj de la antena, porque un dato atrasado también es un riesgo para la navegación.'
  },
  {
    id: 'POR-3', ambito: 'puertos', nivel: 3, dep: 'Unidad Ejecutora Provincial Portuaria, puerto de Rawson', sev: 'critica', fuente: 'Monitoreo OT',
    titulo: 'Las luces de la entrada obedecen a otro',
    resumen: 'El sistema de balizas del puerto recibió órdenes desde un equipo no previsto.',
    vars: { ATQ: 'pc', BAL: ['BALIZA-ACCESO-1', 'BALIZA-ACCESO-2', 'BALIZA-ACCESO-4'] },
    logs: [
      ['20:45:00', 'ot', '{BAL} orden de apagado origen={ATQ}', 1],
      ['20:45:30', 'inventario', '{BAL} solo acepta órdenes de CONSOLA-PUERTO; {ATQ} es un puesto administrativo', 1],
      ['20:46:00', 'operaciones', '6 lanchas ingresando de noche con marejada', 1],
      ['20:47:00', 'tickets', 'sin mantenimiento previsto para {BAL}'],
      ['20:47:30', 'inventario', 'sistema de balizas: toda acción la decide Operaciones Portuarias con N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T0855'],
    campos: [{ id: 'baliza', label: 'Baliza afectada', ok: ['{BAL}'] }, { id: 'origen', label: 'Equipo que dio la orden', ok: ['{ATQ}'] }],
    pistas: [], explica: 'Apagaron una baliza con embarcaciones entrando de noche: hay vidas en juego. El nivel 1 no toca el sistema; llama a Operaciones y a N2 para que avisen por radio y pasen a control manual. La investigación de {ATQ} viene después.'
  }
);
