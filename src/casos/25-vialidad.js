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
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1656', 'T1566'],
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
