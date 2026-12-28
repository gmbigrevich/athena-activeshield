/* Secretaría de Bosques (escenarios ficticios) */
CASOS.push(
  {
    id: 'BOS-1', ambito: 'bosques', nivel: 1, dep: 'Servicio Provincial de Manejo del Fuego', sev: 'media', fuente: 'Red',
    titulo: 'Un equipo desconocido en una base de incendios',
    resumen: 'La red de una base cordillerana detectó un dispositivo que no figuraba en el inventario.',
    vars: { EQ: ['EST-METEO-04', 'EST-METEO-06', 'EST-METEO-09'], REQ: ['REQ-5021', 'REQ-5077', 'REQ-5093'] },
    logs: [
      ['09:15:00', 'red', 'dispositivo nuevo nombre={EQ} base=Cordillera', 1],
      ['09:17:20', 'tickets', '{REQ} instalación de estación meteorológica {EQ} técnico=autorizado fecha=hoy', 1],
      ['09:20:00', 'red', '{EQ} se comunica solo con SRV-CLIMA, puerto previsto', 1],
      ['09:40:00', 'inventario', 'alta pendiente de {EQ} por {REQ}']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'equipo', label: 'Equipo detectado', ok: ['{EQ}'] }, { id: 'req', label: 'Pedido que lo explica', ok: ['{REQ}'] }],
    pistas: ['¿Había una instalación prevista para hoy?', 'Revisá con quién se comunica.'],
    explica: 'El equipo es nuevo de verdad, y su instalación estaba autorizada en {REQ}. Solo habla con el servidor previsto. Se cierra como benigno y se pide completar el alta en el inventario.'
  },
  {
    id: 'BOS-2', ambito: 'bosques', nivel: 2, dep: 'Parques forestales', sev: 'alta', fuente: 'Red',
    titulo: 'Una cámara que ataca a otros sitios',
    resumen: 'Una cámara de un parque forestal genera miles de conexiones salientes.',
    vars: { CAM: ['CAM-PARQUE-02', 'CAM-PARQUE-05', 'CAM-PARQUE-08'], ATQ: 'ip', N: [31000, 38500, 44200] },
    logs: [
      ['22:01:00', 'red', '{CAM} acceso telnet desde {ATQ} usuario=admin clave=de fábrica', 1],
      ['22:03:30', 'firewall', '{CAM} conexiones salientes={N} en 5 min a destinos variados puerto=23', 1],
      ['22:05:00', 'red', '{CAM} recibe órdenes de {ATQ} cada 15 s', 1],
      ['22:06:00', 'inventario', '{CAM} vigilancia de ingreso, no interviene en detección de incendios; se puede desconectar', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1078.001'],
    campos: [{ id: 'camara', label: 'Cámara comprometida', ok: ['{CAM}'] }, { id: 'ip', label: 'IP que la controla', ok: ['{ATQ}'] }],
    pistas: ['¿Con qué clave entraron?', 'Antes de desconectar, averiguá para qué se usa la cámara.'],
    explica: 'La cámara conservaba la clave de fábrica y la sumaron a una red de equipos zombis. El inventario confirma que no participa en la detección de incendios, así que se desconecta. Hay que revisar las demás cámaras con la misma clave.'
  },
  {
    id: 'BOS-3', ambito: 'bosques', nivel: 3, dep: 'Servicio Provincial de Manejo del Fuego', sev: 'critica', fuente: 'EDR',
    titulo: 'Un gusano llega al despacho de brigadas',
    resumen: 'El servidor que coordina brigadas recibió un archivo que se copia solo por la red.',
    vars: { ATQ: 'pc', F: ['spool32.exe', 'updsvc.exe', 'winhlp64.exe'] },
    logs: [
      ['15:20:12', 'edr', 'equipo=SRV-DESPACHO recibe {F} por carpeta administrativa desde {ATQ}', 1],
      ['15:21:00', 'edr', 'equipo=SRV-DESPACHO ejecuta {F} firma=ninguna', 1],
      ['15:22:30', 'red', '{F} visto también en equipos de Ambiente e Infraestructura por la red provincial', 1],
      ['15:23:00', 'operaciones', 'incendio activo: 4 brigadas en terreno dependen de SRV-DESPACHO', 1],
      ['15:23:30', 'inventario', 'SRV-DESPACHO: durante una emergencia no se aísla sin el jefe de operaciones', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1021.002'],
    campos: [{ id: 'archivo', label: 'Archivo que se propaga', ok: ['{F}'] }, { id: 'origen', label: 'Equipo desde el que llegó', ok: ['{ATQ}'] }],
    pistas: [], explica: 'El servidor está comprometido, pero hay brigadas en el fuego que dependen de él. Se escala por teléfono para que N2 y el jefe de operaciones pasen a un medio alternativo antes de aislar. Como {F} ya está en otros organismos, hay efecto dominó: se contiene en cada uno y se reporta a la ATI.'
  }
);
