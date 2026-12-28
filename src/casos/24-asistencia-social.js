/* Instituto de Asistencia Social (Lotería del Chubut) (escenarios ficticios) */
CASOS.push(
  {
    id: 'IAS-1', ambito: 'asistencia-social', nivel: 1, dep: 'Sorteos en línea', sev: 'media', fuente: 'Monitoreo web',
    titulo: 'Una avalancha de pedidos durante el sorteo',
    resumen: 'El sitio de resultados recibió un volumen enorme de tráfico inválido.',
    vars: { N: ['1,8', '2,4', '3,1'], RED: ['botnet-Kora', 'botnet-Lince', 'botnet-Tero'] },
    logs: [
      ['21:00:00', 'monitoreo', 'tráfico={N} millones de pedidos por minuto, sin navegador, origen={RED}', 1],
      ['21:00:20', 'proveedor', 'mitigación automática activa: descartado 100% del tráfico de {RED}', 1],
      ['21:05:00', 'monitoreo', 'sitio disponible, respuesta normal, errores=0', 1],
      ['21:30:00', 'proveedor', 'fin del ataque; sin otros eventos asociados a {RED}', 1]
    ],
    veredicto: 'vp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['T1498'],
    campos: [{ id: 'red', label: 'Red atacante', ok: ['{RED}'] }, { id: 'trafico', label: 'Millones de pedidos por minuto', ok: ['{N}'] }],
    pistas: ['¿Son personas o programas?', '¿El servicio llegó a caerse?'],
    explica: 'Fue un ataque de denegación de servicio real, y la mitigación lo absorbió sin afectar el sitio. Verdadero positivo sin efecto: se cierra y se documenta en el registro mensual. La diferencia con un pico de público es que aquí no hay navegadores ni recorrido por páginas.'
  },
  {
    id: 'IAS-2', ambito: 'asistencia-social', nivel: 2, dep: 'Red de agencias', sev: 'media', fuente: 'Portal',
    titulo: 'Una dirección consulta boletas sin descanso',
    resumen: 'La regla antirrobots marcó una dirección que consulta sin descanso.',
    vars: { IP: 'ip', N: [240, 285, 330], AG: ['RED-SUR', 'RED-VALLE', 'RED-COSTA'] },
    logs: [
      ['20:10:00', 'portal', 'regla=robot ip={IP} consultas={N} en 10 min', 1],
      ['20:12:00', 'inventario', '{IP} salida única a Internet de {AG}, 46 agencias', 1],
      ['20:13:00', 'portal', 'las {N} consultas vienen de 46 terminales con usuario propio, unas 6 cada una', 1],
      ['20:14:00', 'agenda', 'sorteo a las 21:00; las consultas suben siempre a esta hora']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'red', label: 'Red de agencias', ok: ['{AG}'] }, { id: 'ip', label: 'IP marcada', ok: ['{IP}'] }],
    pistas: ['Una misma IP puede ser mucha gente.', 'Dividí las consultas por la cantidad de terminales.'],
    explica: 'No hay ningún robot: 46 agencias comparten la salida {IP} y cada una consulta lo normal. Falso positivo. La regla debería contar por terminal y no por dirección.'
  },
  {
    id: 'IAS-3', ambito: 'asistencia-social', nivel: 3, dep: 'Control de juego', sev: 'alta', fuente: 'Auditoría',
    titulo: 'Una apuesta que conocía el resultado',
    resumen: 'El control posterior detectó apuestas ganadoras con horarios extraños.',
    vars: { TER: ['TERM-0418', 'TERM-0733', 'TERM-1026'], SOR: ['SORT-5511', 'SORT-5534', 'SORT-5579'] },
    logs: [
      ['21:00:00', 'juego', '{SOR} cierre de apuestas'],
      ['21:12:00', 'juego', '{SOR} resultado publicado', 1],
      ['21:14:30', 'juego', 'terminal={TER} carga apuesta ganadora de {SOR} con hora declarada=20:58', 1],
      ['21:15:00', 'red', '{TER} reloj atrasado 16 min por cambio manual', 1],
      ['21:20:00', 'inventario', 'retener premios o suspender una terminal: Control de Juego con N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001'],
    campos: [{ id: 'terminal', label: 'Terminal involucrada', ok: ['{TER}'] }, { id: 'sorteo', label: 'Sorteo afectado', ok: ['{SOR}'] }],
    pistas: [], explica: 'Atrasaron el reloj de {TER} para cargar una apuesta con el resultado ya conocido. Hay dinero por pagar y una posible maniobra de personas concretas: se escala para retener el premio de {SOR} y preservar la terminal.'
  }
);
