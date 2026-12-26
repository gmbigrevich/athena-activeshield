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
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1657', 'T1656'],
    campos: [{ id: 'cuenta', label: 'Cuenta repetida', ok: ['{CTA}'] }, { id: 'ip', label: 'IP de carga', ok: ['{ATQ}'] }],
    pistas: [], explica: 'Usan identidades de productores reales para cobrar créditos en {CTA}. No hay un sistema vulnerado que aislar, sino un pago que frenar y víctimas a las que avisar. Se escala antes del desembolso de mañana.'
  }
);
