/* Instituto Autárquico de Colonización y Fomento Rural (escenarios ficticios) */
CASOS.push(
  {
    id: 'IAC-1', ambito: 'colonizacion', nivel: 1, dep: 'Autogestión de cuentas', sev: 'alta', fuente: 'WAF',
    titulo: 'Consultas raras en el portal de autogestión',
    resumen: 'El portal devolvió respuestas mucho más grandes que lo habitual.',
    vars: { ATQ: 'ip', KB: [840, 1260, 1910], N: [2210, 2640, 3080] },
    logs: [
      ['01:15:00', 'waf', "{ATQ} parámetro cuenta=1' OR '1'='1 acción=solo_alerta", 1],
      ['01:15:01', 'web', '{ATQ} GET /saldos 200 tamaño={KB} KB (habitual: 4 KB)', 1],
      ['01:16:00', 'base', 'consulta sin filtro tabla=adjudicatarios filas={N} con DNI y parcela', 1],
      ['01:18:00', 'inventario', 'portal: N1 puede bloquear IP y activar el modo mantenimiento']
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1190'],
    campos: [{ id: 'ip', label: 'IP atacante', ok: ['{ATQ}'] }, { id: 'filas', label: 'Filas obtenidas', ok: ['{N}'] }],
    pistas: ['Compará el tamaño de la respuesta con el habitual.', '¿Cuántas filas entregó la base?'],
    explica: 'La inyección funcionó: el WAF solo avisaba y la base entregó {N} filas. Se bloquea {ATQ} y se pone el portal en mantenimiento, porque la falla sigue abierta para cualquier otra dirección.'
  },
  {
    id: 'IAC-2', ambito: 'colonizacion', nivel: 2, dep: 'Títulos de propiedad', sev: 'alta', fuente: 'Firma digital',
    titulo: 'Documentos marcados como adulterados',
    resumen: 'El verificador señaló un lote de títulos como posiblemente alterados.',
    vars: { N: [58, 64, 73], CERT: ['CERT-2291', 'CERT-2318', 'CERT-2344'] },
    logs: [
      ['09:30:00', 'firma', 'regla=documento_adulterado títulos={N} firmados con {CERT}', 1],
      ['09:32:00', 'firma', '{CERT} venció ayer; las firmas son de meses anteriores', 1],
      ['09:33:00', 'firma', 'sello de tiempo válido en los {N}; contenido íntegro, hash coincide', 1],
      ['09:35:00', 'tickets', 'renovación de {CERT} en trámite']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'cert', label: 'Certificado vencido', ok: ['{CERT}'] }, { id: 'cant', label: 'Títulos marcados', ok: ['{N}'] }],
    pistas: ['¿Qué cambió ayer?', 'El hash dice si el contenido se tocó.'],
    explica: 'Los documentos están intactos: venció {CERT}, pero se firmaron cuando era válido y el sello de tiempo lo prueba. La adulteración que anuncia la regla no existe. Falso positivo.'
  },
  {
    id: 'IAC-3', ambito: 'colonizacion', nivel: 3, dep: 'Cuentas de adjudicatarios', sev: 'alta', fuente: 'Auditoría',
    titulo: 'Novecientas deudas borradas en un minuto',
    resumen: 'Una cuenta puso en cero cientos de saldos deudores.',
    vars: { USR: 'usr', RES: ['RES-IAC-118', 'RES-IAC-127', 'RES-IAC-139'], N: [904, 921, 947] },
    logs: [
      ['16:00:00', 'cuentas', 'usuario={USR} pone en cero {N} saldos', 1],
      ['16:02:00', 'tickets', '{RES} condona deudas por emergencia agropecuaria: {N} cuentas, ejecuta {USR}', 1],
      ['16:03:00', 'cuentas', 'las {N} cuentas coinciden una por una con el anexo de {RES}', 1],
      ['16:04:00', 'cuentas', 'doble control: aprobado por una segunda persona a las 15:52', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'res', label: 'Resolución que lo ordena', ok: ['{RES}'] }, { id: 'cant', label: 'Cuentas modificadas', ok: ['{N}'] }],
    pistas: [], explica: 'La condonación está en {RES}, la cantidad coincide, cada cuenta figura en el anexo y hubo doble control. Benigno. Verificar el anexo es lo decisivo: una cuenta de más habría cambiado todo.'
  }
);
