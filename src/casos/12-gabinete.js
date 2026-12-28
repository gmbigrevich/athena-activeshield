/* Secretaría de Coordinación de Gabinete (escenarios ficticios) */
CASOS.push(
  {
    id: 'GAB-1', ambito: 'gabinete', nivel: 1, dep: 'Planificación estratégica', sev: 'media', fuente: 'SIEM',
    titulo: 'Decenas de fallos contra una misma cuenta',
    resumen: 'La regla de fuerza bruta contó decenas de fallos contra una misma cuenta.',
    vars: { USR: 'usr', TEL: ['MOVIL-118', 'MOVIL-126', 'MOVIL-139'], N: [44, 52, 61] },
    logs: [
      ['08:10:00', 'identidad', '{USR} cambió su contraseña por vencimiento', 1],
      ['08:12:00', 'siem', 'regla=fuerza_bruta usuario={USR} fallos={N} origen={TEL}', 1],
      ['08:13:00', 'inventario', '{TEL} teléfono asignado a {USR}', 1],
      ['08:14:20', 'identidad', '{TEL} un intento por minuto, siempre con la misma clave anterior', 1],
      ['08:40:00', 'identidad', '{TEL} login OK usuario={USR} tras actualizar la clave en el correo']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'origen', label: 'Origen de los fallos', ok: ['{TEL}'] }, { id: 'cuenta', label: 'Cuenta afectada', ok: ['{USR}'] }],
    pistas: ['¿Qué pasó dos minutos antes del primer fallo?', 'Una fuerza bruta prueba claves distintas.'],
    explica: 'El teléfono de {USR} seguía probando la contraseña vieja. Nadie intentó adivinar nada, así que la regla se equivocó: falso positivo. Se puede ajustar para que cuente claves distintas.'
  },
  {
    id: 'GAB-2', ambito: 'gabinete', nivel: 2, dep: 'Reuniones de gabinete', sev: 'alta', fuente: 'Identidad',
    titulo: 'Un código QR para confirmar asistencia',
    resumen: 'La misma sesión de una cuenta aparece activa desde dos direcciones.',
    vars: { USR: 'usr', ATQ: 'ip', DOM: ['agenda-gabinete.example', 'confirmar-reunion.example', 'asistencia-gob.example'] },
    logs: [
      ['17:05:00', 'correo', "entregado de=agenda@{DOM} para={USR} asunto='Confirme asistencia' imagen=QR"],
      ['17:09:12', 'proxy', 'teléfono de {USR} visita {DOM}, copia del ingreso oficial', 1],
      ['17:09:40', 'identidad', 'login OK usuario={USR} mfa=ok a través de {DOM}', 1],
      ['17:12:03', 'identidad', 'misma sesión de {USR} usada desde ip={ATQ} sin nuevo ingreso', 1],
      ['17:14:00', 'inventario', 'cuenta {USR} común; N1 puede revocar sesiones']
    ],
    veredicto: 'vp', accion: 'contener', dp: null, rep: 'organismo', mitre: ['T1539', 'T1566.002'],
    campos: [{ id: 'cuenta', label: 'Cuenta comprometida', ok: ['{USR}'] }, { id: 'ip', label: 'IP que reutiliza la sesión', ok: ['{ATQ}'] }],
    pistas: ['El segundo factor salió bien: ¿por qué hay otra IP?', 'Lo que se robaron no fue la contraseña.'],
    explica: 'La página falsa actuó de intermediaria: {USR} pasó el segundo factor y el atacante se quedó con la sesión ya abierta. Cambiar la clave no alcanza, hay que revocar las sesiones. El QR sirvió para llevar el ataque al teléfono, con menos controles.'
  },
  {
    id: 'GAB-3', ambito: 'gabinete', nivel: 3, dep: 'Plan General de Gobierno', sev: 'media', fuente: 'Reporte de usuario',
    titulo: 'Una llamada con la voz del secretario',
    resumen: 'Un agente reporta que envió un documento tras un pedido telefónico urgente.',
    vars: { USR: 'usr', DOM: ['despacho-secretaria.example', 'privada-gabinete.example', 'urgente-gob.example'], DOC: ['plan_obras_v3.docx', 'plan_2027_borrador.docx', 'prioridades_v5.docx'] },
    logs: [
      ['18:02:00', 'telefonía', 'llamada de número oculto a {USR}, 3 min'],
      ['18:10:25', 'correo', 'usuario={USR} envía {DOC} a despacho@{DOM}', 1],
      ['18:25:00', 'tickets', '{USR}: "la voz era igual, pero el secretario dice que no llamó"', 1],
      ['18:30:00', 'correo', '{DOM} creado hoy; escribió también a Economía, Salud y Pesca', 1],
      ['18:31:00', 'correo', 'el mensaje ya fue leído por el destinatario; no se puede recuperar', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1656'],
    campos: [{ id: 'dominio', label: 'Dominio que recibió el documento', ok: ['{DOM}'] }, { id: 'documento', label: 'Documento enviado', ok: ['{DOC}'] }],
    pistas: [], explica: 'Clonaron o imitaron la voz de una autoridad para sacar {DOC}. No hay cuenta ni equipo que aislar, y ya lo leyeron. Se escala para que la conducción valore el impacto y se reporta a la ATI, porque hubo otros organismos contactados. Quien reporta a tiempo ayuda: no se lo sanciona en el ticket.'
  }
);
