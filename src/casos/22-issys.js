/* Instituto de Seguridad Social y Seguros (ISSyS) (escenarios ficticios) */
CASOS.push(
  {
    id: 'ISS-1', ambito: 'issys', nivel: 1, dep: 'Autorizaciones médicas', sev: 'alta', fuente: 'Correo',
    titulo: 'Una regla de correo que nadie recuerda haber creado',
    resumen: 'El correo de una cuenta del instituto se copia solo hacia una casilla externa.',
    vars: { USR: 'usr', ATQ: 'ip', DOM: ['archivo-copias.example', 'buzon-espejo.example', 'respaldo-correo.example'] },
    logs: [
      ['07:20:11', 'identidad', 'login OK usuario={USR} ip={ATQ} dispositivo=nuevo mfa=no', 1],
      ['07:22:40', 'correo', 'usuario={USR} ip={ATQ} regla nueva: reenviar todo a copia@{DOM}', 1],
      ['09:10:00', 'correo', 'reenviados=86 a {DOM}, con diagnósticos y DNI de afiliados', 1],
      ['09:12:00', 'tickets', '{USR} informa que no creó reglas ni cambió de equipo'],
      ['09:13:00', 'inventario', 'cuenta {USR} común; N1 puede bloquearla y quitar reglas']
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1114.003', 'T1078'],
    campos: [{ id: 'cuenta', label: 'Cuenta afectada', ok: ['{USR}'] }, { id: 'destino', label: 'Dominio que recibe las copias', ok: ['{DOM}'] }],
    pistas: ['¿Desde dónde se creó la regla?', 'Cambiar la clave no borra la regla.'],
    explica: 'Entraron desde {ATQ} y dejaron una regla que copia todo a {DOM}. Se bloquea la cuenta y se elimina la regla: si solo se cambia la clave, los datos médicos siguen saliendo.'
  },
  {
    id: 'ISS-2', ambito: 'issys', nivel: 2, dep: 'Pago de jubilaciones', sev: 'alta', fuente: 'DLP',
    titulo: 'Miles de jubilados en un archivo que sale a la red',
    resumen: 'Un proceso envió a un destino externo el padrón de haberes completo.',
    vars: { IP: 'ip', LOTE: ['HAB-1107', 'HAB-1131', 'HAB-1158'], N: [18240, 18612, 18975] },
    logs: [
      ['04:30:00', 'dlp', 'cuenta=svc_haberes envía {LOTE}.enc filas={N} destino={IP} por SFTP', 1],
      ['04:31:00', 'inventario', '{IP} servidor del banco pagador, canal cifrado con certificado válido', 1],
      ['04:32:00', 'tickets', '{LOTE} liquidación mensual aprobada, envío previsto hoy 04:30 filas={N}', 1],
      ['04:35:00', 'inventario', 'svc_haberes corre en SRV-HABERES, su equipo habitual', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'lote', label: 'Lote enviado', ok: ['{LOTE}'] }, { id: 'destino', label: 'IP de destino', ok: ['{IP}'] }],
    pistas: ['¿De quién es el servidor que recibe el archivo?', 'Compará cantidad de filas, horario y cuenta con lo aprobado.'],
    explica: 'Es el envío mensual al banco: coinciden el lote, la cantidad, el destino, la hora y la cuenta. Son datos personales, pero no están afectados: viajan cifrados a quien debe recibirlos. Benigno.'
  },
  {
    id: 'ISS-3', ambito: 'issys', nivel: 3, dep: 'Altas y bajas de beneficios', sev: 'media', fuente: 'Auditoría',
    titulo: 'Beneficios que vuelven a la vida',
    resumen: 'La auditoría encontró beneficios dados de baja por fallecimiento que se reactivaron.',
    vars: { USR: 'usr', N: [12, 16, 21], CTA: ['CBU-final-4471', 'CBU-final-5823', 'CBU-final-7096'] },
    logs: [
      ['19:05:00', 'previsional', 'usuario={USR} reactiva {N} beneficios con baja por fallecimiento', 1],
      ['19:08:00', 'previsional', 'usuario={USR} cambia los {N} beneficios a una misma cuenta {CTA}', 1],
      ['19:09:00', 'identidad', '{USR} equipo habitual mfa=ok'],
      ['19:10:00', 'tickets', 'sin expedientes de rehabilitación para esos beneficios', 1],
      ['19:12:00', 'agenda', 'próximo pago en 2 días; retenerlo requiere a N2 y Contabilidad', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1565.001'],
    campos: [{ id: 'cuenta', label: 'Usuario que los reactivó', ok: ['{USR}'] }, { id: 'cbu', label: 'Cuenta bancaria común', ok: ['{CTA}'] }],
    pistas: [], explica: '{N} beneficios de personas fallecidas apuntan a la misma cuenta {CTA}. Todo indica fraude con un acceso legítimo. Hay un agente posiblemente involucrado y dinero por salir: se preserva la evidencia y se escala, sin avisarle.'
  }
);
