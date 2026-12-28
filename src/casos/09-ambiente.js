/* Secretaría de Ambiente y Control de Desarrollo Sustentable (escenarios ficticios) */
CASOS.push(
  {
    id: 'AMB-1', ambito: 'ambiente', nivel: 1, dep: 'Evaluación de impacto ambiental', sev: 'baja', fuente: 'Correo',
    titulo: 'Doce correos con un enlace falso',
    resumen: 'El filtro detectó una campaña de phishing dirigida a la secretaría.',
    vars: { DOM: ['expediente-ambiental.example', 'consulta-publica.example', 'informe-impacto.example'], ATQ: 'ip' },
    logs: [
      ['07:50:00', 'correo', "de=avisos@{DOM} ip={ATQ} destinatarios=12 asunto='Observaciones a su informe'", 1],
      ['07:50:02', 'correo', 'cuarentena=12 entregados=0 motivo=dominio malicioso {DOM}', 1],
      ['07:55:00', 'proxy', 'visitas a {DOM}=0', 1],
      ['07:56:00', 'correo', '{DOM} e {ATQ} agregados a la lista de bloqueo']
    ],
    veredicto: 'vp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['T1566.002'],
    campos: [{ id: 'dominio', label: 'Dominio de la campaña', ok: ['{DOM}'] }, { id: 'ip', label: 'IP que la envió', ok: ['{ATQ}'] }],
    pistas: ['¿Cuántos correos llegaron a una bandeja?', 'Comprobá si alguien visitó el enlace.'],
    explica: 'El intento fue real, pero el filtro retuvo los doce correos y nadie visitó {DOM}. Verdadero positivo sin efecto: se cierra y se documenta en el registro mensual. Si uno solo se hubiera entregado, había que seguir investigando.'
  },
  {
    id: 'AMB-2', ambito: 'ambiente', nivel: 2, dep: 'Sistema de información ambiental', sev: 'media', fuente: 'Auditoría',
    titulo: 'Un resultado de laboratorio cambió después de cargado',
    resumen: 'La auditoría detectó la modificación de una medición de calidad de agua ya validada.',
    vars: { USR: 'usr', PC: 'pc', M: ['MUE-0731', 'MUE-0764', 'MUE-0790'] },
    logs: [
      ['18:42:05', 'ambiental', 'usuario={USR} equipo={PC} muestra={M} arsénico: 0,09 -> 0,009 mg/L estado=validada', 1],
      ['18:43:00', 'ambiental', 'motivo del cambio=(vacío); laboratorio no pidió correcciones para {M}', 1],
      ['18:44:10', 'identidad', '{USR} mfa=ok equipo={PC} habitual', 1],
      ['18:45:00', 'agenda', 'audiencia pública mañana; {M} forma parte del expediente', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001'],
    campos: [{ id: 'muestra', label: 'Muestra modificada', ok: ['{M}'] }, { id: 'cuenta', label: 'Cuenta que la modificó', ok: ['{USR}'] }],
    pistas: ['Compará el valor anterior y el nuevo.', 'El ingreso parece normal: ¿qué dice eso sobre quién pudo ser?'],
    explica: 'Un dato validado bajó diez veces, sin motivo y la víspera de una audiencia. Puede ser un error o algo deliberado, y eso no lo decide el nivel 1. Con un agente posiblemente involucrado se preserva la evidencia y se escala, sin contactarlo.'
  },
  {
    id: 'AMB-3', ambito: 'ambiente', nivel: 3, dep: 'Monitoreo de cuencas', sev: 'critica', fuente: 'Monitoreo OT',
    titulo: 'Un externo carga firmware en una estación de monitoreo, de noche',
    resumen: 'El monitoreo industrial detectó una carga de firmware hecha por una cuenta de contratista.',
    vars: { PLC: ['EST-RIO-07', 'EST-RIO-08', 'EST-LAGO-04'], PT: ['PT-0419', 'PT-0433', 'PT-0467'], H: ['a91f…77c2', '5be0…1d94', 'c37a…e208'] },
    logs: [
      ['23:05:12', 'vpn', 'login OK usuario=ext.automat mfa=ok destino=SRV-SALTO-OT grabación=activa'],
      ['23:12:48', 'ot', 'carga de firmware origen=SRV-SALTO-OT destino={PLC} usuario=ext.automat sha256={H}', 1],
      ['23:13:10', 'tickets', '{PT} permiso de trabajo: firmware en {PLC} ejecutor=ext.automat ventana=23:00-02:00 sha256={H} APROBADO', 1],
      ['23:15:00', 'operaciones', 'guardia ambiental confirma {PLC} fuera de servicio y en modo manual', 1],
      ['00:20:31', 'ot', '{PLC} reiniciado, valores normales; ext.automat desconectado']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'permiso', label: 'Permiso de trabajo', ok: ['{PT}'] },
      { id: 'plc', label: 'Estación intervenida', ok: ['{PLC}'] }
    ],
    pistas: [], explica: 'Parece grave, pero coinciden la persona, la estación, el horario y hasta el hash del firmware con {PT}, y la guardia ambiental lo confirmó. Es mantenimiento autorizado. Si el hash hubiera sido distinto, la respuesta correcta era escalar.'
  }
);
