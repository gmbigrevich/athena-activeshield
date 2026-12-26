/* Ministerio de Seguridad y Justicia (escenarios ficticios) */
CASOS.push(
  {
    id: 'SEG-1', ambito: 'seguridad', nivel: 1, dep: 'Defensa Civil', sev: 'media', fuente: 'Correo',
    titulo: 'Miles de correos en diez minutos',
    resumen: 'La cuenta de alertas a la población superó por mucho su volumen habitual de envíos.',
    vars: { N: [5200, 6400, 7100], AV: ['AVISO-088', 'AVISO-093', 'AVISO-101'], USR: 'usr' },
    logs: [
      ['06:40:00', 'correo', "cuenta=alertas enviados={N} asunto='Alerta por viento: {AV}'", 1],
      ['06:41:10', 'identidad', 'cuenta=alertas operador={USR} equipo=CONSOLA-DC01 mfa=ok', 1],
      ['06:42:00', 'tickets', '{AV} alerta por viento fuerte, envío masivo autorizado operador={USR} hoy 06:30', 1],
      ['06:44:00', 'correo', 'destinatarios=lista oficial de suscriptores; enlaces=0 adjuntos=0', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'aviso', label: 'Aviso que lo autoriza', ok: ['{AV}'] }, { id: 'operador', label: 'Operador que lo envió', ok: ['{USR}'] }],
    pistas: ['¿Quién operaba la cuenta y desde qué equipo?', 'Buscá el aviso que motivó el envío.'],
    explica: 'El pico es real y está previsto: {USR} difundió {AV} desde la consola oficial y a la lista oficial. Bloquear la cuenta habría cortado una alerta a la población. Se cierra y se propone una excepción para emergencias.'
  },
  {
    id: 'SEG-2', ambito: 'seguridad', nivel: 2, dep: 'Agencia Provincial de Seguridad Vial', sev: 'alta', fuente: 'EDR',
    titulo: 'Control remoto en el puesto de licencias',
    resumen: 'Se instaló un programa de asistencia remota que no está en la lista autorizada.',
    vars: { USR: 'usr', PC: 'pc', ATQ: 'ip', APP: ['SoporteYa.exe', 'AyudaDirecta.exe', 'RemotoFacil.exe'] },
    logs: [
      ['12:04:00', 'telefonía', 'llamada externa de 14 min al interno de {USR}'],
      ['12:09:31', 'edr', 'equipo={PC} usuario={USR} instala {APP} descargado del navegador', 1],
      ['12:11:02', 'edr', 'equipo={PC} {APP} sesión entrante ip={ATQ} control=total', 1],
      ['12:15:47', 'licencias', 'equipo={PC} usuario={USR} exporta padrón de conductores filas=3100', 1],
      ['12:17:00', 'tickets', 'sin pedidos de soporte para {PC}; soporte oficial no usa {APP}', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1219'],
    campos: [{ id: 'app', label: 'Programa instalado', ok: ['{APP}'] }, { id: 'ip', label: 'IP que tomó el control', ok: ['{ATQ}'] }],
    pistas: ['¿El soporte oficial tenía un pedido abierto?', 'Mirá qué se hizo con la sesión remota abierta.'],
    explica: 'Un falso técnico convenció por teléfono a {USR} de instalar {APP} y exportó datos de conductores. La persona fue engañada, no es sospechosa: se aísla {PC} y se la acompaña para reconstruir lo ocurrido.'
  },
  {
    id: 'SEG-3', ambito: 'seguridad', nivel: 3, dep: 'Videovigilancia', sev: 'alta', fuente: 'DNS',
    titulo: 'Posible túnel DNS desde las cámaras',
    resumen: 'La regla detectó miles de consultas DNS con subdominios largos y aleatorios.',
    vars: { EQ: ['NVR-CENTRO', 'NVR-COSTANERA', 'NVR-TERMINAL'], N: [4120, 5230, 6015] },
    logs: [
      ['12:00:00', 'dns', 'origen={EQ} consultas={N} patrón=[32 hex].rep.nubefirma.example', 1],
      ['12:01:15', 'dns', 'respuestas tipo A de 4 bytes, siempre 127.0.0.x; sin TXT ni NULL', 1],
      ['12:02:00', 'inventario', '{EQ} antivirus NubeFirma: consulta la reputación de cada archivo por DNS a rep.nubefirma.example', 1],
      ['12:03:40', 'edr', 'equipo={EQ} proceso que consulta=nfagent.exe firma=válida', 1],
      ['12:05:00', 'firewall', '{EQ} sin conexiones salientes fuera de la línea base']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'equipo', label: 'Equipo de origen', ok: ['{EQ}'] },
      { id: 'proceso', label: 'Proceso que hace las consultas', ok: ['nfagent.exe'] }
    ],
    pistas: [], explica: 'Los 32 caracteres son hashes de archivos: el antivirus pregunta su reputación por DNS. Las respuestas de 4 bytes no sirven para sacar ni traer datos. La regla dijo «túnel» y no lo hay: falso positivo, con propuesta de excluir rep.nubefirma.example para ese proceso.'
  }
);
