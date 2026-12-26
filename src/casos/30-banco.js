/* Banco del Chubut S.A. (escenarios ficticios) */
CASOS.push(
  {
    id: 'BAN-1', ambito: 'banco', nivel: 1, dep: 'Sucursales', sev: 'alta', fuente: 'EDR',
    titulo: 'Un equipo descarga una actualización del navegador',
    resumen: 'Un equipo de sucursal ejecutó un archivo bajado de un sitio de noticias.',
    vars: { USR: 'usr', PC: 'pc', ATQ: 'ip', F: ['actualizar_navegador.js', 'update_browser.js', 'version_nueva.js'] },
    logs: [
      ['11:20:00', 'proxy', 'usuario={USR} visita un sitio de noticias que muestra "Actualice su navegador"'],
      ['11:21:10', 'edr', 'equipo={PC} usuario={USR} abre {F}, que lanza wscript.exe', 1],
      ['11:21:40', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:443 descarga=640 KB', 1],
      ['11:23:00', 'edr', 'equipo={PC} consulta usuarios y servidores del dominio', 1],
      ['11:24:00', 'inventario', '{PC} puesto de atención sin claves de clientes; aislamiento permitido']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1189', 'T1204.002'],
    campos: [{ id: 'archivo', label: 'Archivo ejecutado', ok: ['{F}'] }, { id: 'equipo', label: 'Equipo afectado', ok: ['{PC}'] }],
    pistas: ['Los navegadores no se actualizan con un archivo .js.', '¿Qué empezó a consultar el equipo?'],
    explica: 'El sitio de noticias estaba comprometido y ofrecía una actualización falsa. El equipo ya explora el dominio, señal de que preparan el paso siguiente. Se aísla {PC} antes de que lleguen a un servidor.'
  },
  {
    id: 'BAN-2', ambito: 'banco', nivel: 2, dep: 'Capacitación interna', sev: 'alta', fuente: 'Proxy',
    titulo: 'Ciento cuarenta empleados en una página que imita al banco',
    resumen: 'Muchas personas del banco visitaron un sitio que imita el ingreso interno.',
    vars: { DOM: ['portal-empleados.example', 'beneficios-interno.example', 'recibo-digital.example'], EJ: ['SIMULACRO-14', 'SIMULACRO-17', 'SIMULACRO-22'], IP: 'ip' },
    logs: [
      ['10:00:00', 'correo', "envío a 600 empleados asunto='Nuevo recibo digital' enlace={DOM}"],
      ['10:30:00', 'proxy', 'visitas a {DOM}=140 desde equipos del banco', 1],
      ['10:32:00', 'inventario', '{DOM} e {IP} registrados por Seguridad del Banco para ejercicios', 1],
      ['10:33:00', 'tickets', '{EJ} simulacro de phishing aprobado: hoy 10:00, 600 destinatarios, dominio {DOM}', 1],
      ['10:35:00', 'proxy', '{DOM} no guarda contraseñas; redirige a un curso', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'ejercicio', label: 'Ejercicio aprobado', ok: ['{EJ}'] }, { id: 'dominio', label: 'Dominio usado', ok: ['{DOM}'] }],
    pistas: ['¿Quién registró el dominio?', 'Compará fecha, cantidad y dominio con lo aprobado.'],
    explica: 'Es un simulacro propio, aprobado en {EJ} con ese dominio y esa cantidad. Benigno. No conviene anunciarlo a los empleados que consultan: se agradece el reporte y se registra, porque avisar es justo lo que el ejercicio busca.'
  },
  {
    id: 'BAN-3', ambito: 'banco', nivel: 3, dep: 'Cuentas oficiales', sev: 'critica', fuente: 'Antifraude',
    titulo: 'Transferencias desde cuentas públicas a última hora',
    resumen: 'El control antifraude marcó varias transferencias a destinatarios nuevos.',
    vars: { TR: ['TRF-90112', 'TRF-90348', 'TRF-90577'], ATQ: 'ip', TEL: ['linea-reasignada-22', 'linea-reasignada-37', 'linea-reasignada-54'] },
    logs: [
      ['17:30:00', 'telefonía', '{TEL} del firmante pasó a otra tarjeta SIM hoy 16:50', 1],
      ['17:42:00', 'banca', 'login OK firmante ip={ATQ} segundo factor por SMS a {TEL}', 1],
      ['17:48:00', 'banca', 'lote {TR} a 5 destinatarios nuevos, en proceso de acreditación', 1],
      ['17:49:00', 'banca', 'el lote incluye fondos de cuentas de otros organismos', 1],
      ['17:50:00', 'inventario', 'frenar un lote: solo Antifraude, a pedido de N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: null, rep: 'provincia', mitre: ['T1657', 'T1078'],
    campos: [{ id: 'lote', label: 'Lote de transferencias', ok: ['{TR}'] }, { id: 'ip', label: 'IP que operó', ok: ['{ATQ}'] }],
    pistas: [], explica: 'Duplicaron la línea telefónica del firmante para recibir el código por SMS y vaciar cuentas públicas. El lote {TR} todavía puede frenarse, pero solo Antifraude puede hacerlo. Se escala por teléfono en el acto. El SMS no es un segundo factor adecuado para estas cuentas.'
  }
);
