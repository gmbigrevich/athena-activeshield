/* Iniciativa Athena ActiveShield · motor
 * Funciones puras, sin DOM: arman cada alerta a partir de una semilla, la corrigen y conducen la guardia.
 * Copyright (c) 2026 Grupo Athena, licencia MIT. */
const CASOS = [];

/* Los 20 primeros siguen chubut.gob.ar/institucional (diciembre de 2026); el resto lo definió Grupo Athena. */
const GRUPOS = { m: 'Ministerios', s: 'Secretarías', a: 'Asesoría, Fiscalía y Escribanía', e: 'Entes autárquicos', p: 'Puertos y Banco provincial', d: 'Dependencias con recorrido propio' };
const AMBITOS = [
  { id: 'desarrollo-humano', corto: 'Desarrollo Humano', organismo: 'Ministerio de Desarrollo Humano', grupo: 'm' },
  { id: 'economia', corto: 'Economía', organismo: 'Ministerio de Economía', grupo: 'm' },
  { id: 'educacion', corto: 'Educación', organismo: 'Ministerio de Educación', grupo: 'm' },
  { id: 'gobierno', corto: 'Gobierno', organismo: 'Ministerio de Gobierno', grupo: 'm' },
  { id: 'hidrocarburos', corto: 'Hidrocarburos', organismo: 'Ministerio de Hidrocarburos', grupo: 'm' },
  { id: 'produccion', corto: 'Producción', organismo: 'Ministerio de Producción', grupo: 'm' },
  { id: 'seguridad', corto: 'Seguridad y Justicia', organismo: 'Ministerio de Seguridad y Justicia', grupo: 'm' },
  { id: 'turismo', corto: 'Turismo', organismo: 'Ministerio de Turismo y Áreas Protegidas', grupo: 'm' },
  { id: 'ambiente', corto: 'Ambiente', organismo: 'Secretaría de Ambiente y Control de Desarrollo Sustentable', grupo: 's' },
  { id: 'bosques', corto: 'Bosques', organismo: 'Secretaría de Bosques', grupo: 's' },
  { id: 'ciencia', corto: 'Ciencia y Tecnología', organismo: 'Secretaría de Ciencia y Tecnología', grupo: 's' },
  { id: 'gabinete', corto: 'Gabinete', organismo: 'Secretaría de Coordinación de Gabinete', grupo: 's' },
  { id: 'infraestructura', corto: 'Infraestructura', organismo: 'Secretaría de Infraestructura, Energía y Planificación', grupo: 's' },
  { id: 'pesca', corto: 'Pesca', organismo: 'Secretaría de Pesca', grupo: 's' },
  { id: 'salud', corto: 'Salud', organismo: 'Secretaría de Salud', grupo: 's' },
  { id: 'trabajo', corto: 'Trabajo', organismo: 'Secretaría de Trabajo', grupo: 's' },
  { id: 'vinculacion', corto: 'Vinculación', organismo: 'Secretaría de Vinculación Ciudadana', grupo: 's' },
  { id: 'secretaria-general', corto: 'Secretaría General', organismo: 'Secretaría General de Gobierno', grupo: 's' },
  { id: 'asesoria', corto: 'Asesoría General', organismo: 'Asesoría General de Gobierno', grupo: 'a' },
  { id: 'fiscalia', corto: 'Fiscalía de Estado', organismo: 'Fiscalía de Estado', grupo: 'a' },
  { id: 'escribania', corto: 'Escribanía', organismo: 'Escribanía General de Gobierno', grupo: 'a' },
  { id: 'issys', corto: 'Seguridad Social', organismo: 'Instituto de Seguridad Social y Seguros (ISSyS)', grupo: 'e' },
  { id: 'agua', corto: 'Instituto del Agua', organismo: 'Instituto Provincial del Agua (IPA)', grupo: 'e' },
  { id: 'asistencia-social', corto: 'Asistencia Social', organismo: 'Instituto de Asistencia Social (Lotería del Chubut)', grupo: 'e' },
  { id: 'vialidad', corto: 'Vialidad', organismo: 'Administración de Vialidad Provincial', grupo: 'e' },
  { id: 'vivienda', corto: 'Vivienda', organismo: 'Instituto Provincial de la Vivienda y Desarrollo Urbano', grupo: 'e' },
  { id: 'colonizacion', corto: 'Colonización', organismo: 'Instituto Autárquico de Colonización y Fomento Rural', grupo: 'e' },
  { id: 'ente-regulador', corto: 'Ente Regulador', organismo: 'Ente Regulador de Servicios Públicos', grupo: 'e' },
  { id: 'puertos', corto: 'Puertos', organismo: 'Administraciones Portuarias', grupo: 'p', nota: 'Puerto Madryn, Comodoro Rivadavia y la Unidad Ejecutora de Rawson y Camarones' },
  { id: 'banco', corto: 'Banco del Chubut', organismo: 'Banco del Chubut S.A.', grupo: 'p', nota: 'Sociedad anónima con participación provincial' },
  { id: 'servicios-publicos', corto: 'Servicios Públicos', organismo: 'Dirección General de Servicios Públicos', grupo: 'd', nota: 'Depende de la Secretaría de Infraestructura' },
  { id: 'financiamiento', corto: 'Financiamiento (ex CORFO)', organismo: 'Subsecretaría de Financiamiento y Comercio para la Producción (ex CORFO)', grupo: 'd', nota: 'Depende del Ministerio de Producción' }
];

const TECNICAS = {
  'NA': 'No corresponde',
  'T1003': 'Volcado de credenciales',
  'T1003.001': 'Lectura de claves en la memoria',
  'T1003.006': 'Copia del directorio de usuarios (DCSync)',
  'T1005': 'Datos tomados de un equipo',
  'T1020': 'Exfiltración automática',
  'T1021.002': 'Movimiento por carpetas administrativas',
  'T1036': 'Enmascaramiento',
  'T1040': 'Escucha de la red',
  'T1041': 'Exfiltración por el canal de control',
  'T1046': 'Barrido de servicios internos',
  'T1048': 'Exfiltración por otro canal, como el correo',
  'T1053.005': 'Tarea programada',
  'T1056.001': 'Captura de teclado',
  'T1059': 'Ejecución de comandos y scripts',
  'T1059.001': 'PowerShell',
  'T1071.001': 'Comunicación por protocolos web',
  'T1072': 'Uso de herramientas de distribución de software',
  'T1074': 'Preparación de datos para sacarlos',
  'T1078': 'Uso de cuentas válidas',
  'T1078.001': 'Uso de cuentas de fábrica',
  'T1078.004': 'Uso de cuentas en la nube',
  'T1080': 'Contaminación de carpetas compartidas',
  'T1090': 'Uso de proxy o túnel para ocultar el origen',
  'T1091': 'Propagación por medios extraíbles',
  'T1098': 'Manipulación de cuentas',
  'T1098.005': 'Registro de un dispositivo ajeno',
  'T1110.001': 'Adivinación de contraseñas',
  'T1110.003': 'Rociado de contraseñas',
  'T1110.004': 'Relleno de credenciales',
  'T1111': 'Interceptación del segundo factor',
  'T1113': 'Captura de pantalla',
  'T1114.003': 'Reglas de reenvío de correo',
  'T1123': 'Captura de audio',
  'T1125': 'Captura de video',
  'T1133': 'Acceso remoto externo',
  'T1136': 'Creación de cuentas',
  'T1136.001': 'Creación de una cuenta local',
  'T1176': 'Extensiones del navegador',
  'T1189': 'Sitio web comprometido',
  'T1190': 'Explotación de un servicio público',
  'T1195.001': 'Paquete de software malicioso',
  'T1195.002': 'Cadena de suministro de software',
  'T1199': 'Abuso de una relación de confianza',
  'T1200': 'Dispositivo conectado a la red',
  'T1204.002': 'Ejecución de archivo malicioso',
  'T1204.004': 'Orden maliciosa copiada y pegada',
  'T1213': 'Datos de repositorios internos',
  'T1218': 'Uso de programas del sistema para ejecutar código',
  'T1219': 'Programa de acceso remoto',
  'T1486': 'Cifrado de datos para causar impacto',
  'T1489': 'Detención de servicios',
  'T1490': 'Borrado de copias de respaldo',
  'T1491.002': 'Alteración de un sitio público',
  'T1496': 'Uso indebido de recursos, minería',
  'T1498': 'Denegación de servicio en red',
  'T1499': 'Denegación de servicio en un sistema',
  'T1505.003': 'Web shell',
  'T1528': 'Robo de permisos de aplicación',
  'T1530': 'Datos en almacenamiento en la nube',
  'T1534': 'Phishing interno',
  'T1537': 'Transferencia a otra cuenta en la nube',
  'T1539': 'Robo de sesión',
  'T1542': 'Alteración del arranque',
  'T1543': 'Creación o cambio de servicios del sistema',
  'T1547.001': 'Inicio automático',
  'T1550.001': 'Uso de claves de aplicación robadas',
  'T1552.001': 'Credenciales en archivos',
  'T1555.003': 'Contraseñas del navegador',
  'T1556': 'Cambio en el método de autenticación',
  'T1557': 'Adversario en el medio',
  'T1558.003': 'Robo de credenciales de servicio (Kerberoasting)',
  'T1564.008': 'Reglas para ocultar correo',
  'T1565.001': 'Manipulación de datos almacenados',
  'T1565.002': 'Manipulación de datos en tránsito',
  'T1565.003': 'Manipulación de datos al mostrarlos',
  'T1566.001': 'Phishing con adjunto',
  'T1566.002': 'Phishing con enlace',
  'T1566.003': 'Phishing por mensajería o servicios',
  'T1566.004': 'Phishing por teléfono',
  'T1567': 'Exfiltración por un servicio web',
  'T1567.002': 'Exfiltración a la nube',
  'T1572': 'Túnel de protocolo',
  'T1583.001': 'Registro de dominios propios',
  'T1584.001': 'Toma de dominios ajenos',
  'T1585.001': 'Creación de perfiles falsos',
  'T1585.002': 'Creación de casillas falsas',
  'T1595.001': 'Barrido de direcciones IP',
  'T1595.002': 'Búsqueda de vulnerabilidades',
  'T1598.003': 'Phishing para obtener información',
  'T1608': 'Preparación de archivos maliciosos en línea',
  'T1621': 'Fatiga de MFA',
  'T1649': 'Robo o falsificación de certificados',
  'T1657': 'Robo financiero',
  'T1667': 'Bombardeo de correos',
  'T1684.001': 'Suplantación de identidad',
  'T1684': 'Ingeniería social',
  'T1685': 'Desactivación de herramientas de seguridad',
  'T0831': 'Manipulación del control (ICS)',
  'T0836': 'Cambio de parámetros (ICS)',
  'T0843': 'Carga de programa en un controlador (ICS)',
  'T0859': 'Uso de cuentas válidas (ICS)',
  'T1692.001': 'Orden no autorizada (ICS)'
};

const Motor = (() => {
  'use strict';
  const PESOS = { veredicto: 30, accion: 20, datos: 20, evidencia: 10, marco: 10, parte: 10 };
  const APTO = 70, PARTE_MIN = 60, COSTO_PISTA = 5;
  const SLA = { critica: 240, alta: 360, media: 480, baja: 600 }; // segundos
  const RITMOS = { tranquilo: 1.5, normal: 1, exigente: 0.7 };
  const RUIDO = { 1: 6, 2: 12, 3: 20 }, RUIDO_POR_CASO = 2;

  /** Azar repetible: xorshift de 32 bits (G. Marsaglia, «Xorshift RNGs», 2003), sembrado con el texto. */
  function azar(texto) {
    let estado = 7;
    for (const letra of String(texto)) estado = (Math.imul(estado, 31) + letra.codePointAt(0)) | 0;
    const paso = () => { estado ^= estado << 13; estado ^= estado >>> 17; estado ^= estado << 5; return estado >>> 0; };
    if (estado === 0) estado = 1; // con cero, xorshift se queda en cero
    for (let k = 0; k < 16; k++) paso(); // separa semillas parecidas
    return () => paso() / 2 ** 32;
  }
  /** Los casos de un organismo en el orden en que se abren: por nivel y, dentro del nivel, como están escritos. */
  const recorridos = new Map();
  function recorrido(ambito) {
    if (!recorridos.has(ambito)) recorridos.set(ambito, CASOS.filter((c) => c.ambito === ambito).sort((a, b) => a.nivel - b.nivel));
    return recorridos.get(ambito);
  }
  const elegir = (r, lista) => lista.at(Math.trunc(r() * lista.length));
  const mezclar = (r, lista) => lista.map((valor) => ({ valor, orden: r() })).sort((a, b) => a.orden - b.orden).map((x) => x.valor);

  const USUARIOS = ['m.quiroga', 'l.ferreyra', 's.ojeda', 'r.villalba', 'c.benitez', 'a.maidana', 'j.leiva', 'f.cardozo', 'n.arias', 'v.sosa', 'd.funes', 'p.ledesma'];
  const IPS = ['203.0.113.18', '203.0.113.77', '203.0.113.142', '198.51.100.23', '198.51.100.91', '198.51.100.204', '192.0.2.55', '192.0.2.119', '192.0.2.231'];
  const SITIOS = ['intranet.athena.example', 'correo.athena.example', 'expedientes.athena.example', 'compras.athena.example', 'capacitacion.example', 'mapas.example'];
  const aSeg = (hora) => hora.split(':').reduce((total, parte) => total * 60 + Number(parte), 0);
  const aHora = (seg) => new Date((((seg % 86400) + 86400) % 86400) * 1000).toISOString().slice(11, 19);

  const FONDO = {
    firewall: (r, x) => `PERMITIDO tcp ${x.pc()} -> ${x.ip()}:443 bytes_salida=${900 + Math.floor(r() * 60000)}`,
    proxy: (r, x) => `usuario=${x.usr()} GET https://${elegir(r, SITIOS)}/ 200`,
    identidad: (r, x) => `login OK usuario=${x.usr()} equipo=${x.pc()} mfa=ok`,
    correo: (r, x) => `entregado de=${elegir(r, ['mesa.entradas', 'novedades', 'compras'])}@athena.example para=${x.usr()} asunto='${elegir(r, ['Reunión de área', 'Expediente para la firma', 'Novedades del mes', 'Turnos de guardia'])}' spf=pass`,
    edr: (r, x) => `equipo=${x.pc()} usuario=${x.usr()} proceso=${elegir(r, ['chrome.exe', 'outlook.exe', 'excel.exe', 'teams.exe'])} padre=explorer.exe firma=válida`,
    dns: (r, x) => `consulta A ${elegir(r, SITIOS)} origen=${x.pc()} NOERROR`
  };

  /** Arma una alerta concreta. La misma semilla da siempre los mismos datos; otra semilla los cambia. */
  function instanciar(caso, semilla) {
    const r = azar(`${caso.id}|${semilla}`);
    const iA = AMBITOS.findIndex((a) => a.id === caso.ambito) + 1;
    const pcs = Array.from({ length: 14 }, (_, i) => `PC-${caso.id.slice(0, 3)}-${String(i * 7 + 4).padStart(3, '0')}`);
    const bolsa = { usr: mezclar(r, USUARIOS), ip: mezclar(r, IPS), pc: mezclar(r, pcs) };
    const v = {};
    for (const [k, t] of Object.entries(caso.vars)) v[k] = String(Array.isArray(t) ? elegir(r, t) : bolsa[t].pop());
    const poner = (s) => s.replace(/\{([A-Z]+)\}/g, (_, k) => { if (!(k in v)) throw new Error(`${caso.id}: falta {${k}}`); return v[k]; });
    // Lo que queda en las bolsas es ajeno al caso: el ruido nunca parece evidencia.
    const x = { usr: () => elegir(r, bolsa.usr), ip: () => elegir(r, bolsa.ip), pc: () => elegir(r, bolsa.pc) };
    const base = caso.logs.map((l) => aSeg(l[0]));
    for (let i = 1; i < base.length; i++) while (base[i] < base[i - 1]) base[i] += 86400;
    const senal = caso.logs.map(([, f, m, clave], n) => ({ s: base[n], f, m: poner(m), n, clave: !!clave }));
    const ini = base[0] - 240, fin = base[base.length - 1] + 180;
    const fuentes = Object.keys(FONDO);
    const lugar = recorrido(caso.ambito).filter((c) => c.nivel === caso.nivel).indexOf(caso);
    const ruido = Array.from({ length: RUIDO[caso.nivel] + lugar * RUIDO_POR_CASO }, (_, i) => { const f = elegir(r, fuentes); return { s: ini + Math.floor(r() * (fin - ini)), f, m: FONDO[f](r, x), n: 100 + i, clave: false }; });
    return {
      id: caso.id, semilla: String(semilla), ambito: AMBITOS[iA - 1], nivel: caso.nivel, sev: caso.sev, fuente: caso.fuente, dep: caso.dep,
      titulo: caso.titulo, resumen: poner(caso.resumen), pistas: caso.pistas.map(poner), explica: poner(caso.explica),
      veredicto: caso.veredicto, accion: caso.accion, dp: caso.dp, rep: caso.rep, mitre: caso.mitre,
      campos: caso.campos.map((c) => ({ ...c, ok: c.ok.map(poner) })),
      registros: [...senal, ...ruido].sort((a, b) => a.s - b.s || a.n - b.n).map((l) => ({ t: aHora(l.s), f: l.f, m: l.m, n: l.n, clave: l.clave }))
    };
  }

  /** Compara sin distinguir mayúsculas, espacios de más ni comillas o puntuación en los bordes. */
  const norm = (valor) => (valor ?? '').toString().toLowerCase().normalize('NFKC').split(/\s+/).filter(Boolean).join(' ').replace(/^["'«]+/, '').replace(/["'».,;]+$/, '');

  /** Corrige una respuesta. Los puntos opinables (null en el caso) no se evalúan y su peso no resta. */
  function corregir(al, resp = {}) {
    const campos = al.campos.map((c) => ({ label: c.label, valor: resp.campos?.[c.id] ?? '', esperado: c.ok[0], ok: c.ok.some((o) => norm(o) === norm(resp.campos?.[c.id])) }));
    campos.push({ label: 'Técnica MITRE ATT&CK', valor: resp.mitre || '', esperado: al.mitre[0], ok: al.mitre.includes(resp.mitre) });
    const claves = al.registros.filter((l) => l.clave).map((l) => l.n), ev = resp.ev || [];
    const buenas = ev.filter((n) => claves.includes(n)).length, sobran = ev.length - buenas;
    const evOk = buenas >= Math.ceil(claves.length / 2) && sobran <= 2;
    const marco = [];
    if (al.dp !== null) marco.push({ label: 'Datos personales afectados', valor: resp.dp, esperado: al.dp, ok: resp.dp === al.dp });
    if (al.rep !== null) marco.push({ label: 'Alcance y reporte', valor: resp.rep, esperado: al.rep, ok: resp.rep === al.rep });
    const t = norm(resp.parte), largo = String(resp.parte ?? '').trim().length >= PARTE_MIN;
    const cita = al.campos.some((c) => c.ok.some((o) => t.includes(norm(o))));
    const prop = (l) => (l.length ? l.filter((x) => x.ok).length / l.length : 1);
    const puntos = {
      veredicto: resp.veredicto === al.veredicto ? PESOS.veredicto : 0,
      accion: resp.accion === al.accion ? PESOS.accion : 0,
      datos: Math.round(PESOS.datos * prop(campos)),
      evidencia: evOk ? PESOS.evidencia : buenas > 0 && sobran <= 2 ? PESOS.evidencia / 2 : 0,
      marco: Math.round(PESOS.marco * prop(marco)),
      parte: (largo ? PESOS.parte / 2 : 0) + (cita ? PESOS.parte / 2 : 0)
    };
    const descuento = al.nivel === 2 ? (resp.pistas || 0) * COSTO_PISTA : 0;
    const suma = Math.max(0, Object.values(puntos).reduce((s, n) => s + n, 0) - descuento);
    // Dos condiciones para aprobar, sin importar el resto: no cerrar una amenaza real y haber encontrado evidencia.
    const amenazaPerdida = al.accion !== 'cerrar' && resp.accion === 'cerrar', sinEvidencia = puntos.evidencia === 0;
    const nota = amenazaPerdida || sinEvidencia ? Math.min(suma, APTO - 1) : suma;
    return { nota, puntos, descuento, tope: nota < suma, sinEvidencia, campos, marco, evidencia: { claves: claves.length, buenas, sobran }, parte: { largo, cita }, apto: nota >= APTO, amenazaPerdida };
  }

  /* ---------- Modo progresivo: cada caso abre el siguiente de su organismo; lo ya practicado no se vuelve a cerrar ---------- */
  function habilitado(caso, prog) {
    const orden = recorrido(caso.ambito), previo = orden[orden.indexOf(caso) - 1];
    return !previo || Object.hasOwn(prog, caso.id) || (prog[previo.id]?.mejor ?? 0) >= APTO;
  }

  /* ---------- Modo tiempo real ---------- */
  function crearGuardia({ ambitos, cantidad, ritmo, semilla }) {
    const r = azar('guardia|' + semilla), k = RITMOS[ritmo];
    const elegidos = mezclar(r, CASOS.filter((c) => ambitos.includes(c.ambito))).slice(0, cantidad);
    let t = 0;
    const alertas = elegidos.map((c, i) => {
      if (i > 0) t += Math.round((i === 1 ? 25 : 70 + r() * 60) * k);
      return { id: c.id, llega: t, sla: Math.round(SLA[c.sev] * k), estado: 'pendiente', abierta: null, cierre: null, resp: null, nota: null };
    });
    return { semilla: String(semilla), ritmo, ambitos, seg: 0, alertas, fin: false };
  }
  /** Avanza el reloj de la guardia: ingresa alertas y da por perdidas las que duplican su plazo. */
  function avanzar(g, dt) {
    g.seg += dt;
    const cambios = [];
    for (const a of g.alertas) {
      if (a.estado === 'pendiente' && g.seg >= a.llega) { a.estado = 'cola'; cambios.push(['llega', a.id]); }
      if (a.estado === 'cola' && g.seg - a.llega > a.sla * 2) { a.estado = 'perdida'; a.nota = 0; a.cierre = g.seg; cambios.push(['perdida', a.id]); }
    }
    if (g.alertas.every((a) => a.estado === 'cerrada' || a.estado === 'perdida')) g.fin = true;
    return cambios;
  }
  function cerrarEnGuardia(g, al, resp) {
    const a = g.alertas.find((z) => z.id === al.id);
    if (!a || a.estado !== 'cola') return null;
    const res = corregir(al, resp);
    a.estado = 'cerrada'; a.resp = resp; a.cierre = g.seg; a.nota = res.nota;
    if (a.abierta === null) a.abierta = g.seg;
    if (g.alertas.every((z) => z.estado === 'cerrada' || z.estado === 'perdida')) g.fin = true;
    return res;
  }
  /** Indicadores de la guardia. Fuera de plazo, un ticket vale el 70 % de su nota. */
  function informe(g) {
    const media = (l) => (l.length ? Math.round(l.reduce((s, n) => s + n, 0) / l.length) : null);
    const cerradas = g.alertas.filter((a) => a.estado === 'cerrada');
    const enPlazo = cerradas.filter((a) => a.cierre - a.llega <= a.sla);
    const pierde = cerradas.filter((a) => { const c = CASOS.find((z) => z.id === a.id); return c.accion !== 'cerrar' && a.resp.accion === 'cerrar'; });
    return {
      total: g.alertas.length, cerradas: cerradas.length, perdidas: g.alertas.length - cerradas.length, enPlazo: enPlazo.length,
      cumplimiento: Math.round((enPlazo.length / g.alertas.length) * 100),
      mtta: media(cerradas.map((a) => a.abierta - a.llega)), mttr: media(cerradas.map((a) => a.cierre - a.llega)),
      amenazasCerradas: pierde.length,
      precision: cerradas.length ? Math.round((cerradas.filter((a) => a.resp.veredicto === CASOS.find((z) => z.id === a.id).veredicto).length / cerradas.length) * 100) : 0,
      nota: media(g.alertas.map((a) => (a.estado !== 'cerrada' ? 0 : a.nota * (a.cierre - a.llega <= a.sla ? 1 : 0.7))))
    };
  }
  return { PESOS, APTO, PARTE_MIN, COSTO_PISTA, SLA, RITMOS, recorrido, instanciar, corregir, habilitado, crearGuardia, avanzar, cerrarEnGuardia, informe };
})();
