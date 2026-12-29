/* Iniciativa Athena ActiveShield · interfaz */
const CLAVE = 'athena-activeshield-v1';
const $ = (s, n = document) => n.querySelector(s);
const esc = (valor) => (valor ?? '').toString().replace(/[<>&"']/g, (signo) => `&#${signo.charCodeAt(0)};`);
const VER = { vp: 'Verdadero positivo', fp: 'Falso positivo', benigno: 'Benigno' };
const ACC = { cerrar: 'Cerrar', escalar: 'Escalar a N2', contener: 'Contener' };
// Todos los organismos le reportan. Es una propuesta de Grupo Athena: hoy no existe.
const AGENCIA = 'Agencia de Tecnologías de la Información (ATI)';
const REP = { no: 'Sin efecto: va al registro semanal', organismo: 'Un organismo: se reporta a la ATI', provincia: 'Varios organismos: se reporta a la ATI' };
const SEV = { critica: 'Crítica', alta: 'Alta', media: 'Media', baja: 'Baja' };
const RIT = { tranquilo: 'Tranquilo', normal: 'Normal', exigente: 'Exigente' };
const CRIT = { veredicto: 'Veredicto', accion: 'Acción', datos: 'Datos clave y técnica', evidencia: 'Evidencia marcada', marco: 'Datos personales y reporte', parte: 'Parte del incidente' };
const mmss = (s) => (s == null ? 'sin datos' : `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, '0')}`);

/* ---------- Estado: vive en este navegador ---------- */
let E = Deposito.vacio();
try { E = Deposito.leer(localStorage.getItem(CLAVE)); } catch { /* sin almacenamiento */ }
let sinGuardar = false;
const guardar = () => {
  try { localStorage.setItem(CLAVE, JSON.stringify(E)); sinGuardar = false; } catch {
    if (!sinGuardar) avisar('Este navegador no está guardando tu avance. Descargá una copia desde el historial antes de cerrar.');
    sinGuardar = true;
  }
};
let tAviso;
const avisar = (t) => { $('#aviso').textContent = t; clearTimeout(tAviso); tAviso = setTimeout(() => { $('#aviso').textContent = ''; }, 4500); };
const nuevaResp = () => ({ veredicto: null, accion: null, dp: null, rep: null, mitre: '', campos: {}, ev: [], parte: '', pistas: 0 });
const casoDe = (id) => CASOS.find((c) => c.id === id);
const main = $('#principal');
/** Único lugar que escribe HTML. El navegador rechaza cualquier otro (Trusted Types, donde está disponible). */
const politica = globalThis.trustedTypes?.createPolicy('athena', { createHTML: (html) => html });
function dibujar(destino, html) {
  destino.innerHTML = politica ? politica.createHTML(html) : html;
  // Los estilos variables se aplican por código, porque la política de contenido no admite estilos dentro del HTML.
  for (const n of destino.querySelectorAll('[data-n]')) n.style.setProperty('--n', Number(n.dataset.n) || 0);
}
let actual = null; // { alerta, resp, modo }
let guardiaCaso = null, ultimo = 0;
let filtro = { q: '', f: '' };

/* ---------- Inicio ---------- */
const PALABRAS = ['Análisis', 'Contención', 'Escalamiento', 'Respuesta'];
/** Rueda ilustrativa: tres anillos, uno por nivel, que se completan con los casos aprobados. No lleva enlaces. */
function escudo() {
  const RADIOS = [152, 184, 216, 248], total = AMBITOS.length, paso = 360 / total;
  const punto = (radio, grados) => { const a = (grados - 90) * Math.PI / 180; return [360 + radio * Math.cos(a), 300 + radio * Math.sin(a)].map((n) => n.toFixed(1)); };
  const aprobado = (c) => (E.prog[c.id]?.mejor ?? 0) >= Motor.APTO;
  const anillos = [1, 2, 3].map((nivel) => {
    const casos = CASOS.filter((c) => c.nivel === nivel), partes = (l) => (l.length ? Math.max(1, Math.floor(l.length / casos.length * total)) : 0);
    const listos = partes(casos.filter(aprobado)), abiertos = partes(casos.filter((c) => Motor.habilitado(c, E.prog)));
    const [r0, r1] = [RADIOS[nivel - 1], RADIOS[nivel]];
    return Array.from({ length: total }, (_, i) => {
      const a = i * paso, b = a + paso;
      return `<path class="casilla ${i < listos ? 'lista' : i < abiertos ? 'abierta' : ''}" d="M${punto(r0, a)}A${r0} ${r0} 0 0 1 ${punto(r0, b)}L${punto(r1, b)}A${r1} ${r1} 0 0 0 ${punto(r1, a)}Z"/>`;
    }).join('');
  }).join('');
  const rotulos = PALABRAS.map((palabra, i) => { const [x, y] = punto(262, (i + 0.5) * 360 / PALABRAS.length); return `<text x="${x}" y="${Number(y) + 7}" text-anchor="${i < PALABRAS.length / 2 ? 'start' : 'end'}">${palabra}</text>`; }).join('');
  const hechos = CASOS.filter(aprobado).length;
  return `<div class="radar"><svg class="escudo" viewBox="-90 14 900 572" role="img" aria-label="Logotipo de Grupo Athena rodeado por las tareas de un SOC. Casos aprobados: ${hechos} de ${CASOS.length}."><defs><clipPath id="recorte"><circle cx="360" cy="300" r="143"/></clipPath></defs><image href="${LOGO}" x="216" y="156" width="288" height="288" clip-path="url(#recorte)"/>${anillos}${rotulos}</svg></div>`;
}
const estaAprobado = (c) => (E.prog[c.id]?.mejor ?? 0) >= Motor.APTO;
const PASOS = [
  ['Leé la alerta', 'Llega con un organismo, una severidad y la herramienta que la detectó.'],
  ['Buscá la evidencia', 'Los registros mezclan el incidente con actividad normal. Marcás las líneas que lo prueban.'],
  ['Decidí', 'Cerrar, escalar a N2 o contener. También definís el alcance y cómo se reporta.'],
  ['Recibí la corrección', 'Cada criterio tiene su puntaje y su explicación. Se aprueba con 70 puntos, si marcaste evidencia y no cerraste una amenaza real.']
];
/** Lleva la vista y el foco al comienzo de una sección. */
function irA(id) { const n = id && document.getElementById(id); if (n) { n.focus({ preventScroll: true }); n.scrollIntoView(); } }
/** Página de presentación. Todo lo que es practicar queda detrás de «Entrar al simulador». */
function vInicio(foco) {
  const hechos = CASOS.filter(estaAprobado).length;
  dibujar(main, `<div class="portada"><div class="ancho"><div class="texto">
    <div class="titulo"><h1>Simulador SOC L1</h1>
    <p class="objetivo">Objetivo: ámbito público en Chubut</p></div>
    <p>Tomá la guardia del Poder Ejecutivo del Chubut: investigá alertas de ${AMBITOS.length} organismos, decidí qué hacer y defendé tu decisión con evidencia.</p>
    <div class="fila"><a class="boton lleno" href="#panel">${hechos ? 'Seguir practicando' : 'Entrar al simulador'}</a><a class="boton" href="#como">Ver cómo se juega</a></div>
    ${hechos ? `<p class="suave">Completaste ${hechos} de ${CASOS.length} casos del escudo.</p>` : ''}
  </div>${escudo()}</div></div>
  <div class="ancho presentacion">
    <section><h2>Un entorno seguro para practicar</h2><p>Athena ActiveShield es un simulador educativo de un centro de operaciones de seguridad (SOC). Recibís alertas, revisás registros y decidís cómo responder, igual que un analista de nivel 1.</p><div class="modos">
      <div class="modo"><h3>A quién va dirigido</h3><ul><li>Analistas SOC de nivel 1.</li><li>Técnicos informáticos orientados a la ciberseguridad defensiva.</li><li>Estudiantes de seguridad informática.</li><li>Personas interesadas en la temática.</li></ul></div>
      <div class="modo"><h3>Por qué se hizo</h3><p>Para que puedas practicar y equivocarte sin comprometer a personas ni datos reales. Los incidentes, las cuentas y los sistemas son inventados.</p></div>
    </div></section>
    <section id="como" tabindex="-1"><h2>Así se trabaja un caso</h2><ol class="pasos">${PASOS.map(([t, d]) => `<li><h3>${t}</h3><p>${d}</p></li>`).join('')}</ol></section>
    <section><h2>Dos maneras de practicar</h2><div class="modos">
      <div class="modo"><h3>Recorrido por organismos</h3><p>Sin reloj. Elegís un organismo y avanzás del nivel 1 al 3. Las pistas son gratis al principio, después restan puntos y en el último nivel no hay.</p><a class="boton" href="#progresivo">Elegir un organismo</a></div>
      <div class="modo"><h3>Tiempo real</h3><p>Las alertas entran solas y se acumulan, cada una con su plazo según la severidad. Vos decidís cuál atender primero. La corrección llega al terminar.</p><a class="boton" href="#guardia">Tomar una guardia</a></div>
    </div></section>
    <section><h2>${AMBITOS.length} organismos, ${CASOS.length} casos</h2><dl class="organismos">${Object.entries(GRUPOS).map(([g, nombre]) => `<div><dt>${nombre}</dt><dd>${AMBITOS.filter((a) => a.grupo === g).map((a) => a.corto).join(', ')}</dd></div>`).join('')}</dl></section>
  </div>`);
  irA(foco);
}

/* ---------- Copia del avance ---------- */
const CADA = 5; // casos aprobados sin copia que disparan el recordatorio
const pendientesDeCopia = () => Deposito.aprobados(E) - E.copia.casos;
const tocaRecordar = () => Deposito.aprobados(E) - Math.max(E.copia.casos, E.copia.aviso) >= CADA;
/** Le pide al navegador que no borre los datos por su cuenta. Puede negarse. */
const protegerDatos = () => { try { navigator.storage?.persist?.().catch(() => {}); } catch { /* no disponible */ } };
async function descargarAvance() {
  const ahora = new Date(), dia = [ahora.getFullYear(), ahora.getMonth() + 1, ahora.getDate()].map((n) => String(n).padStart(2, '0')).join('-');
  const nombre = `avance-athena-activeshield-${dia}.json`, copia = { cuando: ahora.toISOString(), casos: Deposito.aprobados(E), aviso: 0 };
  const contenido = Deposito.crearCopia({ ...E, copia }, copia.cuando);
  try {
    if (typeof descargarEnVisor === 'function') await descargarEnVisor(nombre, contenido);
    else {
      const enlace = document.createElement('a'), url = URL.createObjectURL(new Blob([contenido], { type: 'application/json' }));
      enlace.href = url; enlace.download = nombre; document.body.append(enlace); enlace.click(); enlace.remove();
      setTimeout(() => URL.revokeObjectURL(url), 30000);
    }
  } catch (e) { avisar(e?.code === 'declined' ? 'No se descargó la copia.' : 'No se pudo descargar acá. Abrí el simulador en otro navegador.'); return; }
  E.copia = copia; protegerDatos(); guardar(); ruta();
  avisar(`Copia lista: ${nombre}. Guardala donde puedas encontrarla.`);
}
async function restaurarAvance(archivo) {
  let copia = null;
  try { if (archivo.size <= Deposito.MAX_COPIA) copia = Deposito.leerCopia(await archivo.text()); } catch { /* ilegible */ }
  if (!copia) { avisar('Ese archivo no es una copia de avance válida. Tu avance no cambió.'); return; }
  E = Deposito.combinar(E, copia);
  E.copia = { ...E.copia, casos: Math.max(E.copia.casos, Deposito.aprobados(copia)) };
  protegerDatos(); guardar(); ruta();
  if (!sinGuardar) avisar(`Avance restaurado: ${Deposito.aprobados(E)} casos aprobados y ${E.historial.length} tickets.`);
}
function seccionCopia() {
  const dia = E.copia.cuando && new Date(E.copia.cuando).toLocaleDateString('es-AR');
  return `<section class="pila" id="copia-avance"><h2>Copia de tu avance</h2><p>Tu avance queda guardado solo en este navegador. Con una copia lo recuperás si se borra o lo llevás a otro dispositivo.</p>
    <div class="fila"><button class="lleno" data-a="descargar" ${Deposito.sinAvance(E) ? 'disabled' : ''}>Descargar mi avance</button><button data-a="elegir-copia">Restaurar avance</button><input type="file" id="archivo-copia" accept=".json,application/json" aria-label="Archivo de copia del avance" hidden></div>
    <p class="suave">Al restaurar no se pierde lo que ya tenés: queda la mejor nota de cada caso. ${dia ? `Última copia: ${dia}.` : 'Todavía no descargaste ninguna.'} <span id="resguardo"></span></p></section>`;
}
async function pintarResguardo() {
  let protegido = false; try { protegido = await navigator.storage?.persisted?.(); } catch { /* no disponible */ }
  const n = $('#resguardo'); if (!n) return;
  n.textContent = sinGuardar ? 'Este navegador no está guardando tu avance.' : protegido ? 'El navegador confirmó que no va a borrar tu avance por su cuenta.' : '';
}

/* ---------- Panel: punto de partida para practicar ---------- */
/** Primero el organismo que se venía practicando; si no, el caso pendiente de menor nivel. */
function siguienteCaso() {
  const pendientes = CASOS.filter((c) => Motor.habilitado(c, E.prog) && !estaAprobado(c)).sort((a, b) => a.nivel - b.nivel);
  const reciente = casoDe(E.historial.at(-1)?.id)?.ambito;
  return pendientes.find((c) => c.ambito === reciente) ?? pendientes[0];
}
function vPanel() {
  const hechos = CASOS.filter(estaAprobado).length, c = siguienteCaso(), g = E.guardia && !E.guardia.fin ? E.guardia : null, h = E.historial;
  dibujar(main, `<div class="ancho pila panel"><h1>Panel</h1>
  ${tocaRecordar() ? `<section class="recordatorio"><p><strong>Tenés ${pendientesDeCopia()} casos aprobados sin copia.</strong> Descargala para no perderlos si se borran los datos del navegador.</p><div class="fila"><button class="lleno" data-a="descargar">Descargar mi avance</button><button data-a="mas-tarde">Más tarde</button></div></section>` : ''}
  <div class="modos">
    <section class="modo destacado">${c ? `<p class="suave">${h.length ? 'Seguí con este caso' : 'Empezá por este caso'}</p><h2>${esc(c.titulo)}</h2><p>${AMBITOS.find((a) => a.id === c.ambito).organismo}, nivel ${c.nivel}</p><div class="fila"><a class="boton lleno" href="#caso-${c.id}">Investigar</a><a class="boton" href="#progresivo">Elegir otro</a></div>` : '<h2>Recorrido completo</h2><p>Aprobaste todos los casos. Al repetirlos cambian las cuentas, los equipos y las direcciones.</p><a class="boton lleno" href="#progresivo">Repetir un caso</a>'}</section>
    <section class="modo"><p class="suave">Tiempo real</p><h2>${g ? 'Tenés una guardia en pausa' : 'Guardia con reloj'}</h2><p>${g ? `Tiene ${g.alertas.length} alertas y sigue donde la dejaste.` : 'De 4 a 12 alertas que entran solas, cada una con su plazo.'}</p><a class="boton" href="#${g ? 'turno' : 'guardia'}">${g ? 'Volver a la guardia' : 'Tomar una guardia'}</a></section>
  </div>
  <div class="modos">
    <section class="pila"><h2>Tu avance</h2><p>${hechos} de ${CASOS.length} casos aprobados</p>${[1, 2, 3].map((n) => { const l = CASOS.filter((x) => x.nivel === n), k = l.filter(estaAprobado).length; return `<div class="medida"><span>Nivel ${n}</span><span class="riel"><i data-n="${k / l.length * 100}"></i></span><span class="n">${k} de ${l.length}</span></div>`; }).join('')}</section>
    <section class="pila"><h2>Últimos tickets</h2>${h.length ? `<table><tbody>${h.slice(-4).reverse().map((x) => `<tr><td>${esc(casoDe(x.id)?.titulo ?? x.id)}</td><td class="n ${x.nota >= Motor.APTO ? 'si' : 'no'}">${esc(x.nota)}</td></tr>`).join('')}</tbody></table><a href="#historial">Ver el historial completo</a>` : '<p>Todavía no cerraste ninguno. Si es tu primera vez, el <a href="#manual">manual</a> explica los criterios de corrección.</p><p>¿Ya tenías avance en otro dispositivo? <a href="#historial">Restaurá tu copia</a>.</p>'}</section>
  </div></div>`);
}

/* ---------- Recorrido por organismos ---------- */
function vProgresivo(foco) {
  const NOM = { 1: 'Nivel 1, con guía', 2: 'Nivel 2, pistas con costo', 3: 'Nivel 3, sin ayuda' };
  const abierto = foco || casoDe(E.historial.at(-1)?.id)?.ambito || AMBITOS[0].id;
  const tarjeta = (c) => { const p = E.prog[c.id]; return `<a class="nivel ${p?.mejor >= Motor.APTO ? 'lista' : ''}" href="#caso-${c.id}"><strong>${esc(c.titulo)}</strong>${p ? `<span class="nota">Mejor nota: ${esc(p.mejor)}</span>` : ''}</a>`; };
  const columna = (casos, n) => {
    const l = casos.filter((c) => c.nivel === n), abiertos = l.filter((c) => Motor.habilitado(c, E.prog)), faltan = l.length - abiertos.length;
    return `<div class="columna"><h4>${NOM[n]}</h4>${abiertos.map(tarjeta).join('')}${faltan ? `<p class="nivel cerrado">${faltan === 1 ? 'Falta abrir 1 caso' : `Faltan abrir ${faltan} casos`}</p>` : ''}</div>`;
  };
  const organismo = (a) => {
    const casos = Motor.recorrido(a.id), k = casos.filter(estaAprobado).length;
    return `<details class="ambito" id="a-${a.id}" ${a.id === abierto ? 'open' : ''}><summary><h3>${a.organismo}</h3><span class="cuenta">${k} de ${casos.length}</span></summary><div>${a.nota ? `<p class="suave">${a.nota}</p>` : ''}<div class="niveles">${[1, 2, 3].map((n) => columna(casos, n)).join('')}</div></div></details>`;
  };
  dibujar(main, `<div class="ancho pila"><h1>Recorrido por organismos</h1><p>Elegí un organismo para ver sus casos. Al aprobar uno, con ${Motor.APTO} puntos o más, se abre el siguiente. Al repetir un caso cambian las cuentas, los equipos y las direcciones.</p>
  ${Object.entries(GRUPOS).map(([g, nombre]) => `<h2 class="grupo-titulo">${nombre}</h2><div class="ambitos">${AMBITOS.filter((a) => a.grupo === g).map(organismo).join('')}</div>`).join('')}</div>`);
  if (foco) document.getElementById('a-' + foco)?.scrollIntoView({ block: 'center' });
}

/* ---------- Mesa de trabajo, común a los dos modos ---------- */
const opciones = (nombre, mapa, valor, cls = '') => `<div class="ops ${cls}">${Object.entries(mapa).map(([k, t]) => `<label class="op"><input type="radio" name="${nombre}" value="${k}" ${String(valor) === k ? 'checked' : ''}><span>${t}</span></label>`).join('')}</div>`;
function mesa(al, r, modo) {
  const fuentes = [...new Set(al.registros.map((l) => l.f))].sort();
  const ayuda = modo === 'prog' && al.pistas.length ? `<div class="pila">${al.pistas.slice(0, r.pistas).map((p) => `<p class="pista">${esc(p)}</p>`).join('')}${r.pistas < al.pistas.length ? `<div><button data-a="pista">${al.nivel === 1 ? 'Ver una pista' : `Ver una pista (resta ${Motor.COSTO_PISTA} puntos)`}</button></div>` : ''}</div>` : '';
  return `<div class="ancho mesa"><div>
    <div class="caratula"><p class="suave">${esc(al.ambito.organismo)}${al.dep === al.ambito.organismo ? '' : `. ${esc(al.dep)}`}.</p><h1 class="menor">${esc(al.titulo)}</h1><p>${esc(al.resumen)}</p>
    <p><span class="sev ${al.sev}">Severidad ${SEV[al.sev].toLowerCase()}</span>, detectada por ${esc(al.fuente)}</p>${ayuda}</div>
    <h2>Registros</h2><p class="suave">Marcá las líneas que prueban tu decisión. También hay actividad normal mezclada.</p>
    <div class="filtros"><input id="filtro-q" type="search" aria-label="Buscar en los registros" placeholder="Buscar cuenta, equipo, IP…" value="${esc(filtro.q)}"><select id="filtro-f" aria-label="Fuente"><option value="">Todas las fuentes</option>${fuentes.map((f) => `<option ${f === filtro.f ? 'selected' : ''}>${f}</option>`).join('')}</select></div>
    <div class="registros" id="registros"></div></div>
    <form class="ticket" id="ticket"><h2>Ticket ${al.id}</h2>
    <fieldset><legend>¿Qué es?</legend>${opciones('veredicto', VER, r.veredicto)}</fieldset>
    <fieldset><legend>¿Qué hacés?</legend>${opciones('accion', ACC, r.accion)}</fieldset>
    <fieldset><legend>Datos clave</legend>${al.campos.map((c) => `<label class="campo"><span>${esc(c.label)}</span><input id="c-${c.id}" data-campo="${c.id}" autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="120" value="${esc(r.campos[c.id])}"></label>`).join('')}
    <label class="campo"><span>Técnica MITRE ATT&amp;CK</span><select id="mitre"><option value="">Elegir…</option>${Object.entries(TECNICAS).map(([k, t]) => `<option value="${k}" ${r.mitre === k ? 'selected' : ''}>${k === 'NA' ? t : `${k} ${t}`}</option>`).join('')}</select></label></fieldset>
    <fieldset><legend>¿Hay datos personales afectados?</legend>${opciones('dp', { true: 'Sí', false: 'No' }, r.dp, 'dos')}</fieldset>
    <fieldset><legend>¿Qué alcance tiene y cómo se reporta?</legend>${opciones('rep', REP, r.rep, 'una')}</fieldset>
    <label class="campo"><span>Parte del incidente</span><textarea id="parte" maxlength="2000" placeholder="Qué pasó, a quién afecta, qué evidencia lo prueba y qué hiciste." aria-describedby="cuidado">${esc(r.parte)}</textarea></label>
    <p class="suave" id="cuidado">No escribas datos reales de personas ni de organismos: usá solo los del caso.</p>
    <button class="lleno" type="submit">Cerrar ticket</button><a href="#manual">Consultar criterios</a></form></div>`;
}
function pintarRegistros() {
  const { alerta: al, resp: r } = actual, q = filtro.q.trim().toLowerCase();
  const l = al.registros.filter((x) => (!filtro.f || x.f === filtro.f) && (!q || `${x.t} ${x.f} ${x.m}`.toLowerCase().includes(q)));
  dibujar($('#registros'), l.map((x) => `<div class="reg"><label><input type="checkbox" data-ev="${x.n}" ${r.ev.includes(x.n) ? 'checked' : ''} aria-label="Marcar como evidencia, ${x.t} ${x.f}"></label><span>${x.t}</span><span>${x.f}</span><span class="m">${esc(x.m)}</span></div>`).join('') || '<p class="aire">Ningún registro coincide. Probá con otra búsqueda o con todas las fuentes.</p>');
}
function vCaso(id) {
  const c = casoDe(id);
  if (!c || !Motor.habilitado(c, E.prog)) { location.hash = '#progresivo'; return; }
  const intento = E.prog[id]?.intentos ?? 0;
  const al = Motor.instanciar(c, 'prog' + intento);
  actual = { alerta: al, resp: (E.borradores[id] ??= nuevaResp()), modo: 'prog' };
  filtro = { q: '', f: '' };
  dibujar(main, mesa(al, actual.resp, 'prog'));
  pintarRegistros();
}

/* ---------- Corrección ---------- */
function correccion(al, r, res) {
  const si = (b) => `<span class="${b ? 'si' : 'no'}">${b ? 'Bien' : 'A revisar'}</span>`;
  const valor = (m) => (m.valor === true ? 'Sí' : m.valor === false ? 'No' : REP[m.valor] ?? m.valor ?? '') || 'Sin responder';
  const esp = (m) => (m.esperado === true ? 'Sí' : m.esperado === false ? 'No' : REP[m.esperado] ?? m.esperado);
  const tec = (k) => (k === 'NA' ? TECNICAS.NA : TECNICAS[k] ? `${k} ${TECNICAS[k]}` : k);
  const filas = [['Veredicto', VER[r.veredicto], VER[al.veredicto], r.veredicto === al.veredicto], ['Acción', ACC[r.accion], ACC[al.accion], r.accion === al.accion],
    ...res.campos.map((c) => [c.label, tec(c.valor), tec(c.esperado), c.ok]), ...res.marco.map((m) => [m.label, valor(m), esp(m), m.ok])];
  const opinables = [al.dp === null && 'los datos personales', al.rep === null && 'el alcance y el reporte'].filter(Boolean);
  const motivos = [res.amenazaPerdida && 'cerraste una amenaza real que había que atender', res.sinEvidencia && (res.evidencia.sobran > 2 ? 'marcaste demasiadas líneas que no prueban el caso' : 'no marcaste ninguna línea que pruebe el caso')].filter(Boolean);
  return `<div class="pila">${motivos.length ? `<p class="pista"><strong>Así no se puede aprobar:</strong> ${motivos.join(' y ')}.${res.tope ? ` Por eso la nota queda en ${res.nota}.` : ''}</p>` : ''}<p>${esc(al.explica)}</p>
    <div class="scroll"><table><thead><tr><th>Punto</th><th>Tu respuesta</th><th>Esperado</th><th>Resultado</th></tr></thead><tbody>${filas.map(([a, b, c, ok]) => `<tr><td>${esc(a)}</td><td>${esc(b || 'Sin responder')}</td><td>${esc(c)}</td><td>${si(ok)}</td></tr>`).join('')}</tbody></table></div>
    ${opinables.length ? `<p class="suave">En este caso ${opinables.join(' y ')} admite más de una respuesta razonable y no suma ni resta.</p>` : ''}
    <div class="scroll"><table><thead><tr><th>Criterio</th><th class="n">Puntos</th></tr></thead><tbody>${Object.entries(res.puntos).map(([k, n]) => `<tr><td>${CRIT[k]}${k === 'evidencia' ? `: ${res.evidencia.buenas} de ${res.evidencia.claves} líneas clave${res.evidencia.sobran ? ` y ${res.evidencia.sobran} de más` : ''}` : ''}${k === 'parte' && n < 10 ? `: ${[!res.parte.largo && 'desarrollalo un poco más', !res.parte.cita && 'citá al menos un dato clave'].filter(Boolean).join(' y ')}` : ''}</td><td class="n">${n} de ${Motor.PESOS[k]}</td></tr>`).join('')}${res.descuento ? `<tr><td>Pistas</td><td class="n">−${res.descuento}</td></tr>` : ''}</tbody></table></div>
    <h2>Las líneas que resolvían el caso</h2><div class="registros">${al.registros.filter((l) => l.clave).map((x) => `<div class="reg era"><span></span><span>${x.t}</span><span>${x.f}</span><span class="m">${esc(x.m)}</span></div>`).join('')}</div></div>`;
}
function cerrarProg() {
  const { alerta: al, resp: r } = actual, res = Motor.corregir(al, r), antes = E.prog[al.id];
  E.prog[al.id] = { mejor: Math.max(antes?.mejor ?? 0, res.nota), intentos: (antes?.intentos ?? 0) + 1 };
  E.historial.push({ cuando: new Date().toISOString(), modo: 'progresivo', id: al.id, nota: res.nota, veredicto: r.veredicto, esperado: al.veredicto, accion: r.accion, accionEsperada: al.accion, pistas: r.pistas, plazo: '', respuesta: '' });
  delete E.borradores[al.id]; protegerDatos(); guardar(); actual = null;
  const orden = Motor.recorrido(al.ambito.id), sig = orden[orden.findIndex((c) => c.id === al.id) + 1];
  dibujar(main, `<div class="ancho angosto"><div class="resultado"><div class="pila"><h1>${res.amenazaPerdida ? 'Cerraste una amenaza real' : res.apto ? 'Caso aprobado' : 'Todavía no alcanza'}</h1><p>${esc(al.titulo)}. ${esc(al.ambito.organismo)}.</p>
    <div class="fila">${res.apto && sig ? `<a class="boton lleno" href="#caso-${sig.id}">Ir al caso siguiente</a>` : ''}<a class="boton ${res.apto ? '' : 'lleno'}" href="#caso-${al.id}" data-repetir>Repetir con otros datos</a><a class="boton" href="#ambito-${al.ambito.id}">Ver el recorrido</a></div></div>
    <div class="anillo ${res.apto ? '' : 'mal'}" data-n="${res.nota}"><b>${res.nota}</b>${res.apto ? 'Aprobado' : 'A revisar'}</div></div>${correccion(al, r, res)}</div>`);
  scrollTo(0, 0); titular(); anunciar();
}

/* ---------- Tiempo real ---------- */
function vConfig() {
  if (E.guardia && !E.guardia.fin) { location.hash = '#turno'; return; }
  dibujar(main, `<div class="ancho"><form class="config" id="config"><div class="pila"><h1>Prepará tu guardia</h1><p>El reloj corre mientras estás en la cola o consultás el manual. Si vas a otra sección o cerrás la página, la guardia queda en pausa donde la dejaste.</p></div>
    <fieldset><legend>Organismos que atendés</legend><div class="fila"><button type="button" data-a="todos">Marcar todos</button><button type="button" data-a="ninguno">Desmarcar todos</button></div><div class="chequeos">${AMBITOS.map((a) => `<label class="op"><input type="checkbox" name="amb" value="${a.id}" checked><span>${a.corto}</span></label>`).join('')}</div></fieldset>
    <fieldset><legend>Cantidad de alertas</legend>${opciones('cant', { 4: '4 alertas', 8: '8 alertas', 12: '12 alertas' }, 8)}</fieldset>
    <fieldset><legend>Ritmo</legend>${opciones('ritmo', RIT, 'normal')}</fieldset>
    <div class="scroll"><table><thead><tr><th>Severidad</th>${Object.values(RIT).map((t) => `<th class="n">${t}</th>`).join('')}</tr></thead><tbody>${Object.keys(SEV).map((s) => `<tr><td class="sev ${s}">${SEV[s]}</td>${Object.values(Motor.RITMOS).map((k) => `<td class="n">${mmss(Math.round(Motor.SLA[s] * k))} min</td>`).join('')}</tr>`).join('')}</tbody></table></div>
    <p class="suave">Pasado el plazo, el ticket vale el 70 %. Al doble del plazo, la alerta se pierde y vale cero.</p>
    <div><button class="lleno">Empezar la guardia</button></div></form></div>`);
}
const alertaGuardia = (id) => Motor.instanciar(casoDe(id), E.guardia.semilla);
function vTurno() {
  const g = E.guardia;
  if (!g) { location.hash = '#guardia'; return; }
  if (g.fin) { location.hash = '#informe'; return; }
  dibujar(main, `<div class="tablero"><div><div class="fila extremos"><span><span class="reloj" id="reloj"></span> <span class="suave" id="conteo"></span></span><button data-a="terminar">Terminar guardia</button></div><div class="cola" id="cola"></div></div></div><div id="mesa"></div>`);
  ultimo = Date.now();
  if (!g.seg) Motor.avanzar(g, 0);
  pintarCola(); abrirEnGuardia(g.alertas.find((a) => a.id === guardiaCaso && a.estado === 'cola')?.id ?? null);
}
function pintarCola() {
  const g = E.guardia, cola = g.alertas.filter((a) => a.estado === 'cola');
  dibujar($('#cola'), cola.map((a) => { const c = casoDe(a.id); return `<button class="turno" data-abrir="${a.id}" aria-pressed="${a.id === guardiaCaso}"><b>${esc(c.titulo)}</b><span><span class="sev ${c.sev}">${SEV[c.sev]}</span>, ${AMBITOS.find((x) => x.id === c.ambito).corto}</span><span class="plazo"><i></i></span><span data-resta></span></button>`; }).join('') || '<p class="suave">Sin alertas en cola. La próxima entra en instantes.</p>');
  pintarReloj();
}
function pintarReloj() {
  const g = E.guardia, n = (e) => g.alertas.filter((a) => a.estado === e).length;
  $('#reloj').textContent = mmss(g.seg);
  $('#conteo').textContent = `${n('cola')} en cola, ${n('cerrada')} cerradas, ${n('perdida')} perdidas, ${n('pendiente')} por entrar`;
  for (const b of document.querySelectorAll('[data-abrir]')) {
    const a = g.alertas.find((x) => x.id === b.dataset.abrir), resta = a.sla - (g.seg - a.llega);
    b.classList.toggle('apura', resta > 0 && resta < a.sla * 0.35); b.classList.toggle('vencida', resta <= 0);
    $('i', b).style.width = Math.max(0, Math.min(100, (resta > 0 ? resta / a.sla : 1) * 100)) + '%';
    $('[data-resta]', b).textContent = resta > 0 ? `Quedan ${mmss(resta)}` : `Vencida hace ${mmss(-resta)}`;
  }
}
function abrirEnGuardia(id) {
  const g = E.guardia; guardiaCaso = id; filtro = { q: '', f: '' };
  if (!id) { actual = null; dibujar($('#mesa'), '<div class="ancho"><h1>Elegí una alerta de la cola</h1><p class="aire">Mirá la severidad y el tiempo que le queda a cada una.</p></div>'); pintarCola(); return; }
  const a = g.alertas.find((x) => x.id === id), al = alertaGuardia(id);
  if (a.abierta === null) a.abierta = g.seg;
  actual = { alerta: al, resp: (a.resp ??= nuevaResp()), modo: 'guardia' };
  dibujar($('#mesa'), mesa(al, a.resp, 'guardia')); pintarRegistros(); pintarCola(); guardar();
}
function finGuardia() {
  const g = E.guardia; g.fin = true; actual = null; guardiaCaso = null; $('#aviso').textContent = '';
  for (const a of g.alertas) if (a.estado === 'cerrada') { const c = casoDe(a.id); E.historial.push({ cuando: new Date().toISOString(), modo: 'tiempo real', id: a.id, nota: a.nota, veredicto: a.resp.veredicto, esperado: c.veredicto, accion: a.resp.accion, accionEsperada: c.accion, pistas: 0, plazo: a.cierre - a.llega <= a.sla ? 'en plazo' : 'vencida', respuesta: Math.round(a.cierre - a.llega) }); }
  protegerDatos(); guardar(); location.hash = '#informe';
}
function tic() {
  const g = E.guardia, ahora = Date.now(), dt = Math.min(90, (ahora - ultimo) / 1000); ultimo = ahora;
  if (location.hash !== '#turno' && location.hash !== '#manual') return;
  if (!g || g.fin) return;
  const cambios = Motor.avanzar(g, dt);
  const enMesa = !!$('#reloj');
  for (const [que, id] of cambios) {
    avisar(que === 'llega' ? `Nueva alerta: ${casoDe(id).titulo}` : `Se perdió por falta de atención: ${casoDe(id).titulo}`);
    if (que === 'perdida' && id === guardiaCaso) { guardiaCaso = null; if (enMesa) abrirEnGuardia(null); }
  }
  if (Math.floor(g.seg) % 5 === 0 || cambios.length) guardar();
  if (g.fin) { finGuardia(); return; }
  if (enMesa) cambios.length ? pintarCola() : pintarReloj();
}
function textoInforme(g, i) {
  return `# Informe de guardia, Athena ActiveShield (Grupo Athena)\n\n- Ritmo: ${RIT[g.ritmo]}\n- Se reporta a: ${AGENCIA}, propuesta\n- Nota: ${i.nota}/100\n- Alertas cerradas: ${i.cerradas} de ${i.total} (${i.perdidas} sin atender)\n- Dentro del plazo: ${i.cumplimiento} %\n- Tiempo medio hasta abrir: ${mmss(i.mtta)}\n- Tiempo medio de resolución: ${mmss(i.mttr)}\n- Precisión del veredicto: ${i.precision} %\n- Amenazas reales cerradas por error: ${i.amenazasCerradas}\n\n` +
    g.alertas.map((a) => { const c = casoDe(a.id); return `## ${a.id} ${c.titulo}\n` + (a.estado === 'cerrada' ? `Veredicto: ${VER[a.resp.veredicto]}. Acción: ${ACC[a.resp.accion]}. Nota: ${a.nota}. Resolución: ${mmss(a.cierre - a.llega)}.\n\n${a.resp.parte || '(sin parte)'}` : 'Sin atender.'); }).join('\n\n') + '\n';
}
function vInforme() {
  const g = E.guardia;
  if (!g?.fin) { location.hash = '#guardia'; return; }
  const i = Motor.informe(g);
  dibujar(main, `<div class="ancho pila amplia"><div class="resultado pegado"><div class="pila"><h1>${i.amenazasCerradas ? `Se te escaparon amenazas reales: ${i.amenazasCerradas}` : i.nota >= Motor.APTO ? 'Buena guardia' : 'Guardia terminada'}</h1><p>Cerraste ${i.cerradas} de ${i.total} alertas a ritmo ${RIT[g.ritmo].toLowerCase()}.</p><div class="fila"><button class="lleno" data-a="otra">Tomar otra guardia</button><button data-a="copiar-informe">Copiar informe</button></div></div><div class="anillo ${i.nota >= Motor.APTO ? '' : 'mal'}" data-n="${i.nota}"><b>${i.nota}</b>de 100</div></div>
    <div class="cifras"><div><b>${i.cumplimiento} %</b>dentro del plazo</div><div><b>${mmss(i.mtta)}</b>hasta abrir (MTTA)</div><div><b>${mmss(i.mttr)}</b>hasta resolver (MTTR)</div><div><b>${i.precision} %</b>de veredictos correctos</div></div>
    <div><h2>Corrección por alerta</h2>${g.alertas.map((a) => { const al = alertaGuardia(a.id), ok = a.estado === 'cerrada'; const res = ok ? Motor.corregir(al, a.resp) : null; return `<details><summary><span class="${ok && res.apto ? 'si' : 'no'}">${ok ? esc(a.nota) : 0}</span><span>${esc(al.titulo)}</span><span class="suave fina">${ok ? `${mmss(a.cierre - a.llega)} de ${mmss(a.sla)}` : 'sin atender'}</span></summary><div>${ok ? correccion(al, a.resp, res) : `<p>${esc(al.explica)}</p>`}</div></details>`; }).join('')}</div></div>`);
}

/* ---------- Manual e historial ---------- */
function vManual() {
  dibujar(main, `<div class="ancho manual">${E.guardia && !E.guardia.fin ? '<p class="pista">Tu guardia sigue corriendo. <a href="#turno">Volver a la cola</a></p>' : ''}
  <h1>Manual de guardia</h1>
  <section><h2>¿Qué es?</h2><ul><li><strong>Verdadero positivo:</strong> hubo actividad maliciosa, no autorizada o una exposición real, aunque haya sido bloqueada o por error.</li><li><strong>Falso positivo:</strong> la regla se equivocó; lo que dice que pasó no pasó.</li><li><strong>Benigno:</strong> pasó de verdad, pero estaba autorizado y la autorización cubre a la persona, el equipo y el horario.</li></ul></section>
  <section><h2>¿Qué hacés?</h2><ul><li><strong>Cerrar:</strong> falso positivo, benigno, o ataque bloqueado sin efecto.</li><li><strong>Contener:</strong> compromiso activo en una cuenta o un equipo que el nivel 1 puede aislar.</li><li><strong>Escalar:</strong> cuando puede haber una persona del organismo involucrada; hay equipos clínicos, industriales o cuentas críticas; hay dinero por salir; o la medida depende de otra área.</li></ul></section>
  <section id="reporte"><h2>¿Qué alcance tiene y cómo se reporta?</h2>
  <p>En este modelo, todos los organismos responden a la ${AGENCIA}, un ente autárquico provincial propuesto por Grupo Athena. <strong>Hoy no existe.</strong> Todo incidente con efecto se le reporta. El alcance indica cuánto escaló y dónde hay que contenerlo.</p>
  <ul><li><strong>Efecto en un solo organismo:</strong> se contiene en ese organismo y se reporta a la ATI dentro de las 24 horas.</li>
  <li><strong>Efecto dominó o escalado a varios organismos:</strong> se intenta contener en cada organismo y se reporta a la ATI dentro de las 24 horas. También cuenta si toca un sistema que comparten.</li>
  <li><strong>Falso positivo, actividad autorizada o ataque bloqueado sin efecto:</strong> no requiere el aviso de 24 horas. Se guarda en la documentación que cada organismo presenta a la ATI todas las semanas.</li></ul>
  <p>Que el incidente escale a otros organismos no es lo mismo que «Escalar a N2». Lo segundo es pasar el caso a un analista con más permisos: si el nivel 1 no puede contener, escala a N2 y el incidente se reporta igual.</p>
  <p><strong>Plazo del primer aviso:</strong> dentro de las 24 horas desde que el organismo toma conocimiento del incidente. No hace falta tener todo resuelto: alcanza con qué pasó, a quién afecta y qué se hizo hasta el momento.</p>
  <p><strong>Por qué se registra un ataque bloqueado:</strong> no causó daño, pero varios intentos parecidos en distintos organismos pueden mostrar una campaña. Si aparece algún efecto, deja de ser un ataque bloqueado y corre el plazo de 24 horas.</p>
  <h3>Con qué parámetros se definiría el alcance</h3><p>Los fijaría el Poder Ejecutivo provincial, a partir de estándares reconocidos. Estos son los que más se repiten:</p>
  <ul><li><strong>Extensión:</strong> cuántos organismos, sistemas y personas alcanza.</li><li><strong>Servicio:</strong> qué se interrumpe, por cuánto tiempo y si es esencial.</li><li><strong>Información:</strong> si se expusieron o alteraron datos personales, sensibles o confidenciales.</li><li><strong>Recuperación:</strong> cuánto tiempo y qué recursos hacen falta para volver a operar.</li></ul>
  <h3>Qué hacen en América y Europa</h3><ul>
  <li><strong>Internacional:</strong> <a href="https://www.iso.org/standard/78973.html" rel="noopener noreferrer">ISO/IEC 27035-1:2023</a> ordena el proceso de gestión de incidentes. No fija plazos para reportar.</li>
  <li><strong>Unión Europea:</strong> <a href="https://eur-lex.europa.eu/eli/dir/2022/2555/oj" rel="noopener noreferrer">Directiva NIS2</a>, artículo 23. Para incidentes significativos pide una alerta en 24 horas, una notificación en 72 horas y un informe final al mes de esa notificación.</li>
  <li><strong>España:</strong> <a href="https://boe.es/boe/dias/2021/01/28/pdfs/BOE-A-2021-1192.pdf" rel="noopener noreferrer">Real Decreto 43/2021</a>. Clasifica por peligrosidad e impacto, de bajo a crítico. Desde el nivel alto, la primera notificación es inmediata.</li>
  <li><strong>Estados Unidos:</strong> la <a href="https://www.cisa.gov/incident-notification-guidelines" rel="noopener noreferrer">guía de CISA</a> pide a las agencias civiles federales reportar en una hora desde que su equipo de seguridad identifica el incidente. Mide el impacto en el servicio, en la información y en la recuperación. <a href="https://csrc.nist.gov/pubs/sp/800/61/r3/final" rel="noopener noreferrer">NIST SP 800-61, revisión 3</a> orienta la respuesta.</li>
  <li><strong>Chile:</strong> <a href="https://www.bcn.cl/leychile/navegar?idNorma=1202434" rel="noopener noreferrer">Ley 21.663</a>. Alerta en 3 horas, actualización en 72 horas e informe final en 15 días, con plazos más cortos en algunos casos.</li>
  <li><strong>Argentina:</strong> la Administración Nacional reporta a CERT.ar en 48 horas (<a href="https://www.argentina.gob.ar/normativa/nacional/norma-353181/texto" rel="noopener noreferrer">Disposición 7/2021</a>). No alcanza a la Provincia.</li></ul>
  <p>Esas normas obligan solo a quienes alcanza cada una. El primer aviso de 24 horas de este modelo coincide con el de la Directiva NIS2.</p>
  <p><strong>Es una propuesta didáctica, no un procedimiento oficial.</strong> No encontramos una norma provincial pública que fije destinatarios o plazos para avisar incidentes; si trabajás en un organismo, seguí su procedimiento interno.</p></section>
  <section id="equipo-oficial"><h2>¿Y si no hay un equipo oficial de respuesta?</h2>
  <p>Un equipo oficial de respuesta a incidentes tiene un mandato formal, autonomía para actuar y un registro único de lo que ocurre. Esta sección compara trabajar con y sin él. Describe un escenario general: no evalúa a ningún gobierno, organismo, empresa ni persona.</p>
  <div class="modos"><div class="modo"><h3>Ventajas de no tenerlo</h3><ul><li><strong>Menor costo inicial:</strong> no requiere presupuesto, personal ni guardias propias.</li><li><strong>Decisión cercana:</strong> responde quien conoce el sistema, sin esperar a un tercero.</li><li><strong>Flexibilidad:</strong> cada organización adapta sus procedimientos a su tamaño y actividad.</li><li><strong>Menos concentración:</strong> no hay un único lugar que reúna información delicada sobre fallas e incidentes.</li></ul></div>
  <div class="modo"><h3>Desventajas de no tenerlo</h3><ul><li><strong>Visión parcial:</strong> un mismo ataque a varias organizaciones puede parecer una serie de casos aislados.</li><li><strong>Criterios distintos:</strong> la gravedad, los plazos y los avisos cambian de un lugar a otro.</li><li><strong>Sin contacto único:</strong> cuesta saber a quién avisar y coordinar con otros equipos.</li><li><strong>Aviso más lento:</strong> puede llevar más tiempo saber qué datos se expusieron y a quién informar.</li><li><strong>Aprendizaje disperso:</strong> la evidencia y las lecciones quedan en cada organización.</li><li><strong>Capacidad desigual:</strong> no todas pueden sostener especialistas ni atención permanente.</li></ul></div></div>
  <p>Las ventajas pesan más en organizaciones chicas y con incidentes simples. Las desventajas crecen cuando el incidente cruza organizaciones o alcanza datos de muchas personas. Hay modelos intermedios: un equipo que coordina y registra, mientras cada organización conserva la respuesta sobre sus sistemas.</p>
  <h3>Qué aporta un playbook común</h3><p>Un playbook es una guía de pasos acordada antes del incidente. Estas etapas siguen el esquema de ISO/IEC 27035:</p>
  <ol><li><strong>Preparar:</strong> definir responsables, contactos, inventario de sistemas y datos, y simulacros.</li><li><strong>Detectar e informar:</strong> usar un canal único y registrar hora, origen y evidencia.</li><li><strong>Evaluar y decidir:</strong> clasificar la gravedad e identificar qué datos y cuántas personas alcanza.</li><li><strong>Responder:</strong> contener, preservar la evidencia, recuperar el servicio y avisar a quien corresponda.</li><li><strong>Aprender:</strong> documentar las causas, corregir y actualizar la guía.</li></ol>
  <h3>Qué cuidar según el tipo de dato</h3><ul>
  <li><strong>Personales:</strong> información sobre una persona determinada o que se puede determinar. Hay que identificar a las personas alcanzadas y evaluar si corresponde informarles.</li>
  <li><strong>Sensibles:</strong> salud, vida sexual, origen racial o étnico, opiniones políticas, convicciones y afiliación sindical. Suben la prioridad, y conviene restringir quién ve la evidencia y sumar al área legal.</li>
  <li><strong>Confidenciales:</strong> información reservada por ley, contrato o decisión de la organización, como claves, expedientes o secretos comerciales. Hay que revisar las obligaciones de reserva y cambiar los accesos expuestos.</li></ul>
  <p>Vale para el sector público y el privado. La <a href="https://www.argentina.gob.ar/normativa/nacional/ley-25326-64790/texto" rel="noopener noreferrer">Ley 25.326</a> exige medidas de seguridad y confidencialidad a los responsables de los archivos de datos que alcanza, sean públicos o privados.</p>
  <h3>Estándares para armarlo</h3><ul>
  <li><a href="https://www.iso.org/standard/78973.html" rel="noopener noreferrer">ISO/IEC 27035-1:2023</a>: principios y proceso de gestión de incidentes.</li>
  <li><a href="https://csrc.nist.gov/pubs/sp/800/61/r3/final" rel="noopener noreferrer">NIST SP 800-61, revisión 3</a> (2025): respuesta a incidentes dentro de la gestión de riesgos.</li>
  <li><a href="https://www.iso.org/standard/27701" rel="noopener noreferrer">ISO/IEC 27701:2025</a>: gestión de la privacidad de los datos personales.</li>
  <li><a href="https://www.rfc-editor.org/rfc/rfc2350" rel="noopener noreferrer">RFC 2350</a>: qué debe publicar un equipo de respuesta sobre su alcance, autoridad y servicios.</li></ul>
  <p>Los estándares son voluntarios, salvo que una norma o un contrato los exija. Mientras tanto, una organización puede seguir su procedimiento interno y avisar a CERT.ar en forma voluntaria, si no está obligada a hacerlo.</p></section>
  <section><h2>Normas de referencia</h2><ul>
  <li><a href="https://sistemas.chubut.gov.ar/digesto/sistema/includes/print.php?idile1=84330" rel="noopener noreferrer">Ley I N° 764, de Ministerios</a> (2023): da a la Secretaría General de Gobierno la política informática de la administración provincial. Tuvo cambios posteriores; la lista de organismos sigue el <a href="https://chubut.gob.ar/institucional" rel="noopener noreferrer">sitio oficial</a>.</li>
  <li><a href="https://sistemas.chubut.gov.ar/digesto/sistema/consulta.php?idile1=89471" rel="noopener noreferrer">Ley I N° 812, de Innovación Digital</a> (2025): fija como órgano rector de su plan a la Secretaría General, junto con el Ministerio de Gobierno y la Asesoría General, y crea un comité con los responsables informáticos de cada organismo. No regula el aviso de incidentes.</li>
  <li>Constitución del Chubut, artículo 56, y Ley V N° 74: hábeas data. A nivel nacional, la Ley 25.326 protege los datos personales y considera sensibles los de salud.</li>
  <li><a href="https://servicios.infoleg.gob.ar/infolegInternet/anexos/350000-354999/353181/norma.htm" rel="noopener noreferrer">Decisión Administrativa 641/2021</a>: obliga a reportar incidentes en 48 horas a la Administración Nacional. No alcanza a la Provincia, que puede acudir a CERT.ar de forma voluntaria.</li>
  <li>Ley 26.388, de delitos informáticos, que modificó el Código Penal.</li></ul><p class="suave">Revisado en diciembre de 2026. Siempre se debe verificar la vigencia de los instrumentos legales antes de citarlas en un trabajo.</p></section>
  <section><h2>Qué organismos incluye</h2><p>Son ${AMBITOS.length}, y no todos tienen la misma figura legal:</p><ul>
  <li><strong>Ministerios, secretarías, Asesoría y Fiscalía:</strong> siguen el <a href="https://chubut.gob.ar/institucional" rel="noopener noreferrer">listado oficial</a>. La Escribanía General se rige por la Ley I N° 450, que le da independencia orgánica y funcional.</li>
  <li><strong>Entes autárquicos:</strong> ISSyS, Instituto del Agua, Asistencia Social, Vialidad, Vivienda, Colonización y el Ente Regulador, que en diciembre de 2026 tenía un proyecto de reorganización en la Legislatura.</li>
  <li><strong>Puertos:</strong> las administraciones de Puerto Madryn y Comodoro Rivadavia son entes públicos no estatales. Rawson y Camarones los maneja la Unidad Ejecutora Provincial Portuaria, en la órbita de la Secretaría de Pesca; hay un proyecto para darles administración propia.</li>
  <li><strong>Banco del Chubut:</strong> es una sociedad anónima y tiene reglas propias del sistema financiero, que el simulador no evalúa.</li>
  <li><strong>Dependencias con recorrido propio:</strong> Servicios Públicos y Financiamiento, que integran una secretaría y un ministerio.</li></ul>
  <p>Quedan fuera los poderes Judicial y Legislativo, los municipios, Petrominera, Chubut Deportes y la Casa del Chubut.</p></section>
  <section><h2>Cómo se calcula la nota</h2><div class="scroll"><table><tbody>${Object.entries(Motor.PESOS).map(([k, n]) => `<tr><td>${CRIT[k]}</td><td class="n">${n} puntos</td></tr>`).join('')}</tbody></table></div><p>Se aprueba con ${Motor.APTO} puntos y dos condiciones: no cerrar una amenaza real y marcar al menos una línea que pruebe el caso, con no más de dos líneas de más. Si falta alguna, la nota no pasa de ${Motor.APTO - 1}.</p><p>El parte se revisa por reglas simples: extensión mínima y al menos un dato clave citado. No evalúa la redacción.</p></section></div>`);
}
const VISIBLES = 60; // tickets que se listan en el historial
function vHistorial() {
  const h = E.historial, media = (l) => (l.length ? Math.round(l.reduce((s, x) => s + x.nota, 0) / l.length) : null);
  dibujar(main, `<div class="ancho pila amplia"><h1>Historial</h1>${!h.length ? '<p>Todavía no cerraste ningún ticket. Cuando cierres el primero, vas a ver acá tu avance.</p><div><a class="boton lleno" href="#progresivo">Elegir un caso</a></div>' : ''}
  ${seccionCopia()}${!h.length ? '' : `<h2>Tus resultados</h2>
  <div class="cifras"><div><b>${h.length}</b>tickets cerrados</div><div><b>${media(h)}</b>nota media</div><div><b>${Math.round(h.filter((x) => x.veredicto === x.esperado).length / h.length * 100)} %</b>de veredictos correctos</div><div><b>${h.filter((x) => x.accionEsperada !== 'cerrar' && x.accion === 'cerrar').length}</b>amenazas cerradas por error</div></div>
  <div class="fila"><button data-a="copiar-csv">Copiar datos en CSV</button><button data-a="borrar">Borrar mi avance</button></div>
  ${h.length > VISIBLES ? `<p class="suave">La tabla muestra los últimos ${VISIBLES} tickets de ${h.length}. El CSV los incluye a todos.</p>` : ''}
  <div class="scroll"><table><thead><tr><th>Caso</th><th>Modo</th><th class="n">Nota</th></tr></thead><tbody>${h.slice(-VISIBLES).reverse().map((x) => `<tr><td>${esc(casoDe(x.id)?.titulo ?? x.id)}</td><td>${x.modo === 'progresivo' ? 'recorrido' : esc(x.modo)}</td><td class="n">${esc(x.nota)}</td></tr>`).join('')}</tbody></table></div>`}</div>`);
  pintarResguardo();
}
async function copiar(t) {
  try { await navigator.clipboard.writeText(t); avisar('Copiado.'); } catch {
    let c = $('#copia'); if (!c) { c = document.createElement('textarea'); c.id = 'copia'; c.readOnly = true; c.setAttribute('aria-label', 'Texto para copiar'); $('.ancho', main).append(c); }
    c.value = t; c.scrollIntoView({ block: 'center' }); c.select(); avisar('El navegador no permitió copiar. Copiá el texto seleccionado.');
  }
}

/* ---------- Eventos y rutas ---------- */
main.addEventListener('click', (ev) => {
  const ab = ev.target.closest('[data-abrir]'); if (ab) { if (ab.dataset.abrir !== guardiaCaso) { abrirEnGuardia(ab.dataset.abrir); scrollTo(0, 0); anunciar(); } return; }
  const rep = ev.target.closest('[data-repetir]'); if (rep && location.hash === rep.getAttribute('href')) { ev.preventDefault(); ruta(); anunciar(); return; }
  const b = ev.target.closest('[data-a]'); if (!b) return;
  const a = b.dataset.a;
  if (a === 'pista') { actual.resp.pistas++; guardar(); const y = scrollY; dibujar(main, mesa(actual.alerta, actual.resp, 'prog')); pintarRegistros(); scrollTo(0, y); const p = [...document.querySelectorAll('.pista')].at(-1); if (p) { p.tabIndex = -1; p.focus({ preventScroll: true }); } }
  if (a === 'terminar' || a === 'borrar') {
    if (!b.dataset.seguro) { const t = b.textContent; b.dataset.seguro = 1; b.textContent = a === 'borrar' ? 'Confirmar: borrar todo' : 'Confirmar: terminar ahora'; setTimeout(() => { if (b.isConnected) { delete b.dataset.seguro; b.textContent = t; } }, 4000); return; }
    if (a === 'terminar') finGuardia(); else { E = Deposito.vacio(); guardar(); vHistorial(); avisar('Avance borrado.'); }
  }
  if (a === 'todos' || a === 'ninguno') for (const c of document.querySelectorAll('[name=amb]')) c.checked = a === 'todos';
  if (a === 'descargar') descargarAvance();
  if (a === 'elegir-copia') $('#archivo-copia').click();
  if (a === 'mas-tarde') { E.copia.aviso = Deposito.aprobados(E); guardar(); vPanel(); }
  if (a === 'otra') { E.guardia = null; guardar(); location.hash = '#guardia'; }
  if (a === 'copiar-informe') copiar(textoInforme(E.guardia, Motor.informe(E.guardia)));
  if (a === 'copiar-csv') { const k = ['cuando', 'modo', 'id', 'nota', 'veredicto', 'esperado', 'accion', 'accionEsperada', 'pistas', 'plazo', 'respuesta']; copiar([k.join(','), ...E.historial.map((x) => k.map((z) => String(x[z] ?? '').replace(/^[=+@\t\r-]+/, '').replaceAll(',', ' ')).join(','))].join('\n')); }
});
main.addEventListener('input', (ev) => {
  const t = ev.target;
  if (t.type === 'file') { const [archivo] = t.files; t.value = ''; if (archivo) restaurarAvance(archivo); return; }
  if (t.id === 'filtro-q') { filtro.q = t.value; pintarRegistros(); return; }
  if (t.id === 'filtro-f') { filtro.f = t.value; pintarRegistros(); return; }
  if (!actual) return;
  const r = actual.resp;
  if (t.dataset.ev) { const n = +t.dataset.ev; r.ev = t.checked ? [...r.ev, n] : r.ev.filter((x) => x !== n); }
  else if (t.dataset.campo) r.campos[t.dataset.campo] = t.value;
  else if (t.id === 'mitre' || t.id === 'parte') r[t.id] = t.value;
  else if (t.name === 'dp') r.dp = t.value === 'true';
  else if (t.name) r[t.name] = t.value;
  guardar();
});
main.addEventListener('submit', (ev) => {
  ev.preventDefault();
  if (ev.target.id === 'config') {
    const f = new FormData(ev.target), ambitos = f.getAll('amb');
    if (!ambitos.length) { avisar('Elegí al menos un organismo.'); return; }
    E.guardia = Motor.crearGuardia({ ambitos, cantidad: +f.get('cant'), ritmo: f.get('ritmo'), semilla: Date.now().toString(36) });
    guardiaCaso = null; guardar(); location.hash = '#turno'; return;
  }
  if (!actual) return;
  const { resp: r, modo, alerta } = actual;
  if (!r.veredicto || !r.accion) { avisar('Falta elegir qué es y qué hacés.'); $(`[name=${r.veredicto ? 'accion' : 'veredicto'}]`).focus(); return; }
  if (modo === 'prog') { cerrarProg(); return; }
  Motor.cerrarEnGuardia(E.guardia, alerta, r); guardar();
  if (E.guardia.fin) { finGuardia(); return; }
  avisar('Ticket cerrado. La corrección llega al final de la guardia.'); abrirEnGuardia(null); scrollTo(0, 0); anunciar();
});
// Un Map no hereda nombres: un enlace como #constructor cae en el inicio.
const VISTAS = new Map([['panel', vPanel], ['progresivo', vProgresivo], ['guardia', vConfig], ['turno', vTurno], ['informe', vInforme], ['manual', vManual], ['historial', vHistorial]]);
/** Cada pantalla lleva su nombre en la pestaña. */
function titular() { document.title = $('.portada') ? 'Iniciativa Athena ActiveShield' : `${location.hash === '#turno' ? 'Guardia en curso' : $('h1', main)?.textContent ?? 'Simulador'} | Athena ActiveShield`; }
function ruta() {
  const h = location.hash.slice(1); actual = null;
  if (h.startsWith('caso-')) vCaso(h.slice(5)); else if (h.startsWith('ambito-')) vProgresivo(h.slice(7));
  else if (h === 'como') vInicio(h); else (VISTAS.get(h) ?? vInicio)();
  document.body.dataset.zona = $('.portada') ? 'inicio' : 'simulador';
  titular();
  const sec = h.startsWith('caso-') || h.startsWith('ambito-') ? 'progresivo' : h === 'turno' || h === 'informe' ? 'guardia' : h;
  for (const a of document.querySelectorAll('nav a')) a.hash === '#' + sec ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current');
  if (!h.startsWith('ambito-') && h !== 'como') scrollTo(0, 0);
}
// Dos pestañas abiertas: se suma lo que guardó la otra, para que ninguna pise el avance.
addEventListener('storage', (ev) => {
  if (ev.key !== CLAVE || !ev.newValue) return;
  const otra = Deposito.leer(ev.newValue), vista = location.hash.slice(1);
  if (Deposito.sinAvance(otra)) E = { ...otra, guardia: vista === 'turno' ? E.guardia : otra.guardia };
  else { const propia = E.guardia; E = Deposito.combinar(E, otra); E.guardia = vista === 'turno' ? propia : otra.guardia; if (otra.copia.cuando > E.copia.cuando) E.copia = otra.copia; }
  if (['panel', 'progresivo', 'historial'].includes(vista)) VISTAS.get(vista)();
});
/** Al cambiar de pantalla, el foco pasa al título para que los lectores de pantalla la anuncien. */
function anunciar() {
  if (location.hash === '#como') return; // esa sección ya recibe el foco
  const t = $('h1', main); if (t) { t.tabIndex = -1; t.focus({ preventScroll: true }); }
}
addEventListener('hashchange', () => { if (location.hash === '#principal') { main.focus(); return; } ruta(); anunciar(); });

/* ---------- Tema y luz de los botones ---------- */
const raiz = document.documentElement;
const pintarTema = () => { $('#tema span').textContent = raiz.dataset.vista === 'oscuro' ? 'Modo día' : 'Modo oscuro'; };
$('#tema').addEventListener('click', () => {
  raiz.dataset.vista = raiz.dataset.vista === 'oscuro' ? 'claro' : 'oscuro';
  try { localStorage.setItem('athena-tema', raiz.dataset.vista); } catch { /* vale hasta cerrar la página */ }
  pintarTema();
});
pintarTema();
addEventListener('pointermove', (e) => {
  const b = e.target.closest?.('button,.boton,a.nivel,.op'); if (!b) return;
  const r = b.getBoundingClientRect();
  b.style.setProperty('--x', `${e.clientX - r.left}px`); b.style.setProperty('--y', `${e.clientY - r.top}px`);
}, { passive: true });
// Si la persona no tiene un programa de correo, la dirección le queda copiada.
$('#contactar').addEventListener('click', () => { navigator.clipboard?.writeText('gmbigrevich@gmail.com').then(() => avisar('Se copió la dirección de correo: gmbigrevich@gmail.com'), () => {}); });
// La página pública no se deja mostrar dentro de otra, para que nadie la presente como propia u oficial.
if (location.hostname.endsWith('.github.io') && window.top !== window.self) {
  document.body.textContent = 'Por seguridad, Athena ActiveShield no se muestra dentro de otra página. Abrilo en https://gmbigrevich.github.io/athena-activeshield/';
} else {
  setInterval(tic, 1000);
  ruta();
}
