/* Iniciativa Athena ActiveShield · interfaz */
const CLAVE = 'athena-activeshield-v1';
const $ = (s, n = document) => n.querySelector(s);
const esc = (valor) => (valor ?? '').toString().replace(/[<>&"']/g, (signo) => `&#${signo.charCodeAt(0)};`);
const VER = { vp: 'Verdadero positivo', fp: 'Falso positivo', benigno: 'Benigno' };
const ACC = { cerrar: 'Cerrar', escalar: 'Escalar a N2', contener: 'Contener' };
// Coordina la respuesta cuando el incidente excede a un organismo. Es una propuesta de Grupo Athena: hoy no existe.
const AGENCIA = 'Agencia de Tecnologías de la Información';
const REP = { no: 'A nadie', organismo: 'Referente del organismo', provincia: 'Referente y Agencia de TI' };
const SEV = { critica: 'Crítica', alta: 'Alta', media: 'Media', baja: 'Baja' };
const RIT = { tranquilo: 'Tranquilo', normal: 'Normal', exigente: 'Exigente' };
const CRIT = { veredicto: 'Veredicto', accion: 'Acción', datos: 'Datos clave y técnica', evidencia: 'Evidencia marcada', marco: 'Datos personales y avisos', parte: 'Parte del incidente' };
const mmss = (s) => (s == null ? 'sin datos' : `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, '0')}`);

/* ---------- Estado: vive en este navegador ---------- */
const VERSION_DATOS = 4;
const vacio = () => ({ v: VERSION_DATOS, prog: {}, borradores: {}, historial: [], guardia: null });
let E = vacio();
try { const g = JSON.parse(localStorage.getItem(CLAVE)); if (g && typeof g === 'object') E = { ...E, ...g, v: VERSION_DATOS };
  // En la versión 3 los casos INF pasaron a otros organismos: su avance anterior no corresponde a los actuales.
  if (g && (g.v ?? 0) < 3) for (const id of ['INF-1', 'INF-2', 'INF-3']) delete E.prog[id];
  // En la versión 4 cambió el azar: lo que estaba a medio hacer mostraría otros datos. El avance y el historial se conservan.
  if (g && g.v !== VERSION_DATOS) { E.borradores = {}; E.guardia = null; }
  delete E.autoridad; } catch { /* sin almacenamiento */ }
// Datos de versiones anteriores: se descarta lo que ya no corresponde a los casos actuales.
for (const r of Object.values(E.borradores)) if (!(r.rep in REP)) r.rep = null;
if (E.guardia?.alertas?.some((a) => !CASOS.some((c) => c.id === a.id) || (a.resp?.rep && !(a.resp.rep in REP)))) E.guardia = null;
const guardar = () => { try { localStorage.setItem(CLAVE, JSON.stringify(E)); } catch { /* se sigue en memoria */ } };
let tAviso;
const avisar = (t) => { $('#aviso').textContent = t; clearTimeout(tAviso); tAviso = setTimeout(() => { $('#aviso').textContent = ''; }, 4500); };
const nuevaResp = () => ({ veredicto: null, accion: null, dp: null, rep: null, mitre: '', campos: {}, ev: [], parte: '', pistas: 0 });
const casoDe = (id) => CASOS.find((c) => c.id === id);
const main = $('#principal');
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
    const casos = CASOS.filter((c) => c.nivel === nivel), listos = casos.filter(aprobado).length, abiertos = casos.filter((c) => Motor.habilitado(c, E.prog)).length;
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
  ['Decidí', 'Cerrar, escalar a N2 o contener. También definís a quién corresponde avisar.'],
  ['Recibí la corrección', 'Cada criterio tiene su puntaje y su explicación. Con 70 puntos se aprueba.']
];
/** Página de presentación. Todo lo que es practicar queda detrás de «Entrar al simulador». */
function vInicio(foco) {
  const hechos = CASOS.filter(estaAprobado).length;
  main.innerHTML = `<div class="portada"><div class="ancho"><div class="texto">
    <div class="titulo"><h1>Simulador SOC L1</h1>
    <p class="objetivo">Objetivo: ámbito público en Chubut</p></div>
    <p>Tomá la guardia del Poder Ejecutivo del Chubut: investigá alertas de ${AMBITOS.length} organismos, decidí qué hacer y defendé tu decisión con evidencia.</p>
    <div class="fila"><a class="boton lleno" href="#panel">${hechos ? 'Seguir practicando' : 'Entrar al simulador'}</a><a class="boton" href="#como">Ver cómo se juega</a></div>
    ${hechos ? `<p class="suave">Completaste ${hechos} de ${CASOS.length} casos del escudo.</p>` : ''}
  </div>${escudo()}</div></div>
  <div class="ancho presentacion">
    <section id="como" tabindex="-1"><h2>Así se trabaja un caso</h2><ol class="pasos">${PASOS.map(([t, d]) => `<li><h3>${t}</h3><p>${d}</p></li>`).join('')}</ol></section>
    <section><h2>Dos maneras de practicar</h2><div class="modos">
      <div class="modo"><h3>Dificultad progresiva</h3><p>Sin reloj. Elegís un organismo y avanzás del nivel 1 al 3. Las pistas son gratis al principio, después restan puntos y en el último nivel no hay.</p><a class="boton" href="#progresivo">Elegir un organismo</a></div>
      <div class="modo"><h3>Tiempo real</h3><p>Las alertas entran solas y se acumulan, cada una con su plazo según la severidad. Vos decidís cuál atender primero. La corrección llega al terminar.</p><a class="boton" href="#guardia">Tomar una guardia</a></div>
    </div></section>
    <section><h2>${AMBITOS.length} organismos, ${CASOS.length} casos</h2><dl class="organismos">${Object.entries(GRUPOS).map(([g, nombre]) => `<div><dt>${nombre}</dt><dd>${AMBITOS.filter((a) => a.grupo === g).map((a) => a.corto).join(', ')}</dd></div>`).join('')}</dl></section>
  </div>`;
  if (foco) document.getElementById(foco)?.focus();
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
  main.innerHTML = `<div class="ancho pila panel"><h1>Panel</h1>
  <div class="modos">
    <section class="modo destacado">${c ? `<p class="suave">${h.length ? 'Seguí con este caso' : 'Empezá por este caso'}</p><h2>${esc(c.titulo)}</h2><p>${AMBITOS.find((a) => a.id === c.ambito).organismo}, nivel ${c.nivel}</p><div class="fila"><a class="boton lleno" href="#caso-${c.id}">Investigar</a><a class="boton" href="#progresivo">Elegir otro</a></div>` : '<h2>Recorrido completo</h2><p>Aprobaste todos los casos. Al repetirlos cambian las cuentas, los equipos y las direcciones.</p><a class="boton lleno" href="#progresivo">Repetir un caso</a>'}</section>
    <section class="modo"><p class="suave">Tiempo real</p><h2>${g ? 'Tenés una guardia en pausa' : 'Guardia con reloj'}</h2><p>${g ? `Tiene ${g.alertas.length} alertas y sigue donde la dejaste.` : 'De 4 a 12 alertas que entran solas, cada una con su plazo.'}</p><a class="boton" href="#${g ? 'turno' : 'guardia'}">${g ? 'Volver a la guardia' : 'Tomar una guardia'}</a></section>
  </div>
  <div class="modos">
    <section class="pila"><h2>Tu avance</h2><p>${hechos} de ${CASOS.length} casos aprobados</p>${[1, 2, 3].map((n) => { const l = CASOS.filter((x) => x.nivel === n), k = l.filter(estaAprobado).length; return `<div class="medida"><span>Nivel ${n}</span><span class="riel"><i style="width:${k / l.length * 100}%"></i></span><span class="n">${k} de ${l.length}</span></div>`; }).join('')}</section>
    <section class="pila"><h2>Últimos tickets</h2>${h.length ? `<table><tbody>${h.slice(-4).reverse().map((x) => `<tr><td>${esc(casoDe(x.id)?.titulo ?? x.id)}</td><td class="n ${x.nota >= Motor.APTO ? 'si' : 'no'}">${esc(x.nota)}</td></tr>`).join('')}</tbody></table><a href="#historial">Ver el historial completo</a>` : '<p>Todavía no cerraste ninguno. Si es tu primera vez, el <a href="#manual">manual</a> explica los criterios de corrección.</p>'}</section>
  </div></div>`;
}

/* ---------- Progresivo ---------- */
function vProgresivo(foco) {
  const NOM = { 1: 'Nivel 1, con guía', 2: 'Nivel 2, pistas con costo', 3: 'Nivel 3, sin ayuda' };
  main.innerHTML = `<div class="ancho pila"><h1>Recorrido por organismos</h1><p>Con ${Motor.APTO} puntos o más se abre el nivel siguiente de ese organismo. Al repetir un caso cambian las cuentas, los equipos y las direcciones.</p>
  ${Object.entries(GRUPOS).map(([g, nombre]) => `<h2 style="margin-top:20px">${nombre}</h2><div class="ambitos">${AMBITOS.filter((a) => a.grupo === g).map((a) => `<section class="ambito" id="a-${a.id}"><div><h3>${a.organismo}</h3>${a.nota ? `<p class="suave">${a.nota}</p>` : ''}</div><div class="niveles">${CASOS.filter((c) => c.ambito === a.id).map((c) => {
    const p = E.prog[c.id], ok = Motor.habilitado(c, E.prog);
    const cuerpo = `<span class="suave">${NOM[c.nivel]}</span><strong>${ok ? esc(c.titulo) : 'Aprobá el nivel anterior'}</strong>${p ? `<span class="nota">Mejor nota: ${p.mejor}</span>` : ''}`;
    return ok ? `<a class="nivel ${p?.mejor >= Motor.APTO ? 'lista' : ''}" href="#caso-${c.id}">${cuerpo}</a>` : `<div class="nivel cerrado">${cuerpo}</div>`;
  }).join('')}</div></section>`).join('')}</div>`).join('')}</div>`;
  if (foco) document.getElementById('a-' + foco)?.scrollIntoView({ block: 'center' });
}

/* ---------- Mesa de trabajo, común a los dos modos ---------- */
const opciones = (nombre, mapa, valor, cls = '') => `<div class="ops ${cls}">${Object.entries(mapa).map(([k, t]) => `<label class="op"><input type="radio" name="${nombre}" value="${k}" ${String(valor) === k ? 'checked' : ''}><span>${t}</span></label>`).join('')}</div>`;
function mesa(al, r, modo) {
  const fuentes = [...new Set(al.registros.map((l) => l.f))].sort();
  const ayuda = modo === 'prog' && al.pistas.length ? `<div class="pila">${al.pistas.slice(0, r.pistas).map((p) => `<p class="pista">${esc(p)}</p>`).join('')}${r.pistas < al.pistas.length ? `<div><button data-a="pista">${al.nivel === 1 ? 'Ver una pista' : `Ver una pista (resta ${Motor.COSTO_PISTA} puntos)`}</button></div>` : ''}</div>` : '';
  return `<div class="ancho mesa"><div>
    <div class="caratula"><p class="suave">${esc(al.ambito.organismo)}${al.dep === al.ambito.organismo ? '' : `. ${esc(al.dep)}`}.</p><h1 style="font-size:clamp(1.6rem,3.4vw,2.2rem)">${esc(al.titulo)}</h1><p>${esc(al.resumen)}</p>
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
    <fieldset><legend>¿A quién corresponde avisar?</legend>${opciones('rep', REP, r.rep)}</fieldset>
    <label class="campo"><span>Parte del incidente</span><textarea id="parte" maxlength="2000" placeholder="Qué pasó, a quién afecta, qué evidencia lo prueba y qué hiciste.">${esc(r.parte)}</textarea></label>
    <button class="lleno" type="submit">Cerrar ticket</button><a href="#manual">Consultar criterios</a></form></div>`;
}
function pintarRegistros() {
  const { alerta: al, resp: r } = actual, q = filtro.q.trim().toLowerCase();
  const l = al.registros.filter((x) => (!filtro.f || x.f === filtro.f) && (!q || `${x.t} ${x.f} ${x.m}`.toLowerCase().includes(q)));
  $('#registros').innerHTML = l.map((x) => `<div class="reg"><label><input type="checkbox" data-ev="${x.n}" ${r.ev.includes(x.n) ? 'checked' : ''} aria-label="Marcar como evidencia, ${x.t} ${x.f}"></label><span>${x.t}</span><span>${x.f}</span><span class="m">${esc(x.m)}</span></div>`).join('') || '<p style="padding:16px 0">Ningún registro coincide. Probá con otra búsqueda o con todas las fuentes.</p>';
}
function vCaso(id) {
  const c = casoDe(id);
  if (!c || !Motor.habilitado(c, E.prog)) { location.hash = '#progresivo'; return; }
  const intento = E.prog[id]?.intentos ?? 0;
  const al = Motor.instanciar(c, 'prog' + intento);
  actual = { alerta: al, resp: (E.borradores[id] ??= nuevaResp()), modo: 'prog' };
  filtro = { q: '', f: '' };
  main.innerHTML = mesa(al, actual.resp, 'prog');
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
  const opinables = [al.dp === null && 'los datos personales', al.rep === null && 'a quién avisar'].filter(Boolean);
  return `<div class="pila"><p>${esc(al.explica)}</p>
    <div class="scroll"><table><thead><tr><th>Punto</th><th>Tu respuesta</th><th>Esperado</th><th></th></tr></thead><tbody>${filas.map(([a, b, c, ok]) => `<tr><td>${esc(a)}</td><td>${esc(b || 'Sin responder')}</td><td>${esc(c)}</td><td>${si(ok)}</td></tr>`).join('')}</tbody></table></div>
    ${opinables.length ? `<p class="suave">En este caso ${opinables.join(' y ')} admite más de una respuesta razonable y no suma ni resta.</p>` : ''}
    <div class="scroll"><table><thead><tr><th>Criterio</th><th class="n">Puntos</th></tr></thead><tbody>${Object.entries(res.puntos).map(([k, n]) => `<tr><td>${CRIT[k]}${k === 'evidencia' ? `: ${res.evidencia.buenas} de ${res.evidencia.claves} líneas clave${res.evidencia.sobran ? ` y ${res.evidencia.sobran} de más` : ''}` : ''}${k === 'parte' && n < 10 ? `: ${[!res.parte.largo && 'desarrollalo un poco más', !res.parte.cita && 'citá al menos un dato clave'].filter(Boolean).join(' y ')}` : ''}</td><td class="n">${n} de ${Motor.PESOS[k]}</td></tr>`).join('')}${res.descuento ? `<tr><td>Pistas</td><td class="n">−${res.descuento}</td></tr>` : ''}</tbody></table></div>
    <h3>Las líneas que resolvían el caso</h3><div class="registros">${al.registros.filter((l) => l.clave).map((x) => `<div class="reg era"><span></span><span>${x.t}</span><span>${x.f}</span><span class="m">${esc(x.m)}</span></div>`).join('')}</div></div>`;
}
function cerrarProg() {
  const { alerta: al, resp: r } = actual, res = Motor.corregir(al, r), antes = E.prog[al.id];
  E.prog[al.id] = { mejor: Math.max(antes?.mejor ?? 0, res.nota), intentos: (antes?.intentos ?? 0) + 1 };
  E.historial.push({ cuando: new Date().toISOString(), modo: 'progresivo', id: al.id, nota: res.nota, veredicto: r.veredicto, esperado: al.veredicto, accion: r.accion, accionEsperada: al.accion, pistas: r.pistas, plazo: '', respuesta: '' });
  delete E.borradores[al.id]; guardar(); actual = null;
  const sig = CASOS.find((c) => c.ambito === al.ambito.id && c.nivel === al.nivel + 1);
  main.innerHTML = `<div class="ancho" style="max-width:980px"><div class="resultado"><div class="pila"><h1>${res.amenazaPerdida ? 'Cerraste una amenaza real' : res.apto ? 'Caso aprobado' : 'Todavía no alcanza'}</h1><p>${esc(al.titulo)}. ${esc(al.ambito.organismo)}.</p>
    <div class="fila">${res.apto && sig ? `<a class="boton lleno" href="#caso-${sig.id}">Ir al nivel ${sig.nivel}</a>` : ''}<a class="boton ${res.apto ? '' : 'lleno'}" href="#caso-${al.id}" data-repetir>Repetir con otros datos</a><a class="boton" href="#progresivo">Ver el recorrido</a></div></div>
    <div class="anillo ${res.apto ? '' : 'mal'}" style="--n:${res.nota}"><b>${res.nota}</b>${res.apto ? 'Aprobado' : 'A revisar'}</div></div>${correccion(al, r, res)}</div>`;
  scrollTo(0, 0); main.focus();
}

/* ---------- Tiempo real ---------- */
function vConfig() {
  if (E.guardia && !E.guardia.fin) { location.hash = '#turno'; return; }
  main.innerHTML = `<div class="ancho"><form class="config" id="config"><div class="pila"><h1>Prepará tu guardia</h1><p>El reloj corre mientras estás en la cola o consultás el manual. Si vas a otra sección o cerrás la página, la guardia queda en pausa donde la dejaste.</p></div>
    <fieldset><legend>Organismos que atendés</legend><div class="fila"><button type="button" data-a="todos">Marcar todos</button><button type="button" data-a="ninguno">Desmarcar todos</button></div><div class="chequeos">${AMBITOS.map((a) => `<label class="op"><input type="checkbox" name="amb" value="${a.id}" checked><span>${a.corto}</span></label>`).join('')}</div></fieldset>
    <fieldset><legend>Cantidad de alertas</legend>${opciones('cant', { 4: '4 alertas', 8: '8 alertas', 12: '12 alertas' }, 8)}</fieldset>
    <fieldset><legend>Ritmo</legend>${opciones('ritmo', RIT, 'normal')}</fieldset>
    <div class="scroll"><table><thead><tr><th>Severidad</th>${Object.values(RIT).map((t) => `<th class="n">${t}</th>`).join('')}</tr></thead><tbody>${Object.keys(SEV).map((s) => `<tr><td class="sev ${s}">${SEV[s]}</td>${Object.values(Motor.RITMOS).map((k) => `<td class="n">${mmss(Math.round(Motor.SLA[s] * k))} min</td>`).join('')}</tr>`).join('')}</tbody></table></div>
    <p class="suave">Pasado el plazo, el ticket vale el 70 %. Al doble del plazo, la alerta se pierde y vale cero.</p>
    <div><button class="lleno">Empezar la guardia</button></div></form></div>`;
}
const alertaGuardia = (id) => Motor.instanciar(casoDe(id), E.guardia.semilla);
function vTurno() {
  const g = E.guardia;
  if (!g) { location.hash = '#guardia'; return; }
  if (g.fin) { location.hash = '#informe'; return; }
  main.innerHTML = `<div class="tablero"><div><div class="fila" style="justify-content:space-between"><span><span class="reloj" id="reloj"></span> <span class="suave" id="conteo"></span></span><button data-a="terminar">Terminar guardia</button></div><div class="cola" id="cola"></div></div></div><div id="mesa"></div>`;
  ultimo = Date.now();
  if (!g.seg) Motor.avanzar(g, 0);
  pintarCola(); abrirEnGuardia(g.alertas.find((a) => a.id === guardiaCaso && a.estado === 'cola')?.id ?? null);
}
function pintarCola() {
  const g = E.guardia, cola = g.alertas.filter((a) => a.estado === 'cola');
  $('#cola').innerHTML = cola.map((a) => { const c = casoDe(a.id); return `<button class="turno" data-abrir="${a.id}" aria-pressed="${a.id === guardiaCaso}"><b>${esc(c.titulo)}</b><span><span class="sev ${c.sev}">${SEV[c.sev]}</span>, ${AMBITOS.find((x) => x.id === c.ambito).corto}</span><span class="plazo"><i></i></span><span data-resta></span></button>`; }).join('') || '<p class="suave">Sin alertas en cola. La próxima entra en instantes.</p>';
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
  if (!id) { actual = null; $('#mesa').innerHTML = '<div class="ancho"><h1>Elegí una alerta de la cola</h1><p style="margin-top:12px">Mirá la severidad y el tiempo que le queda a cada una.</p></div>'; pintarCola(); return; }
  const a = g.alertas.find((x) => x.id === id), al = alertaGuardia(id);
  if (a.abierta === null) a.abierta = g.seg;
  actual = { alerta: al, resp: (a.resp ??= nuevaResp()), modo: 'guardia' };
  $('#mesa').innerHTML = mesa(al, a.resp, 'guardia'); pintarRegistros(); pintarCola(); guardar();
}
function finGuardia() {
  const g = E.guardia; g.fin = true; actual = null; guardiaCaso = null; $('#aviso').textContent = '';
  for (const a of g.alertas) if (a.estado === 'cerrada') { const c = casoDe(a.id); E.historial.push({ cuando: new Date().toISOString(), modo: 'tiempo real', id: a.id, nota: a.nota, veredicto: a.resp.veredicto, esperado: c.veredicto, accion: a.resp.accion, accionEsperada: c.accion, pistas: 0, plazo: a.cierre - a.llega <= a.sla ? 'en plazo' : 'vencida', respuesta: Math.round(a.cierre - a.llega) }); }
  guardar(); location.hash = '#informe';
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
  return `# Informe de guardia, Athena ActiveShield (Grupo Athena)\n\n- Ritmo: ${RIT[g.ritmo]}\n- Autoridad de respuesta: ${AGENCIA} (propuesta)\n- Nota: ${i.nota}/100\n- Alertas cerradas: ${i.cerradas} de ${i.total} (${i.perdidas} sin atender)\n- Dentro del plazo: ${i.cumplimiento} %\n- Tiempo medio hasta abrir: ${mmss(i.mtta)}\n- Tiempo medio de resolución: ${mmss(i.mttr)}\n- Precisión del veredicto: ${i.precision} %\n- Amenazas reales cerradas por error: ${i.amenazasCerradas}\n\n` +
    g.alertas.map((a) => { const c = casoDe(a.id); return `## ${a.id} ${c.titulo}\n` + (a.estado === 'cerrada' ? `Veredicto: ${VER[a.resp.veredicto]}. Acción: ${ACC[a.resp.accion]}. Nota: ${a.nota}. Resolución: ${mmss(a.cierre - a.llega)}.\n\n${a.resp.parte || '(sin parte)'}` : 'Sin atender.'); }).join('\n\n') + '\n';
}
function vInforme() {
  const g = E.guardia;
  if (!g?.fin) { location.hash = '#guardia'; return; }
  const i = Motor.informe(g);
  main.innerHTML = `<div class="ancho pila" style="gap:28px"><div class="resultado" style="margin:0"><div class="pila"><h1>${i.amenazasCerradas ? `Se te escaparon amenazas reales: ${i.amenazasCerradas}` : i.nota >= Motor.APTO ? 'Buena guardia' : 'Guardia terminada'}</h1><p>Cerraste ${i.cerradas} de ${i.total} alertas a ritmo ${RIT[g.ritmo].toLowerCase()}.</p><div class="fila"><button class="lleno" data-a="otra">Tomar otra guardia</button><button data-a="copiar-informe">Copiar informe</button></div></div><div class="anillo ${i.nota >= Motor.APTO ? '' : 'mal'}" style="--n:${i.nota}"><b>${i.nota}</b>de 100</div></div>
    <div class="cifras"><div><b>${i.cumplimiento} %</b>dentro del plazo</div><div><b>${mmss(i.mtta)}</b>hasta abrir (MTTA)</div><div><b>${mmss(i.mttr)}</b>hasta resolver (MTTR)</div><div><b>${i.precision} %</b>de veredictos correctos</div></div>
    <div><h2>Corrección por alerta</h2>${g.alertas.map((a) => { const al = alertaGuardia(a.id), ok = a.estado === 'cerrada'; const res = ok ? Motor.corregir(al, a.resp) : null; return `<details><summary><span class="${ok && res.apto ? 'si' : 'no'}">${ok ? a.nota : 0}</span><span>${esc(al.titulo)}</span><span class="suave" style="font-weight:400">${ok ? `${mmss(a.cierre - a.llega)} de ${mmss(a.sla)}` : 'sin atender'}</span></summary><div>${ok ? correccion(al, a.resp, res) : `<p>${esc(al.explica)}</p>`}</div></details>`; }).join('')}</div></div>`;
}

/* ---------- Manual e historial ---------- */
function vManual() {
  main.innerHTML = `<div class="ancho manual">${E.guardia && !E.guardia.fin ? '<p class="pista">Tu guardia sigue corriendo. <a href="#turno">Volver a la cola</a></p>' : ''}
  <h1>Manual de guardia</h1>
  <section><h2>¿Qué es?</h2><ul><li><strong>Verdadero positivo:</strong> hubo actividad maliciosa, no autorizada o una exposición real, aunque haya sido bloqueada o por error.</li><li><strong>Falso positivo:</strong> la regla se equivocó; lo que dice que pasó no pasó.</li><li><strong>Benigno:</strong> pasó de verdad, pero estaba autorizado y la autorización cubre a la persona, el equipo y el horario.</li></ul></section>
  <section><h2>¿Qué hacés?</h2><ul><li><strong>Cerrar:</strong> falso positivo, benigno, o ataque bloqueado sin efecto.</li><li><strong>Contener:</strong> compromiso activo en una cuenta o un equipo que el nivel 1 puede aislar.</li><li><strong>Escalar:</strong> cuando puede haber una persona del organismo involucrada; hay equipos clínicos, industriales o cuentas críticas; hay dinero por salir; o la medida depende de otra área.</li></ul></section>
  <section><h2>¿A quién corresponde avisar?</h2><p>Lo decide el alcance del incidente. Si excede a un organismo, coordina la respuesta la ${AGENCIA} (Agencia de TI).</p><p>La Agencia es una propuesta de Grupo Athena: un ente autárquico provincial dedicado a responder ante incidentes. <strong>Hoy no existe.</strong></p><div class="scroll"><table><thead><tr><th>Situación</th><th>Respuesta</th></tr></thead><tbody><tr><td>Incidente con efecto en un solo organismo</td><td>${REP.organismo}</td></tr><tr><td>Incidente que toca un sistema común o a más de un organismo</td><td>${REP.provincia}</td></tr><tr><td>Falso positivo o actividad autorizada</td><td>${REP.no}</td></tr></tbody></table></div><p>Es un criterio didáctico del simulador, no un procedimiento oficial de la Provincia. No encontramos una norma provincial pública que fije destinatarios o plazos para avisar incidentes; si trabajás en un organismo, seguí su procedimiento interno.</p></section>
  <section><h2>Normas de referencia</h2><ul>
  <li><a href="https://sistemas.chubut.gov.ar/digesto/sistema/includes/print.php?idile1=84330">Ley I N° 764, de Ministerios</a> (2023): da a la Secretaría General de Gobierno la política informática de la administración provincial. Tuvo cambios posteriores; la lista de organismos sigue el <a href="https://chubut.gob.ar/institucional">sitio oficial</a>.</li>
  <li><a href="https://sistemas.chubut.gov.ar/digesto/sistema/consulta.php?idile1=89471">Ley I N° 812, de Innovación Digital</a> (2025): fija como órgano rector de su plan a la Secretaría General, junto con el Ministerio de Gobierno y la Asesoría General, y crea un comité con los responsables informáticos de cada organismo. No regula el aviso de incidentes.</li>
  <li>Constitución del Chubut, artículo 56, y Ley V N° 74: hábeas data. A nivel nacional, la Ley 25.326 protege los datos personales y considera sensibles los de salud.</li>
  <li><a href="https://servicios.infoleg.gob.ar/infolegInternet/anexos/350000-354999/353181/norma.htm">Decisión Administrativa 641/2021</a>: obliga a reportar incidentes en 48 horas a la Administración Nacional. No alcanza a la Provincia, que puede acudir a CERT.ar de forma voluntaria.</li>
  <li>Ley 26.388, de delitos informáticos, que modificó el Código Penal.</li></ul><p class="suave">Revisado en diciembre de 2026. Verificá la vigencia antes de citarlas en un trabajo.</p></section>
  <section><h2>Qué organismos incluye</h2><p>Son ${AMBITOS.length}, y no todos tienen la misma figura legal:</p><ul>
  <li><strong>Ministerios, secretarías, Asesoría y Fiscalía:</strong> siguen el <a href="https://chubut.gob.ar/institucional">listado oficial</a>. La Escribanía General se rige por la Ley I N° 450, que le da independencia orgánica y funcional.</li>
  <li><strong>Entes autárquicos:</strong> ISSyS, Instituto del Agua, Asistencia Social, Vialidad, Vivienda, Colonización y el Ente Regulador, que en diciembre de 2026 tenía un proyecto de reorganización en la Legislatura.</li>
  <li><strong>Puertos:</strong> las administraciones de Puerto Madryn y Comodoro Rivadavia son entes públicos no estatales. Rawson y Camarones los maneja la Unidad Ejecutora Provincial Portuaria, en la órbita de la Secretaría de Pesca; hay un proyecto para darles administración propia.</li>
  <li><strong>Banco del Chubut:</strong> es una sociedad anónima y tiene reglas propias del sistema financiero, que el simulador no evalúa.</li>
  <li><strong>Dependencias con recorrido propio:</strong> Servicios Públicos y Financiamiento, que integran una secretaría y un ministerio.</li></ul>
  <p>Quedan fuera los poderes Judicial y Legislativo, los municipios, Petrominera, Chubut Deportes y la Casa del Chubut.</p></section>
  <section><h2>Cómo se calcula la nota</h2><div class="scroll"><table><tbody>${Object.entries(Motor.PESOS).map(([k, n]) => `<tr><td>${CRIT[k]}</td><td class="n">${n} puntos</td></tr>`).join('')}</tbody></table></div><p>El parte se revisa por reglas simples: extensión mínima y al menos un dato clave citado. No evalúa la redacción.</p></section></div>`;
}
function vHistorial() {
  const h = E.historial, media = (l) => (l.length ? Math.round(l.reduce((s, x) => s + x.nota, 0) / l.length) : null);
  main.innerHTML = `<div class="ancho pila" style="gap:28px"><h1>Historial</h1>${!h.length ? '<p>Todavía no cerraste ningún ticket. Cuando cierres el primero, vas a ver acá tu avance.</p><div><a class="boton lleno" href="#progresivo">Elegir un caso</a></div>' : `
  <div class="cifras"><div><b>${h.length}</b>tickets cerrados</div><div><b>${media(h)}</b>nota media</div><div><b>${Math.round(h.filter((x) => x.veredicto === x.esperado).length / h.length * 100)} %</b>de veredictos correctos</div><div><b>${h.filter((x) => x.accionEsperada !== 'cerrar' && x.accion === 'cerrar').length}</b>amenazas cerradas por error</div></div>
  <div class="fila"><button data-a="copiar-csv">Copiar datos en CSV</button><button data-a="borrar">Borrar mi avance</button></div>
  <div class="scroll"><table><thead><tr><th>Caso</th><th>Modo</th><th class="n">Nota</th></tr></thead><tbody>${h.slice(-60).reverse().map((x) => `<tr><td>${esc(casoDe(x.id)?.titulo ?? x.id)}</td><td>${esc(x.modo)}</td><td class="n">${esc(x.nota)}</td></tr>`).join('')}</tbody></table></div>`}</div>`;
}
async function copiar(t) {
  try { await navigator.clipboard.writeText(t); avisar('Copiado.'); } catch {
    let c = $('#copia'); if (!c) { c = document.createElement('textarea'); c.id = 'copia'; c.readOnly = true; c.setAttribute('aria-label', 'Texto para copiar'); $('.ancho', main).append(c); }
    c.value = t; c.scrollIntoView({ block: 'center' }); c.select(); avisar('El navegador no permitió copiar. Copiá el texto seleccionado.');
  }
}

/* ---------- Eventos y rutas ---------- */
main.addEventListener('click', (ev) => {
  const ab = ev.target.closest('[data-abrir]'); if (ab) { if (ab.dataset.abrir !== guardiaCaso) { abrirEnGuardia(ab.dataset.abrir); scrollTo(0, 0); } return; }
  const rep = ev.target.closest('[data-repetir]'); if (rep && location.hash === rep.getAttribute('href')) { ev.preventDefault(); ruta(); return; }
  const b = ev.target.closest('[data-a]'); if (!b) return;
  const a = b.dataset.a;
  if (a === 'pista') { actual.resp.pistas++; guardar(); const y = scrollY; main.innerHTML = mesa(actual.alerta, actual.resp, 'prog'); pintarRegistros(); scrollTo(0, y); }
  if (a === 'terminar' || a === 'borrar') {
    if (!b.dataset.seguro) { const t = b.textContent; b.dataset.seguro = 1; b.textContent = a === 'borrar' ? 'Confirmar: borrar todo' : 'Confirmar: terminar ahora'; setTimeout(() => { if (b.isConnected) { delete b.dataset.seguro; b.textContent = t; } }, 4000); return; }
    if (a === 'terminar') finGuardia(); else { E = vacio(); guardar(); vHistorial(); avisar('Avance borrado.'); }
  }
  if (a === 'todos' || a === 'ninguno') for (const c of document.querySelectorAll('[name=amb]')) c.checked = a === 'todos';
  if (a === 'otra') { E.guardia = null; guardar(); location.hash = '#guardia'; }
  if (a === 'copiar-informe') copiar(textoInforme(E.guardia, Motor.informe(E.guardia)));
  if (a === 'copiar-csv') { const k = ['cuando', 'modo', 'id', 'nota', 'veredicto', 'esperado', 'accion', 'accionEsperada', 'pistas', 'plazo', 'respuesta']; copiar([k.join(','), ...E.historial.map((x) => k.map((z) => x[z]).join(','))].join('\n')); }
});
main.addEventListener('input', (ev) => {
  const t = ev.target;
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
  avisar('Ticket cerrado. La corrección llega al final de la guardia.'); abrirEnGuardia(null); scrollTo(0, 0);
});
function ruta() {
  const h = location.hash.slice(1); actual = null;
  if (h.startsWith('caso-')) vCaso(h.slice(5)); else if (h.startsWith('ambito-')) vProgresivo(h.slice(7));
  else if (h === 'como') vInicio(h);
  else ({ panel: vPanel, progresivo: vProgresivo, guardia: vConfig, turno: vTurno, informe: vInforme, manual: vManual, historial: vHistorial }[h] ?? (() => vInicio()))();
  document.body.dataset.zona = $('.portada') ? 'inicio' : 'simulador';
  const sec = h.startsWith('caso-') || h.startsWith('ambito-') ? 'progresivo' : h === 'turno' || h === 'informe' ? 'guardia' : h;
  for (const a of document.querySelectorAll('nav a')) a.hash === '#' + sec ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current');
  if (!h.startsWith('ambito-') && h !== 'como') scrollTo(0, 0);
}
addEventListener('hashchange', () => { if (location.hash === '#principal') { main.focus(); return; } ruta(); });

/* ---------- Tema y luz de los botones ---------- */
const raiz = document.documentElement, noche = matchMedia('(prefers-color-scheme: dark)');
const esOscuro = () => { const e = getComputedStyle(raiz).colorScheme; return e === 'dark' || (e !== 'light' && noche.matches); };
const pintarTema = () => { const o = esOscuro(); raiz.dataset.vista = o ? 'oscuro' : 'claro'; $('#tema span').textContent = o ? 'Modo día' : 'Modo oscuro'; };
$('#tema').addEventListener('click', () => {
  raiz.dataset.tema = esOscuro() ? 'claro' : 'oscuro';
  try { localStorage.setItem('athena-tema', raiz.dataset.tema); } catch { /* vale hasta cerrar la página */ }
  pintarTema();
});
noche.addEventListener('change', pintarTema);
new MutationObserver(pintarTema).observe(raiz, { attributeFilter: ['data-theme'] });
pintarTema();
addEventListener('pointermove', (e) => {
  const b = e.target.closest?.('button,.boton,a.nivel,.op'); if (!b) return;
  const r = b.getBoundingClientRect();
  b.style.setProperty('--x', `${e.clientX - r.left}px`); b.style.setProperty('--y', `${e.clientY - r.top}px`);
}, { passive: true });
// Si la persona no tiene un programa de correo, la dirección le queda copiada.
$('#contactar').addEventListener('click', () => { navigator.clipboard?.writeText('gmbigrevich@gmail.com').then(() => avisar('Se copió la dirección de correo: gmbigrevich@gmail.com'), () => {}); });
setInterval(tic, 1000);
ruta();
