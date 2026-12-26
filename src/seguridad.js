/* Iniciativa Athena ActiveShield · validación de los datos guardados. Copyright (c) 2026 Grupo Athena, licencia MIT.
   Lo guardado en el navegador no es confiable: otra página del mismo dominio o una extensión pueden alterarlo.
   Se arma un estado nuevo solo con los campos conocidos; lo demás se descarta. */
const VERSION_DATOS = 4;
const Deposito = (() => {
  const MAX_HISTORIAL = 2000, MAX_COPIA = 4e6, PROGRAMA = 'athena-activeshield';
  const PERMITIDO = { veredicto: ['vp', 'fp', 'benigno'], accion: ['cerrar', 'escalar', 'contener'], rep: ['no', 'organismo', 'provincia'], estado: ['pendiente', 'cola', 'cerrada', 'perdida'], modo: ['progresivo', 'tiempo real'], plazo: ['en plazo', 'vencida'] };
  const objeto = (x) => (x !== null && typeof x === 'object' && !Array.isArray(x) ? x : {});
  const lista = (x) => (Array.isArray(x) ? x : []);
  const texto = (x, largo) => (typeof x === 'string' ? x.slice(0, largo) : '');
  const numero = (x, min, max, otro = null) => (typeof x === 'number' && Number.isFinite(x) ? Math.min(max, Math.max(min, x)) : otro);
  const entero = (x, min, max, otro) => Math.round(numero(x, min, max, otro));
  const uno = (x, campo, otro = null) => (PERMITIDO[campo].includes(x) ? x : otro);
  const caso = (id) => CASOS.find((c) => c.id === id);
  const vacio = () => ({ v: VERSION_DATOS, prog: {}, borradores: {}, historial: [], guardia: null, copia: { cuando: '', casos: 0, aviso: 0 } });

  const fecha = (x) => { const ms = typeof x === 'string' ? Date.parse(x) : NaN; return Number.isNaN(ms) ? '' : new Date(ms).toISOString(); };

  function respuesta(x, c) {
    const r = objeto(x), campos = objeto(r.campos);
    return { veredicto: uno(r.veredicto, 'veredicto'), accion: uno(r.accion, 'accion'), dp: typeof r.dp === 'boolean' ? r.dp : null, rep: uno(r.rep, 'rep'),
      mitre: typeof r.mitre === 'string' && Object.hasOwn(TECNICAS, r.mitre) ? r.mitre : '',
      campos: Object.fromEntries(c.campos.map(({ id }) => [id, texto(campos[id], 120)]).filter(([, valor]) => valor)),
      ev: [...new Set(lista(r.ev).filter((n) => Number.isInteger(n) && n >= 0 && n < 200))], parte: texto(r.parte, 2000), pistas: entero(r.pistas, 0, 10, 0) };
  }
  function guardia(x) {
    const g = objeto(x), alertas = lista(g.alertas);
    if (!alertas.length || alertas.length > 12 || !Object.hasOwn(Motor.RITMOS, g.ritmo) || !/^[\w-]{1,24}$/.test(g.semilla)) return null;
    const vistas = new Set(), limpias = [];
    for (const dato of alertas) {
      const a = objeto(dato), c = caso(a.id), estado = uno(a.estado, 'estado');
      const llega = numero(a.llega, 0, 1e5), sla = numero(a.sla, 1, 1e5), cierre = numero(a.cierre, 0, 1e7), abierta = numero(a.abierta, 0, 1e7);
      const resp = a.resp ? respuesta(a.resp, c ?? { campos: [] }) : null;
      if (!c || !estado || vistas.has(a.id) || llega === null || sla === null) return null;
      if (estado === 'cerrada' && (cierre === null || abierta === null || !resp?.veredicto || !resp.accion)) return null;
      vistas.add(a.id);
      limpias.push({ id: c.id, llega, sla, estado, abierta, cierre, resp, nota: estado === 'cerrada' || estado === 'perdida' ? entero(a.nota, 0, 100, 0) : null });
    }
    const terminadas = limpias.every((a) => a.estado === 'cerrada' || a.estado === 'perdida');
    return { semilla: g.semilla, ritmo: g.ritmo, ambitos: AMBITOS.map((a) => a.id).filter((id) => lista(g.ambitos).includes(id)), seg: numero(g.seg, 0, 1e7, 0), alertas: limpias, fin: g.fin === true || terminadas };
  }
  function historial(x) {
    return lista(x).slice(-MAX_HISTORIAL).flatMap((dato) => {
      const h = objeto(dato), c = caso(h.id);
      if (!c) return [];
      return [{ cuando: fecha(h.cuando), modo: uno(h.modo, 'modo', 'progresivo'), id: c.id, nota: entero(h.nota, 0, 100, 0),
        veredicto: uno(h.veredicto, 'veredicto'), esperado: uno(h.esperado, 'veredicto', c.veredicto), accion: uno(h.accion, 'accion'), accionEsperada: uno(h.accionEsperada, 'accion', c.accion),
        pistas: entero(h.pistas, 0, 10, 0), plazo: uno(h.plazo, 'plazo', ''), respuesta: numero(h.respuesta, 0, 1e7, '') }];
    });
  }
  /** Convierte el texto guardado en un estado válido. Nunca falla: ante datos ilegibles devuelve uno vacío. */
  function leer(crudo) {
    let g; try { g = objeto(JSON.parse(crudo)); } catch { return vacio(); }
    const limpio = vacio(), anterior = numero(g.v, 0, 1e3, 0), prog = objeto(g.prog), borradores = objeto(g.borradores);
    for (const c of CASOS) {
      // En la versión 3 los casos INF pasaron a otros organismos: su avance anterior no corresponde a los actuales.
      if (Object.hasOwn(prog, c.id) && !(anterior < 3 && c.id.startsWith('INF-'))) { const p = objeto(prog[c.id]); limpio.prog[c.id] = { mejor: entero(p.mejor, 0, 100, 0), intentos: entero(p.intentos, 0, 1e6, 0) }; }
      // En la versión 4 cambió el azar: lo que estaba a medio hacer mostraría otros datos.
      if (anterior === VERSION_DATOS && Object.hasOwn(borradores, c.id)) limpio.borradores[c.id] = respuesta(borradores[c.id], c);
    }
    limpio.historial = historial(g.historial);
    if (anterior === VERSION_DATOS) limpio.guardia = guardia(g.guardia);
    const copia = objeto(g.copia);
    limpio.copia = { cuando: fecha(copia.cuando), casos: entero(copia.casos, 0, CASOS.length, 0), aviso: entero(copia.aviso, 0, CASOS.length, 0) };
    return limpio;
  }
  const aprobados = (e) => CASOS.filter((c) => (e.prog[c.id]?.mejor ?? 0) >= Motor.APTO).length;
  const sinAvance = (e) => !e.historial.length && !Object.keys(e.prog).length;
  /** Une dos avances sin perder nada: queda la mejor nota de cada caso y el historial de ambos, sin repetir. */
  function combinar(a, b) {
    const e = { ...a, prog: {}, borradores: {} };
    for (const { id } of CASOS) {
      const [x, y] = [a.prog[id], b.prog[id]], intentos = Math.max(x?.intentos ?? 0, y?.intentos ?? 0);
      if (x || y) e.prog[id] = { mejor: Math.max(x?.mejor ?? 0, y?.mejor ?? 0), intentos };
      // Los datos del caso dependen del número de intento: un ticket a medio hacer solo sirve si ese número no cambió.
      const borrador = [a, b].find((z) => z.borradores[id] && (z.prog[id]?.intentos ?? 0) === intentos);
      if (borrador) e.borradores[id] = borrador.borradores[id];
    }
    const unicos = new Map([...b.historial, ...a.historial].map((h) => [`${h.cuando}|${h.id}|${h.modo}|${h.nota}`, h]));
    e.historial = [...unicos.values()].sort((x, y) => (x.cuando < y.cuando ? -1 : x.cuando > y.cuando ? 1 : 0)).slice(-MAX_HISTORIAL);
    e.guardia = a.guardia ?? b.guardia;
    return e;
  }
  const crearCopia = (e, cuando) => JSON.stringify({ programa: PROGRAMA, formato: 1, creada: cuando, datos: e });
  /** Lee un archivo de copia con la misma validación que los datos guardados. Devuelve null si no es una copia con avance. */
  function leerCopia(archivo) {
    if (typeof archivo !== 'string' || archivo.length > MAX_COPIA) return null;
    let x; try { x = objeto(JSON.parse(archivo)); } catch { return null; }
    if (x.programa !== PROGRAMA) return null;
    const e = leer(JSON.stringify(objeto(x.datos)));
    return sinAvance(e) ? null : e;
  }
  return { vacio, leer, aprobados, sinAvance, combinar, crearCopia, leerCopia, MAX_COPIA };
})();
