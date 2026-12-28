/* Medidas de seguridad: si un cambio debilita alguna, la publicación se detiene. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import { codigo, compilar, politica } from '../scripts/build.mjs';

const { CASOS, Deposito } = new Function(codigo({ app: false }) + '\nreturn { CASOS, Deposito };')();
const leer = (ruta) => fs.readFileSync(new URL(`../${ruta}`, import.meta.url), 'utf8');
const html = compilar(), app = leer('src/app.js');
const MALO = '<img src=x onerror=alert(1)>';

test('la política de contenido es estricta y sus huellas corresponden al archivo', () => {
  const csp = html.match(/Content-Security-Policy" content="([^"]+)"/)[1];
  assert.equal(csp, politica(html));
  for (const regla of ["default-src 'none'", "connect-src 'none'", "base-uri 'none'", "form-action 'none'", "require-trusted-types-for 'script'"]) assert.ok(csp.includes(regla), regla);
  assert.ok(!/unsafe-|https?:|\*/.test(csp), 'sin excepciones ni sitios externos');
  assert.equal([...html.matchAll(/<script\b/g)].length, [...csp.matchAll(/script-src ([^;]+)/g)][0][1].split(' ').length);
});
test('la página no carga recursos externos ni lleva código o estilos dentro del HTML', () => {
  assert.ok(!/<(script|link|img|iframe|image)[^>]+(src|href)=["']?(https?:)?\/\//i.test(html));
  assert.ok(!/<[a-z][^>]*\s(on[a-z]+|style)=/i.test(app + leer('src/index.html')));
  assert.ok(!/\beval\(|new Function|document\.write|insertAdjacentHTML|outerHTML|\bfetch\(|XMLHttpRequest/.test(app));
});
test('la vista previa al compartir cumple lo que pide WhatsApp', () => {
  const cabeza = html.slice(0, html.indexOf('</head>')), og = (p) => cabeza.match(new RegExp(`<meta property="og:${p}" content="([^"]+)">`))?.[1];
  const sitio = 'https://gmbigrevich.github.io/athena-activeshield/', foto = fs.readFileSync(new URL('../src/img/vista-previa.jpg', import.meta.url));
  assert.ok(Buffer.byteLength(cabeza) < 300e3, 'el encabezado entra en los primeros 300 KB');
  assert.ok(og('title') && og('description').length <= 80); assert.equal(og('url'), sitio); assert.equal(og('image'), `${sitio}vista-previa.jpg`);
  assert.ok(foto.length < 600e3); assert.equal(foto.readUInt16BE(0), 0xffd8, 'es un JPEG');
  assert.match(og('description'), /no es un sitio oficial/);
});
test('el HTML se escribe en un solo lugar', () => assert.equal(app.match(/innerHTML/g).length, 1));
test('los enlaces externos usan https y no exponen la página de origen', () => {
  for (const [enlace] of app.matchAll(/<a [^>]*href="http[^>]*>/g)) assert.match(enlace, /href="https:.*rel="noopener noreferrer"/);
});
test('los datos ilegibles o de otro tipo dan un estado vacío', () => {
  for (const crudo of [null, '', '{', '7', '[]', '"x"', 'null', '{"v":4,"prog":7,"historial":{},"borradores":[],"guardia":"x"}']) assert.deepEqual(Deposito.leer(crudo), Deposito.vacio(), String(crudo));
});
test('ningún texto ajeno sobrevive a la validación', () => {
  const c = CASOS[0], resp = { veredicto: MALO, accion: MALO, rep: MALO, dp: MALO, mitre: MALO, campos: { [MALO]: MALO }, ev: [MALO], pistas: MALO, parte: 5, extra: MALO };
  const alerta = { id: c.id, llega: 0, sla: 9, estado: 'cola', abierta: MALO, cierre: MALO, nota: MALO, resp };
  const sucio = { v: 4, [MALO]: MALO, prog: { [c.id]: { mejor: MALO, intentos: MALO }, [MALO]: {} }, borradores: { [c.id]: resp }, historial: [{ id: MALO }, { id: c.id, cuando: MALO, modo: MALO, nota: MALO, veredicto: MALO, plazo: MALO, respuesta: MALO }], guardia: { ritmo: 'normal', semilla: 'a1', seg: MALO, ambitos: [MALO], alertas: [alerta], fin: MALO } };
  const limpio = Deposito.leer(JSON.stringify(sucio));
  assert.ok(limpio.guardia && limpio.historial.length === 1);
  assert.ok(!JSON.stringify(limpio).includes('<'));
  for (const cambio of [{ semilla: MALO }, { ritmo: '__proto__' }, { alertas: Array(500).fill(alerta) }, { alertas: [alerta, alerta] }]) assert.equal(Deposito.leer(JSON.stringify({ v: 4, guardia: { ...sucio.guardia, ...cambio } })).guardia, null);
});
test('no se puede contaminar el prototipo ni desbloquear niveles con él', () => {
  const limpio = Deposito.leer('{"v":4,"prog":{"__proto__":{"mejor":100},"constructor":{"mejor":100}},"__proto__":{"roto":1}}');
  assert.deepEqual(limpio.prog, {}); assert.equal({}.roto, undefined); assert.equal({}.mejor, undefined);
});
test('un avance legítimo se conserva', () => {
  const c = CASOS[0], r = { veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: 'T1486', campos: { [c.campos[0].id]: 'PC-1 <raro>' }, ev: [1, 2], parte: 'Texto con "comillas" y <signos>', pistas: 1 };
  const estado = { v: 4, prog: { [c.id]: { mejor: 85, intentos: 2 } }, borradores: { [c.id]: r },
    historial: [{ cuando: '2026-12-26T19:00:00.000Z', modo: 'progresivo', id: c.id, nota: 85, veredicto: 'vp', esperado: 'vp', accion: 'contener', accionEsperada: 'contener', pistas: 1, plazo: '', respuesta: '' }],
    guardia: { semilla: 'k3x9', ritmo: 'normal', ambitos: [c.ambito], seg: 12.5, alertas: [{ id: c.id, llega: 0, sla: 300, estado: 'cola', abierta: 3, cierre: null, resp: r, nota: null }], fin: false }, copia: { cuando: '2026-12-26T19:00:00.000Z', casos: 1, aviso: 0 } };
  assert.deepEqual(Deposito.leer(JSON.stringify(estado)), estado);
});
test('la copia se restaura igual y un archivo ajeno se rechaza', () => {
  const [a, b] = CASOS, e = { ...Deposito.vacio(), prog: { [a.id]: { mejor: 90, intentos: 1 } } };
  assert.deepEqual(Deposito.leerCopia(Deposito.crearCopia(e, 'x')), e);
  for (const malo of [null, '', '{', '[]', JSON.stringify(e), JSON.stringify({ programa: 'otro', datos: e }), Deposito.crearCopia(Deposito.vacio(), 'x'), Deposito.crearCopia({ ...e, relleno: 'x'.repeat(4e6) }, 'x')]) assert.equal(Deposito.leerCopia(malo), null);
  const sucia = Deposito.leerCopia(Deposito.crearCopia({ v: 4, prog: { [a.id]: { mejor: MALO }, [b.id]: { mejor: 1e9, intentos: 1 } } }, MALO));
  assert.deepEqual(sucia.prog, { [a.id]: { mejor: 0, intentos: 0 }, [b.id]: { mejor: 100, intentos: 1 } });
});
test('combinar avances conserva lo mejor de cada uno, sin repetir', () => {
  const [a, b] = CASOS, h = (cuando, id, nota) => ({ cuando, modo: 'progresivo', id, nota });
  const x = { ...Deposito.vacio(), prog: { [a.id]: { mejor: 90, intentos: 1 } }, borradores: { [a.id]: 'viejo', [b.id]: 'vale' }, historial: [h('2', a.id, 90)] };
  const y = { ...Deposito.vacio(), prog: { [a.id]: { mejor: 60, intentos: 3 } }, historial: [h('1', a.id, 60), h('2', a.id, 90)], guardia: 'otra' };
  const u = Deposito.combinar(x, y);
  assert.deepEqual(u.prog[a.id], { mejor: 90, intentos: 3 }); assert.deepEqual(u.borradores, { [b.id]: 'vale' });
  assert.deepEqual(u.historial.map((z) => z.cuando), ['1', '2']); assert.equal(u.guardia, 'otra');
  assert.deepEqual(Deposito.combinar(u, y), u, 'restaurar dos veces no cambia nada');
});
test('las acciones de GitHub están fijadas por huella y sin permisos amplios', () => {
  for (const nombre of fs.readdirSync(new URL('../.github/workflows/', import.meta.url))) {
    const flujo = leer(`.github/workflows/${nombre}`);
    for (const [, accion] of flujo.matchAll(/uses:\s*(\S+)/g)) assert.match(accion, /@[0-9a-f]{40}$/, `${nombre}: ${accion}`);
    assert.match(flujo, /^permissions: \{\}$/m); assert.ok(!/pull_request_target|write-all|contents: write/.test(flujo), nombre);
  }
});
test('no hay credenciales en el proyecto', () => {
  const recorrer = (dir) => fs.readdirSync(new URL(`../${dir}`, import.meta.url), { withFileTypes: true }).flatMap((f) => (['.git', 'node_modules', 'fuentes', 'img', 'docs'].includes(f.name) ? [] : f.isDirectory() ? recorrer(`${dir}${f.name}/`) : [`${dir}${f.name}`]));
  for (const ruta of recorrer('./')) assert.ok(!/gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{30,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|sk-[A-Za-z0-9_-]{32,}|AIza[\w-]{35}/.test(leer(ruta)), ruta);
});
