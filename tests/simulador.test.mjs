/* Contenido y motor. Uso: npm test */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { codigo } from '../scripts/build.mjs';

const { CASOS, AMBITOS, TECNICAS, Motor } = new Function(codigo({ app: false }) + '\nreturn { CASOS, AMBITOS, TECNICAS, Motor };')();
const SEMILLAS = Array.from({ length: 40 }, (_, i) => 's' + i);
const perfecta = (al) => ({ veredicto: al.veredicto, accion: al.accion, dp: al.dp, rep: al.rep, mitre: al.mitre[0], pistas: 0,
  campos: Object.fromEntries(al.campos.map((c) => [c.id, c.ok[0]])), ev: al.registros.filter((l) => l.clave).map((l) => l.n),
  parte: `Se investigó la alerta y se confirmó con los registros. Dato principal: ${al.campos[0].ok[0]}.` });

test('hay un caso por organismo y nivel, con identificadores únicos', () => {
  assert.equal(AMBITOS.length, 32);
  assert.equal(CASOS.length, 96);
  assert.equal(new Set(CASOS.map((c) => c.id)).size, 96);
  for (const a of AMBITOS) assert.deepEqual(CASOS.filter((c) => c.ambito === a.id).map((c) => c.nivel), [1, 2, 3], a.id);
});
test('los casos usan valores permitidos', () => {
  for (const c of CASOS) {
    assert.ok(['vp', 'fp', 'benigno'].includes(c.veredicto) && ['cerrar', 'escalar', 'contener'].includes(c.accion) && c.sev in Motor.SLA, c.id);
    if (c.veredicto !== 'vp') assert.ok(c.accion === 'cerrar' && c.rep === 'no' && c.dp === false && c.mitre[0] === 'NA', c.id);
    assert.ok(c.mitre[0] in TECNICAS && c.mitre.some((m) => m in TECNICAS), c.id);
    assert.equal(c.pistas.length, c.nivel === 3 ? 0 : 2, c.id);
  }
});
test('reporte a la ATI: todo incidente tiene alcance, y el de varios organismos se justifica en los registros', () => {
  const otros = /todos los organismos|otros organismos|también en|también a|Comparte datos con/;
  for (const c of CASOS.filter((x) => x.veredicto === 'vp' && x.accion !== 'cerrar')) {
    assert.ok(['organismo', 'provincia'].includes(c.rep), c.id);
    assert.equal(c.rep === 'provincia', c.logs.some((l) => l[3] && otros.test(l[2])), c.id);
  }
  assert.ok(CASOS.every((c) => c.dep));
  assert.doesNotMatch(JSON.stringify(CASOS), /aviso (es )?provincial|Agencia de TI\b|avisa a su referente/, 'sin el criterio anterior');
});
test('un ataque bloqueado sin efecto va al registro mensual: acertar no agrega puntos y equivocarse resta 5', () => {
  const l = CASOS.filter((c) => c.veredicto === 'vp' && c.accion === 'cerrar'); assert.equal(l.length, 5);
  for (const c of l) {
    const al = Motor.instanciar(c, 'x'); assert.equal(c.rep, 'no', c.id);
    assert.equal(Motor.corregir(al, perfecta(al)).nota, 100); assert.equal(Motor.corregir(al, { ...perfecta(al), rep: 'organismo' }).nota, 95, c.id);
  }
});
test('ningún veredicto domina y las tres acciones están presentes', () => {
  const n = (k, v) => CASOS.filter((c) => c[k] === v).length;
  assert.ok(n('veredicto', 'vp') <= 64 && n('veredicto', 'fp') >= 14 && n('veredicto', 'benigno') >= 18);
  assert.ok(n('accion', 'cerrar') >= 30 && n('accion', 'escalar') >= 24 && n('accion', 'contener') >= 24);
});
test('cada dato pedido está en los registros, con cualquier semilla', () => {
  for (const c of CASOS) for (const s of SEMILLAS) {
    const al = Motor.instanciar(c, s), t = al.registros.filter((l) => l.n < 100).map((l) => l.m).join('\n');
    for (const f of al.campos) assert.ok(t.includes(f.ok[0]), `${c.id}.${f.id}: ${f.ok[0]}`);
  }
});
test('el ruido no menciona cuentas, equipos ni IP del caso', () => {
  for (const c of CASOS) for (const s of SEMILLAS) {
    const al = Motor.instanciar(c, s), ruido = al.registros.filter((l) => l.n >= 100).map((l) => l.m).join('\n');
    for (const f of al.campos) if (f.ok[0].length > 4) assert.ok(!ruido.includes(f.ok[0]), `${c.id}: ${f.ok[0]} aparece en el ruido`);
  }
});
test('la misma semilla repite los datos y otra los cambia', () => {
  for (const c of CASOS) {
    assert.deepEqual(Motor.instanciar(c, 'a'), Motor.instanciar(c, 'a'));
    assert.ok(new Set(SEMILLAS.map((s) => JSON.stringify(Motor.instanciar(c, s).campos))).size > 1, c.id);
  }
});
test('solo hay IP de documentación o privadas y dominios .example', () => {
  const todo = CASOS.flatMap((c) => SEMILLAS.map((s) => JSON.stringify(Motor.instanciar(c, s)))).join('\n');
  for (const m of todo.matchAll(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g)) assert.match(m[0], /^(10\.40\.|203\.0\.113\.|198\.51\.100\.|192\.0\.2\.)/);
  assert.doesNotMatch(todo, /\b[a-z0-9-]+\.(com|net|org|gob|gov|edu)(\.ar)?\b/i);
});
test('la respuesta perfecta da 100 y la vacía da 0', () => {
  for (const c of CASOS) {
    const al = Motor.instanciar(c, 'x');
    assert.equal(Motor.corregir(al, perfecta(al)).nota, 100, c.id);
    assert.ok(Motor.corregir(al, {}).nota <= 10, c.id);
  }
});
test('marcar todos los registros no suma evidencia', () => {
  const al = Motor.instanciar(CASOS[0], 'x');
  assert.equal(Motor.corregir(al, { ...perfecta(al), ev: al.registros.map((l) => l.n) }).puntos.evidencia, 0);
});
test('cerrar una amenaza real nunca aprueba, aunque el resto esté bien', () => {
  for (const c of CASOS.filter((x) => x.accion !== 'cerrar')) {
    const al = Motor.instanciar(c, 'x'), res = Motor.corregir(al, { ...perfecta(al), accion: 'cerrar' });
    assert.ok(res.amenazaPerdida && !res.apto && res.nota === Motor.APTO - 1, c.id);
  }
});
test('no se aprueba sin evidencia ni marcando todo', () => {
  for (const c of CASOS) {
    const al = Motor.instanciar(c, 'x'), clave = al.registros.find((l) => l.clave).n;
    for (const ev of [[], al.registros.map((l) => l.n)]) if (ev.length === 0 || al.registros.filter((l) => !l.clave).length > 2) assert.ok(!Motor.corregir(al, { ...perfecta(al), ev }).apto, c.id);
    const una = Motor.corregir(al, { ...perfecta(al), ev: [clave] }); assert.ok(una.apto && !una.tope, c.id);
  }
});
test('las pistas restan solo en el nivel 2', () => {
  const nota = (n) => { const al = Motor.instanciar(CASOS.find((c) => c.nivel === n), 'x'); return Motor.corregir(al, { ...perfecta(al), pistas: 2 }).nota; };
  assert.equal(nota(1), 100); assert.equal(nota(2), 90);
});
test('el nivel siguiente se abre al aprobar el anterior', () => {
  const [a, b, c] = CASOS.filter((x) => x.ambito === 'salud');
  assert.ok(Motor.habilitado(a, {}) && !Motor.habilitado(b, {}));
  assert.ok(!Motor.habilitado(b, { [a.id]: { mejor: 69 } }) && Motor.habilitado(b, { [a.id]: { mejor: 70 } }) && !Motor.habilitado(c, { [a.id]: { mejor: 100 } }));
});
test('guardia: sin atención todo se pierde y termina sola', () => {
  const g = Motor.crearGuardia({ ambitos: AMBITOS.map((a) => a.id), cantidad: 8, ritmo: 'normal', semilla: 'g' });
  for (let i = 0; i < 4000 && !g.fin; i++) Motor.avanzar(g, 1);
  const i = Motor.informe(g);
  assert.ok(g.fin); assert.equal(i.perdidas, 8); assert.equal(i.nota, 0);
});
test('guardia: en plazo vale completo y vencida vale 70 %', () => {
  const jugar = (demora) => {
    const g = Motor.crearGuardia({ ambitos: ['salud'], cantidad: 3, ritmo: 'normal', semilla: 'g' });
    for (let s = 0; s < 4000 && !g.fin; s++) { Motor.avanzar(g, 1); for (const a of g.alertas) if (a.estado === 'cola' && g.seg - a.llega >= a.sla * demora) { const al = Motor.instanciar(CASOS.find((c) => c.id === a.id), g.semilla); Motor.cerrarEnGuardia(g, al, perfecta(al)); } }
    return Motor.informe(g);
  };
  assert.equal(jugar(0.5).nota, 100); assert.equal(jugar(0.5).cumplimiento, 100);
  assert.equal(jugar(1.5).nota, 70); assert.equal(jugar(1.5).cumplimiento, 0);
});
