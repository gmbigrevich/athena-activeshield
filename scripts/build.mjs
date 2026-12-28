#!/usr/bin/env node
/* Une src/ en un único dist/index.html que funciona sin conexión. Copyright (c) 2026 Grupo Athena, licencia MIT. */
import * as fs from 'node:fs';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';

const ruta = (relativa) => new URL(`../${relativa}`, import.meta.url);
const texto = (relativa) => fs.readFileSync(ruta(relativa), 'utf8');
const incrustar = (relativa, tipo) => `data:${tipo};base64,${fs.readFileSync(ruta(relativa), 'base64')}`;

/** Motor y casos; con la interfaz si se pide. También lo usan las pruebas y la planilla de revisión. */
export function codigo({ app = true } = {}) {
  const casos = fs.readdirSync(ruta('src/casos/')).sort().map((nombre) => `src/casos/${nombre}`);
  const partes = ['src/motor.js', ...casos, 'src/seguridad.js'];
  if (app) partes.push('src/app.js');
  return partes.map(texto).join('\n');
}

const FUENTES = [
  { familia: 'Archivo Variable', archivo: 'archivo.woff2', ancho: 'font-stretch:62% 125%;' },
  { familia: 'Chivo Mono Variable', archivo: 'chivo-mono.woff2', ancho: '' }
];
const AVISO_FUENTES = '/* Archivo y Chivo Mono: Copyright 2020 The Archivo Project Authors (https://github.com/Omnibus-Type/Archivo) Archivo-Italic[wdth,wght].ttf: Copyright 2020 The Archivo Project Authors (https://github.com/Omnibus-Type/Archivo). Copyright 2018 The Chivo Project Authors (https://github.com/Omnibus-Type/Chivo) ChivoMono-Italic[wght].ttf: Copyright 2018 The Chivo Project Authors (https://github.com/Omnibus-Type/Chivo). SIL Open Font License 1.1, https://openfontlicense.org */';

export function compilar() {
  const js = `const LOGO = '${incrustar('src/img/logo.webp', 'image/webp')}';\n${codigo()}`;
  if (js.toLowerCase().includes('</script')) throw new Error('El código contiene una etiqueta de cierre de script');
  const fuentes = FUENTES.map((f) => `@font-face{font-family:"${f.familia}";font-weight:100 900;${f.ancho}font-display:swap;src:url(${incrustar(`src/fuentes/${f.archivo}`, 'font/woff2')})}`);
  const piezas = {
    '@logo-chico': incrustar('src/img/logo-chico.webp', 'image/webp'),
    '/* @fuentes */': [AVISO_FUENTES, ...fuentes].join('\n'),
    '/* @estilos */': texto('src/estilos.css'),
    '/* @codigo */': js
  };
  let html = texto('src/index.html');
  for (const [marca, contenido] of Object.entries(piezas)) html = html.split(marca).join(contenido);
  return html.replace('@politica', politica(html));
}

/** Política de contenido: solo se ejecuta el código de este archivo, identificado por su huella, y no hay conexiones hacia afuera. */
export function politica(html) {
  const huellas = (etiqueta) => [...html.matchAll(new RegExp(`<${etiqueta}>([\\s\\S]*?)</${etiqueta}>`, 'g'))].map(([, contenido]) => `'sha256-${createHash('sha256').update(contenido).digest('base64')}'`).join(' ');
  return ["default-src 'none'", `script-src ${huellas('script')}`, `style-src ${huellas('style')}`, 'img-src data:', 'font-src data:',
    "connect-src 'none'", "form-action 'none'", "base-uri 'none'", "require-trusted-types-for 'script'", 'trusted-types athena'].join('; ');
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  // --visor: copia para el visor de Claude, que aplica su propia política y necesita cargar sus comentarios.
  const visor = process.argv.includes('--visor');
  const html = visor ? compilar().replace(/<meta http-equiv="Content-Security-Policy"[^>]*>\n/, () => `<script>\n${texto('src/visor.js')}</script>\n`) : compilar();
  if (visor) { fs.writeFileSync(process.argv.at(-1), html); process.exit(); }
  fs.mkdirSync(ruta('dist/'), { recursive: true });
  fs.writeFileSync(ruta('dist/index.html'), html);
  fs.copyFileSync(ruta('src/img/vista-previa.jpg'), ruta('dist/vista-previa.jpg')); // solo la usan WhatsApp y las redes
  console.log(`dist/index.html, ${Math.round(Buffer.byteLength(html) / 1024)} KB`);
}
