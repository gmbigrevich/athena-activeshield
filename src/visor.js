/* Solo para la copia de prueba en el visor de Claude, que no admite descargas comunes. No forma parte de la página pública. */
async function descargarEnVisor(filename, data) {
  const d = await claude.use('downloads');
  if (!d) throw new Error('sin descargas');
  await d.save({ filename, data });
}
