# Historial de cambios

Resumen por versión. Las fechas corresponden a la hora de Argentina.

## 0.13.1 (29/12/2026)

- Manual: texto nuevo en el aviso sobre la vigencia de la normativa.

## 0.13.0 (29/12/2026)

- 288 casos nuevos. Son 384 en total, 12 por organismo: 3 de nivel 1, 4 de nivel 2 y 5 de nivel 3. Los nombres de los organismos son reales; las personas y los hechos son inventados.
- Recorrido: cada caso aprobado abre el siguiente del mismo organismo. Lo que ya se practicó o aprobó sigue abierto.
- Recorrido: los organismos se muestran plegados, con la cuenta de casos aprobados.
- Inicio: el modo sin reloj pasa a llamarse «Recorrido por organismos».
- Registro de casos sin efecto, falsos positivos y actividad autorizada: pasa de mensual a semanal en toda la app, como ya indicaba este archivo.
- Técnicas de MITRE ATT&CK: catálogo ampliado y dos códigos dados de baja reemplazados por los vigentes (T1656 por T1684.001 y T0855 por T1692.001).

## 0.12.1 (28/12/2026)

- Primer aviso a la ATI: dentro de las 24 horas desde que se toma conocimiento del incidente.
- Ataques bloqueados sin efecto (cinco casos): van al registro semanal. El punto de alcance y reporte, que antes no se evaluaba, ahora resta 5 puntos si la respuesta es otra.

## 0.12.0 (28/12/2026)

- Reporte de incidentes: todos los organismos responden a la Agencia de Tecnologías de la Información (ATI), que es una propuesta. El alcance indica si el incidente se contiene en un organismo o en varios. Los falsos positivos y la actividad autorizada van a un registro mensual.
- Manual: parámetros para definir el alcance y referencias de ISO, la Unión Europea, España, Estados Unidos, Chile y Argentina.
- Tickets, corrección y once explicaciones de casos adaptados al criterio nuevo. Las respuestas correctas no cambian.
- Inicio: qué es el programa, a quién va dirigido y por qué se hizo. Pie: licencia del código, del logotipo y de las tipografías.
- «Ver cómo se juega» lleva al comienzo de la sección también en el celular.

La 0.11.0 se preparó y se descartó.

- Incorporaba dos sitios web para la consulta del analista SOC en materia de archivo de brechas y filtraciones a nivel nacional para trazabilidad. Fue descartado.

## 0.10.0 (28/12/2026)

- Nota: ya no se aprueba si se cierra una amenaza real o si no se marca evidencia. La nota queda en 69 como máximo y la corrección explica el motivo. Lo aprobado antes se conserva.
- Accesibilidad: cada pantalla tiene su título en la pestaña y los lectores de pantalla la anuncian al entrar.
- Aviso cuando el navegador tiene JavaScript desactivado.
- El historial aclara cuántos tickets muestra. El parte pide no escribir datos reales.

## 0.9.1 (28/12/2026)

- Vista previa al compartir el enlace en WhatsApp y redes: título, descripción e imagen de portada.

## 0.9.0 (28/12/2026)

- Manual: sección sobre las ventajas y desventajas de no contar con un equipo oficial de respuesta a incidentes, con las etapas de un playbook, el cuidado según el tipo de dato y los estándares de referencia.

## 0.8.0 (26/12/2026)

- Copia del avance: se descarga en un archivo y se restaura desde el historial. Al restaurar se combinan los dos avances y queda la mejor nota de cada caso.
- Recordatorio en el panel cada cinco casos aprobados sin copia.
- Pedido al navegador para que no borre los datos por su cuenta, y aviso si no los está guardando.
- Con dos pestañas abiertas, una ya no pisa el avance de la otra.

## 0.7.0 (26/12/2026)

- Seguridad: política de contenido estricta con huellas, sin conexiones externas y con Trusted Types.
- Los datos guardados en el navegador se validan campo por campo. Antes, un dato alterado podía ejecutar código o dejar la página en blanco.
- Los enlaces con nombres reservados, como `#constructor`, llevan al inicio en lugar de una pantalla vacía.
- La página pública no se muestra dentro de otra. El CSV copiado no puede iniciar fórmulas.
- Flujos de GitHub con acciones fijadas por huella y permisos mínimos, análisis CodeQL y Dependabot.
- `SECURITY.md` y diez pruebas de seguridad.

## 0.6.1 (26/12/2026)

- Corrección: el botón de modo día no hacía efecto cuando el visor imponía un tema oscuro. Cada modo tiene ahora su paleta completa e independiente.

## 0.6.0 (26/12/2026)

- Página de inicio separada del simulador, que ahora arranca en un panel con el próximo caso, la guardia, el avance y los últimos tickets.
- Estética nueva con la misma paleta: botones que se iluminan al pasar el puntero, trama de fondo y barrido de radar en la rueda.
- Botón de modo día y modo oscuro. Recuerda la elección y, si no hay una, sigue la del dispositivo.
- Contacto en la columna derecha del pie.

## 0.5.2 (25/12/2026)

- Portada con el título «Simulador SOC L1» y el subtítulo «Objetivo: ámbito público en Chubut», cuatro píxeles menor.
- Archivos para el repositorio: este historial, pruebas automáticas, publicación en GitHub Pages y captura de portada.

## 0.5.1 (25/12/2026)

- La rueda pasa de 16 palabras a cuatro: Análisis, Contención, Escalamiento y Respuesta.

## 0.5.0 (25/12/2026)

- La Agencia de Tecnologías de la Información, propuesta de Grupo Athena, queda como única autoridad de respuesta.
- La rueda muestra palabras fijas en lugar de los organismos. Los anillos indican el avance por nivel.
- Se reescriben los fragmentos breves que derivaban de Blue-Jr.
- Se reinician los tickets a medio completar y la última guardia; el avance y el historial se conservan.

## 0.4.0 (25/12/2026)

- Autoridad de respuesta elegible en el manual.
- Generador de la planilla de revisión, con la solución y el fundamento de cada caso.

## 0.3.0 (24/12/2026)

- De 20 a 32 organismos y de 60 a 96 casos: entes autárquicos, puertos, Banco del Chubut, Escribanía, Servicios Públicos y Financiamiento.

## 0.2.0 (24/12/2026)

- Enfoque en el Poder Ejecutivo del Chubut: 20 organismos y 60 casos.
- La pregunta sobre CERT.ar se reemplaza por «¿A quién corresponde avisar?».

## 0.1.0 (24/12/2026)

- Primera versión: 24 casos en ocho ámbitos ficticios, con dificultad progresiva y tiempo real.
- Logotipo y paleta de Grupo Athena.
