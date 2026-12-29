# Iniciativa Athena ActiveShield

**Simulador SOC L1.** Objetivo: ámbito público en Chubut. Un proyecto de Grupo Athena.

![Portada del simulador](docs/portada.png)

Está dirigido a analistas SOC de nivel 1, técnicos orientados a la ciberseguridad defensiva, estudiantes y personas interesadas en la temática. Se hizo para practicar en un entorno seguro, sin comprometer personas ni datos reales.

Sirve para practicar como analista SOC de nivel 1 en la administración pública de la provincia del Chubut, Argentina. Son 384 casos en 32 organismos del Poder Ejecutivo y los entes de la Provincia del Chubut, de lo cual queda excluido el Poder Judicial y el Poder Legislativo. Funciona en un solo archivo HTML, sin servidor ni conexión.

## Modos

- **Recorrido por organismos.** Doce casos por organismo en tres niveles, sin reloj. Con 70 puntos se abre el caso siguiente, siempre que se haya marcado evidencia y no se haya cerrado una amenaza real. Las pistas son gratis en el nivel 1, restan 5 puntos en el 2 y no existen en el 3.
- **Tiempo real.** Una guardia de 4, 8 o 12 alertas que entran solas, con plazo según la severidad. Al final informa cumplimiento de plazos, MTTA, MTTR y precisión.

## Organismos

Ministerios de Desarrollo Humano, Economía, Educación, Gobierno, Hidrocarburos, Producción, Seguridad y Justicia, y Turismo y Áreas Protegidas. Secretarías de Ambiente, Bosques, Ciencia y Tecnología, Coordinación de Gabinete, Infraestructura, Pesca, Salud, Trabajo, Vinculación Ciudadana y General de Gobierno. Asesoría General de Gobierno, Fiscalía de Estado y Escribanía General de Gobierno.

- **Entes autárquicos:** ISSyS, Instituto Provincial del Agua, Instituto de Asistencia Social, Vialidad, Vivienda, Colonización y Fomento Rural, y Ente Regulador de Servicios Públicos.
- **Puertos y Banco provincial:** Administraciones Portuarias (Madryn, Comodoro Rivadavia y la Unidad Ejecutora de Rawson y Camarones) y Banco del Chubut S.A. No son autárquicos.
- **Dependencias con recorrido propio:** Dirección General de Servicios Públicos y Subsecretaría de Financiamiento y Comercio para la Producción (ex CORFO).

Los ministerios y secretarías siguen https://chubut.gob.ar/institucional (diciembre de 2026); el resto lo definió Grupo Athena. **No es un proyecto oficial del Gobierno del Chubut.** Los nombres de los organismos son reales; los incidentes, personas, sistemas y números son inventados. Los nombres de área de algunos casos son descriptivos y no siempre coinciden con una dependencia formal.

En cada ticket se define el alcance y cómo se reporta. Todo incidente con efecto se reporta a la Agencia de Tecnologías de la Información (ATI por sus siglas, una agencia ficticia que funciona como coordinador de politicas públicas, innovación, estrategias y mejora de procesos en torno a la Tecnología): si afecta a un organismo, se contiene ahí; si escala a varios, en cada uno. El primer aviso es dentro de las 24 horas. Los falsos positivos, la actividad autorizada y los ataques bloqueados sin efecto van a un registro semanal. La ATI es un ente autárquico propuesto por Grupo Athena que hoy no existe. Es un criterio didáctico, no un procedimiento oficial.

## Avance

Queda guardado en el navegador de cada persona. Desde el historial se descarga una copia y se restaura en otro navegador o dispositivo. La copia no acredita resultados: es un archivo que se puede editar.

## Seguridad

La página no tiene servidor, cuentas ni dependencias, y no envía datos. Las medidas aplicadas, los límites y la forma de avisar una falla están en [SECURITY.md](SECURITY.md).

## Uso

Se juega en https://gmbigrevich.github.io/athena-activeshield/. Para usarlo sin conexión, descargá `dist/index.html` y abrilo en el navegador. Para modificarlo hace falta Node.js 20 o superior; no hay dependencias que instalar.

```
npm test        # pruebas de contenido y motor
npm run build   # genera dist/index.html
python3 scripts/planilla-revision.py   # planilla con las soluciones para revisores; requiere openpyxl
```

Cada cambio en `main` corre las pruebas y, si pasan, publica `dist/` en GitHub Pages.

## Estructura

```
src/casos/       un archivo por organismo
src/motor.js     arma las alertas, corrige y conduce la guardia (sin interfaz)
src/app.js       interfaz
src/estilos.css  diseño
src/img/         logotipo
tests/           pruebas automáticas
docs/            imágenes de este documento
```

## Agregar o editar un caso

Cada caso declara variables (`vars`) que cambian en cada intento: `'usr'`, `'pc'` e `'ip'` salen de listas comunes, y una lista propia elige uno de sus valores. Se usan entre llaves en los registros y las respuestas, por ejemplo `{USR}`. Un `1` al final de un registro lo marca como evidencia clave.

`dp` (datos personales) y `rep` (alcance del reporte a la ATI: `no` si no hubo efecto y va al registro semanal, `organismo` si afecta a uno, `provincia` si afecta a varios) aceptan `null` cuando la respuesta es opinable: así no suman ni restan.

Dentro de un nivel, los casos se abren en el orden en que están escritos en el archivo. Las pruebas exigen 3 casos de nivel 1, 4 de nivel 2 y 5 de nivel 3 por organismo, que cada dato pedido figure en los registros y que solo se usen direcciones de documentación. Si cambiás esas cantidades, ajustá la primera prueba.

## Límites

- El código contiene las soluciones de los casos: quien lo lea puede verlas.
- El parte del incidente se revisa por extensión y por citar un dato clave; no se evalúa la redacción.
- El avance queda en el navegador de cada persona.
- Los puntajes, plazos y criterios de escalamiento y aviso son decisiones didácticas propias, no de una norma.
- La normativa se revisó en diciembre de 2026.

## Antecedentes

La idea de practicar el trabajo de un analista SOC con alertas, tickets y corrección automática se inspiró en [Blue-Jr](https://github.com/heindall92/Blue-Jr), de Yoandy Ramírez Delgado (2026, licencia MIT). Los casos, los textos, el diseño, los dos modos de juego y el código de este proyecto son propios. Las versiones 0.1 a 0.4 incluían fragmentos breves adaptados de ese proyecto; se reescribieron en la 0.5.

## Licencia

Código: MIT, Grupo Athena. El logotipo es de Grupo Athena y queda fuera de esa licencia. Las tipografías y otras referencias están en [NOTICE](NOTICE).

## Desarrollo

Grupo Athena definió los requisitos, el alcance y las decisiones. El análisis, los casos, el código y las pruebas se hicieron con asistencia de inteligencia artificial (Claude, de Anthropic). El detalle por versión está en [CHANGELOG.md](CHANGELOG.md).
