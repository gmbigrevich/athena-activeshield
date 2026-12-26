# Seguridad

## Cómo avisar de una falla

Escribí a gmbigrevich@gmail.com con el asunto «Seguridad de Athena ActiveShield». Contá qué encontraste, cómo se reproduce y qué efecto tiene. No abras un issue público hasta que esté corregida.

Solo recibe correcciones la última versión publicada en `main`.

## Qué se protege

La página es un archivo HTML sin servidor, sin cuentas, sin cookies y sin dependencias externas. No envía datos: el avance queda en el navegador de cada persona.

- **Política de contenido.** Solo se ejecuta el código identificado por su huella. Las conexiones hacia afuera están bloqueadas.
- **Datos guardados.** Se validan campo por campo al abrir la página; lo desconocido se descarta. Las copias de avance que se restauran pasan por la misma validación.
- **HTML.** Se escribe desde una única función, con Trusted Types donde el navegador lo admite.
- **Publicación.** Las acciones están fijadas por huella y cada tarea tiene el permiso mínimo. `dist/` se compara con lo que genera `src/`.

## Límites conocidos

- Las soluciones de los casos están en el código y se pueden leer. La nota es para practicar: no sirve como evaluación.
- Quien usa el navegador puede modificar su propio avance.
- GitHub Pages no permite configurar cabeceras HTTP. La protección contra marcos ajenos se hace por código.
- Las páginas de una misma cuenta de GitHub comparten dominio y, por lo tanto, almacenamiento del navegador. Por eso los datos guardados se tratan como no confiables.

Los incidentes, las direcciones y las cuentas de los casos son ficticios y no constituyen una filtración.
