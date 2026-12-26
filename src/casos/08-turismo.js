/* Ministerio de Turismo y Áreas Protegidas (escenarios ficticios) */
CASOS.push(
  {
    id: 'TUR-1', ambito: 'turismo', nivel: 1, dep: 'Portal turístico', sev: 'alta', fuente: 'Monitoreo web',
    titulo: 'Posible denegación de servicio en el sitio de turismo',
    resumen: 'Las visitas se multiplicaron por doce en una hora.',
    vars: { N: [18400, 21700, 26300], NOTA: ['PRENSA-31', 'PRENSA-37', 'PRENSA-42'] },
    logs: [
      ['10:00:00', 'monitoreo', 'regla=ddos visitas/h={N} promedio=1700', 1],
      ['10:02:20', 'web', 'origen: 9200 IP distintas, 88% Argentina; navegadores comunes; recorren varias páginas', 1],
      ['10:04:00', 'web', 'página de llegada=/avistaje-de-ballenas referencia=buscadores y redes', 1],
      ['10:05:00', 'agenda', '{NOTA} lanzamiento de la temporada de ballenas publicado hoy 09:45', 1],
      ['10:06:00', 'monitoreo', 'errores=0 tiempo de respuesta normal']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'nota', label: 'Publicación que explica el pico', ok: ['{NOTA}'] }, { id: 'visitas', label: 'Visitas por hora', ok: ['{N}'] }],
    pistas: ['¿Se comportan como personas o como programas?', '¿Se publicó algo poco antes?'],
    explica: 'Son visitantes reales que llegaron por {NOTA}: muchas direcciones, navegación variada y ningún error. No hubo ataque, así que es falso positivo. Conviene que prensa avise los lanzamientos para ajustar el umbral.'
  },
  {
    id: 'TUR-2', ambito: 'turismo', nivel: 2, dep: 'Portal turístico', sev: 'alta', fuente: 'Monitoreo web',
    titulo: 'La portada lleva a un sitio de reservas desconocido',
    resumen: 'El control de integridad detectó cambios en la página principal del portal.',
    vars: { ATQ: 'ip', ED: ['editor.web2', 'editor.prensa', 'editor.temporal'], DOM: ['reservas-ballenas.example', 'cabanas-patagonia.example', 'excursion-ya.example'] },
    logs: [
      ['02:20:11', 'web', 'login OK usuario={ED} ip={ATQ} panel=administración mfa=no', 1],
      ['02:24:50', 'web', 'usuario={ED} modifica portada: agrega redirección a {DOM}', 1],
      ['02:30:00', 'integridad', 'portada distinta de la versión aprobada; enlace nuevo={DOM}', 1],
      ['02:32:00', 'inteligencia', '{DOM} creado ayer; pide tarjeta para reservar'],
      ['02:33:00', 'inventario', 'portal: N1 puede bloquear editores y restaurar la versión aprobada']
    ],
    veredicto: 'vp', accion: 'contener', dp: null, rep: 'organismo', mitre: ['T1491.002', 'T1078'],
    campos: [{ id: 'cuenta', label: 'Cuenta usada para el cambio', ok: ['{ED}'] }, { id: 'dominio', label: 'Sitio al que redirige', ok: ['{DOM}'] }],
    pistas: ['¿Quién modificó la portada y desde dónde?', 'Mirá qué te permite hacer el inventario.'],
    explica: 'Entraron con {ED}, sin segundo factor, y desviaron visitantes a un sitio que pide tarjetas. Se bloquea la cuenta y se restaura la portada. Cada minuto en línea suma víctimas, por eso primero se contiene.'
  },
  {
    id: 'TUR-3', ambito: 'turismo', nivel: 3, dep: 'Áreas Naturales Protegidas', sev: 'media', fuente: 'Monitoreo web',
    titulo: 'Un script cambió en la venta de entradas',
    resumen: 'La página de pago de entradas carga una versión distinta de un componente del proveedor.',
    vars: { DOM: ['estadisticas-cdn.example', 'metricas-pago.example', 'tag-visitas.example'], F: ['pago.min.js', 'checkout.js', 'formulario.js'] },
    logs: [
      ['14:00:03', 'integridad', '{F} servido por el proveedor cambió de contenido sin versión nueva', 1],
      ['14:03:18', 'web', '{F} envía número de tarjeta y DNI a {DOM}', 1],
      ['14:05:00', 'web', 'compras desde el cambio=212'],
      ['14:06:00', 'tickets', 'el proveedor no informó cambios en {F}', 1],
      ['14:07:00', 'inventario', 'venta de entradas administrada por un proveedor externo; suspenderla requiere a N2 y al área', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1195.002'],
    campos: [{ id: 'archivo', label: 'Archivo alterado', ok: ['{F}'] }, { id: 'dominio', label: 'Destino de los datos', ok: ['{DOM}'] }],
    pistas: [], explica: 'Alteraron {F} en el proveedor y copia las tarjetas de quienes compran. El ataque entró por la cadena de suministro. El nivel 1 no administra ese servicio: escala con urgencia para suspender la venta y avisar al proveedor y a los medios de pago.'
  }
);
