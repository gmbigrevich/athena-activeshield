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
// Segunda serie
CASOS.push(
  {
    id: 'TUR-4', ambito: 'turismo', nivel: 1, dep: 'Informes turísticos', sev: 'media', fuente: 'Reporte de usuario',
    titulo: 'Un perfil que ofrece excursiones oficiales',
    resumen: 'Una turista preguntó por un perfil que usa el nombre del Ministerio.',
    vars: { PF: ['ChubutTurismoOficial_', 'Turismo.Chubut.Reservas', 'ReservasChubutOK'], N: [7, 11, 9] },
    logs: [
      ['10:00:00', 'reportes', 'turista envió una seña a "{PF}" y no recibió la reserva', 1],
      ['10:10:00', 'inventario', 'perfiles oficiales registrados: 2; "{PF}" no figura', 1],
      ['10:15:20', 'redes', '"{PF}" creado hace 5 días, pide señas por transferencia; {N} comentarios reclaman lo mismo', 1],
      ['10:20:00', 'inventario', 'la baja de perfiles la tramita el área de Comunicación con la plataforma', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1684.001', 'T1585.001'],
    campos: [
      { id: 'd1', label: 'Perfil falso', ok: ['{PF}'] },
      { id: 'd2', label: 'Reclamos visibles', ok: ['{N}'] }
    ],
    pistas: ['Compará el nombre con los perfiles oficiales.', 'No hay equipo que aislar: ¿quién puede pedir la baja?'],
    explica: '«{PF}» no es del Ministerio y ya hay {N} reclamos por señas perdidas. No hay nada interno que contener. La baja la tramita Comunicación: se escala para pedirla y advertir a los turistas.'
  },
  {
    id: 'TUR-5', ambito: 'turismo', nivel: 1, dep: 'Áreas Naturales Protegidas', sev: 'media', fuente: 'Identidad',
    titulo: 'El guardaparque entra desde el medio del mar',
    resumen: 'Una cuenta ingresó desde una dirección ubicada en el océano.',
    vars: { USR: 'usr', IP: 'ip', PC: 'pc' },
    logs: [
      ['12:00:10', 'identidad', 'login OK usuario={USR} equipo={PC} ip={IP} ubicación=0.0, 0.0 (océano) mfa=ok', 1],
      ['12:02:00', 'inteligencia', '{IP}: ubicación desconocida; la base muestra 0.0, 0.0 cuando no tiene el dato', 1],
      ['12:05:00', 'inventario', '{IP} enlace satelital de la seccional de guardaparques', 1],
      ['12:08:00', 'identidad', '{USR} usa {PC} desde {IP} todos los días']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Cuenta observada', ok: ['{USR}'] },
      { id: 'd2', label: 'IP mal ubicada', ok: ['{IP}'] }
    ],
    pistas: ['Las coordenadas 0.0, 0.0 suelen tener un significado especial.', 'Buscá a quién pertenece la dirección.'],
    explica: 'Nadie se conectó desde el océano. La base de ubicaciones pone 0.0, 0.0 cuando no sabe, y {IP} es el enlace de la seccional. Falso positivo.'
  },
  {
    id: 'TUR-6', ambito: 'turismo', nivel: 2, dep: 'Registro de prestadores', sev: 'alta', fuente: 'Portal',
    titulo: 'Un hotel cambia su cuenta de cobro',
    resumen: 'Un prestador modificó sus datos bancarios antes de la temporada.',
    vars: { PRE: ['PREST-771', 'PREST-804', 'PREST-832'], ATQ: 'ip', N: [26, 31, 22] },
    logs: [
      ['08:15:00', 'portal', '{PRE} restablece su clave desde ip={ATQ}', 1],
      ['08:18:20', 'portal', '{PRE} cambia CBU y teléfono desde ip={ATQ}', 1],
      ['08:25:00', 'reservas', '{N} reservas de {PRE} pagan mañana 10:00 a la cuenta nueva', 1],
      ['08:30:00', 'tickets', 'el dueño de {PRE} avisa que no puede entrar y que no cambió nada', 1],
      ['08:32:00', 'inventario', 'N1 puede suspender la ficha de un prestador; al hacerlo se retienen sus pagos', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1078', 'T1657'],
    campos: [
      { id: 'd1', label: 'Prestador afectado', ok: ['{PRE}'] },
      { id: 'd2', label: 'Reservas en riesgo', ok: ['{N}'] }
    ],
    pistas: ['Hay pagos mañana, pero leé qué pasa si se suspende la ficha.', '¿Quién hizo el cambio de cuenta?'],
    explica: 'Tomaron la cuenta de {PRE} y cambiaron el CBU para cobrar {N} reservas. Hay dinero por salir, pero en este caso N1 sí puede frenarlo: suspender la ficha retiene los pagos. Se contiene y se devuelve el acceso al dueño verificado.'
  },
  {
    id: 'TUR-7', ambito: 'turismo', nivel: 2, dep: 'Portal turístico', sev: 'media', fuente: 'WAF',
    titulo: 'Un robot que lee todas las páginas',
    resumen: 'Un programa recorrió el portal completo en una hora.',
    vars: { IP: 'ip', BOT: ['ArchivoWebSur', 'BuscaViajes', 'IndiceAustral'], N: [18400, 21750, 16920] },
    logs: [
      ['04:00:05', 'waf', 'ip={IP} agente="{BOT}" pedidos={N} páginas públicas, método=GET', 1],
      ['04:05:00', 'web', 'respeta robots.txt y el ritmo máximo indicado; errores=0', 1],
      ['04:10:00', 'inventario', '{BOT} está en la lista de buscadores permitidos; {IP} coincide con su rango publicado', 1],
      ['04:12:00', 'waf', 'regla=extracción masiva severidad=media']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Buscador', ok: ['{BOT}'] },
      { id: 'd2', label: 'Pedidos realizados', ok: ['{N}'] }
    ],
    pistas: ['¿Pidió algo que no fuera público?', 'Compará la dirección con la lista de buscadores.'],
    explica: 'El recorrido masivo ocurrió, pero es {BOT}, un buscador permitido que respeta el ritmo y las reglas del sitio. Solo leyó páginas públicas. Benigno.'
  },
  {
    id: 'TUR-8', ambito: 'turismo', nivel: 2, dep: 'Venta de entradas', sev: 'alta', fuente: 'Antifraude',
    titulo: 'Entradas compradas con cien tarjetas',
    resumen: 'Muchas compras pequeñas fallaron y otras se aprobaron.',
    vars: { IP: 'ip', N: [412, 388, 455], OK: [23, 19, 27] },
    logs: [
      ['22:10:00', 'pagos', 'ip={IP} intentos={N} tarjetas distintas={N} importe=mínimo aprobadas={OK}', 1],
      ['22:12:00', 'pagos', 'ritmo=1 cada 2 s agente=automático', 1],
      ['22:20:00', 'entradas', '{OK} entradas emitidas a nombres sin sentido'],
      ['22:25:00', 'inventario', 'N1 puede bloquear direcciones y activar la verificación extra en la venta', 1],
      ['22:30:00', 'pagos', 'sin acceso a tarjetas guardadas en el sistema']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1657'],
    campos: [
      { id: 'd1', label: 'IP que hace las compras', ok: ['{IP}'] },
      { id: 'd2', label: 'Compras aprobadas', ok: ['{OK}'] }
    ],
    pistas: ['¿Para qué alguien compraría la entrada más barata cientos de veces?', 'Fijate qué puede activar el nivel 1.'],
    explica: 'Usan la venta de entradas para probar qué tarjetas robadas funcionan: {N} intentos y {OK} aprobadas. Se bloquea {IP}, se activa la verificación extra y se informa al medio de pago para que anule esas compras.'
  },
  {
    id: 'TUR-9', ambito: 'turismo', nivel: 3, dep: 'Áreas Naturales Protegidas', sev: 'media', fuente: 'Auditoría',
    titulo: 'Entradas emitidas después del cierre',
    resumen: 'Un puesto de acceso registró ventas con la reserva cerrada.',
    vars: { USR: 'usr', PTO: ['Puesto-Norte', 'Puesto-Sur', 'Puesto-Istmo'], N: [58, 63, 71], NT: ['NOTA-744', 'NOTA-758', 'NOTA-771'] },
    logs: [
      ['19:00:00', 'inventario', 'cierre de {PTO}: 18:00'],
      ['19:20:10', 'entradas', '{PTO} usuario={USR} emite {N} entradas entre 18:30 y 19:15 estado=anuladas a las 19:16', 1],
      ['19:25:00', 'tickets', '{NT} autoriza a {USR} a cargar ventas manuales si se corta Internet'],
      ['19:27:00', 'monitoreo', '{PTO} sin cortes de Internet hoy', 1],
      ['19:30:00', 'accesos', 'sensor de vehículos: 0 ingresos después de 18:00; {N} ingresos sin entrada entre 14:00 y 17:00', 1],
      ['19:35:00', 'caja', 'efectivo rendido no incluye las {N} anuladas', 1],
      ['19:40:00', 'inventario', 'diferencias de caja: las trata N2 con Administración, sin contactar al puesto', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1657', 'T1565.001'],
    campos: [
      { id: 'd1', label: 'Puesto de acceso', ok: ['{PTO}'] },
      { id: 'd2', label: 'Cuenta que emitió', ok: ['{USR}'] },
      { id: 'd3', label: 'Entradas anuladas', ok: ['{N}'] }
    ],
    pistas: [],
    explica: '{NT} solo vale si se corta Internet, y no se cortó. El sensor muestra visitantes que entraron a la tarde sin entrada. Después emitieron y anularon {N} para que los números cerraran, y el efectivo no se rindió. Es un posible fraude interno: se escala con los registros del sensor y la caja.'
  },
  {
    id: 'TUR-10', ambito: 'turismo', nivel: 3, dep: 'Portal turístico', sev: 'alta', fuente: 'DNS',
    titulo: 'El sitio oficial responde desde dos lugares',
    resumen: 'Una prueba externa encontró una dirección inesperada para el portal.',
    vars: { IP: 'ip', SUB: ['fotos.turismo-chubut.example', 'eventos.turismo-chubut.example', 'mapas.turismo-chubut.example'], CDN: ['RedSur', 'NubeFría', 'Distribuye'] },
    logs: [
      ['06:00:00', 'dns', '{SUB} responde {IP} desde el exterior y 10.40.22.8 desde adentro', 1],
      ['06:05:00', 'certificados', '{SUB} en {IP}: certificado válido emitido por el pedido de Infraestructura', 1],
      ['06:10:00', 'tickets', 'cambio aprobado: publicar {SUB} a través de {CDN} desde ayer', 1],
      ['06:12:00', 'inventario', '{IP} pertenece a {CDN}, contrato vigente', 1],
      ['06:15:00', 'web', 'contenido de {SUB} idéntico en las dos direcciones'],
      ['06:20:00', 'monitoreo', 'regla=secuestro de dominio severidad=alta'],
      ['06:25:00', 'dns', 'servidores de nombres sin cambios en 200 días']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Nombre observado', ok: ['{SUB}'] },
      { id: 'd2', label: 'Dirección externa', ok: ['{IP}'] },
      { id: 'd3', label: 'Servicio de distribución', ok: ['{CDN}'] }
    ],
    pistas: [],
    explica: 'La regla afirma que secuestraron el dominio, y no pasó. Desde ayer {SUB} se publica por {CDN}, con cambio aprobado, certificado propio y contenido idéntico. Que haya una respuesta distinta afuera y adentro es normal en ese esquema. Falso positivo: hay que avisarle al monitoreo.'
  },
  {
    id: 'TUR-11', ambito: 'turismo', nivel: 3, dep: 'Registro de prestadores', sev: 'alta', fuente: 'Nube',
    titulo: 'Un formulario de temporada con demasiados lectores',
    resumen: 'Las respuestas de un formulario se abrieron desde cuentas ajenas.',
    vars: { FO: ['Inscripción guías', 'Alta de cabañas', 'Registro de fletes'], USR: 'usr', EXT: ['estudio.apoyo@correo-libre.example', 'gestoria.sur@correo-libre.example', 'datos.ya@correo-libre.example'], N: [640, 712, 585] },
    logs: [
      ['09:00:00', 'nube', 'formulario "{FO}" creado por {USR} con aprobación del área'],
      ['09:10:15', 'nube', '"{FO}" respuestas compartidas con {EXT} por {USR} hace 3 semanas', 1],
      ['09:12:00', 'nube', '{EXT} descargó {N} respuestas con DNI, foto y número de cuenta', 1],
      ['09:15:00', 'tickets', 'contrato de {EXT}: terminado hace 2 meses', 1],
      ['09:20:00', 'correo', '{USR} a {EXT}: "te paso la base para el otro trabajo que hablamos"'],
      ['09:25:00', 'inventario', 'los permisos de esa carpeta los administra el área; posible conducta interna, interviene N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1530', 'T1567'],
    campos: [
      { id: 'd1', label: 'Formulario', ok: ['{FO}'] },
      { id: 'd2', label: 'Cuenta externa que descargó', ok: ['{EXT}'] },
      { id: 'd3', label: 'Respuestas descargadas', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'Compartir con quien asesora pudo ser normal mientras había contrato, pero terminó hace dos meses. El correo indica que {USR} entregó {N} fichas para otro trabajo. Es una cesión de datos sin permiso y con una persona del organismo involucrada: se preservan los correos y se escala.'
  },
  {
    id: 'TUR-12', ambito: 'turismo', nivel: 3, dep: 'Venta de entradas', sev: 'critica', fuente: 'SIEM',
    titulo: 'La caja no cierra y el servidor está sano',
    resumen: 'Las ventas del portal no coinciden con lo que acredita el medio de pago.',
    vars: { ATQ: 'ip', QR: ['QR-880', 'QR-912', 'QR-945'], SRV: ['SRV-ENTRADAS', 'SRV-TAQUILLA'], USR: 'usr' },
    logs: [
      ['10:00:00', 'pagos', 'acreditación con 24 h de demora por feriado bancario'],
      ['10:20:30', 'pagos', 'ventas de ayer con {QR}: 0 acreditadas y 340 marcadas como pagas por los visitantes', 1],
      ['10:22:00', 'web', 'imagen {QR} reemplazada en {SRV} anteayer 23:40, archivo con huella distinta de la original', 1],
      ['10:24:10', 'pagos', '{QR} actual apunta a una cuenta que no es del Ministerio', 1],
      ['10:26:00', 'web', 'reemplazo hecho por {USR} desde ip={ATQ} con el panel de contenidos', 1],
      ['10:30:00', 'identidad', '{USR} reportó un correo raro hace 3 días; nadie lo atendió'],
      ['10:32:00', 'inventario', 'N1 puede bloquear cuentas del panel y restaurar imágenes de {SRV}', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1565.001', 'T1078'],
    campos: [
      { id: 'd1', label: 'Código alterado', ok: ['{QR}'] },
      { id: 'd2', label: 'Cuenta del panel usada', ok: ['{USR}'] },
      { id: 'd3', label: 'IP desde donde se cambió', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: 'La demora del feriado explicaría un día sin acreditar, no una imagen distinta. Entraron con la cuenta de {USR} y cambiaron {QR} para que los visitantes pagaran a otra cuenta. Se bloquea la cuenta, se restaura la imagen original y se pasa la lista de pagos para reclamar.'
  }
);
