/* Instituto Provincial de la Vivienda y Desarrollo Urbano (escenarios ficticios) */
CASOS.push(
  {
    id: 'IPV-1', ambito: 'vivienda', nivel: 1, dep: 'Administración', sev: 'alta', fuente: 'EDR',
    titulo: 'Un pendrive ejecuta un programa en Administración',
    resumen: 'El EDR detectó un ejecutable lanzado desde una unidad extraíble.',
    vars: { USR: 'usr', PC: 'pc', ATQ: 'ip', F: ['fotos.exe', 'planos.exe', 'liquidacion.exe'] },
    logs: [
      ['11:14:02', 'edr', 'equipo={PC} usuario={USR} unidad extraíble conectada E:'],
      ['11:14:30', 'edr', 'equipo={PC} proceso=E:\\{F} padre=explorer.exe firma=ninguna', 1],
      ['11:15:08', 'edr', 'equipo={PC} proceso={F} se copia en 3 unidades de red', 1],
      ['11:15:40', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:8080 conexiones cada 30 s', 1],
      ['11:16:00', 'inventario', '{PC} puesto administrativo, sin acceso a la red industrial; sin datos personales']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1091'],
    campos: [
      { id: 'equipo', label: 'Equipo infectado', ok: ['{PC}'] },
      { id: 'archivo', label: 'Ejecutable del pendrive', ok: ['{F}'] }
    ],
    pistas: ['Mirá desde qué letra de unidad se ejecutó.', 'Comprobá si el programa quedó solo en ese equipo.'],
    explica: '{F} se ejecutó desde el pendrive, se copia por la red y se comunica con {ATQ}. Es un puesto administrativo sin conexión a la red industrial, así que el nivel 1 puede aislarlo. Reportar a la ATI corresponde aunque no haya datos personales: son dos preguntas distintas.'
  },
  {
    id: 'IPV-2', ambito: 'vivienda', nivel: 2, dep: 'Adjudicación de viviendas', sev: 'alta', fuente: 'Auditoría',
    titulo: 'Alguien leyó toda la lista de inscriptos',
    resumen: 'Una cuenta externa consultó el padrón completo de postulantes a viviendas.',
    vars: { EXT: ['ext.escribania1', 'ext.escribania2', 'ext.escribania3'], ACT: ['ACTA-0319', 'ACTA-0342', 'ACTA-0377'], N: [8120, 8455, 8790] },
    logs: [
      ['10:00:00', 'viviendas', 'usuario={EXT} lee padrón de postulantes filas={N} modo=solo lectura', 1],
      ['10:01:00', 'tickets', '{ACT} sorteo público hoy 11:00; {EXT} verifica el padrón antes del acto', 1],
      ['10:02:00', 'identidad', '{EXT} habilitada hoy 09:00-13:00 mfa=ok equipo=sala de sorteos', 1],
      ['11:40:00', 'viviendas', '{EXT} exportaciones=0; padrón sin cambios antes y después', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'acta', label: 'Acta que lo respalda', ok: ['{ACT}'] }, { id: 'cuenta', label: 'Cuenta externa', ok: ['{EXT}'] }],
    pistas: ['¿Qué pasaba ese día a las 11?', 'Fijate si hubo exportaciones o cambios.'],
    explica: 'La verificación notarial previa al sorteo está prevista en {ACT}, con una cuenta temporal, desde la sala y en modo lectura. Benigno. Que la cuenta venza sola a las 13 es una buena práctica para destacar en el ticket.'
  },
  {
    id: 'IPV-3', ambito: 'vivienda', nivel: 3, dep: 'Cobro de cuotas', sev: 'alta', fuente: 'Reporte ciudadano',
    titulo: 'La estafa que sabe cuánto debés',
    resumen: 'Adjudicatarios reciben mensajes de cobro falsos con datos verdaderos.',
    vars: { DOM: ['cuotas-vivienda.example', 'regularizar-casa.example', 'plan-hogar.example'], N: [27, 34, 41], BAR: ['Barrio-120', 'Barrio-185', 'Barrio-240'] },
    logs: [
      ['12:00:00', 'reclamos', 'reportes={N} mensajes con enlace a {DOM}, incluyen DNI y saldo exacto', 1],
      ['12:10:00', 'viviendas', 'los {N} afectados son de {BAR}; los saldos coinciden con la liquidación de ayer', 1],
      ['12:15:00', 'viviendas', 'sin accesos externos al sistema; reporte de {BAR} generado por 3 usuarios internos y un proveedor', 1],
      ['12:20:00', 'inventario', 'baja de sitios y pedido de informes a proveedores: N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1684.001', 'T1583.001'],
    campos: [{ id: 'dominio', label: 'Sitio de la estafa', ok: ['{DOM}'] }, { id: 'barrio', label: 'Barrio afectado', ok: ['{BAR}'] }],
    pistas: [], explica: 'No es una estafa cualquiera: usan saldos de ayer, así que alguien filtró el reporte de {BAR}. Puede ser una persona interna o el proveedor. Se escala por dos vías: dar de baja {DOM} e investigar el origen de la filtración.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'IPV-4', ambito: 'vivienda', nivel: 1, dep: 'Atención al adjudicatario', sev: 'media', fuente: 'Correo',
    titulo: 'Un archivo de cuotas marcado como peligroso',
    resumen: 'El filtro retuvo un documento enviado por el sistema propio.',
    vars: { F: ['cuota_enero.pdf', 'cuota_marzo.pdf', 'cuota_mayo.pdf'], N: [1800, 1950, 2100] },
    logs: [
      ['09:00:10', 'correo', 'retenidos {N} mensajes con {F}; regla=envío masivo con adjunto idéntico', 1],
      ['09:03:00', 'correo', 'remitente svc_cuotas, servidor propio, firma del dominio válida', 1],
      ['09:05:00', 'laboratorio', '{F}: sin código ni enlaces externos; cupón de pago habitual', 1],
      ['09:08:00', 'tickets', 'envío mensual de cupones, todos los meses igual']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Archivo retenido', ok: ['{F}'] },
      { id: 'd2', label: 'Mensajes retenidos', ok: ['{N}'] }
    ],
    pistas: ['¿Quién lo envía?', 'Mirá qué encontró el laboratorio en el archivo.'],
    explica: 'La regla lo trató como una campaña maliciosa y es el cupón mensual del propio Instituto. Firma válida y archivo limpio. Falso positivo: se liberan los {N} mensajes y se ajusta la regla.'
  },
  {
    id: 'IPV-5', ambito: 'vivienda', nivel: 1, dep: 'Inspección de obras', sev: 'alta', fuente: 'Identidad',
    titulo: 'Una cuenta de inspector en una ciudad lejana',
    resumen: 'Se usó una cuenta desde un lugar inesperado.',
    vars: { USR: 'usr', ATQ: 'ip', OBR: ['BARRIO-60V', 'BARRIO-84V', 'BARRIO-36V'] },
    logs: [
      ['10:00:10', 'identidad', 'login OK usuario={USR} ip={ATQ} pais=desconocido mfa=no_requerido', 1],
      ['10:04:00', 'obras', '{USR} ip={ATQ} descarga planos y datos de {OBR}', 1],
      ['10:06:00', 'rrhh', '{USR} hoy en obra, en Rawson', 1],
      ['10:10:00', 'tickets', '{USR} había escrito su clave en una página de sorteos ayer']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1078'],
    campos: [
      { id: 'd1', label: 'Cuenta usada', ok: ['{USR}'] },
      { id: 'd2', label: 'Obra consultada', ok: ['{OBR}'] }
    ],
    pistas: ['¿Dónde está hoy la persona?', 'Buscá cómo pudieron conseguir la clave.'],
    explica: '{USR} está en Rawson y su cuenta se usa desde {ATQ}: ayer dejó la clave en una página de sorteos. Se bloquea la cuenta y se cierran las sesiones.'
  },
  {
    id: 'IPV-6', ambito: 'vivienda', nivel: 2, dep: 'Adjudicación de viviendas', sev: 'alta', fuente: 'Portal',
    titulo: 'Una vecina ve la carpeta de otra familia',
    resumen: 'Una inscripta accedió a documentos ajenos con solo cambiar un número.',
    vars: { IP: 'ip', N: [640, 715, 588], CAR: ['carpeta=', 'legajo=', 'expte='] },
    logs: [
      ['11:00:00', 'tickets', 'una vecina avisa: "me equivoqué en un número y vi los papeles de otra familia"'],
      ['11:06:10', 'web', 'ip={IP} recorre {CAR}1000 en adelante: {N} carpetas abiertas en 1 hora', 1],
      ['11:08:00', 'web', 'contenido: DNI, ingresos y certificados de discapacidad', 1],
      ['11:11:00', 'inventario', 'N1 puede activar el modo "solo turnos" del portal: oculta las carpetas sin cortar el sitio', 1],
      ['11:14:00', 'web', '{IP} no es la dirección de la vecina que avisó']
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1190'],
    campos: [
      { id: 'd1', label: 'IP que recorrió las carpetas', ok: ['{IP}'] },
      { id: 'd2', label: 'Carpetas abiertas', ok: ['{N}'] }
    ],
    pistas: ['La que avisó y la que se aprovechó, ¿son la misma?', 'Buscá qué puede activar el nivel 1.'],
    explica: 'La vecina avisó de buena fe. Otra dirección, {IP}, aprovechó la falla para abrir {N} carpetas con datos sensibles. Bloquear esa IP no cierra la puerta. El modo «solo turnos» sí: se activa ya y se pide la corrección.'
  },
  {
    id: 'IPV-7', ambito: 'vivienda', nivel: 2, dep: 'Cobro de cuotas', sev: 'media', fuente: 'Base de datos',
    titulo: 'Miles de cuotas en cero',
    resumen: 'Muchas cuotas aparecieron sin deuda después de una noche.',
    vars: { N: [3100, 2850, 3420], LEY: ['PLAN-Alivio', 'PLAN-Invierno', 'PLAN-Al Día'], USR: 'usr' },
    logs: [
      ['08:00:10', 'cuotas', '{N} cuotas pasan a saldo 0 a las 02:00; regla=borrado de deuda', 1],
      ['08:03:00', 'tickets', '{LEY}: condonación de punitorios y cierre de cuotas pagas, aprobada, 02:00, ejecuta {USR}', 1],
      ['08:06:00', 'cuotas', 'las {N} tenían el capital pago; saldo restante: solo punitorios', 1],
      ['08:09:00', 'cuotas', 'total condonado = total autorizado', 1],
      ['08:12:00', 'respaldo', 'copia previa disponible']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Plan que lo autoriza', ok: ['{LEY}'] },
      { id: 'd2', label: 'Cuotas en cero', ok: ['{N}'] }
    ],
    pistas: ['¿Qué parte de la deuda se borró?', 'Compará los totales.'],
    explica: 'Las {N} cuotas quedaron en cero de verdad, porque {LEY} condona los punitorios de quienes ya pagaron el capital. El total coincide con lo autorizado. Benigno.'
  },
  {
    id: 'IPV-8', ambito: 'vivienda', nivel: 2, dep: 'Certificación de obra', sev: 'alta', fuente: 'Correo',
    titulo: 'Un certificado con dos direcciones de cobro',
    resumen: 'La constructora mandó dos versiones del mismo certificado.',
    vars: { CER: ['CO-771', 'CO-804', 'CO-839'], EMP: ['Obras del Sur SA', 'Hormigones Patagónicos', 'Casas del Valle SRL'], ATQ: 'ip' },
    logs: [
      ['12:00:10', 'correo', '{EMP} envía {CER} a las 11:40 y otra vez 11:55 con CBU distinto', 1],
      ['12:03:00', 'correo', 'el segundo sale de la casilla real de {EMP}, pero desde ip={ATQ}, sin uso previo', 1],
      ['12:06:00', 'tesoreria', '{CER} cargado con el CBU del segundo; acredita hoy 16:00', 1],
      ['12:10:00', 'tickets', '{EMP} por teléfono: "nosotros mandamos uno solo"', 1],
      ['12:13:00', 'inventario', 'detener un pago cargado: N2 con Tesorería', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1657', 'T1684.001', 'T1199'],
    campos: [
      { id: 'd1', label: 'Certificado', ok: ['{CER}'] },
      { id: 'd2', label: 'Empresa suplantada', ok: ['{EMP}'] }
    ],
    pistas: ['¿Qué cambió entre un correo y el otro?', '¿Cuándo sale el pago y quién lo frena?'],
    explica: 'Tomaron la casilla de {EMP} y mandaron {CER} con otro CBU quince minutos después. El pago ya está cargado y sale a las 16:00. La casilla no es nuestra, así que lo que se puede salvar es el dinero: se escala para detenerlo.'
  },
  {
    id: 'IPV-9', ambito: 'vivienda', nivel: 3, dep: 'Adjudicación de viviendas', sev: 'media', fuente: 'Auditoría',
    titulo: 'Un sorteo que no fue tan sorteo',
    resumen: 'Se repitieron apellidos entre los adjudicatarios de un barrio.',
    vars: { SOR: ['SORTEO-B14', 'SORTEO-B22', 'SORTEO-B31'], USR: 'usr', PC: 'pc', N: [6, 7, 9], SEM: [20270115, 20261230, 20270203] },
    logs: [
      ['15:00:00', 'vivienda', '{SOR}: 60 adjudicatarios, 9 con apellidos muy comunes'],
      ['15:10:10', 'sorteos', '{SOR} corrido 14 veces en privado por {USR} desde {PC} antes del público', 1],
      ['15:13:00', 'sorteos', 'semilla {SEM} elegida a mano en el acto público; las 14 pruebas usaron semillas distintas', 1],
      ['15:16:00', 'sorteos', 'con {SEM} salen {N} personas del grupo familiar de {USR}', 1],
      ['15:20:00', 'tickets', '{USR} encargado del sorteo, sin declarar parientes inscriptos'],
      ['15:24:00', 'inventario', 'derechos de terceros y posible falta: N2 con Presidencia y Escribanía; no contactar', 1],
      ['15:28:00', 'agenda', 'entrega de llaves en 5 días']
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001'],
    campos: [
      { id: 'd1', label: 'Sorteo', ok: ['{SOR}'] },
      { id: 'd2', label: 'Semilla elegida', ok: ['{SEM}'] },
      { id: 'd3', label: 'Familiares beneficiados', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'Los apellidos comunes no prueban nada. Lo que prueba es la semilla: con ella un sorteo digital siempre da el mismo resultado. {USR} ensayó 14 veces hasta encontrar {SEM}, que favorece a {N} familiares, y la usó en público. Se escala antes de la entrega de llaves. La semilla debería surgir de algo que nadie controle.'
  },
  {
    id: 'IPV-10', ambito: 'vivienda', nivel: 3, dep: 'Administración', sev: 'alta', fuente: 'EDR',
    titulo: 'Una contraseña guardada para no olvidarla',
    resumen: 'Se ejecutó un programa de administración en varios equipos.',
    vars: { F: ['PsUtil.exe', 'AdminKit.exe', 'RemExec.exe'], USR: 'usr', PC: 'pc', SRV: ['SRV-IPV-02', 'SRV-IPV-05', 'SRV-IPV-06'], CHG: ['CHG-9901', 'CHG-9934', 'CHG-9967'] },
    logs: [
      ['19:00:10', 'edr', '{F} ejecutado en 32 equipos por {USR} desde {PC}', 1],
      ['19:01:00', 'edr', 'regla=movimiento lateral severidad=alta'],
      ['19:04:00', 'tickets', '{CHG}: {USR} actualiza impresoras en 32 equipos con {F}, hoy 19:00 a 21:00, desde {PC}', 1],
      ['19:07:00', 'edr', 'acción en cada equipo: instalar controlador firmado; sin lectura de claves', 1],
      ['19:10:00', 'inventario', 'lista de {CHG}: los mismos 32 equipos', 1],
      ['19:14:00', 'identidad', '{USR} mfa=ok; {SRV} no figura entre los tocados'],
      ['19:18:00', 'edr', '{F} es una herramienta que también usan los atacantes']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Programa usado', ok: ['{F}'] },
      { id: 'd2', label: 'Cambio aprobado', ok: ['{CHG}'] },
      { id: 'd3', label: 'Equipo desde donde se ejecutó', ok: ['{PC}'] }
    ],
    pistas: [],
    explica: '{F} sirve para administrar y para atacar: lo que decide es qué se hizo. {CHG} autoriza a {USR}, ese equipo, ese horario y esos 32 destinos, y en cada uno solo se instaló un controlador firmado. Benigno. Si hubiera aparecido un equipo número 33, la respuesta cambiaba.'
  },
  {
    id: 'IPV-11', ambito: 'vivienda', nivel: 3, dep: 'Atención al adjudicatario', sev: 'critica', fuente: 'SIEM',
    titulo: 'Una filtración que empezó por el soporte',
    resumen: 'Un grupo de mensajes compartió capturas del sistema interno.',
    vars: { USR: 'usr', PC: 'pc', ATQ: 'ip', GR: ['Viviendas Ya', 'Casas al Toque', 'Cupos Chubut'], N: [430, 515, 390] },
    logs: [
      ['16:00:00', 'tickets', 'cambio de pantallas del sistema: esta semana, con capturas para capacitación'],
      ['16:12:10', 'inteligencia', 'grupo "{GR}" vende "lugares en la lista" y muestra {N} fichas reales', 1],
      ['16:15:00', 'edr', '{PC} toma una captura cada 5 s mientras el sistema de fichas está abierto', 1],
      ['16:18:00', 'edr', 'capturas enviadas a {ATQ}; programa instalado como "ayuda remota" hace 11 días', 1],
      ['16:20:00', 'tickets', '{USR} había pedido ayuda por un número encontrado en un buscador', 1],
      ['16:24:00', 'inventario', '{PC} puede aislarse', 1],
      ['16:26:00', 'dlp', 'sin envíos de documentos: las capturas son imágenes']
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1113', 'T1219'],
    campos: [
      { id: 'd1', label: 'Equipo que toma capturas', ok: ['{PC}'] },
      { id: 'd2', label: 'Fichas expuestas', ok: ['{N}'] },
      { id: 'd3', label: 'IP que las recibe', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: 'Las capturas de capacitación son de prueba; estas son fichas reales. {USR} llamó a un falso soporte y le instalaron un programa que saca fotos de la pantalla. El control de datos no lo vio porque son imágenes. Se aísla {PC}. Las {N} familias pueden recibir estafas: hay que preparar el aviso.'
  },
  {
    id: 'IPV-12', ambito: 'vivienda', nivel: 3, dep: 'Cobro de cuotas', sev: 'critica', fuente: 'Banca electrónica',
    titulo: 'Dos sistemas correctos y una diferencia de millones',
    resumen: 'La recaudación acreditada no coincide con los cupones pagos.',
    vars: { CON: ['CONV-REC-3', 'CONV-REC-5', 'CONV-REC-8'], CBU: ['CBU-final-6012', 'CBU-final-6677', 'CBU-final-6904'], N: [2900, 3150, 2740], USR: 'usr' },
    logs: [
      ['10:00:00', 'banco', 'feriado puente: acreditaciones con 48 h de demora'],
      ['10:10:10', 'cuotas', '{N} cupones pagos hace 5 días sin acreditar en la cuenta del Instituto', 1],
      ['10:13:00', 'recaudador', '{CON}: cuenta de destino cambiada hace 6 días a {CBU}', 1],
      ['10:16:00', 'recaudador', 'cambio pedido con nota firmada por {USR}; la firma es una imagen pegada', 1],
      ['10:19:00', 'recaudador', 'el mismo pedido llegó para convenios de otros organismos: Agua y Colonización', 1],
      ['10:22:00', 'identidad', '{USR} sin accesos extraños'],
      ['10:25:00', 'inventario', 'cuentas recaudadoras: N2 con Tesorería y el banco', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1684.001', 'T1657'],
    campos: [
      { id: 'd1', label: 'Convenio alterado', ok: ['{CON}'] },
      { id: 'd2', label: 'Cuenta de destino falsa', ok: ['{CBU}'] },
      { id: 'd3', label: 'Cupones sin acreditar', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'El feriado explica 48 horas, no cinco días. Los dos sistemas funcionan: lo que cambió es a dónde manda el dinero el recaudador. Le presentaron una nota con la firma de {USR} pegada como imagen y {N} pagos fueron a {CBU}. Hay pedidos iguales contra otros organismos: se escala para congelar la cuenta y avisarles.'
  }
);
