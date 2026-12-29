/* Ente Regulador de Servicios Públicos (escenarios ficticios) */
CASOS.push(
  {
    id: 'ENR-1', ambito: 'ente-regulador', nivel: 1, dep: 'Atención a usuarios', sev: 'media', fuente: 'Identidad',
    titulo: 'La misma clave probada en sesenta cuentas',
    resumen: 'Se registraron fallos de ingreso repartidos entre muchas cuentas.',
    vars: { ATQ: 'ip', N: [58, 63, 71] },
    logs: [
      ['23:00:00', 'identidad', 'ip={ATQ} un intento por cuenta en {N} cuentas distintas', 1],
      ['23:20:00', 'identidad', 'ip={ATQ} exitosos=0 fallidos={N}', 1],
      ['23:21:00', 'identidad', 'las {N} cuentas tienen segundo factor activo', 1],
      ['23:22:00', 'firewall', '{ATQ} bloqueada automáticamente; sin nuevos intentos', 1]
    ],
    veredicto: 'vp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['T1110.003'],
    campos: [{ id: 'ip', label: 'IP de origen', ok: ['{ATQ}'] }, { id: 'cuentas', label: 'Cuentas probadas', ok: ['{N}'] }],
    pistas: ['¿Alguna cuenta cedió?', 'Pocos intentos por cuenta buscan no activar el bloqueo.'],
    explica: 'Es un rociado de contraseñas: una clave común contra muchas cuentas. No entró en ninguna, todas tienen segundo factor y {ATQ} quedó bloqueada. Se cierra y se documenta en el registro semanal.'
  },
  {
    id: 'ENR-2', ambito: 'ente-regulador', nivel: 2, dep: 'Audiencias públicas', sev: 'alta', fuente: 'Red',
    titulo: 'Un aparato de más en la sala de audiencias',
    resumen: 'Un puerto de red de la sala muestra un dispositivo que no estaba ayer.',
    vars: { PTO: ['BOCA-12', 'BOCA-17', 'BOCA-23'], ATQ: 'ip', MAC: ['equipo-9f3a', 'equipo-c71e', 'equipo-42bd'] },
    logs: [
      ['12:30:00', 'red', 'puerto={PTO} dispositivo nuevo={MAC} fabricante desconocido', 1],
      ['12:31:00', 'agenda', 'audiencia pública hoy 09:00-12:00, sala abierta al público'],
      ['12:33:00', 'red', '{MAC} barre la red interna y crea un túnel hacia {ATQ}', 1],
      ['12:35:00', 'tickets', 'sin instalaciones previstas en la sala', 1],
      ['12:36:00', 'inventario', '{PTO} de uso general; N1 puede deshabilitarlo', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1200'],
    campos: [{ id: 'puerto', label: 'Puerto de red', ok: ['{PTO}'] }, { id: 'equipo', label: 'Dispositivo desconocido', ok: ['{MAC}'] }],
    pistas: ['¿Quién pudo entrar a la sala esa mañana?', 'Mirá qué hace el dispositivo desde que se conectó.'],
    explica: 'Alguien aprovechó la audiencia para dejar conectado un aparato que abre un túnel hacia afuera. Se deshabilita {PTO} y se pide retirar el dispositivo sin manipularlo: es evidencia. Las salas abiertas no deberían tener acceso a la red interna.'
  },
  {
    id: 'ENR-3', ambito: 'ente-regulador', nivel: 3, dep: 'Control de prestadores', sev: 'media', fuente: 'Auditoría',
    titulo: 'Dos versiones del mismo informe',
    resumen: 'El informe de cortes recibido no coincide con el que dice haber enviado un prestador.',
    vars: { INF: ['CORTES-088', 'CORTES-094', 'CORTES-102'], DOM: ['prestador-electric0.example', 'prestador-electrlco.example', 'prestadorr-electrico.example'] },
    logs: [
      ['11:00:00', 'tickets', 'el prestador avisa: {INF} enviado con 41 cortes; el ente tiene uno con 14', 1],
      ['11:05:00', 'correo', '{INF} recibido desde {DOM}; dominio registrado del prestador=prestador-electrico.example', 1],
      ['11:08:00', 'correo', 'el mensaje original del prestador nunca llegó', 1],
      ['11:12:00', 'inventario', 'el correo comprometido puede ser del prestador; el contacto formal lo hace N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.002', 'T1684.001'],
    campos: [{ id: 'informe', label: 'Informe alterado', ok: ['{INF}'] }, { id: 'dominio', label: 'Dominio desde el que llegó', ok: ['{DOM}'] }],
    pistas: [], explica: 'Interceptaron el informe y lo reemplazaron por otro, enviado desde un dominio casi igual. Afecta a una decisión de control y compromete a un tercero. El nivel 1 no puede contener lo que ocurre en el prestador: conserva ambas versiones y escala.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'ENR-4', ambito: 'ente-regulador', nivel: 1, dep: 'Tarifas', sev: 'alta', fuente: 'EDR',
    titulo: 'Un cuadro tarifario con sorpresa',
    resumen: 'Una planilla recibida lanzó un proceso inesperado.',
    vars: { PC: 'pc', USR: 'usr', ATQ: 'ip', F: ['cuadro_tarifario.xlsm', 'tarifas_luz.xlsm', 'ajuste_agua.xlsm'] },
    logs: [
      ['10:00:00', 'correo', 'entregado de=tarifas@cooperativa-sur.example para={USR} adjunto={F} spf=softfail'],
      ['10:06:10', 'edr', '{PC} usuario={USR} {F} ejecuta powershell.exe oculto', 1],
      ['10:06:50', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:443 proceso=powershell.exe', 1],
      ['10:12:00', 'inventario', '{PC} puede aislarse']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1566.001', 'T1059.001'],
    campos: [
      { id: 'd1', label: 'Equipo afectado', ok: ['{PC}'] },
      { id: 'd2', label: 'Planilla', ok: ['{F}'] }
    ],
    pistas: ['Mirá qué abrió la planilla.', '¿Con quién se conectó?'],
    explica: '{F} abrió PowerShell sin mostrarlo y se conectó con {ATQ}. Se aísla {PC} y se avisa a la cooperativa que usan su nombre.'
  },
  {
    id: 'ENR-5', ambito: 'ente-regulador', nivel: 1, dep: 'Atención a usuarios', sev: 'media', fuente: 'Portal',
    titulo: 'El mismo reclamo doscientas veces',
    resumen: 'El portal recibió reclamos casi idénticos en pocas horas.',
    vars: { BAR: ['barrio Norte', 'barrio San Martín', 'barrio Oeste'], N: [212, 187, 234], COR: ['CORTE-55', 'CORTE-61', 'CORTE-68'] },
    logs: [
      ['20:00:10', 'reclamos', '{N} reclamos con texto parecido, {BAR}; regla=envío automático', 1],
      ['20:03:00', 'prestador', '{COR}: corte de luz en {BAR} desde 17:00', 1],
      ['20:06:00', 'reclamos', '{N} cuentas distintas, con medidor válido y direcciones de red diferentes', 1],
      ['20:08:00', 'reclamos', 'el texto sugerido por el formulario es "sin servicio desde..."']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Barrio', ok: ['{BAR}'] },
      { id: 'd2', label: 'Corte que lo explica', ok: ['{COR}'] }
    ],
    pistas: ['¿Pasó algo en ese barrio?', 'El formulario, ¿sugiere un texto?'],
    explica: 'No fue un programa: {BAR} se quedó sin luz y {N} vecinos usaron el texto que sugiere el formulario. Falso positivo. La regla no debe castigar un reclamo masivo legítimo.'
  },
  {
    id: 'ENR-6', ambito: 'ente-regulador', nivel: 2, dep: 'Control de prestadores', sev: 'alta', fuente: 'VPN',
    titulo: 'La cooperativa entra con la clave de siempre',
    resumen: 'Un prestador se conectó en un horario inusual y pidió archivos ajenos.',
    vars: { EXT: ['coop.norte', 'coop.valle', 'coop.costa'], ATQ: 'ip', N: [27, 33, 38] },
    logs: [
      ['23:00:10', 'vpn', '{EXT} login OK ip={ATQ}, primera vez desde esa dirección, clave sin cambios en 4 años', 1],
      ['23:06:00', 'archivos', '{EXT} abre {N} informes de otros prestadores', 1],
      ['23:09:00', 'archivos', 'permisos de la carpeta: todos los prestadores ven todo', 1],
      ['23:12:00', 'tickets', 'la cooperativa informa que no se conectó', 1],
      ['23:15:00', 'inventario', 'cuenta externa: N1 puede suspenderla y cerrar la carpeta', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1078', 'T1133'],
    campos: [
      { id: 'd1', label: 'Cuenta externa', ok: ['{EXT}'] },
      { id: 'd2', label: 'Informes ajenos abiertos', ok: ['{N}'] }
    ],
    pistas: ['¿Se conectó la cooperativa?', 'Además de la cuenta, ¿qué quedó mal configurado?'],
    explica: 'Usaron la clave de {EXT}, que no cambiaba hace cuatro años, desde {ATQ}. La carpeta les mostró {N} informes de otros. Se suspende la cuenta y se cierra la carpeta: son dos problemas distintos.'
  },
  {
    id: 'ENR-7', ambito: 'ente-regulador', nivel: 2, dep: 'Tarifas', sev: 'media', fuente: 'Auditoría',
    titulo: 'Una tarifa subió y bajó en diez minutos',
    resumen: 'Un valor publicado cambió dos veces.',
    vars: { TAR: ['TAR-T1R', 'TAR-T2G', 'TAR-AGUA1'], USR: 'usr', RES: ['RES-771', 'RES-798', 'RES-812'] },
    logs: [
      ['09:00:10', 'tarifas', '{TAR} cambia 3 veces entre 08:50 y 09:00 por {USR}', 1],
      ['09:02:00', 'tarifas', 'secuencia: valor viejo, valor con coma corrida, valor correcto', 1],
      ['09:05:00', 'tickets', '{RES}: tarifa nueva desde hoy, carga a cargo de {USR}; el valor final coincide', 1],
      ['09:07:00', 'tarifas', 'corrección con motivo "error de coma" y segunda revisión', 1],
      ['09:09:00', 'tarifas', 'facturas emitidas en esos 10 minutos: 0']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Tarifa', ok: ['{TAR}'] },
      { id: 'd2', label: 'Resolución', ok: ['{RES}'] }
    ],
    pistas: ['Mirá los tres valores en orden.', '¿Alguien fue facturado con el valor equivocado?'],
    explica: '{USR} cargó mal la coma, lo notó y lo corrigió con segunda revisión. El valor final es el de {RES} y no se facturó nada en el medio. El cambio existió y estaba autorizado: benigno.'
  },
  {
    id: 'ENR-8', ambito: 'ente-regulador', nivel: 2, dep: 'Audiencias públicas', sev: 'alta', fuente: 'Videollamada',
    titulo: 'Una audiencia con ruido organizado',
    resumen: 'Una reunión pública fue interrumpida por varios participantes.',
    vars: { AUD: ['AP-14', 'AP-17', 'AP-21'], N: [24, 29, 35], ATQ: 'ip' },
    logs: [
      ['18:00:10', 'video', '{AUD}: {N} participantes entran a la vez, comparten pantalla e insultos', 1],
      ['18:02:00', 'video', 'los {N} desde ip={ATQ}, nombres generados', 1],
      ['18:04:00', 'redes', 'un grupo publicó el enlace con la consigna "a cortar la audiencia"', 1],
      ['18:06:00', 'inventario', 'N1 puede expulsar, activar sala de espera y bloquear direcciones', 1],
      ['18:08:00', 'agenda', 'si {AUD} se suspende, la tarifa se demora 60 días']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1499', 'NA'],
    campos: [
      { id: 'd1', label: 'Audiencia', ok: ['{AUD}'] },
      { id: 'd2', label: 'Participantes falsos', ok: ['{N}'] }
    ],
    pistas: ['¿Son vecinos opinando o un grupo coordinado?', '¿Hace falta suspender?'],
    explica: 'No es una protesta de vecinos: son {N} conexiones desde {ATQ} con nombres generados. Se las expulsa, se bloquea la dirección y se activa la sala de espera. Suspender {AUD} sería darles lo que buscan. Las voces críticas identificadas se quedan.'
  },
  {
    id: 'ENR-9', ambito: 'ente-regulador', nivel: 3, dep: 'Control de prestadores', sev: 'alta', fuente: 'SIEM',
    titulo: 'Los medidores inteligentes piden actualizarse',
    resumen: 'Un prestador informó un pedido masivo de cambio en medidores.',
    vars: { FW: ['FW-7.2', 'FW-7.4', 'FW-7.9'], N: [5200, 4800, 6100], PRV: ['MedidorSur', 'LecturaPat', 'ContadorNet'], HOM: ['HOM-31', 'HOM-36', 'HOM-42'] },
    logs: [
      ['01:00:10', 'prestador', '{N} medidores bajan {FW} a la misma hora; regla=firmware no autorizado', 1],
      ['01:03:00', 'inventario', 'última versión homologada en el inventario: anterior a {FW}', 1],
      ['01:07:00', 'tickets', '{HOM}, firmado ayer 19:40: homologa {FW} de {PRV}, despliegue 01:00 a 04:00', 1],
      ['01:10:00', 'firmware', '{FW} firma de {PRV} válida; huella igual a la de {HOM}', 1],
      ['01:15:00', 'medidores', 'despliegue por grupos con vuelta atrás; 0 cortes', 1],
      ['01:20:00', 'inteligencia', 'sin avisos sobre {PRV}'],
      ['04:10:00', 'inventario', 'lista de versiones homologadas actualizada', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Versión instalada', ok: ['{FW}'] },
      { id: 'd2', label: 'Homologación', ok: ['{HOM}'] },
      { id: 'd3', label: 'Fabricante', ok: ['{PRV}'] }
    ],
    pistas: [],
    explica: 'El cambio ocurrió en {N} medidores y el inventario decía que no estaba permitido. El inventario estaba atrasado unas horas: {HOM} se firmó anoche. La huella coincide y el despliegue respetó el horario. Benigno. Ante dos fuentes que no coinciden, hay que mirar cuál es más nueva.'
  },
  {
    id: 'ENR-10', ambito: 'ente-regulador', nivel: 3, dep: 'Tarifas', sev: 'critica', fuente: 'Auditoría',
    titulo: 'La fórmula que redondea para el mismo lado',
    resumen: 'Una auditoría encontró una diferencia constante en las facturas.',
    vars: { FOR: ['calc_tarifa', 'mod_factura', 'fx_cargos'], USR: 'usr', PC: 'pc', N: [71000, 68500, 74200], CBU: ['CBU-final-8804', 'CBU-final-8851', 'CBU-final-8896'] },
    logs: [
      ['11:00:00', 'facturacion', 'redondeo legal: hasta 1 peso por factura, a favor del usuario'],
      ['11:12:10', 'facturacion', '"{FOR}" redondea 3 pesos para arriba en {N} facturas por mes', 1],
      ['11:15:00', 'repositorio', 'cambio en "{FOR}" hecho por {USR} desde {PC} hace 7 meses, descripto como "mejora de velocidad"', 1],
      ['11:18:00', 'facturacion', 'la diferencia va a "ajustes varios", que paga a {CBU}', 1],
      ['11:21:00', 'proveedores', '{CBU} a nombre de un familiar de {USR}', 1],
      ['11:25:00', 'tickets', 'nadie reclamó: 3 pesos no se notan'],
      ['11:28:00', 'inventario', 'fraude interno y sistema de facturación: N2 con el Directorio; preservar', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001', 'T1657'],
    campos: [
      { id: 'd1', label: 'Módulo alterado', ok: ['{FOR}'] },
      { id: 'd2', label: 'Cuenta que hizo el cambio', ok: ['{USR}'] },
      { id: 'd3', label: 'Cuenta que cobra la diferencia', ok: ['{CBU}'] }
    ],
    pistas: [],
    explica: 'Tres pesos no se notan, multiplicados por {N} facturas y siete meses sí. El cambio en «{FOR}» se anotó como una mejora de velocidad y la diferencia termina en {CBU}, de un familiar de {USR}. Se preservan el código y los pagos, y se escala sin avisar. Corregir la fórmula antes de tiempo lo pondría sobre aviso.'
  },
  {
    id: 'ENR-11', ambito: 'ente-regulador', nivel: 3, dep: 'Atención a usuarios', sev: 'alta', fuente: 'Mensajería',
    titulo: 'Un corte de luz anunciado que no existe',
    resumen: 'Usuarios recibieron un aviso de corte con un enlace para evitarlo.',
    vars: { SID: ['ENTE-REG', 'EnteAviso', 'REG-CHUBUT'], DOM: ['evita-corte.example', 'pago-luz.example', 'regulariza.example'], N: [6400, 7100, 5800], K: ['clave-sms-2', 'clave-avisos', 'clave-msj-ente'] },
    logs: [
      ['17:00:00', 'tickets', 'campaña real de avisos de deuda: prevista para mañana'],
      ['17:10:10', 'mensajeria', '{N} mensajes de "{SID}": "te cortan hoy, pagá en {DOM}"', 1],
      ['17:12:00', 'mensajeria', 'enviados con {K}, la clave propia del Ente', 1],
      ['17:15:00', 'repositorio', '{K} visible en una página de prueba del sitio desde hace 2 meses', 1],
      ['17:18:00', 'mensajeria', 'quedan 21000 mensajes en cola', 1],
      ['17:21:00', 'inventario', 'N1 puede anular {K} y vaciar la cola; la campaña real puede esperar', 1],
      ['17:24:00', 'reportes', '40 usuarios preguntan si es verdad']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1552.001', 'T1566.002'],
    campos: [
      { id: 'd1', label: 'Clave usada para enviar', ok: ['{K}'] },
      { id: 'd2', label: 'Sitio falso', ok: ['{DOM}'] },
      { id: 'd3', label: 'Mensajes enviados', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'El mensaje llega en el mismo hilo que los avisos verdaderos porque usaron la clave real, {K}, olvidada en una página de prueba. Quedan 21.000 en cola: anular la clave y vaciar la cola es lo primero. Después, avisar a los {N} usuarios y pedir la baja de {DOM}. La campaña de mañana espera.'
  },
  {
    id: 'ENR-12', ambito: 'ente-regulador', nivel: 3, dep: 'Control de prestadores', sev: 'critica', fuente: 'SIEM',
    titulo: 'El mapa de cortes sabe dónde no hay nadie',
    resumen: 'Un prestador publicó datos de consumo con demasiado detalle.',
    vars: { API: ['api-consumo', 'api-curvas', 'api-lecturas'], N: [48000, 52500, 45800], IP: 'ip', PRV: ['CoopLuz Norte', 'CoopLuz Valle', 'CoopLuz Costa'] },
    logs: [
      ['12:00:00', 'prestador', 'datos abiertos de consumo por barrio: autorizados'],
      ['12:10:10', 'api', '{API} de {PRV} entrega consumo por hora y por medidor de {N} hogares, sin clave', 1],
      ['12:13:00', 'api', '{IP} descarga la serie completa todas las noches', 1],
      ['12:16:00', 'seguridad', '5 robos en casas con consumo cero en los días previos, según denuncias', 1],
      ['12:19:00', 'inventario', 'los mismos medidores alimentan sistemas de otros organismos: Vivienda y Servicios Públicos', 1],
      ['12:22:00', 'api', 'los datos no tienen nombre, pero sí número de medidor y calle'],
      ['12:25:00', 'inventario', '{API} es del prestador: exigir el cierre lo hace N2 con el Directorio', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'provincia', mitre: ['T1213', 'T1190'],
    campos: [
      { id: 'd1', label: 'Servicio expuesto', ok: ['{API}'] },
      { id: 'd2', label: 'Hogares alcanzados', ok: ['{N}'] },
      { id: 'd3', label: 'Prestador', ok: ['{PRV}'] }
    ],
    pistas: [],
    explica: 'Se autorizó publicar consumo por barrio, no por casa y por hora. Sin nombres igual se sabe quién está de viaje: alcanza con la calle y el medidor. {IP} lo baja cada noche y ya hay robos que coinciden. {API} es de {PRV} y otros organismos usan los mismos datos. Se escala para exigir el cierre hoy.'
  }
);
