/* Dirección General de Servicios Públicos (escenarios ficticios) */
CASOS.push(
  {
    id: 'DGS-1', ambito: 'servicios-publicos', nivel: 1, dep: 'Delegaciones del interior', sev: 'alta', fuente: 'EDR',
    titulo: 'Un activador gratuito en una delegación',
    resumen: 'Se ejecutó un programa para activar software sin licencia en un puesto administrativo.',
    vars: { USR: 'usr', PC: 'pc', ATQ: 'ip', F: ['activador_total.exe', 'licencia_gratis.exe', 'kmsfacil.exe'] },
    logs: [
      ['13:05:00', 'edr', 'equipo={PC} usuario={USR} ejecuta {F} y desactiva el antivirus', 1],
      ['13:05:40', 'edr', 'equipo={PC} {F} instala un servicio oculto', 1],
      ['13:06:10', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:9001 conexión permanente', 1],
      ['13:10:00', 'inventario', '{PC} facturación, sin conexión con usinas ni bombeo; aislamiento permitido', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: null, rep: 'organismo', mitre: ['T1204.002'],
    campos: [{ id: 'archivo', label: 'Programa ejecutado', ok: ['{F}'] }, { id: 'ip', label: 'IP de la conexión permanente', ok: ['{ATQ}'] }],
    pistas: ['¿Qué hizo el programa con el antivirus?', 'Comprobá si el equipo se conecta con las usinas.'],
    explica: 'El activador traía una puerta trasera y dejó el equipo sin antivirus. Como {PC} no se conecta con usinas ni bombeo, se aísla. Conviene averiguar por qué faltaba la licencia: ahí empezó el problema.'
  },
  {
    id: 'DGS-2', ambito: 'servicios-publicos', nivel: 2, dep: 'Agua potable del interior', sev: 'alta', fuente: 'Monitoreo OT',
    titulo: 'Treinta sensores mudos al mismo tiempo',
    resumen: 'La regla de sabotaje se activó cuando dejaron de responder los sensores de una localidad.',
    vars: { LOC: ['Zona-Meseta-2', 'Zona-Meseta-4', 'Zona-Costa-3'], COR: ['CORTE-771', 'CORTE-785', 'CORTE-798'] },
    logs: [
      ['16:20:00', 'ot', 'regla=sabotaje sensores sin respuesta=30 en {LOC}', 1],
      ['16:21:00', 'energía', '{COR} línea eléctrica caída por viento en {LOC} 16:19', 1],
      ['16:25:00', 'ot', 'sin órdenes ni accesos a los sensores de {LOC} en las 24 h previas', 1],
      ['18:02:00', 'ot', 'energía repuesta: responden 30 de 30 sensores con valores normales', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'zona', label: 'Zona afectada', ok: ['{LOC}'] }, { id: 'corte', label: 'Corte que lo explica', ok: ['{COR}'] }],
    pistas: ['¿Qué pasó un minuto antes?', '¿Volvieron solos al regresar la energía?'],
    explica: 'Se cortó la luz por el viento y los sensores se apagaron con ella. No hubo sabotaje, que es lo que afirmaba la regla: falso positivo. Vale la pena proponer baterías, porque un corte también deja a ciegas a la guardia.'
  },
  {
    id: 'DGS-3', ambito: 'servicios-publicos', nivel: 3, dep: 'Usinas del interior', sev: 'critica', fuente: 'Monitoreo OT',
    titulo: 'Órdenes de escritura a un controlador de generación eléctrica',
    resumen: 'El monitoreo industrial detectó escrituras a un PLC desde un equipo que no es la consola de operación.',
    vars: { PC: 'pc', PLC: ['PLC-GENERADOR-01', 'PLC-GENERADOR-02', 'PLC-TABLERO-03'] },
    logs: [
      ['15:02:19', 'ot', 'Modbus función=16 (escritura) origen={PC} destino={PLC} registros=4', 1],
      ['15:02:40', 'inventario', '{PLC} solo acepta órdenes de HMI-PLANTA-01; {PC} no está autorizado', 1],
      ['15:03:05', 'ot', '{PLC} consigna modificada; valor dentro del límite de seguridad', 1],
      ['15:04:00', 'tickets', 'sin permisos de trabajo vigentes para {PLC}', 1],
      ['15:04:30', 'inventario', 'red de planta: toda acción la decide Operaciones con N2. N1 no aísla ni bloquea', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1692.001'],
    campos: [
      { id: 'origen', label: 'Equipo que envía las órdenes', ok: ['{PC}'] },
      { id: 'plc', label: 'Controlador afectado', ok: ['{PLC}'] }
    ],
    pistas: [],
    explica: 'Un equipo no autorizado cambió la consigna de {PLC}, sin permiso de trabajo. En redes industriales la prioridad es la seguridad del proceso: aislar a ciegas puede dejar la planta sin control. Se escala de inmediato y por teléfono, y Operaciones pasa a control manual si hace falta.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'DGS-4', ambito: 'servicios-publicos', nivel: 1, dep: 'Comercial', sev: 'media', fuente: 'Proxy',
    titulo: 'Un sitio de facturas bloqueado para todos',
    resumen: 'El filtro impidió entrar a la página de un proveedor.',
    vars: { DOM: ['medidores-sur.example', 'cables-patagonia.example', 'bombas-valle.example'], N: [9, 12, 15] },
    logs: [
      ['08:30:10', 'proxy', '{N} usuarios GET https://{DOM} BLOQUEADO categoría=recién creado', 1],
      ['08:34:00', 'inteligencia', '{DOM}: el proveedor renovó su dominio; creado en 2016, la base leyó la fecha de renovación', 1],
      ['08:37:00', 'laboratorio', 'visita aislada a {DOM}: sin amenazas', 1],
      ['08:40:00', 'compras', '{DOM} proveedor habitual']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Sitio bloqueado', ok: ['{DOM}'] },
      { id: 'd2', label: 'Usuarios afectados', ok: ['{N}'] }
    ],
    pistas: ['¿Es nuevo o fue renovado?', 'Mirá qué encontró el laboratorio.'],
    explica: 'El filtro creyó que {DOM} era nuevo porque leyó la fecha de renovación. El sitio existe desde 2016 y está limpio. Falso positivo.'
  },
  {
    id: 'DGS-5', ambito: 'servicios-publicos', nivel: 1, dep: 'Guardia de reclamos', sev: 'alta', fuente: 'Identidad',
    titulo: 'La guardia nocturna escribe desde otro lado',
    resumen: 'La cuenta de la guardia se usó desde una dirección externa.',
    vars: { CTA: ['guardia.usina2', 'guardia.usina4', 'guardia.usina7'], ATQ: 'ip', N: [16, 21, 27] },
    logs: [
      ['01:00:10', 'identidad', 'login OK usuario={CTA} ip={ATQ} pais=desconocido mfa=no_requerido', 1],
      ['01:04:00', 'reclamos', '{CTA} ip={ATQ} cierra {N} reclamos sin atender', 1],
      ['01:07:00', 'inventario', '{CTA} se usa solo desde la sala de guardia', 1],
      ['01:10:00', 'tickets', 'quien está de guardia no cerró reclamos', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1078'],
    campos: [
      { id: 'd1', label: 'Cuenta usada', ok: ['{CTA}'] },
      { id: 'd2', label: 'Reclamos cerrados', ok: ['{N}'] }
    ],
    pistas: ['¿Desde dónde se usa siempre esa cuenta?', 'Preguntale a quien está de guardia.'],
    explica: 'Desde {ATQ} usaron {CTA} y cerraron {N} reclamos que nadie atendió. Se bloquea la cuenta y se reabren los reclamos, porque puede haber gente sin servicio.'
  },
  {
    id: 'DGS-6', ambito: 'servicios-publicos', nivel: 2, dep: 'Usinas del interior', sev: 'alta', fuente: 'Monitoreo OT',
    titulo: 'Una usina apaga un motor en pleno pico',
    resumen: 'Un generador se detuvo con alta demanda.',
    vars: { GEN: ['GEN-Gastre-1', 'GEN-Telsen-2', 'GEN-Lagunita-3'], OT: ['OT-3301', 'OT-3338', 'OT-3374'], TEMP: [104, 107, 109] },
    logs: [
      ['20:00:10', 'scada', '{GEN} detenido 19:58 en hora pico; regla=parada no autorizada', 1],
      ['20:03:00', 'scada', 'parada automática por temperatura de {TEMP} grados; límite 100', 1],
      ['20:06:00', 'tickets', '{OT}: ventilador de {GEN} con falla, repuesto pedido; "si supera 100, parar"', 1],
      ['20:09:00', 'scada', 'órdenes remotas: 0; el segundo motor tomó la carga', 1],
      ['20:12:00', 'operadores', 'confirman olor a correa quemada']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Generador', ok: ['{GEN}'] },
      { id: 'd2', label: 'Orden de trabajo', ok: ['{OT}'] }
    ],
    pistas: ['¿Quién dio la orden de parar?', 'Mirá la temperatura y el límite.'],
    explica: '{GEN} se detuvo solo al llegar a {TEMP} grados, como indica {OT} mientras espera el repuesto. No hubo órdenes remotas. La parada fue real, prevista y evitó un daño mayor: benigno.'
  },
  {
    id: 'DGS-7', ambito: 'servicios-publicos', nivel: 2, dep: 'Agua potable del interior', sev: 'critica', fuente: 'Monitoreo OT',
    titulo: 'El cloro cambia con el mouse solo',
    resumen: 'Un operador vio moverse el cursor en su pantalla.',
    vars: { PC: 'pc', ATQ: 'ip', VAL: [11, 12, 14], USR: 'usr', LOC: ['Las Plumas', 'Los Altares', 'Paso del Sapo'] },
    logs: [
      ['07:00:10', 'tickets', '{USR}: "el mouse se movió solo y cambió el cloro"', 1],
      ['07:02:00', 'scada', 'dosis de cloro en {LOC}: de 1 a {VAL} mg/l, 06:58; {USR} la volvió a 1 a las 06:59', 1],
      ['07:05:20', 'edr', '{PC} sesión remota de {ATQ} con el programa de asistencia, clave compartida', 1],
      ['07:08:00', 'operadores', 'agua en la red: 1 mg/l, normal'],
      ['07:10:00', 'inventario', 'planta de agua: los cambios en {PC} y en la dosificación son de Operaciones con N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T0836', 'T0831', 'T1219'],
    campos: [
      { id: 'd1', label: 'Localidad', ok: ['{LOC}'] },
      { id: 'd2', label: 'IP que tomó el control', ok: ['{ATQ}'] }
    ],
    pistas: ['La persona corrigió rápido. ¿Terminó el problema?', 'Es agua potable: ¿quién puede tocar ese equipo?'],
    explica: 'Desde {ATQ} subieron el cloro a {VAL} mg/l y {USR} lo corrigió en un minuto. El acceso sigue abierto y pueden repetirlo. Es una planta de agua: N1 no la toca. Se escala por teléfono para que pasen la dosificación a manual y corten la asistencia remota.'
  },
  {
    id: 'DGS-8', ambito: 'servicios-publicos', nivel: 2, dep: 'Delegaciones del interior', sev: 'alta', fuente: 'Red',
    titulo: 'El módem de la delegación atiende a extraños',
    resumen: 'El equipo de Internet de una delegación cambió su configuración.',
    vars: { MOD: ['ROUTER-DG-03', 'ROUTER-DG-07', 'ROUTER-DG-09'], ATQ: 'ip', DNSF: ['203.0.113.200', '198.51.100.200', '192.0.2.200'], N: [6, 8, 11] },
    logs: [
      ['10:00:10', 'red', '{MOD} usa ahora el servidor de nombres {DNSF}; antes, el de la Provincia', 1],
      ['10:03:00', 'red', 'cambio hecho desde {ATQ} con usuario de fábrica', 1],
      ['10:06:00', 'dns', '{N} equipos llevados a copias de la página del correo', 1],
      ['10:09:00', 'identidad', 'sin ingresos extraños todavía'],
      ['10:12:00', 'inventario', 'N1 puede administrar {MOD} y restaurar su configuración', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1557', 'T1078.001'],
    campos: [
      { id: 'd1', label: 'Equipo de red', ok: ['{MOD}'] },
      { id: 'd2', label: 'Servidor de nombres falso', ok: ['{DNSF}'] }
    ],
    pistas: ['¿Quién le dice a cada equipo dónde está una página?', '¿Con qué usuario entraron?'],
    explica: 'Con el usuario de fábrica cambiaron {MOD} para que {N} equipos llegaran a páginas falsas del correo. Se restaura la configuración, se cambia la clave y se piden claves nuevas a quienes hayan ingresado. Las computadoras están sanas: el problema está en el camino.'
  },
  {
    id: 'DGS-9', ambito: 'servicios-publicos', nivel: 3, dep: 'Agua potable del interior', sev: 'alta', fuente: 'SIEM',
    titulo: 'La bomba que gasta más y rinde menos',
    resumen: 'El consumo eléctrico de un bombeo subió sin mover más agua.',
    vars: { BOM: ['BOMBA-GG-1', 'BOMBA-TL-2', 'BOMBA-PI-1'], PC: 'pc', ATQ: 'ip', F: ['svcmon.exe', 'scadahelp.exe', 'pumpstat.exe'], KW: ['2,4', '2,9', '3,3'] },
    logs: [
      ['09:00:00', 'operadores', '{BOM} con desgaste conocido: consume 5 % más'],
      ['09:10:10', 'energia', 'tablero de {BOM}: {KW} kW extra constantes desde hace 9 días', 1],
      ['09:13:00', 'scada', '{BOM} caudal y presión normales; el consumo extra no es del motor', 1],
      ['09:16:00', 'edr', '{PC}, computadora de monitoreo en el mismo tablero: {F} al 100 %, firma=ninguna', 1],
      ['09:19:00', 'firewall', '{PC} -> {ATQ}:3333 protocolo=minería', 1],
      ['09:22:00', 'inventario', '{PC} solo muestra datos; {BOM} funciona sin ella: N1 puede aislarla', 1],
      ['09:25:00', 'scada', 'sin órdenes ajenas a {BOM}']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1496', 'T1496.001'],
    campos: [
      { id: 'd1', label: 'Equipo que consume', ok: ['{PC}'] },
      { id: 'd2', label: 'Programa', ok: ['{F}'] },
      { id: 'd3', label: 'IP con la que se comunica', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: 'El desgaste explica un 5 %, no {KW} kW fijos día y noche. El consumo es de {PC}, que está en el mismo tablero y mina criptomonedas con {F}. Aunque está en una planta de agua, esa computadora solo muestra datos: se aísla sin tocar {BOM}. Y hay que averiguar cómo entraron, porque desde ahí se ve la red de bombeo.'
  },
  {
    id: 'DGS-10', ambito: 'servicios-publicos', nivel: 3, dep: 'Compras y depósito', sev: 'media', fuente: 'Auditoría',
    titulo: 'El gasoil que se evapora los viernes',
    resumen: 'El stock de combustible bajó más de lo esperado.',
    vars: { USR: 'usr', TQ: ['TANQUE-3', 'TANQUE-5', 'TANQUE-6'], LT: [4200, 4650, 5100], VEH: ['INT-118', 'INT-127', 'INT-134'] },
    logs: [
      ['17:00:00', 'deposito', 'invierno: consumo de gasoil 20 % mayor, normal'],
      ['17:10:10', 'combustible', '{TQ}: {LT} litros cargados a {VEH} en 6 viernes, por {USR}', 1],
      ['17:13:00', 'taller', '{VEH} fuera de servicio hace 3 meses, en el taller', 1],
      ['17:16:00', 'combustible', 'cargas de {VEH} con la tarjeta de {USR} y kilometraje siempre igual', 1],
      ['17:19:00', 'camaras', 'cámara de {TQ} apagada los viernes de 18:00 a 19:00, por {USR}', 1],
      ['17:22:00', 'tickets', '{USR} avisó que la cámara "falla seguido"'],
      ['17:25:00', 'inventario', 'posible falta de un agente: preservar; N2 con Administración; hoy es viernes', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001'],
    campos: [
      { id: 'd1', label: 'Vehículo usado como excusa', ok: ['{VEH}'] },
      { id: 'd2', label: 'Cuenta que registró las cargas', ok: ['{USR}'] },
      { id: 'd3', label: 'Litros faltantes', ok: ['{LT}'] }
    ],
    pistas: [],
    explica: 'El invierno explica algo de consumo, no cargas a {VEH}, que está desarmado en el taller. {USR} apagaba la cámara y avisaba que fallaba para tener una explicación. Faltan {LT} litros. Hoy es viernes: se escala antes de las 18:00 para que N2 decida cómo actuar, sin hablar con {USR} ni encender la cámara.'
  },
  {
    id: 'DGS-11', ambito: 'servicios-publicos', nivel: 3, dep: 'Usinas del interior', sev: 'critica', fuente: 'Monitoreo OT',
    titulo: 'Doce usinas repiten el mismo segundo',
    resumen: 'Los controladores de varias usinas cambiaron la hora a la vez.',
    vars: { N: [12, 14, 15], OT: ['OT-5512', 'OT-5547', 'OT-5583'], V: ['GPS-4', 'GPS-6', 'GPS-7'], DEL: [37, 41, 46] },
    logs: [
      ['00:00:10', 'scada', '{N} usinas cambian la hora {DEL} segundos en el mismo instante; regla=orden masiva no autorizada', 1],
      ['00:02:00', 'scada', 'la hora altera el registro de fallas y protecciones'],
      ['00:05:00', 'tickets', '{OT}: pasar las usinas al reloj patrón {V}, hoy 00:00, con Operaciones en línea', 1],
      ['00:08:00', 'scada', 'orden enviada desde la consola principal, dos operadores confirmaron', 1],
      ['00:11:00', 'scada', 'hora nueva = hora oficial; la anterior atrasaba {DEL} segundos', 1],
      ['00:14:00', 'scada', 'protecciones probadas en cada usina: correctas', 1],
      ['00:20:00', 'ids', 'sin tráfico externo hacia la red de control']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Orden de trabajo', ok: ['{OT}'] },
      { id: 'd2', label: 'Reloj patrón', ok: ['{V}'] },
      { id: 'd3', label: 'Segundos corregidos', ok: ['{DEL}'] }
    ],
    pistas: [],
    explica: 'Una orden simultánea a {N} usinas es algo para tomar en serio. {OT} la autorizaba para las 00:00, salió de la consola principal con dos confirmaciones y dejó la hora oficial. Las protecciones se probaron. Benigno. Con la hora corregida, además, los registros de las usinas ahora se pueden comparar.'
  },
  {
    id: 'DGS-12', ambito: 'servicios-publicos', nivel: 3, dep: 'Usinas del interior', sev: 'critica', fuente: 'SIEM',
    titulo: 'El técnico que envía la fábrica',
    resumen: 'Un archivo de proyecto se abrió en varias computadoras de ingeniería.',
    vars: { ARCH: ['usina_base.prj', 'grupo_diesel.prj', 'tablero_std.prj'], PC: 'pc', EXT: ['ing.fabrica2', 'ing.fabrica5', 'ing.fabrica7'], N: [5, 6, 8], ATQ: 'ip' },
    logs: [
      ['11:00:00', 'tickets', 'visita del fabricante aprobada: {EXT}, hoy, revisión sin cambios'],
      ['11:10:10', 'edr', '{PC} abre {ARCH}, traído por {EXT}: ejecuta un programa oculto al cargarlo', 1],
      ['11:13:00', 'firewall', '{PC} -> {ATQ}:443 por el celular de {EXT}, que compartía Internet', 1],
      ['11:16:00', 'repositorio', '{ARCH} copiado a la carpeta común: abierto en {N} equipos', 1],
      ['11:19:00', 'inventario', 'esa carpeta la usan también otros organismos: Vialidad, Puertos e Instituto del Agua', 1],
      ['11:22:00', 'fabricante', 'el fabricante confirma a {EXT} y reconoce un robo de archivos de proyecto', 1],
      ['11:26:00', 'inventario', 'equipos de ingeniería con conexión a usinas en marcha: N2 con Operaciones', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1195.002', 'T1080', 'T1199'],
    campos: [
      { id: 'd1', label: 'Archivo de proyecto', ok: ['{ARCH}'] },
      { id: 'd2', label: 'Primer equipo donde se abrió', ok: ['{PC}'] },
      { id: 'd3', label: 'Equipos que lo abrieron', ok: ['{N}'] }
    ],
    pistas: [],
    explica: '{EXT} es quien dice ser y la visita estaba aprobada: también lo engañaron. El problema viajó en {ARCH}, que el fabricante distribuyó alterado. Al copiarlo a la carpeta común pasó a {N} equipos y puede llegar a otros organismos. Son computadoras conectadas a usinas en marcha: aislarlas sin Operaciones es riesgoso. Se escala con el nombre del archivo para que nadie más lo abra.'
  }
);
