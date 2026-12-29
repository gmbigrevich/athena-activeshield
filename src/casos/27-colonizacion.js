/* Instituto Autárquico de Colonización y Fomento Rural (escenarios ficticios) */
CASOS.push(
  {
    id: 'IAC-1', ambito: 'colonizacion', nivel: 1, dep: 'Autogestión de cuentas', sev: 'alta', fuente: 'WAF',
    titulo: 'Consultas raras en el portal de autogestión',
    resumen: 'El portal devolvió respuestas mucho más grandes que lo habitual.',
    vars: { ATQ: 'ip', KB: [840, 1260, 1910], N: [2210, 2640, 3080] },
    logs: [
      ['01:15:00', 'waf', "{ATQ} parámetro cuenta=1' OR '1'='1 acción=solo_alerta", 1],
      ['01:15:01', 'web', '{ATQ} GET /saldos 200 tamaño={KB} KB (habitual: 4 KB)', 1],
      ['01:16:00', 'base', 'consulta sin filtro tabla=adjudicatarios filas={N} con DNI y parcela', 1],
      ['01:18:00', 'inventario', 'portal: N1 puede bloquear IP y activar el modo mantenimiento']
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1190'],
    campos: [{ id: 'ip', label: 'IP atacante', ok: ['{ATQ}'] }, { id: 'filas', label: 'Filas obtenidas', ok: ['{N}'] }],
    pistas: ['Compará el tamaño de la respuesta con el habitual.', '¿Cuántas filas entregó la base?'],
    explica: 'La inyección funcionó: el WAF solo avisaba y la base entregó {N} filas. Se bloquea {ATQ} y se pone el portal en mantenimiento, porque la falla sigue abierta para cualquier otra dirección.'
  },
  {
    id: 'IAC-2', ambito: 'colonizacion', nivel: 2, dep: 'Títulos de propiedad', sev: 'alta', fuente: 'Firma digital',
    titulo: 'Documentos marcados como adulterados',
    resumen: 'El verificador señaló un lote de títulos como posiblemente alterados.',
    vars: { N: [58, 64, 73], CERT: ['CERT-2291', 'CERT-2318', 'CERT-2344'] },
    logs: [
      ['09:30:00', 'firma', 'regla=documento_adulterado títulos={N} firmados con {CERT}', 1],
      ['09:32:00', 'firma', '{CERT} venció ayer; las firmas son de meses anteriores', 1],
      ['09:33:00', 'firma', 'sello de tiempo válido en los {N}; contenido íntegro, hash coincide', 1],
      ['09:35:00', 'tickets', 'renovación de {CERT} en trámite']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'cert', label: 'Certificado vencido', ok: ['{CERT}'] }, { id: 'cant', label: 'Títulos marcados', ok: ['{N}'] }],
    pistas: ['¿Qué cambió ayer?', 'El hash dice si el contenido se tocó.'],
    explica: 'Los documentos están intactos: venció {CERT}, pero se firmaron cuando era válido y el sello de tiempo lo prueba. La adulteración que anuncia la regla no existe. Falso positivo.'
  },
  {
    id: 'IAC-3', ambito: 'colonizacion', nivel: 3, dep: 'Cuentas de adjudicatarios', sev: 'alta', fuente: 'Auditoría',
    titulo: 'Novecientas deudas borradas en un minuto',
    resumen: 'Una cuenta puso en cero cientos de saldos deudores.',
    vars: { USR: 'usr', RES: ['RES-IAC-118', 'RES-IAC-127', 'RES-IAC-139'], N: [904, 921, 947] },
    logs: [
      ['16:00:00', 'cuentas', 'usuario={USR} pone en cero {N} saldos', 1],
      ['16:02:00', 'tickets', '{RES} condona deudas por emergencia agropecuaria: {N} cuentas, ejecuta {USR}', 1],
      ['16:03:00', 'cuentas', 'las {N} cuentas coinciden una por una con el anexo de {RES}', 1],
      ['16:04:00', 'cuentas', 'doble control: aprobado por una segunda persona a las 15:52', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'res', label: 'Resolución que lo ordena', ok: ['{RES}'] }, { id: 'cant', label: 'Cuentas modificadas', ok: ['{N}'] }],
    pistas: [], explica: 'La condonación está en {RES}, la cantidad coincide, cada cuenta figura en el anexo y hubo doble control. Benigno. Verificar el anexo es lo decisivo: una cuenta de más habría cambiado todo.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'IAC-4', ambito: 'colonizacion', nivel: 1, dep: 'Ferias y productores', sev: 'alta', fuente: 'Correo',
    titulo: 'Un subsidio rural con formulario urgente',
    resumen: 'Una empleada completó un formulario que llegó por correo.',
    vars: { USR: 'usr', ATQ: 'ip', DOM: ['subsidio-rural.example', 'apoyo-campo.example', 'plan-ganadero.example'] },
    logs: [
      ['09:00:00', 'correo', 'entregado de=programa@{DOM} para={USR} spf=pass'],
      ['09:05:10', 'proxy', '{USR} POST https://{DOM}/acceso con clave institucional', 1],
      ['09:12:30', 'identidad', 'login OK usuario={USR} ip={ATQ} pais=desconocido mfa=no_requerido', 1],
      ['09:15:00', 'correo', '{USR} ip={ATQ} busca "transferencia" en el buzón', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1566.002', 'T1078'],
    campos: [
      { id: 'd1', label: 'Cuenta comprometida', ok: ['{USR}'] },
      { id: 'd2', label: 'Página falsa', ok: ['{DOM}'] }
    ],
    pistas: ['¿Qué escribió en el formulario?', 'Mirá qué buscaron en el buzón.'],
    explica: '{USR} dejó su clave en {DOM} y desde {ATQ} ya buscan transferencias en su correo. Se bloquea la cuenta y se cierran las sesiones.'
  },
  {
    id: 'IAC-5', ambito: 'colonizacion', nivel: 1, dep: 'Mensura', sev: 'media', fuente: 'Red',
    titulo: 'Un dron pide permiso para entrar a la red',
    resumen: 'Un equipo sin registrar intentó conectarse.',
    vars: { DR: ['DR-MENSURA-1', 'DR-MENSURA-3', 'DR-MENSURA-4'], TK: ['INC-8101', 'INC-8134', 'INC-8172'] },
    logs: [
      ['10:00:10', 'red', '{DR} intenta conectarse; placa sin registrar; acceso=denegado', 1],
      ['10:03:00', 'tickets', '{TK}: alta de {DR}, comprado por el Instituto, registro previsto para hoy', 1],
      ['10:06:00', 'inventario', 'número de serie de {DR} coincide con la factura', 1],
      ['10:20:00', 'red', '{DR} registrado y conectado a la red de equipos de campo', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Equipo', ok: ['{DR}'] },
      { id: 'd2', label: 'Pedido de alta', ok: ['{TK}'] }
    ],
    pistas: ['¿De quién es el equipo?', 'Buscá si estaba por darse de alta.'],
    explica: '{DR} intentó conectarse antes de estar registrado. Es del Instituto, según {TK} y la factura, y se dio de alta minutos después. Benigno.'
  },
  {
    id: 'IAC-6', ambito: 'colonizacion', nivel: 2, dep: 'Títulos de propiedad', sev: 'alta', fuente: 'Correo',
    titulo: 'El gestor que adelanta trámites',
    resumen: 'Pobladores rurales pagaron por acelerar sus títulos.',
    vars: { GES: ['gestor.titulos@correo-libre.example', 'tierras.ya@correo-libre.example', 'mi.escritura@correo-libre.example'], N: [8, 11, 14], USR: 'usr' },
    logs: [
      ['11:00:10', 'reportes', '{N} pobladores pagaron a {GES}, que les mostró el estado real de su trámite', 1],
      ['11:04:00', 'titulos', 'esos {N} trámites consultados por {USR} el mismo día de cada pago', 1],
      ['11:07:00', 'titulos', '{USR} no tiene asignada esa zona', 1],
      ['11:10:00', 'correo', '{USR} envió 3 mensajes a {GES} este mes', 1],
      ['11:13:00', 'inventario', 'posible falta de un agente: preservar; N2 con la Presidencia', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1213'],
    campos: [
      { id: 'd1', label: 'Casilla del gestor', ok: ['{GES}'] },
      { id: 'd2', label: 'Cuenta que consultó los trámites', ok: ['{USR}'] }
    ],
    pistas: ['¿Cómo sabía el gestor el estado real?', 'Cruzá fechas de pagos y de consultas.'],
    explica: 'El gestor sabía demasiado porque {USR} consultaba los trámites el día de cada pago y le escribía. Hay {N} familias perjudicadas y una persona del organismo involucrada. Se preservan consultas y correos y se escala sin contactarla.'
  },
  {
    id: 'IAC-7', ambito: 'colonizacion', nivel: 2, dep: 'Autogestión de cuentas', sev: 'media', fuente: 'Identidad',
    titulo: 'Cuarenta claves cambiadas en una tarde',
    resumen: 'Se pidieron muchos cambios de clave desde un mismo lugar.',
    vars: { N: [40, 46, 52], IP: 'ip', LOC: ['Gan Gan', 'Telsen', 'Paso de Indios'] },
    logs: [
      ['14:00:10', 'portal', '{N} cambios de clave desde ip={IP} en 4 horas; regla=toma de cuentas', 1],
      ['14:04:00', 'inventario', '{IP} enlace de la escuela de {LOC}', 1],
      ['14:07:00', 'tickets', 'operativo en {LOC}: personal del Instituto ayuda a pobladores a recuperar su acceso, hoy 10:00 a 16:00', 1],
      ['14:10:00', 'portal', 'cada cambio validado con DNI y foto en el momento; sin movimientos de dinero', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Localidad del operativo', ok: ['{LOC}'] },
      { id: 'd2', label: 'Claves cambiadas', ok: ['{N}'] }
    ],
    pistas: ['¿Qué hay en esa dirección?', 'Mirá cómo se validó cada cambio.'],
    explica: 'Los {N} cambios se hicieron en {LOC}, durante un operativo para ayudar a pobladores sin buena conexión. Cada persona validó su identidad en el momento. Benigno.'
  },
  {
    id: 'IAC-8', ambito: 'colonizacion', nivel: 2, dep: 'Cuentas de adjudicatarios', sev: 'alta', fuente: 'EDR',
    titulo: 'Una calculadora de cuotas que calcula otra cosa',
    resumen: 'Un programa hecho en casa tocó la memoria de otro.',
    vars: { PC: 'pc', F: ['calcu_cuotas.exe', 'simulador_tierra.exe', 'interes_facil.exe'], ATQ: 'ip' },
    logs: [
      ['15:00:00', 'tickets', '"la calculadora la pasó un compañero, la usamos todos"'],
      ['15:06:10', 'edr', '{PC} {F} modifica el navegador y cambia el CBU que se ve al copiar y pegar', 1],
      ['15:08:00', 'edr', '{F} presente en 1 equipo; en los demás, otra versión sin esa función', 1],
      ['15:11:00', 'firewall', '{PC} -> {ATQ}:443 proceso={F}', 1],
      ['15:14:00', 'inventario', '{PC} puede aislarse; sin pagos hechos hoy', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1565.002', 'T1204.002'],
    campos: [
      { id: 'd1', label: 'Equipo afectado', ok: ['{PC}'] },
      { id: 'd2', label: 'Programa', ok: ['{F}'] }
    ],
    pistas: ['¿Qué cambia cuando alguien copia un CBU?', 'Los otros equipos, ¿tienen la misma versión?'],
    explica: '{F} reemplaza el CBU copiado por otro, así un pago va a la cuenta del atacante sin que nadie lo note. Los otros equipos tienen la versión original. No hubo pagos hoy: se aísla {PC} a tiempo.'
  },
  {
    id: 'IAC-9', ambito: 'colonizacion', nivel: 3, dep: 'Títulos de propiedad', sev: 'media', fuente: 'Base de datos',
    titulo: 'Un título que aparece en dos provincias',
    resumen: 'El control detectó un mismo número de matrícula en dos registros.',
    vars: { MAT: ['MAT-08-4410', 'MAT-08-4452', 'MAT-08-4497'], V: ['INT-3', 'INT-5', 'INT-6'], PRO: ['Río Negro', 'Santa Cruz', 'Neuquén'] },
    logs: [
      ['12:00:10', 'titulos', '{MAT} figura en Chubut y en {PRO}; regla=título duplicado', 1],
      ['12:03:00', 'titulos', 'superficies, titulares y ubicaciones: distintos', 1],
      ['12:07:00', 'inventario', 'cada provincia numera sus matrículas; el prefijo de provincia se agrega al integrar', 1],
      ['12:10:00', 'integracion', 'conector {V} de ayer omite el prefijo de {PRO}', 1],
      ['12:14:00', 'titulos', 'con prefijo, {MAT} y la otra son números distintos', 1],
      ['12:18:00', 'catastro', 'sin superposición de parcelas'],
      ['12:20:00', 'identidad', 'sin cambios manuales en los dos títulos']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Matrícula', ok: ['{MAT}'] },
      { id: 'd2', label: 'Conector con el error', ok: ['{V}'] },
      { id: 'd3', label: 'Otra provincia', ok: ['{PRO}'] }
    ],
    pistas: [],
    explica: 'No hay un título duplicado: son dos campos distintos en dos provincias que numeran igual. El conector {V} dejó de agregar el prefijo de {PRO} y la regla los vio iguales. Falso positivo. Conviene corregir el conector pronto, porque una confusión así puede trabar un trámite real.'
  },
  {
    id: 'IAC-10', ambito: 'colonizacion', nivel: 3, dep: 'Mensura', sev: 'alta', fuente: 'Archivos',
    titulo: 'Las coordenadas se corrieron cien metros',
    resumen: 'Un archivo de mensura cambió después de firmado.',
    vars: { MEN: ['MENS-611', 'MENS-634', 'MENS-672'], USR: 'usr', PC: 'pc', ATQ: 'ip', M: [96, 104, 118] },
    logs: [
      ['10:00:00', 'tickets', 'cambio de sistema de coordenadas aprobado: corre los puntos 3 metros, 200 archivos'],
      ['10:12:10', 'archivos', '{MEN} corrido {M} metros hacia el río; los demás, 3 metros', 1],
      ['10:14:00', 'archivos', 'cambio hecho en {PC} con la sesión de {USR}, ayer 13:02', 1],
      ['10:16:00', 'rrhh', '{USR} ayer en el campo de 08:00 a 18:00, con otra notebook', 1],
      ['10:19:00', 'edr', '{PC} sesión de {USR} abierta a distancia desde {ATQ} con la clave anotada en el monitor', 1],
      ['10:22:00', 'camaras', 'foto del monitor publicada en una nota de prensa, con la clave visible', 1],
      ['10:25:00', 'inventario', '{PC} puede aislarse; {MEN} tiene versión firmada', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1078', 'T1565.001'],
    campos: [
      { id: 'd1', label: 'Mensura alterada', ok: ['{MEN}'] },
      { id: 'd2', label: 'Equipo usado', ok: ['{PC}'] },
      { id: 'd3', label: 'IP de origen', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: 'El cambio aprobado corre 3 metros, no {M}. Parece obra de {USR}, que estaba en el campo. Una foto de prensa mostró la clave pegada en el monitor y la usaron desde {ATQ}. Se aísla {PC}, se bloquea la cuenta y se recupera la versión firmada. La clave en el monitor sigue siendo una falla propia.'
  },
  {
    id: 'IAC-11', ambito: 'colonizacion', nivel: 3, dep: 'Cuentas de adjudicatarios', sev: 'alta', fuente: 'SIEM',
    titulo: 'Deudas que se pagan con dinero que no existe',
    resumen: 'Se acreditaron pagos que el banco no reconoce.',
    vars: { N: [17, 21, 25], IP: 'ip', PAS: ['PAGO-WEB', 'COBRO-NET', 'CAJA-VIR'], TOT: [9400000, 11200000, 8700000] },
    logs: [
      ['16:00:00', 'pagos', 'demora de 24 h entre pago y acreditación: normal'],
      ['16:10:10', 'pagos', '{N} deudas marcadas pagas por aviso de {PAS}; banco: 0 ingresos en 6 días', 1],
      ['16:13:00', 'web', 'avisos de {PAS} recibidos desde {IP}, que no es del medio de pago; sin firma', 1],
      ['16:16:00', 'web', 'el sistema acepta avisos sin verificar la firma', 1],
      ['16:19:00', 'pagos', 'total cancelado sin cobrar={TOT}', 1],
      ['16:22:00', 'titulos', '4 de los {N} pidieron hoy la escritura', 1],
      ['16:25:00', 'inventario', 'apagar los avisos de pago detiene toda la cobranza: N2 con Tesorería', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1190', 'T1565.001'],
    campos: [
      { id: 'd1', label: 'Medio de pago imitado', ok: ['{PAS}'] },
      { id: 'd2', label: 'IP que mandó los avisos', ok: ['{IP}'] },
      { id: 'd3', label: 'Deudas canceladas sin pago', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'La demora normal es de un día y pasaron seis. El sistema cree en cualquier aviso que diga «{PAS}», y desde {IP} mandaron {N}. Bloquear la dirección no alcanza: pueden usar otra. Apagar los avisos frena la cobranza, por eso decide N2. Hay cuatro escrituras pedidas hoy: se escala para retenerlas.'
  },
  {
    id: 'IAC-12', ambito: 'colonizacion', nivel: 3, dep: 'Autogestión de cuentas', sev: 'critica', fuente: 'Nube',
    titulo: 'La copia de seguridad que mira todo el mundo',
    resumen: 'Una prueba externa encontró un depósito de archivos abierto.',
    vars: { DEP: ['copias-iac-2025', 'respaldo-iac-web', 'iac-datos-prov'], N: [34000, 37500, 31200], PRV: ['NubeSur', 'DatosPat', 'HostAustral'], DIA: [48, 61, 75] },
    logs: [
      ['18:00:00', 'tickets', 'investigador externo avisa de buena fe; no pide dinero'],
      ['18:10:10', 'nube', '{DEP}, en {PRV}: lectura pública desde hace {DIA} días', 1],
      ['18:13:00', 'nube', 'contiene {N} legajos con DNI, ingresos y huellas de clave', 1],
      ['18:16:00', 'nube', '{DEP} incluye también copias de otros organismos: Vivienda y Pesca, mismo proveedor', 1],
      ['18:19:00', 'nube', '6 descargas completas, 5 sin identificar', 1],
      ['18:22:00', 'inventario', '{DEP} no figura en el inventario del Instituto'],
      ['18:25:00', 'inventario', 'cuenta administrada por {PRV}: cerrarla requiere a N2 y al proveedor', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'provincia', mitre: ['T1530'],
    campos: [
      { id: 'd1', label: 'Depósito abierto', ok: ['{DEP}'] },
      { id: 'd2', label: 'Legajos expuestos', ok: ['{N}'] },
      { id: 'd3', label: 'Proveedor', ok: ['{PRV}'] }
    ],
    pistas: [],
    explica: 'Quien avisó hizo lo correcto y no es el problema: hubo otras cinco descargas sin identificar. {PRV} dejó {DEP} abierto {DIA} días con {N} legajos y copias de otros organismos. N1 no puede cerrarlo. Se escala para cerrarlo ya, conservar los registros de descarga y avisar a los demás. Lo que no está en el inventario no se protege.'
  }
);
