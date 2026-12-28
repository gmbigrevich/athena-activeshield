/* Secretaría de Pesca (escenarios ficticios) */
CASOS.push(
  {
    id: 'PES-1', ambito: 'pesca', nivel: 1, dep: 'Permisos de pesca', sev: 'media', fuente: 'WAF',
    titulo: 'Un intento de explotación contra el portal de permisos',
    resumen: 'El WAF vio una cadena de ataque conocida en las peticiones al portal.',
    vars: { ATQ: 'ip', N: [36, 48, 57] },
    logs: [
      ['05:30:00', 'waf', 'origen={ATQ} patrón=jndi:ldap peticiones={N} acción=BLOQUEADO', 1],
      ['05:31:00', 'web', '{ATQ} respuestas 403={N} respuestas 200=0', 1],
      ['05:32:00', 'inventario', 'portal de permisos no usa Java ni Log4j', 1],
      ['05:33:00', 'firewall', 'servidor del portal sin conexiones salientes nuevas', 1]
    ],
    veredicto: 'vp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['T1190'],
    campos: [{ id: 'ip', label: 'IP de origen', ok: ['{ATQ}'] }, { id: 'cant', label: 'Peticiones bloqueadas', ok: ['{N}'] }],
    pistas: ['¿Alguna petición recibió una respuesta 200?', '¿El portal usa el producto que atacan?'],
    explica: 'Es un ataque real y automático, bloqueado por completo y contra un producto que el portal no usa. Verdadero positivo sin efecto: se cierra y se documenta en el registro mensual. No es falso positivo, porque la regla detectó bien.'
  },
  {
    id: 'PES-2', ambito: 'pesca', nivel: 2, dep: 'Permisos de pesca', sev: 'alta', fuente: 'DLP',
    titulo: 'Cuatrocientas tarjetas de crédito en una planilla',
    resumen: 'El control de fuga de datos encontró números de 16 dígitos en un correo saliente.',
    vars: { USR: 'usr', F: ['permisos_costeros.xlsx', 'temporada_langostino.xlsx', 'permisos_vigentes.xlsx'], N: [402, 417, 438] },
    logs: [
      ['12:10:08', 'dlp', 'regla=tarjetas archivo={F} coincidencias={N} usuario={USR}', 1],
      ['12:11:00', 'dlp', 'columna="N° de permiso" formato=16 dígitos, comienza en 2026', 1],
      ['12:12:00', 'dlp', 'validación de dígito verificador de tarjeta: 0 de {N} válidos', 1],
      ['12:14:00', 'correo', '{F} enviado a la lista interna de inspectores; contiene solo número de permiso y zona', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'archivo', label: 'Archivo marcado', ok: ['{F}'] }, { id: 'cant', label: 'Coincidencias de la regla', ok: ['{N}'] }],
    pistas: ['¿Qué dice el título de la columna?', 'Las tarjetas reales cumplen un dígito verificador.'],
    explica: 'Son números de permiso de 16 dígitos: ninguno cumple la validación de una tarjeta. Falso positivo. La regla mejora si exige el dígito verificador antes de avisar.'
  },
  {
    id: 'PES-3', ambito: 'pesca', nivel: 3, dep: 'Control y vedas', sev: 'media', fuente: 'Inteligencia',
    titulo: 'Una clave del sistema, a la vista de todos',
    resumen: 'Un servicio de vigilancia encontró una clave de acceso en un repositorio público.',
    vars: { K: ['key-pes-71', 'key-pes-84', 'key-pes-96'], ATQ: 'ip', N: [2600, 3150, 3900] },
    logs: [
      ['09:00:00', 'inteligencia', 'clave {K} publicada por el proveedor en un repositorio público hace 6 días', 1],
      ['09:04:00', 'api', 'clave={K} ip={ATQ} fuera del proveedor consultas={N} titulares de permisos con CUIT y domicilio', 1],
      ['09:06:00', 'inventario', '{K} la usan los puertos para emitir partes de pesca; cambiarla los detiene. Coordina N2 con el proveedor', 1],
      ['09:07:00', 'operaciones', '14 buques en descarga esperan partes']
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1552.001'],
    campos: [{ id: 'clave', label: 'Clave expuesta', ok: ['{K}'] }, { id: 'ip', label: 'IP ajena que la usó', ok: ['{ATQ}'] }],
    pistas: [], explica: 'La clave estuvo seis días a la vista y {ATQ} ya consultó datos con ella. Revocarla de golpe frena los puertos: se escala con prioridad para coordinar el reemplazo. Borrar el repositorio no resuelve nada, porque la clave ya se conoce.'
  }
);
