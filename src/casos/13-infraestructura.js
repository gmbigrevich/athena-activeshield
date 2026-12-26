/* Secretaría de Infraestructura, Energía y Planificación (escenarios ficticios) */
CASOS.push(
  {
    id: 'INF-1', ambito: 'infraestructura', nivel: 1, dep: 'Proyectos de obra', sev: 'alta', fuente: 'EDR',
    titulo: 'Una extensión del navegador que mira todo',
    resumen: 'Un equipo instaló un complemento con permisos sobre todas las páginas.',
    vars: { USR: 'usr', PC: 'pc', EXT: ['Visor de Planos Gratis', 'Conversor DWG Facil', 'Medidor de Mapas Pro'], ATQ: 'ip' },
    logs: [
      ['09:40:00', 'edr', 'equipo={PC} usuario={USR} instala extensión "{EXT}" permisos=leer todas las páginas', 1],
      ['09:48:00', 'proxy', '"{EXT}" envía cookies de sesión a {ATQ}', 1],
      ['09:52:00', 'inteligencia', '"{EXT}" retirada de la tienda oficial por robo de datos', 1],
      ['09:55:00', 'inventario', '{PC} puesto común; N1 puede aislarlo y quitar extensiones']
    ],
    veredicto: 'vp', accion: 'contener', dp: null, rep: 'organismo', mitre: ['T1176', 'T1539'],
    campos: [{ id: 'extension', label: 'Extensión maliciosa', ok: ['{EXT}'] }, { id: 'ip', label: 'IP que recibe los datos', ok: ['{ATQ}'] }],
    pistas: ['¿Qué envía la extensión y adónde?', 'Con las cookies no hace falta la contraseña.'],
    explica: '«{EXT}» copiaba las sesiones abiertas de {USR}. Se aísla el equipo, se quita la extensión y se cierran todas las sesiones: quien tenga las cookies puede entrar sin clave.'
  },
  {
    id: 'INF-2', ambito: 'infraestructura', nivel: 2, dep: 'Licitaciones de obra', sev: 'alta', fuente: 'Auditoría',
    titulo: 'Ofertas abiertas tres horas antes',
    resumen: 'La regla de apertura anticipada marcó una licitación de obra.',
    vars: { LIC: ['OBRA-0144', 'OBRA-0162', 'OBRA-0189'], SRV: ['SRV-LICIT-01', 'SRV-LICIT-02', 'SRV-LICIT-03'] },
    logs: [
      ['10:01:00', 'licitaciones', 'regla=apertura_anticipada {LIC} hora prevista=10:00 -03:00 hora registrada=13:00 UTC', 1],
      ['10:03:00', 'inventario', '{SRV} migrado ayer; registra en hora universal (UTC)', 1],
      ['10:05:00', 'licitaciones', '{LIC} acta de apertura 10:00 hora local, con 6 oferentes presentes', 1],
      ['10:06:00', 'licitaciones', 'claves de los sobres de {LIC} usadas una sola vez', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'licitacion', label: 'Licitación marcada', ok: ['{LIC}'] }, { id: 'servidor', label: 'Servidor migrado', ok: ['{SRV}'] }],
    pistas: ['¿Qué significa UTC y qué hora era en Chubut?', '¿Qué cambió ayer?'],
    explica: 'Las 13:00 UTC son las 10:00 en Chubut: la apertura fue puntual. La regla comparó horarios de zonas distintas desde que {SRV} registra en UTC. Falso positivo. Comprobar la zona horaria es un hábito básico al leer registros.'
  },
  {
    id: 'INF-3', ambito: 'infraestructura', nivel: 3, dep: 'Certificación de obra', sev: 'media', fuente: 'Auditoría',
    titulo: 'Un certificado de obra que creció después de aprobado',
    resumen: 'El control de versiones encontró un cambio en un certificado ya firmado.',
    vars: { USR: 'usr', CO: ['CERT-OBRA-51', 'CERT-OBRA-58', 'CERT-OBRA-67'], PC: 'pc' },
    logs: [
      ['19:30:00', 'obras', 'usuario={USR} equipo={PC} modifica {CO}: hormigón 120 -> 210 m3, estado=aprobado', 1],
      ['19:32:00', 'obras', '{CO} parte de inspección original=120 m3', 1],
      ['19:33:00', 'identidad', '{USR} con licencia médica desde ayer', 1],
      ['19:35:00', 'agenda', 'pago de {CO} mañana 11:00; retenerlo requiere a N2 y Administración', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001', 'T1078'],
    campos: [{ id: 'certificado', label: 'Certificado modificado', ok: ['{CO}'] }, { id: 'equipo', label: 'Equipo usado', ok: ['{PC}'] }],
    pistas: [], explica: 'Aumentaron una cantidad ya aprobada con la cuenta de alguien que está de licencia. Puede ser una clave robada o una maniobra interna; el nivel 1 no tiene cómo saberlo. Hay un pago mañana: se escala para retener {CO} y se conserva el registro de {PC}.'
  }
);
