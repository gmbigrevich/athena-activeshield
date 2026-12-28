/* Escribanía General de Gobierno (escenarios ficticios) */
CASOS.push(
  {
    id: 'ESC-1', ambito: 'escribania', nivel: 1, dep: 'Archivo notarial', sev: 'alta', fuente: 'DLP',
    titulo: 'Escrituras copiadas a un disco externo',
    resumen: 'Se copió un gran volumen de documentos a una unidad extraíble.',
    vars: { USR: 'usr', DSK: ['DISCO-DIG-01', 'DISCO-DIG-02', 'DISCO-DIG-03'], ORD: ['OT-3308', 'OT-3341', 'OT-3379'] },
    logs: [
      ['09:00:00', 'dlp', 'usuario={USR} copia 1200 escrituras a {DSK}', 1],
      ['09:01:00', 'inventario', '{DSK} unidad cifrada propiedad del organismo', 1],
      ['09:02:00', 'tickets', '{ORD} digitalización de protocolo: {USR} copia 1200 escrituras a {DSK}, hoy', 1],
      ['13:00:00', 'dlp', '{DSK} devuelto a la caja fuerte, registro de custodia completo']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'orden', label: 'Orden de trabajo', ok: ['{ORD}'] }, { id: 'disco', label: 'Unidad usada', ok: ['{DSK}'] }],
    pistas: ['¿De quién es la unidad y está protegida?', 'Compará cantidad, persona y fecha con la orden.'],
    explica: 'La copia está prevista en {ORD}, con la misma cantidad, la persona asignada y una unidad cifrada del organismo. Benigno. Con un disco personal, la misma orden no habría alcanzado para justificarla.'
  },
  {
    id: 'ESC-2', ambito: 'escribania', nivel: 2, dep: 'Certificación de firmas', sev: 'alta', fuente: 'EDR',
    titulo: 'Alguien escucha el teclado',
    resumen: 'Un proceso registra lo que se escribe en un equipo que usa firma con token.',
    vars: { PC: 'pc', ATQ: 'ip', F: ['tecladolat.exe', 'fuentes_es.exe', 'idioma32.exe'] },
    logs: [
      ['10:15:00', 'edr', 'equipo={PC} proceso={F} captura pulsaciones firma=ninguna', 1],
      ['10:16:30', 'edr', 'equipo={PC} {F} guarda el PIN del token de firma', 1],
      ['10:20:00', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:443 cada 5 min', 1],
      ['10:22:00', 'inventario', '{PC} tiene equipo de reemplazo; aislamiento permitido'],
      ['10:23:00', 'firma', 'sin firmas anómalas hasta ahora']
    ],
    veredicto: 'vp', accion: 'contener', dp: null, rep: 'organismo', mitre: ['T1056.001'],
    campos: [{ id: 'proceso', label: 'Proceso malicioso', ok: ['{F}'] }, { id: 'equipo', label: 'Equipo afectado', ok: ['{PC}'] }],
    pistas: ['¿Qué dato muy sensible se escribe en ese equipo?', '¿Hay un equipo de reemplazo?'],
    explica: '{F} capturó el PIN del token. Con el equipo controlado y el token conectado podrían firmar en nombre del organismo. Se aísla {PC}, se retira el token y se pide revocar el certificado.'
  },
  {
    id: 'ESC-3', ambito: 'escribania', nivel: 3, dep: 'Verificación de documentos', sev: 'media', fuente: 'Reporte externo',
    titulo: 'Consulta por un certificado con código QR',
    resumen: 'Un organismo consulta por un documento cuyo código de verificación parece correcto.',
    vars: { DOC: ['CTF-20871', 'CTF-21044', 'CTF-21390'], DOM: ['verifica-escribania.example', 'validar-documento.example', 'consulta-certificado.example'] },
    logs: [
      ['14:00:00', 'tickets', 'consulta por {DOC}: el código QR abre {DOM} y dice "válido"', 1],
      ['14:05:00', 'notarial', '{DOC} no existe en el registro', 1],
      ['14:08:00', 'inventario', 'la verificación oficial no usa {DOM}', 1],
      ['14:15:00', 'tickets', 'documentos con el mismo QR presentados también en Economía, Vivienda y Trabajo', 1],
      ['14:16:00', 'inventario', 'alerta a organismos y denuncia: a cargo de N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: null, rep: 'provincia', mitre: ['T1656', 'T1583.001'],
    campos: [{ id: 'documento', label: 'Documento falso', ok: ['{DOC}'] }, { id: 'dominio', label: 'Sitio de verificación falso', ok: ['{DOM}'] }],
    pistas: [], explica: 'Falsificaron el documento y también la página que lo «valida». Los sistemas propios están bien, pero hay organismos tomando decisiones con papeles falsos. Se escala y se reporta a la ATI, para que todos verifiquen solo en el sitio oficial.'
  }
);
