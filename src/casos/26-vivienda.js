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
    explica: '{F} se ejecutó desde el pendrive, se copia por la red y se comunica con {ATQ}. Es un puesto administrativo sin conexión a la red industrial, así que el nivel 1 puede aislarlo. Avisar al referente corresponde aunque no haya datos personales: son dos preguntas distintas.'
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
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1656', 'T1583.001'],
    campos: [{ id: 'dominio', label: 'Sitio de la estafa', ok: ['{DOM}'] }, { id: 'barrio', label: 'Barrio afectado', ok: ['{BAR}'] }],
    pistas: [], explica: 'No es una estafa cualquiera: usan saldos de ayer, así que alguien filtró el reporte de {BAR}. Puede ser una persona interna o el proveedor. Se escala por dos vías: dar de baja {DOM} e investigar el origen de la filtración.'
  }
);
