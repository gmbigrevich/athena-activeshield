/* Ministerio de Hidrocarburos (escenarios ficticios) */
CASOS.push(
  {
    id: 'HID-1', ambito: 'hidrocarburos', nivel: 1, dep: 'Catastro minero', sev: 'alta', fuente: 'Monitoreo web',
    titulo: 'El certificado del portal cambió sin aviso',
    resumen: 'La regla de intercepción detectó que el portal de catastro minero presenta un certificado distinto.',
    vars: { CHG: ['CHG-4102', 'CHG-4138', 'CHG-4171'], S: ['7A:91:C4', '3F:08:DE', 'B2:55:19'] },
    logs: [
      ['08:00:10', 'monitoreo', 'regla=intercepcion_tls portal=catastro huella anterior distinta de la actual={S}', 1],
      ['08:02:00', 'certificados', 'emisión huella={S} autoridad=habitual solicitante=Infraestructura IT', 1],
      ['08:03:15', 'tickets', '{CHG} "Renovación anual del certificado de catastro" huella={S} estado=CERRADO', 1],
      ['08:05:00', 'monitoreo', 'misma huella={S} vista desde 5 puntos de control distintos', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'huella', label: 'Huella del certificado nuevo', ok: ['{S}'] }, { id: 'cambio', label: 'Cambio que lo explica', ok: ['{CHG}'] }],
    pistas: ['¿Quién emitió el certificado nuevo?', 'Una intercepción suele verse desde un solo lugar de la red.'],
    explica: 'La regla dijo «intercepción» y no la hubo: el certificado se renovó con la autoridad de siempre y se ve igual desde todos lados. Falso positivo. La mejora es avisar al monitoreo antes de cada renovación.'
  },
  {
    id: 'HID-2', ambito: 'hidrocarburos', nivel: 2, dep: 'Concesiones', sev: 'alta', fuente: 'Portal',
    titulo: 'Un oferente mira ofertas que no son suyas',
    resumen: 'El portal de licitaciones muestra a una cuenta externa abriendo documentos en serie.',
    vars: { ATQ: 'ip', EXT: ['ext.oferente07', 'ext.oferente12', 'ext.oferente19'], LIC: ['LIC-0214', 'LIC-0231', 'LIC-0250'] },
    logs: [
      ['19:20:02', 'portal', 'login OK usuario={EXT} ip={ATQ} mfa=ok'],
      ['19:24:11', 'portal', 'usuario={EXT} GET /ofertas/ver?id=881 200 propietario=otro oferente', 1],
      ['19:24:13', 'portal', 'usuario={EXT} GET /ofertas/ver?id=882..909 200 propietario=otros licitacion={LIC}', 1],
      ['19:30:00', 'tickets', '{LIC} apertura de sobres mañana 10:00; ofertas secretas hasta entonces', 1],
      ['19:31:00', 'inventario', 'suspender el portal de licitaciones: decide Concesiones a pedido de N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1190'],
    campos: [{ id: 'cuenta', label: 'Cuenta que accede', ok: ['{EXT}'] }, { id: 'lic', label: 'Licitación afectada', ok: ['{LIC}'] }],
    pistas: ['Compará quién pide el documento y quién es su propietario.', '¿Quién puede frenar el portal y qué vence mañana?'],
    explica: 'Cambiando el número de la dirección, {EXT} ve ofertas ajenas: es una falla de control de acceso del portal. Bloquear la cuenta no cierra la falla. Hay un procedimiento de contratación en juego, así que se escala para que suspendan el portal y evalúen {LIC}.'
  },
  {
    id: 'HID-3', ambito: 'hidrocarburos', nivel: 3, dep: 'Información geológica', sev: 'alta', fuente: 'DLP',
    titulo: 'Salen 60 GB de datos de subsuelo',
    resumen: 'Una cuenta interna envió un volumen inusual de archivos técnicos a un destino externo.',
    vars: { USR: 'usr', IP: 'ip', NOTA: ['NOTA-1180', 'NOTA-1216', 'NOTA-1263'], AREA: ['Area-14', 'Area-22', 'Area-37'] },
    logs: [
      ['20:02:00', 'dlp', 'usuario={USR} transferencia SFTP destino={IP} 60 GB carpeta=/sismica/{AREA}', 1],
      ['20:03:10', 'inventario', '{IP} registrada como servidor de la operadora concesionaria de {AREA}', 1],
      ['20:04:00', 'tickets', '{NOTA} autoriza a {USR} a entregar sísmica de {AREA} a la concesionaria, hoy desde 20:00', 1],
      ['20:05:30', 'dlp', 'contenido: solo /sismica/{AREA}; sin otras áreas ni datos de personas', 1],
      ['23:40:00', 'dlp', 'fin de transferencia; usuario={USR} sesión cerrada']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'nota', label: 'Nota que lo autoriza', ok: ['{NOTA}'] }, { id: 'area', label: 'Área entregada', ok: ['{AREA}'] }],
    pistas: [], explica: 'La entrega ocurrió y coincide en persona, destino, horario y contenido con {NOTA}. El punto fino es el alcance: si hubiera salido una sola carpeta de otra área, la autorización ya no alcanzaba y correspondía escalar.'
  }
);
