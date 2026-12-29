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
    veredicto: 'vp', accion: 'escalar', dp: null, rep: 'provincia', mitre: ['T1684.001', 'T1583.001'],
    campos: [{ id: 'documento', label: 'Documento falso', ok: ['{DOC}'] }, { id: 'dominio', label: 'Sitio de verificación falso', ok: ['{DOM}'] }],
    pistas: [], explica: 'Falsificaron el documento y también la página que lo «valida». Los sistemas propios están bien, pero hay organismos tomando decisiones con papeles falsos. Se escala y se reporta a la ATI, para que todos verifiquen solo en el sitio oficial.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'ESC-4', ambito: 'escribania', nivel: 1, dep: 'Protocolo notarial', sev: 'media', fuente: 'EDR',
    titulo: 'Un programa de lectura en voz alta',
    resumen: 'El EDR marcó un programa que captura lo que aparece en pantalla.',
    vars: { PC: 'pc', F: ['lector_voz.exe', 'narrador_pro.exe', 'accesible_tts.exe'], TK: ['INC-7010', 'INC-7038', 'INC-7064'] },
    logs: [
      ['09:00:10', 'edr', '{PC} {F} lee el contenido de la pantalla y el teclado', 1],
      ['09:03:00', 'tickets', '{TK}: instalar {F} para una empleada con baja visión, aprobado', 1],
      ['09:05:00', 'inventario', '{F} firma=válida, versión homologada', 1],
      ['09:08:00', 'firewall', '{F}: 0 conexiones a la red', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Programa', ok: ['{F}'] },
      { id: 'd2', label: 'Pedido que lo autoriza', ok: ['{TK}'] }
    ],
    pistas: ['¿Quién necesitaría un programa que lea la pantalla?', 'Mirá si manda datos a algún lado.'],
    explica: '{F} lee la pantalla y el teclado porque es un programa de accesibilidad, pedido y aprobado en {TK}. No se conecta a la red. Lo que detectó la regla pasó y estaba autorizado: benigno.'
  },
  {
    id: 'ESC-5', ambito: 'escribania', nivel: 1, dep: 'Certificación de firmas', sev: 'alta', fuente: 'Correo',
    titulo: 'Un turno confirmado con adjunto',
    resumen: 'Una oficina recibió un archivo para confirmar un turno.',
    vars: { USR: 'usr', PC: 'pc', ATQ: 'ip', F: ['turno_firma.hta', 'comprobante.hta', 'reserva_turno.hta'] },
    logs: [
      ['10:10:00', 'correo', 'entregado de=turnos@escribanos-sur.example para={USR} adjunto={F}'],
      ['10:14:20', 'edr', '{PC} usuario={USR} mshta.exe abre {F} y descarga otro programa', 1],
      ['10:15:10', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:443 proceso=mshta.exe', 1],
      ['10:20:00', 'inventario', '{PC} puede aislarse']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1566.001', 'T1218'],
    campos: [
      { id: 'd1', label: 'Equipo afectado', ok: ['{PC}'] },
      { id: 'd2', label: 'Adjunto', ok: ['{F}'] }
    ],
    pistas: ['Un turno no necesita bajar otro programa.', 'Buscá a dónde se conectó.'],
    explica: '{F} usó un componente de Windows para bajar otro programa desde {ATQ}. Que el componente sea de Windows no lo vuelve seguro. Se aísla {PC}.'
  },
  {
    id: 'ESC-6', ambito: 'escribania', nivel: 2, dep: 'Archivo notarial', sev: 'alta', fuente: 'Archivos',
    titulo: 'Cien escrituras cambian de fecha',
    resumen: 'Muchos archivos históricos aparecieron como modificados hoy.',
    vars: { N: [104, 118, 127], CAR: ['Protocolo-1987', 'Protocolo-1992', 'Protocolo-1979'], MIG: ['TAREA-12', 'TAREA-15', 'TAREA-19'] },
    logs: [
      ['07:30:10', 'archivos', '{N} escrituras de {CAR} con fecha de modificación=hoy; regla=alteración masiva', 1],
      ['07:33:00', 'archivos', 'huellas de las {N}: iguales a las del inventario anterior', 1],
      ['07:36:00', 'respaldo', '{MIG} restauró {CAR} en un disco nuevo sin conservar fechas', 1],
      ['07:39:00', 'archivos', 'tamaño y permisos sin cambios']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Carpeta', ok: ['{CAR}'] },
      { id: 'd2', label: 'Tarea que cambió las fechas', ok: ['{MIG}'] }
    ],
    pistas: ['¿Cambió el contenido o solo la fecha?', 'La huella de un archivo es más confiable que su fecha.'],
    explica: 'Ninguna escritura fue alterada: las huellas son idénticas. {MIG} copió {CAR} a un disco nuevo y les puso la fecha de hoy. Falso positivo. En un archivo notarial, conviene que la regla compare huellas.'
  },
  {
    id: 'ESC-7', ambito: 'escribania', nivel: 2, dep: 'Certificación de firmas', sev: 'media', fuente: 'Auditoría',
    titulo: 'Una firma certificada un feriado',
    resumen: 'Se certificó una firma un día sin atención.',
    vars: { USR: 'usr', CER: ['CERT-F-501', 'CERT-F-528', 'CERT-F-544'], PC: 'pc', REG: ['inmueble', 'vehículo', 'poder general'] },
    logs: [
      ['11:00:10', 'certificaciones', '{USR} certifica {CER} ({REG}) desde {PC}, feriado', 1],
      ['11:03:00', 'accesos', 'edificio cerrado: 0 ingresos; {PC} encendido a distancia', 1],
      ['11:06:00', 'certificaciones', '{CER}: el firmante figura fallecido hace 2 años', 1],
      ['11:10:00', 'identidad', '{USR} mfa=ok con su llave'],
      ['11:14:00', 'inventario', 'valor legal en juego y posible falta: N2 con la Escribanía; preservar', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1565.001', 'T1684.001'],
    campos: [
      { id: 'd1', label: 'Certificación observada', ok: ['{CER}'] },
      { id: 'd2', label: 'Cuenta que certificó', ok: ['{USR}'] }
    ],
    pistas: ['¿Quién se presentó a firmar?', 'Mirá si alguien entró al edificio.'],
    explica: 'Certificaron la firma de una persona fallecida, con el edificio cerrado. La llave de {USR} era la correcta, así que puede estar involucrada o haberla prestado. {CER} tiene efectos legales: se preserva y se escala para que la suspendan.'
  },
  {
    id: 'ESC-8', ambito: 'escribania', nivel: 2, dep: 'Protocolo notarial', sev: 'alta', fuente: 'Red',
    titulo: 'La impresora guarda copia de todo',
    resumen: 'Un equipo de impresión recibió visitas desde la red de invitados.',
    vars: { IMP: ['IMP-NOT-01', 'IMP-NOT-03', 'IMP-NOT-04'], MAC: ['notebook-visita-7', 'celular-visita-3', 'tableta-visita-5'], N: [62, 75, 58] },
    logs: [
      ['12:00:00', 'inventario', '{IMP} guarda en su disco los últimos 90 días de trabajos', 1],
      ['12:10:20', 'red', '{MAC}, en la red de invitados, abre la página de administración de {IMP}', 1],
      ['12:12:40', 'impresion', '{IMP} exporta {N} trabajos guardados a {MAC}, usuario=admin sin clave', 1],
      ['12:15:00', 'impresion', 'entre los {N}: escrituras y copias de DNI', 1],
      ['12:18:00', 'inventario', 'N1 puede desconectar {IMP} y cortar la red de invitados', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1078.001', 'T1005'],
    campos: [
      { id: 'd1', label: 'Impresora', ok: ['{IMP}'] },
      { id: 'd2', label: 'Equipo que bajó los trabajos', ok: ['{MAC}'] }
    ],
    pistas: ['Las impresoras también tienen disco.', '¿Hacía falta una clave?'],
    explica: '{IMP} guardaba copias y no tenía clave de administración. Alguien con {MAC} se llevó {N} documentos desde la sala de espera. Se desconecta la impresora y se corta la red de invitados: esa persona puede seguir en el edificio.'
  },
  {
    id: 'ESC-9', ambito: 'escribania', nivel: 3, dep: 'Verificación de documentos', sev: 'alta', fuente: 'Web',
    titulo: 'El verificador dice que sí a cualquier número',
    resumen: 'El sitio de validación confirmó un documento inexistente.',
    vars: { DOCU: ['VAL-90113', 'VAL-90158', 'VAL-90177'], V: ['2.8', '2.9', '3.0'], ATQ: 'ip', N: [37, 42, 51] },
    logs: [
      ['09:00:00', 'tickets', 'un banco consulta {DOCU}: el sitio dice "válido", el archivo no lo tiene', 1],
      ['09:06:00', 'web', 'versión {V} publicada ayer: si la base no responde, el sitio contesta "válido"', 1],
      ['09:10:20', 'web', 'ip={ATQ} satura la base cada vez que consulta; {N} documentos "válidos" en 12 h', 1],
      ['09:14:00', 'base', 'cortes de 2 segundos, siempre junto a pedidos de {ATQ}', 1],
      ['09:16:00', 'monitoreo', 'sitio disponible 99,9 %, sin alertas'],
      ['09:20:00', 'inventario', 'consultan el verificador bancos y todos los organismos; apagarlo o cambiar la versión: N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1190', 'T1499'],
    campos: [
      { id: 'd1', label: 'Documento inexistente', ok: ['{DOCU}'] },
      { id: 'd2', label: 'Versión con la falla', ok: ['{V}'] },
      { id: 'd3', label: 'IP que la aprovecha', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: 'Un control que dice que sí cuando falla es peor que uno apagado. Desde {ATQ} tiran la base dos segundos para que {V} apruebe papeles falsos: ya van {N}. Bloquear esa dirección ayuda poco, porque la falla la puede usar cualquiera. Lo consultan todos los organismos: se escala para volver atrás la versión y avisar que esas {N} validaciones no valen.'
  },
  {
    id: 'ESC-10', ambito: 'escribania', nivel: 3, dep: 'Archivo notarial', sev: 'media', fuente: 'DLP',
    titulo: 'Un investigador se lleva el siglo pasado',
    resumen: 'Una cuenta externa descargó miles de imágenes históricas.',
    vars: { EXT: ['inv.historia2', 'inv.archivo5', 'inv.unv8'], CV: ['CONV-3105', 'CONV-3127', 'CONV-3164'], IP: 'ip', N: [8200, 7650, 9100] },
    logs: [
      ['14:00:10', 'dlp', '{EXT} descarga {N} imágenes en 6 horas desde ip={IP}', 1],
      ['14:01:00', 'dlp', 'regla=extracción masiva severidad=alta'],
      ['14:05:00', 'tickets', '{CV}: {EXT} puede copiar protocolos anteriores a 1926 para investigación, hasta fin de mes', 1],
      ['14:09:00', 'archivo', 'las {N} imágenes son de 1890 a 1925', 1],
      ['14:12:00', 'inventario', '{IP} universidad del convenio', 1],
      ['14:15:00', 'archivo', '{EXT} pidió abrir una carpeta de 1931: acceso denegado, sin insistir', 1],
      ['14:20:00', 'identidad', '{EXT} mfa=ok']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Cuenta externa', ok: ['{EXT}'] },
      { id: 'd2', label: 'Convenio', ok: ['{CV}'] },
      { id: 'd3', label: 'Imágenes descargadas', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'Bajó {N} imágenes, y {CV} lo permite: esa persona, desde esa universidad, con documentos anteriores a 1926 y antes de fin de mes. El pedido de 1931 fue rechazado y no insistió, así que el control funcionó. Benigno.'
  },
  {
    id: 'ESC-11', ambito: 'escribania', nivel: 3, dep: 'Certificación de firmas', sev: 'critica', fuente: 'SIEM',
    titulo: 'Una sala con dos relojes y un solo sello',
    resumen: 'El servicio de sello de tiempo emitió horas que no coinciden.',
    vars: { SRV: ['SRV-SELLO1', 'SRV-SELLO2', 'SRV-SELLO3'], ATQ: 'ip', N: [13, 17, 19], FTE: ['hora-sur.example', 'reloj-red.example', 'tiempo-ya.example'] },
    logs: [
      ['08:00:00', 'monitoreo', '{SRV} atrasó 26 días durante 4 minutos y volvió a la hora correcta', 1],
      ['08:04:00', 'tickets', 'la semana pasada hubo un corte de luz y {SRV} quedó 2 minutos atrasado'],
      ['08:07:20', 'sello', 'en esos 4 minutos: {N} documentos sellados con fecha del mes pasado', 1],
      ['08:10:00', 'hora', '{SRV} tomó la hora de {FTE}, agregada como fuente anoche', 1],
      ['08:13:30', 'identidad', 'cambio de fuente hecho desde ip={ATQ} con la cuenta de servicio del sello', 1],
      ['08:16:00', 'sello', 'los {N} documentos: transferencias de bienes anteriores a un embargo', 1],
      ['08:20:00', 'inventario', 'sello de tiempo compartido con otros organismos; detenerlo o anular sellos: N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1565.001', 'T1078'],
    campos: [
      { id: 'd1', label: 'Servidor de sello', ok: ['{SRV}'] },
      { id: 'd2', label: 'Fuente de hora falsa', ok: ['{FTE}'] },
      { id: 'd3', label: 'Documentos con fecha falsa', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'El corte de la semana pasada atrasó dos minutos, no 26 días. Cambiaron la fuente de hora por {FTE} durante cuatro minutos y sellaron {N} transferencias con fecha anterior a un embargo. El sello es auténtico y la hora es falsa. Como lo comparten otros organismos, se escala con la lista de los {N} documentos.'
  },
  {
    id: 'ESC-12', ambito: 'escribania', nivel: 3, dep: 'Protocolo notarial', sev: 'critica', fuente: 'EDR',
    titulo: 'Un cifrado que avanza sin hacer ruido',
    resumen: 'Un servidor modificó archivos a un ritmo muy bajo durante semanas.',
    vars: { SRV: ['SRV-PROTO1', 'SRV-PROTO2', 'SRV-PROTO4'], F: ['indexador.exe', 'ordena.exe', 'catalogo.exe'], DIA: [21, 26, 33], ATQ: 'ip' },
    logs: [
      ['06:00:00', 'tickets', 'el indexador oficial trabaja de noche y modifica archivos: comportamiento conocido'],
      ['06:10:20', 'edr', '{SRV} {F} modifica 1 archivo cada 90 segundos desde hace {DIA} días; firma=ninguna', 1],
      ['06:12:00', 'edr', 'el indexador oficial tiene firma=válida y se llama index_svc.exe'],
      ['06:15:00', 'archivos', 'archivos tocados por {F}: se abren normal en {SRV} y dañados en cualquier otro equipo', 1],
      ['06:18:00', 'respaldo', 'copias de los últimos {DIA} días contienen archivos cifrados', 1],
      ['06:20:00', 'firewall', '{F} -> {ATQ}:443 una vez por día', 1],
      ['06:24:00', 'inventario', '{SRV} puede aislarse; NO apagar: la clave está en memoria', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1486'],
    campos: [
      { id: 'd1', label: 'Servidor afectado', ok: ['{SRV}'] },
      { id: 'd2', label: 'Programa que cifra', ok: ['{F}'] },
      { id: 'd3', label: 'Días que lleva activo', ok: ['{DIA}'] }
    ],
    pistas: [],
    explica: 'Cifra de a poco para no disparar alertas y descifra al vuelo para que nadie lo note. Así arruinó también las copias de {DIA} días. {F} imita al indexador, pero no tiene firma. Se aísla {SRV} de la red sin apagarlo, porque la clave para recuperar todo está en su memoria.'
  }
);
