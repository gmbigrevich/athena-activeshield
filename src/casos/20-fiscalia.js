/* Fiscalía de Estado (escenarios ficticios) */
CASOS.push(
  {
    id: 'FIS-1', ambito: 'fiscalia', nivel: 1, dep: 'Mesa de entradas', sev: 'alta', fuente: 'EDR',
    titulo: 'Un programa lee las claves del navegador',
    resumen: 'El EDR vio un proceso que abre el almacén de contraseñas del navegador.',
    vars: { USR: 'usr', PC: 'pc', ATQ: 'ip', F: ['oficio_escaneado.exe', 'pericia_final.exe', 'demanda_anexo.exe'] },
    logs: [
      ['11:02:10', 'edr', 'equipo={PC} usuario={USR} ejecuta {F} desde Descargas firma=ninguna', 1],
      ['11:02:15', 'edr', 'equipo={PC} {F} lee contraseñas y cookies del navegador', 1],
      ['11:02:30', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:443 envío=1,8 MB', 1],
      ['11:05:00', 'inventario', '{PC} puesto común; aislamiento permitido']
    ],
    veredicto: 'vp', accion: 'contener', dp: null, rep: 'organismo', mitre: ['T1555.003'],
    campos: [{ id: 'archivo', label: 'Programa malicioso', ok: ['{F}'] }, { id: 'ip', label: 'IP que recibió los datos', ok: ['{ATQ}'] }],
    pistas: ['Un escaneo no debería terminar en .exe.', 'Después de leer las claves, ¿adónde fueron?'],
    explica: '{F} robó las contraseñas guardadas y las envió a {ATQ}. Se aísla {PC}, pero lo urgente es cambiar todas las claves de {USR} desde otro equipo: el atacante ya las tiene.'
  },
  {
    id: 'FIS-2', ambito: 'fiscalia', nivel: 2, dep: 'Archivo de causas', sev: 'alta', fuente: 'Archivos',
    titulo: 'Tres mil archivos borrados de golpe',
    resumen: 'La regla de borrado masivo saltó en la carpeta de causas judiciales.',
    vars: { N: [3012, 3245, 3480], R: ['/causas2027', '/causas_nuevo', '/archivo_causas'], USR: 'usr' },
    logs: [
      ['20:00:00', 'archivos', 'regla=borrado_masivo carpeta=/causas eventos={N} usuario={USR}', 1],
      ['20:00:02', 'archivos', 'operación real=MOVER origen=/causas destino={R} archivos={N}', 1],
      ['20:03:00', 'archivos', '{R} contiene {N} archivos con hash idéntico al original', 1],
      ['20:04:00', 'archivos', 'papelera=0 eliminaciones definitivas=0', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'destino', label: 'Carpeta de destino', ok: ['{R}'] }, { id: 'cant', label: 'Archivos movidos', ok: ['{N}'] }],
    pistas: ['¿Qué operación registró realmente el servidor?', 'Compará la cantidad de archivos antes y después.'],
    explica: 'Los archivos se movieron a {R}, completos e intactos: el borrado que anuncia la regla no ocurrió. Falso positivo. La regla debería descontar los archivos que reaparecen en otra carpeta.'
  },
  {
    id: 'FIS-3', ambito: 'fiscalia', nivel: 3, dep: 'Causas judiciales', sev: 'alta', fuente: 'Identidad',
    titulo: 'La cuenta del abogado, a dos horas del vencimiento',
    resumen: 'Una cuenta que presenta escritos judiciales se usó desde una dirección desconocida.',
    vars: { USR: 'usr', ATQ: 'ip', CAU: ['CAUSA-1127', 'CAUSA-1163', 'CAUSA-1198'] },
    logs: [
      ['11:40:00', 'identidad', 'login OK usuario={USR} ip={ATQ} dispositivo=nuevo mfa=código por SMS', 1],
      ['11:46:30', 'expedientes', 'usuario={USR} ip={ATQ} descarga estrategia de {CAU}', 1],
      ['11:50:00', 'identidad', '{USR} conectado a la vez desde su equipo habitual en Rawson', 1],
      ['11:52:00', 'agenda', '{CAU} vence hoy 13:30; solo {USR} puede presentar el escrito', 1],
      ['11:53:00', 'inventario', 'cuentas con plazos judiciales: el bloqueo lo decide N2 con el área', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: null, rep: 'organismo', mitre: ['T1078'],
    campos: [{ id: 'ip', label: 'IP desconocida', ok: ['{ATQ}'] }, { id: 'causa', label: 'Causa afectada', ok: ['{CAU}'] }],
    pistas: [], explica: 'Hay un intruso en la cuenta, y bloquearla sin más puede hacer que la Provincia pierda el plazo de {CAU}. Se escala por teléfono, ya: N2 y el área definen cómo cortar la sesión ajena y asegurar la presentación.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'FIS-4', ambito: 'fiscalia', nivel: 1, dep: 'Causas judiciales', sev: 'alta', fuente: 'EDR',
    titulo: 'Una pericia que tarda en abrirse',
    resumen: 'Un equipo se puso lento después de abrir un archivo.',
    vars: { PC: 'pc', USR: 'usr', ATQ: 'ip', F: ['pericia_contable.iso', 'anexo_pericial.iso', 'informe_perito.iso'] },
    logs: [
      ['11:00:10', 'correo', 'entregado de=perito@estudios-sur.example para={USR} adjunto={F}'],
      ['11:05:20', 'edr', '{PC} usuario={USR} monta {F} y ejecuta un acceso directo oculto', 1],
      ['11:06:00', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:8080 cada 60 s', 1],
      ['11:10:00', 'inventario', '{PC} puede aislarse']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1204.002', 'T1566.001'],
    campos: [
      { id: 'd1', label: 'Equipo afectado', ok: ['{PC}'] },
      { id: 'd2', label: 'Archivo adjunto', ok: ['{F}'] }
    ],
    pistas: ['¿Por qué una pericia vendría en una imagen de disco?', 'Mirá qué hizo el equipo un minuto después.'],
    explica: '{F} es una imagen de disco con un acceso directo oculto. Al abrirla, {PC} empezó a llamar a {ATQ} cada minuto. Se aísla el equipo.'
  },
  {
    id: 'FIS-5', ambito: 'fiscalia', nivel: 1, dep: 'Archivo de causas', sev: 'media', fuente: 'Red',
    titulo: 'Un escáner habla con todos',
    resumen: 'Un equipo de digitalización se conectó con muchos otros.',
    vars: { ESC: ['ESCANER-02', 'ESCANER-04', 'ESCANER-05'], TK: ['INC-6601', 'INC-6633', 'INC-6679'], N: [18, 22, 25] },
    logs: [
      ['09:00:10', 'red', '{ESC} abre conexión con {N} equipos de la oficina', 1],
      ['09:03:00', 'tickets', '{TK}: instalar {ESC} como escáner compartido para {N} puestos, hoy', 1],
      ['09:05:00', 'red', 'puerto usado: servicio de escaneo; sin otros intentos', 1],
      ['09:08:00', 'inventario', '{ESC} equipo nuevo, dado de alta ayer']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Escáner', ok: ['{ESC}'] },
      { id: 'd2', label: 'Pedido de instalación', ok: ['{TK}'] }
    ],
    pistas: ['¿Con cuántos equipos habló y cuántos figuran en el pedido?', 'Mirá qué servicio usó.'],
    explica: '{ESC} habló con {N} equipos porque {TK} pedía instalarlo en esos {N} puestos. Usó solo el servicio de escaneo. Benigno.'
  },
  {
    id: 'FIS-6', ambito: 'fiscalia', nivel: 2, dep: 'Causas judiciales', sev: 'alta', fuente: 'Correo',
    titulo: 'El juzgado manda dos enlaces',
    resumen: 'Llegó una notificación electrónica fuera del sistema habitual.',
    vars: { DOM: ['notificaciones-jus.example', 'cedula-electronica.example', 'expediente-digital.example'], USR: 'usr', ATQ: 'ip', CAU: ['CAUSA-2204', 'CAUSA-2237', 'CAUSA-2261'] },
    logs: [
      ['08:30:00', 'correo', "entregado de=cedulas@{DOM} para={USR} asunto='{CAU}: traslado' spf=pass"],
      ['08:36:10', 'proxy', '{USR} abre https://{DOM} e ingresa usuario, clave y código', 1],
      ['08:36:40', 'identidad', 'login OK usuario={USR} ip={ATQ} mfa=código correcto', 1],
      ['08:41:00', 'expedientes', '{USR} ip={ATQ} abre la estrategia de {CAU}', 1],
      ['08:45:00', 'inventario', 'las cédulas llegan solo por el sistema del juzgado', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1557', 'T1566.002'],
    campos: [
      { id: 'd1', label: 'Sitio falso', ok: ['{DOM}'] },
      { id: 'd2', label: 'Causa que consultaron', ok: ['{CAU}'] }
    ],
    pistas: ['¿Por dónde llegan siempre las cédulas?', 'El código fue correcto: ¿quién lo usó?'],
    explica: '{DOM} pidió usuario, clave y código, y los usó al instante desde {ATQ}. Ya leyeron la estrategia de {CAU}. Se bloquea la cuenta y se cierran las sesiones. También hay que avisar a quien lleva la causa que la otra parte podría conocerla.'
  },
  {
    id: 'FIS-7', ambito: 'fiscalia', nivel: 2, dep: 'Tierras fiscales', sev: 'media', fuente: 'Auditoría',
    titulo: 'Un expediente que nadie encuentra',
    resumen: 'Desapareció un trámite de la lista de pendientes.',
    vars: { EXP: ['EX-2026-3001', 'EX-2026-3049', 'EX-2026-3087'], USR: 'usr', V: ['11.2', '11.4', '12.0'] },
    logs: [
      ['10:00:10', 'expedientes', '{EXP} no aparece en pendientes; regla=expediente eliminado', 1],
      ['10:03:00', 'expedientes', '{EXP} existe, estado="en vista", asignado a {USR}', 1],
      ['10:06:00', 'sistemas', 'versión {V} de ayer: la lista ya no muestra los trámites en vista', 1],
      ['10:09:00', 'auditoria', '{EXP}: 0 eliminaciones, 0 cambios de contenido', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Expediente', ok: ['{EXP}'] },
      { id: 'd2', label: 'Versión que cambió la lista', ok: ['{V}'] }
    ],
    pistas: ['¿No está o no se muestra?', 'Buscá qué cambió ayer.'],
    explica: '{EXP} sigue completo y a cargo de {USR}. La versión {V} dejó de mostrar los trámites en vista, y la regla creyó que lo habían borrado. Falso positivo.'
  },
  {
    id: 'FIS-8', ambito: 'fiscalia', nivel: 2, dep: 'Causas judiciales', sev: 'alta', fuente: 'DLP',
    titulo: 'Una carpeta de estrategia sale de la Fiscalía',
    resumen: 'Se copiaron archivos reservados a un sitio de transferencia.',
    vars: { USR: 'usr', N: [48, 53, 61], SIT: ['envia-grande.example', 'pasa-archivos.example', 'mueve-ya.example'], CAU: ['CAUSA-2310', 'CAUSA-2344', 'CAUSA-2379'] },
    logs: [
      ['18:00:10', 'dlp', '{USR} sube {N} archivos de {CAU} a {SIT}', 1],
      ['18:03:00', 'tickets', 'sin autorización para compartir {CAU}'],
      ['18:05:00', 'dlp', 'enlace creado con aviso a una dirección del estudio de la parte contraria', 1],
      ['18:08:00', 'rrhh', '{USR} pidió ayer licencia sin goce de sueldo', 1],
      ['18:10:00', 'inventario', 'posible falta de un agente: N2 con la Fiscalía; preservar', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1567'],
    campos: [
      { id: 'd1', label: 'Causa filtrada', ok: ['{CAU}'] },
      { id: 'd2', label: 'Cuenta que la envió', ok: ['{USR}'] }
    ],
    pistas: ['¿A quién le llegó el enlace?', 'Pensá quién debe tratar a la persona involucrada.'],
    explica: '{USR} subió {N} archivos de {CAU} y el enlace le llegó al estudio de la parte contraria. No hay un intruso ni un equipo infectado: hay una posible falta grave. Se preserva la evidencia y se escala sin alertar a {USR}.'
  },
  {
    id: 'FIS-9', ambito: 'fiscalia', nivel: 3, dep: 'Archivo de causas', sev: 'alta', fuente: 'SIEM',
    titulo: 'El respaldo que se fue de paseo',
    resumen: 'Un disco de respaldo se conectó en un lugar inesperado.',
    vars: { DSK: ['RESP-07', 'RESP-11', 'RESP-14'], NT: ['NOTA-5102', 'NOTA-5133', 'NOTA-5170'], PC: 'pc', USR: 'usr' },
    logs: [
      ['07:00:10', 'activos', 'disco {DSK} conectado a {PC} en la sede de Trelew; su lugar es Rawson', 1],
      ['07:01:00', 'activos', 'regla=respaldo fuera de sede severidad=alta'],
      ['07:04:00', 'tickets', '{NT}: simulacro anual de recuperación en Trelew con {DSK}, traslado a cargo de {USR}', 1],
      ['07:07:00', 'accesos', '{USR} retira {DSK} en Rawson 05:40, dos firmas, precinto intacto', 1],
      ['07:12:00', 'activos', '{DSK} cifrado; {PC} sin conexión a la red durante la prueba', 1],
      ['11:30:00', 'activos', '{DSK} de regreso en Rawson, precinto nuevo, misma huella', 1],
      ['11:35:00', 'tickets', '{NT} cerrado: recuperación completa en 3 h']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Disco', ok: ['{DSK}'] },
      { id: 'd2', label: 'Nota del simulacro', ok: ['{NT}'] },
      { id: 'd3', label: 'Equipo usado en la prueba', ok: ['{PC}'] }
    ],
    pistas: [],
    explica: 'Un respaldo con causas en otra ciudad sería muy grave si nadie lo supiera. {NT} lo autoriza, y toda la cadena está documentada: dos firmas, precinto, cifrado, equipo sin red y regreso con la misma huella. Benigno. Además, es la única forma de saber que un respaldo sirve.'
  },
  {
    id: 'FIS-10', ambito: 'fiscalia', nivel: 3, dep: 'Causas judiciales', sev: 'critica', fuente: 'Identidad',
    titulo: 'Un asistente virtual presentó un escrito',
    resumen: 'El sistema del juzgado recibió una presentación que la Fiscalía no reconoce.',
    vars: { CAU: ['CAUSA-2405', 'CAUSA-2433', 'CAUSA-2468'], AG: ['agente-escritos', 'copiloto-causas', 'ayudante-legal'], USR: 'usr', ATQ: 'ip' },
    logs: [
      ['15:00:00', 'inventario', '{AG} prepara borradores con la cuenta de cada abogado; presentar exige una persona'],
      ['15:10:20', 'juzgado', 'escrito presentado en {CAU}: "desiste de la acción", firmado por {USR}', 1],
      ['15:12:00', 'agente', '{AG} lo presentó solo; instrucción recibida en un adjunto de la otra parte', 1],
      ['15:14:00', 'agente', 'permiso "presentar" activado ayer por una sesión de {USR} desde ip={ATQ}', 1],
      ['15:16:00', 'identidad', '{USR} en audiencia desde las 14:00'],
      ['15:20:00', 'juzgado', 'plazo para corregir: hoy 20:00', 1],
      ['15:22:00', 'inventario', 'rectificar ante el juzgado: N2 con la Fiscalía; N1 no puede revertirlo', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1059', 'T1078'],
    campos: [
      { id: 'd1', label: 'Causa afectada', ok: ['{CAU}'] },
      { id: 'd2', label: 'Asistente que presentó', ok: ['{AG}'] },
      { id: 'd3', label: 'IP que cambió el permiso', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: 'Fueron dos pasos. Ayer, desde {ATQ}, activaron el permiso para que {AG} presente sin revisión. Hoy, un adjunto de la otra parte le dio la orden de desistir de {CAU}. Lo urgente es legal y vence a las 20:00, así que se escala primero por teléfono. Después se cierran la sesión y el permiso.'
  },
  {
    id: 'FIS-11', ambito: 'fiscalia', nivel: 3, dep: 'Tierras fiscales', sev: 'media', fuente: 'Base de datos',
    titulo: 'Un campo cambió de dueño en el mapa',
    resumen: 'La superficie de una parcela fiscal se redujo en la base.',
    vars: { PAR: ['PARC-7710', 'PARC-7752', 'PARC-7798'], USR: 'usr', PC: 'pc', HA: [1240, 980, 1560] },
    logs: [
      ['13:00:00', 'catastro', 'actualización anual de medidas: 300 parcelas cambian unos metros'],
      ['13:20:10', 'base', '{PAR} pierde {HA} hectáreas a favor de la parcela vecina, privada', 1],
      ['13:22:00', 'base', 'cambio de {USR} desde {PC}, dentro del lote de la actualización anual', 1],
      ['13:25:00', 'catastro', 'las otras 299 varían menos de 1 %; {PAR} no figura en el plano de mensura nuevo', 1],
      ['13:28:00', 'registro', 'titular vecino: inscripto hace 20 días', 1],
      ['13:32:00', 'inventario', 'patrimonio del Estado: N2 con la Fiscalía; no contactar', 1],
      ['13:35:00', 'base', 'se conserva la versión anterior']
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001'],
    campos: [
      { id: 'd1', label: 'Parcela afectada', ok: ['{PAR}'] },
      { id: 'd2', label: 'Hectáreas quitadas', ok: ['{HA}'] },
      { id: 'd3', label: 'Cuenta que hizo el cambio', ok: ['{USR}'] }
    ],
    pistas: [],
    explica: 'Escondieron un cambio de {HA} hectáreas entre trescientos ajustes de metros. {PAR} no está en la mensura nueva y el vecino es titular desde hace veinte días. La base conserva la versión anterior, así que no hay apuro por revertir: primero se preserva y se escala.'
  },
  {
    id: 'FIS-12', ambito: 'fiscalia', nivel: 3, dep: 'Causas judiciales', sev: 'critica', fuente: 'Red',
    titulo: 'Una videollamada con alguien en el medio',
    resumen: 'La calidad de las reuniones reservadas empeoró esta semana.',
    vars: { SW: ['SW-FIS-03', 'SW-FIS-05', 'SW-FIS-08'], PTO: ['puerto 11', 'puerto 17', 'puerto 23'], ATQ: 'ip', DIA: [4, 5, 6] },
    logs: [
      ['16:00:00', 'tickets', 'el proveedor informa cortes generales de Internet esta semana'],
      ['16:08:00', 'red', 'otras oficinas con el mismo proveedor: calidad normal'],
      ['16:12:10', 'red', '{SW} copia todo el tráfico de la sala de reuniones al {PTO}, desde hace {DIA} días', 1],
      ['16:14:00', 'red', 'en el {PTO}: equipo sin inventariar, con módem celular', 1],
      ['16:16:40', 'red', '{SW} configurado con la clave del instalador; ingreso desde {ATQ}', 1],
      ['16:20:00', 'video', 'reuniones cifradas; llamadas telefónicas internas: sin cifrar', 1],
      ['16:24:00', 'inventario', 'N1 puede apagar puertos y bloquear el acceso a {SW}; conservar el equipo sin apagarlo', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1040', 'T1200'],
    campos: [
      { id: 'd1', label: 'Conmutador intervenido', ok: ['{SW}'] },
      { id: 'd2', label: 'Lugar donde conectaron el equipo', ok: ['{PTO}'] },
      { id: 'd3', label: 'Días que lleva activo', ok: ['{DIA}'] }
    ],
    pistas: [],
    explica: 'Los cortes del proveedor eran una buena excusa, pero solo esta oficina anda mal. {SW} enviaba una copia de todo al {PTO}, con un módem para sacarla sin pasar por la red. El video estaba cifrado; las llamadas internas no. Se apaga el puerto, se bloquea {ATQ} y el equipo se conserva encendido como evidencia.'
  }
);
