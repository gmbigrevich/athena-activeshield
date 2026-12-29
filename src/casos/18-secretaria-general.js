/* Secretaría General de Gobierno (escenarios ficticios) */
CASOS.push(
  {
    id: 'SGG-1', ambito: 'secretaria-general', nivel: 1, dep: 'Infraestructura informática', sev: 'media', fuente: 'IDS',
    titulo: 'Barrido de puertos dentro de la red',
    resumen: 'El IDS detectó un equipo interno que prueba miles de puertos contra los servidores de la red provincial.',
    vars: { CHG: ['CHG-1182', 'CHG-1204', 'CHG-1239'], ESC: ['SRV-ESCANER01', 'SRV-ESCANER02'] },
    logs: [
      ['10:00:05', 'ids', 'barrido de puertos origen={ESC} destinos=46 puertos=1000', 1],
      ['10:00:09', 'inventario', '{ESC} rol="escáner de vulnerabilidades" responsable=Seguridad Informática', 1],
      ['10:01:00', 'tickets', '{CHG} "Escaneo mensual de servidores" origen={ESC} ventana=10:00-12:00 estado=APROBADO', 1],
      ['10:58:30', 'ids', 'fin de actividad origen={ESC} sin explotación detectada']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'origen', label: 'Equipo que hace el barrido', ok: ['{ESC}'] },
      { id: 'cambio', label: 'Cambio que lo autoriza', ok: ['{CHG}'] }
    ],
    pistas: ['Averiguá para qué sirve el equipo de origen.', 'Buscá un cambio aprobado que cubra ese equipo y ese horario.'],
    explica: 'El barrido fue real, pero lo hizo el escáner oficial dentro de la ventana de {CHG}. Es benigno: se cierra citando el cambio. No es falso positivo, porque la regla detectó bien lo que ocurrió.'
  },
  {
    id: 'SGG-2', ambito: 'secretaria-general', nivel: 2, dep: 'Infraestructura informática', sev: 'alta', fuente: 'Directorio',
    titulo: 'Cuenta de administrador creada de madrugada',
    resumen: 'Se creó una cuenta y a los dos minutos se la agregó al grupo de administradores del dominio.',
    vars: { NEW: ['adm.respaldo2', 'adm.migra01', 'adm.contin3'], CHG: ['CHG-2201', 'CHG-2246', 'CHG-2290'] },
    logs: [
      ['01:15:08', 'directorio', 'EventID=4720 cuenta creada={NEW} por=adm.infra equipo=SRV-SALTO01', 1],
      ['01:17:22', 'directorio', 'EventID=4728 {NEW} agregada a "Admins. del dominio" por=adm.infra', 1],
      ['01:18:00', 'tickets', '{CHG} "Migración de controladores" crea={NEW} ejecutor=adm.infra ventana=01:00-05:00 estado=APROBADO', 1],
      ['01:19:30', 'identidad', 'adm.infra mfa=ok equipo=SRV-SALTO01 (acceso habitual)'],
      ['04:40:12', 'directorio', 'EventID=4726 cuenta eliminada={NEW} por=adm.infra', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'cuenta', label: 'Cuenta creada', ok: ['{NEW}'] },
      { id: 'cambio', label: 'Cambio que lo autoriza', ok: ['{CHG}'] }
    ],
    pistas: ['¿El cambio menciona esa cuenta por su nombre?', 'Seguí la cuenta hasta el final de la ventana.'],
    explica: 'Todo coincide con {CHG}: el nombre de la cuenta, quién la crea, desde qué equipo y en qué horario. Además se eliminó al terminar. El patrón es idéntico al de un atacante que busca persistencia; lo que cambia es la evidencia de autorización.'
  },
  {
    id: 'SGG-3', ambito: 'secretaria-general', nivel: 3, dep: 'Firma digital', sev: 'media', fuente: 'Firma digital',
    titulo: 'Resoluciones firmadas a las tres de la mañana',
    resumen: 'El servicio de firma registró actividad de un director fuera de su horario.',
    vars: { PC: 'pc', USR: 'usr', N: [11, 14, 17] },
    logs: [
      ['03:02:10', 'identidad', 'login OK usuario={USR} equipo={PC} mfa=ok', 1],
      ['03:05:33', 'firma', 'certificado=director.titular equipo={PC} documentos firmados={N}', 1],
      ['03:06:00', 'inventario', 'el equipo asignado a director.titular es NB-DIRECCION-01; {PC} es de {USR}', 1],
      ['03:07:20', 'rrhh', 'director.titular en licencia desde el lunes', 1],
      ['03:08:00', 'tickets', 'sin delegación de firma para director.titular; el servicio de firma es común a todos los organismos', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: null, rep: 'provincia', mitre: ['T1078'],
    campos: [
      { id: 'equipo', label: 'Equipo desde donde se firmó', ok: ['{PC}'] },
      { id: 'cant', label: 'Documentos firmados', ok: ['{N}'] }
    ],
    pistas: [], explica: 'Se usó el certificado de un director en licencia desde el equipo de otra persona y sin delegación. Hay una posible conducta interna y resoluciones cuya validez puede quedar en duda. Bloquear o contactar a alguien podría alterar la prueba: se preserva la evidencia y se escala. El servicio de firma es común: el alcance es de varios organismos y así se reporta a la ATI.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'SGG-4', ambito: 'secretaria-general', nivel: 1, dep: 'Mesa de ayuda', sev: 'alta', fuente: 'Telefonía',
    titulo: 'Un técnico amable pide el código',
    resumen: 'Un empleado le dictó por teléfono un código de seis números a alguien.',
    vars: { USR: 'usr', ATQ: 'ip', TEL: ['280-555-0126', '280-555-0134', '280-555-0168'] },
    logs: [
      ['10:00:10', 'telefonia', 'llamada de {TEL} a {USR}, 6 minutos, dice ser de Mesa de Ayuda', 1],
      ['10:04:20', 'identidad', 'login OK usuario={USR} ip={ATQ} pais=desconocido mfa=código por SMS', 1],
      ['10:08:00', 'tickets', 'Mesa de Ayuda no tiene llamadas a {USR}', 1],
      ['10:10:00', 'correo', 'ip={ATQ} abre el buzón de {USR}']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1566.004', 'T1111'],
    campos: [
      { id: 'd1', label: 'Cuenta comprometida', ok: ['{USR}'] },
      { id: 'd2', label: 'IP que usó el código', ok: ['{ATQ}'] }
    ],
    pistas: ['Mirá qué pasó durante la llamada.', '¿La Mesa de Ayuda llamó de verdad?'],
    explica: 'El código dura segundos, por eso lo pidieron por teléfono. Con él entraron a la cuenta de {USR} desde {ATQ}. Se bloquea y se cierran sesiones. La Mesa de Ayuda nunca pide códigos.'
  },
  {
    id: 'SGG-5', ambito: 'secretaria-general', nivel: 1, dep: 'Infraestructura informática', sev: 'media', fuente: 'Certificados',
    titulo: 'Un aviso de certificado vencido',
    resumen: 'El navegador advirtió que un sitio interno no es seguro.',
    vars: { SIT: ['viaticos.athena.example', 'licencias.athena.example', 'inventario.athena.example'], CHG: ['CHG-3301', 'CHG-3328', 'CHG-3356'] },
    logs: [
      ['08:00:10', 'monitoreo', '{SIT} certificado vencido hace 6 horas', 1],
      ['08:03:00', 'certificados', '{SIT}: mismo certificado de siempre, venció 02:00', 1],
      ['08:06:00', 'tickets', '{CHG} renovación de {SIT} programada hoy 09:00', 1],
      ['09:05:00', 'certificados', '{SIT} renovado, emisor habitual', 1],
      ['09:10:00', 'monitoreo', 'regla=sitio suplantado severidad=media']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Sitio observado', ok: ['{SIT}'] },
      { id: 'd2', label: 'Cambio programado', ok: ['{CHG}'] }
    ],
    pistas: ['¿Cambió el certificado o solo se venció?', 'Buscá si había una renovación prevista.'],
    explica: 'La regla sospechó una suplantación, pero {SIT} seguía siendo el mismo sitio con el certificado vencido. {CHG} lo renovó a las 09:00. Falso positivo. La próxima, conviene renovar antes del vencimiento.'
  },
  {
    id: 'SGG-6', ambito: 'secretaria-general', nivel: 2, dep: 'Gestión de expedientes', sev: 'alta', fuente: 'SIEM',
    titulo: 'Un expediente aprobado sin que nadie lo abra',
    resumen: 'Un trámite pasó todas las firmas en cuarenta segundos.',
    vars: { EXP: ['EX-2026-5511', 'EX-2026-5547', 'EX-2026-5583'], USR: 'usr', PC: 'pc', ATQ: 'ip' },
    logs: [
      ['17:50:10', 'expedientes', '{EXP}: 4 pases y 4 firmas en 40 segundos', 1],
      ['17:51:00', 'expedientes', 'las 4 firmas desde {PC}, con sesiones de 4 personas distintas', 1],
      ['17:53:20', 'edr', '{PC} usuario={USR} extensión "Pases Rápidos" guarda sesiones de quien usa ese equipo', 1],
      ['17:55:00', 'firewall', '{PC} -> {ATQ}:443 envía esas sesiones', 1],
      ['17:58:00', 'inventario', '{PC} es un equipo compartido de atención y puede aislarse; hay otros dos', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1176', 'T1539'],
    campos: [
      { id: 'd1', label: 'Expediente', ok: ['{EXP}'] },
      { id: 'd2', label: 'Equipo compartido', ok: ['{PC}'] }
    ],
    pistas: ['¿Cuatro personas en un mismo equipo en 40 segundos?', 'Buscá qué programa junta las sesiones.'],
    explica: 'Una extensión instalada en {PC} guarda la sesión de cada persona que lo usa y la manda a {ATQ}. Con esas sesiones aprobaron {EXP}. Se aísla el equipo y se cierran las sesiones de las cuatro personas. Las firmas deben anularse.'
  },
  {
    id: 'SGG-7', ambito: 'secretaria-general', nivel: 2, dep: 'Infraestructura informática', sev: 'media', fuente: 'Directorio',
    titulo: 'Un lote de cuentas deshabilitadas un sábado',
    resumen: 'Muchas cuentas perdieron el acceso al mismo tiempo.',
    vars: { N: [204, 231, 187], DISP: ['DISP-501', 'DISP-517', 'DISP-533'], USR: 'usr' },
    logs: [
      ['09:00:10', 'directorio', '{USR} deshabilita {N} cuentas en 3 minutos', 1],
      ['09:01:00', 'directorio', 'regla=sabotaje de cuentas'],
      ['09:04:00', 'tickets', '{DISP}: baja de {N} cuentas sin uso en 180 días, sábado 09:00, ejecuta {USR}', 1],
      ['09:06:00', 'directorio', 'último ingreso de las {N}: hace más de 180 días', 1],
      ['09:08:00', 'directorio', 'cuentas deshabilitadas, no eliminadas; se pueden recuperar', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Disposición', ok: ['{DISP}'] },
      { id: 'd2', label: 'Cuentas deshabilitadas', ok: ['{N}'] }
    ],
    pistas: ['¿Alguien estaba usando esas cuentas?', 'Compará la cantidad con la disposición.'],
    explica: 'Las {N} bajas ocurrieron, y son justo las que {DISP} ordena: sin uso en 180 días, ese día, a esa hora y por {USR}. Además se pueden recuperar. Benigno, y una buena práctica.'
  },
  {
    id: 'SGG-8', ambito: 'secretaria-general', nivel: 2, dep: 'Correo institucional', sev: 'alta', fuente: 'Correo',
    titulo: 'Un dominio propio que envía estafas',
    resumen: 'Otra provincia avisó que recibe fraudes desde un dominio de la administración.',
    vars: { SUB: ['eventos2019.athena.example', 'feria2018.athena.example', 'censo2020.athena.example'], IP: 'ip', N: [40000, 52000, 36000] },
    logs: [
      ['12:00:00', 'tickets', 'aviso externo: {N} correos falsos con remitente {SUB}, y firma del dominio correcta', 1],
      ['12:05:20', 'dns', '{SUB} apunta a un servicio de nube dado de baja; alguien lo volvió a contratar desde {IP}', 1],
      ['12:08:00', 'inventario', '{SUB} sin responsable desde que terminó el evento', 1],
      ['12:10:00', 'inventario', 'el DNS central sirve a todos los organismos: lo modifica solo N2', 1],
      ['12:14:00', 'correo', 'buzones propios sin accesos extraños']
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1584.001', 'T1584'],
    campos: [
      { id: 'd1', label: 'Subdominio tomado', ok: ['{SUB}'] },
      { id: 'd2', label: 'Correos enviados', ok: ['{N}'] }
    ],
    pistas: ['¿A quién apunta ese nombre?', '¿Quién puede cambiar el DNS central?'],
    explica: 'Nadie robó buzones. {SUB} quedó apuntando a un servicio abandonado, alguien lo contrató desde {IP} y heredó el nombre oficial. Quitar esa entrada del DNS lo resuelve, pero lo hace N2, porque ese servicio lo comparten todos los organismos. Se escala.'
  },
  {
    id: 'SGG-9', ambito: 'secretaria-general', nivel: 3, dep: 'Infraestructura informática', sev: 'critica', fuente: 'Directorio',
    titulo: 'Una réplica que nadie instaló',
    resumen: 'Un equipo pidió la copia completa del directorio de usuarios.',
    vars: { PC: 'pc', USR: 'usr', SRV: ['DC-RAWSON2', 'DC-MADRYN1', 'DC-ESQUEL1'], IP: 'ip' },
    logs: [
      ['01:00:00', 'tickets', 'alta de un controlador nuevo, {SRV}: aprobada, ejecutada ayer'],
      ['01:05:00', 'directorio', '{SRV} sincroniza con normalidad'],
      ['01:22:14', 'directorio', '{PC} pide replicar todas las claves con la cuenta de {USR}', 1],
      ['01:23:00', 'inventario', '{PC} es una estación de trabajo: nunca debe replicar', 1],
      ['01:25:40', 'directorio', 'replicación a {PC} completada: claves cifradas de todas las cuentas', 1],
      ['01:28:00', 'vpn', '{USR} conectado desde ip={IP}', 1],
      ['01:30:00', 'inventario', 'el directorio es de todos los organismos: cualquier medida sobre él es de N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1003.006', 'T1003'],
    campos: [
      { id: 'd1', label: 'Equipo que pidió la copia', ok: ['{PC}'] },
      { id: 'd2', label: 'Cuenta usada', ok: ['{USR}'] },
      { id: 'd3', label: 'IP de la conexión remota', ok: ['{IP}'] }
    ],
    pistas: [],
    explica: 'Ayer se sumó {SRV}, y una alerta de réplica podría parecer parte de ese trabajo. Pero la pidió {PC}, una estación común. Con esa copia tienen las claves cifradas de toda la administración y pueden intentar descifrarlas en otro lado. Bloquear {USR} ya no lo deshace: se escala para renovar las claves principales del directorio.'
  },
  {
    id: 'SGG-10', ambito: 'secretaria-general', nivel: 3, dep: 'Firma digital', sev: 'alta', fuente: 'Firma digital',
    titulo: 'Dos firmas con el mismo número',
    resumen: 'Se emitieron dos certificados con igual número de serie.',
    vars: { SER: ['SERIE-7F21', 'SERIE-8A04', 'SERIE-91CC'], USR: 'usr', CHG: ['CHG-8810', 'CHG-8834', 'CHG-8861'] },
    logs: [
      ['10:00:10', 'firma', '{SER} aparece en 2 certificados distintos', 1],
      ['10:01:00', 'firma', 'regla=certificado falsificado severidad=crítica'],
      ['10:06:00', 'firma', 'primero: autoridad de PRUEBAS, a nombre de {USR}; segundo: autoridad de producción, a nombre de {USR}', 1],
      ['10:09:00', 'tickets', '{CHG} pide probar la renovación de {USR} en el ambiente de pruebas antes de emitir', 1],
      ['10:12:00', 'inventario', 'cada autoridad numera por separado; la serie puede repetirse entre ambas', 1],
      ['10:15:00', 'firma', 'certificado de pruebas: ningún sistema de producción lo acepta', 1],
      ['10:18:00', 'firma', 'documentos firmados con la serie de pruebas: 0']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Número de serie', ok: ['{SER}'] },
      { id: 'd2', label: 'Titular', ok: ['{USR}'] },
      { id: 'd3', label: 'Cambio que lo explica', ok: ['{CHG}'] }
    ],
    pistas: [],
    explica: 'Un número repetido dentro de la misma autoridad sería gravísimo. Acá son dos autoridades distintas, pruebas y producción, y cada una numera por su lado. {CHG} pidió justamente probar primero. No hay falsificación: falso positivo. La regla debe comparar serie y emisor juntos.'
  },
  {
    id: 'SGG-11', ambito: 'secretaria-general', nivel: 3, dep: 'Boletín Oficial', sev: 'media', fuente: 'Auditoría',
    titulo: 'Una norma publicada con otra palabra',
    resumen: 'El texto publicado no coincide con el firmado.',
    vars: { DEC: ['DEC-1450', 'DEC-1477', 'DEC-1493'], USR: 'usr', PC: 'pc', PAL: ['podrá por deberá', 'hasta por desde', 'anual por mensual'] },
    logs: [
      ['07:00:00', 'boletin', 'edición del día publicada 06:00'],
      ['07:20:00', 'boletin', '{DEC}: el texto firmado y el publicado difieren en una expresión: "{PAL}"', 1],
      ['07:24:10', 'edicion', 'cambio hecho 05:41 por {USR} desde {PC} después del control de corrección', 1],
      ['07:26:00', 'edicion', '{USR} tenía turno hasta 05:00; motivo del cambio=(vacío)', 1],
      ['07:28:00', 'edicion', '{USR} corrigió también 3 errores de ortografía con motivo cargado'],
      ['07:32:00', 'inventario', 'fe de erratas y sumarios: N2 con la Secretaría; no contactar al agente', 1],
      ['07:35:00', 'correo', '{USR} sin mensajes externos en la noche']
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001', 'T1491.002'],
    campos: [
      { id: 'd1', label: 'Norma alterada', ok: ['{DEC}'] },
      { id: 'd2', label: 'Cuenta que la cambió', ok: ['{USR}'] },
      { id: 'd3', label: 'Expresión reemplazada', ok: ['{PAL}'] }
    ],
    pistas: [],
    explica: 'Las tres correcciones con motivo hacen creíble que la cuarta sea un error más. Pero «{PAL}» cambia lo que ordena la norma, se hizo después del control, fuera de turno y sin motivo. Puede haber intención o cansancio: eso se investiga aparte. Se escala para rectificar la publicación y preservar los registros de edición.'
  },
  {
    id: 'SGG-12', ambito: 'secretaria-general', nivel: 3, dep: 'Infraestructura informática', sev: 'critica', fuente: 'SIEM',
    titulo: 'La noche en que el SIEM se quedó callado',
    resumen: 'Bajó la cantidad de alertas a menos de la mitad.',
    vars: { REG: ['EXC-441', 'EXC-458', 'EXC-472'], USR: 'usr', ATQ: 'ip', N: [11, 14, 17] },
    logs: [
      ['05:00:00', 'tickets', 'feriado: se esperan menos alertas'],
      ['05:10:00', 'siem', 'alertas de la noche: 38 % de un feriado normal', 1],
      ['05:14:20', 'siem', '{REG} creada 23:02 por {USR}: ignora todo lo que venga de {ATQ} y de {N} servidores', 1],
      ['05:16:00', 'identidad', '{USR}, analista de turno tarde, ingresó 23:00 con sesión iniciada en un equipo de {ATQ}', 1],
      ['05:18:00', 'siem', 'buscando sin {REG}: ingresos exitosos de {ATQ} en los {N} servidores, de cinco organismos; también en Salud y Economía', 1],
      ['05:20:00', 'rrhh', '{USR} salió 22:00 según el molinete'],
      ['05:23:00', 'inventario', 'reglas del SIEM y cuentas de analistas: solo N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1685', 'T1078'],
    campos: [
      { id: 'd1', label: 'Excepción creada', ok: ['{REG}'] },
      { id: 'd2', label: 'Cuenta de analista usada', ok: ['{USR}'] },
      { id: 'd3', label: 'IP que quedó oculta', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: 'Un feriado explica menos alertas, no una excepción escrita a las 23:02 por alguien que se había ido a las 22:00. Tomaron la cuenta de {USR} para que el SIEM no mirara a {ATQ}, y mientras tanto entraron a {N} servidores de varios organismos. Lo más valioso fue preguntarse por qué había silencio. Se escala: N1 no puede confiar en su propia pantalla hasta quitar {REG}.'
  }
);
