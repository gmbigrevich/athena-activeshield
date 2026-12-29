/* Ministerio de Seguridad y Justicia (escenarios ficticios) */
CASOS.push(
  {
    id: 'SEG-1', ambito: 'seguridad', nivel: 1, dep: 'Defensa Civil', sev: 'media', fuente: 'Correo',
    titulo: 'Miles de correos en diez minutos',
    resumen: 'La cuenta de alertas a la población superó por mucho su volumen habitual de envíos.',
    vars: { N: [5200, 6400, 7100], AV: ['AVISO-088', 'AVISO-093', 'AVISO-101'], USR: 'usr' },
    logs: [
      ['06:40:00', 'correo', "cuenta=alertas enviados={N} asunto='Alerta por viento: {AV}'", 1],
      ['06:41:10', 'identidad', 'cuenta=alertas operador={USR} equipo=CONSOLA-DC01 mfa=ok', 1],
      ['06:42:00', 'tickets', '{AV} alerta por viento fuerte, envío masivo autorizado operador={USR} hoy 06:30', 1],
      ['06:44:00', 'correo', 'destinatarios=lista oficial de suscriptores; enlaces=0 adjuntos=0', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'aviso', label: 'Aviso que lo autoriza', ok: ['{AV}'] }, { id: 'operador', label: 'Operador que lo envió', ok: ['{USR}'] }],
    pistas: ['¿Quién operaba la cuenta y desde qué equipo?', 'Buscá el aviso que motivó el envío.'],
    explica: 'El pico es real y está previsto: {USR} difundió {AV} desde la consola oficial y a la lista oficial. Bloquear la cuenta habría cortado una alerta a la población. Se cierra y se propone una excepción para emergencias.'
  },
  {
    id: 'SEG-2', ambito: 'seguridad', nivel: 2, dep: 'Agencia Provincial de Seguridad Vial', sev: 'alta', fuente: 'EDR',
    titulo: 'Control remoto en el puesto de licencias',
    resumen: 'Se instaló un programa de asistencia remota que no está en la lista autorizada.',
    vars: { USR: 'usr', PC: 'pc', ATQ: 'ip', APP: ['SoporteYa.exe', 'AyudaDirecta.exe', 'RemotoFacil.exe'] },
    logs: [
      ['12:04:00', 'telefonía', 'llamada externa de 14 min al interno de {USR}'],
      ['12:09:31', 'edr', 'equipo={PC} usuario={USR} instala {APP} descargado del navegador', 1],
      ['12:11:02', 'edr', 'equipo={PC} {APP} sesión entrante ip={ATQ} control=total', 1],
      ['12:15:47', 'licencias', 'equipo={PC} usuario={USR} exporta padrón de conductores filas=3100', 1],
      ['12:17:00', 'tickets', 'sin pedidos de soporte para {PC}; soporte oficial no usa {APP}', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1219'],
    campos: [{ id: 'app', label: 'Programa instalado', ok: ['{APP}'] }, { id: 'ip', label: 'IP que tomó el control', ok: ['{ATQ}'] }],
    pistas: ['¿El soporte oficial tenía un pedido abierto?', 'Mirá qué se hizo con la sesión remota abierta.'],
    explica: 'Un falso técnico convenció por teléfono a {USR} de instalar {APP} y exportó datos de conductores. La persona fue engañada, no es sospechosa: se aísla {PC} y se la acompaña para reconstruir lo ocurrido.'
  },
  {
    id: 'SEG-3', ambito: 'seguridad', nivel: 3, dep: 'Videovigilancia', sev: 'alta', fuente: 'DNS',
    titulo: 'Posible túnel DNS desde las cámaras',
    resumen: 'La regla detectó miles de consultas DNS con subdominios largos y aleatorios.',
    vars: { EQ: ['NVR-CENTRO', 'NVR-COSTANERA', 'NVR-TERMINAL'], N: [4120, 5230, 6015] },
    logs: [
      ['12:00:00', 'dns', 'origen={EQ} consultas={N} patrón=[32 hex].rep.nubefirma.example', 1],
      ['12:01:15', 'dns', 'respuestas tipo A de 4 bytes, siempre 127.0.0.x; sin TXT ni NULL', 1],
      ['12:02:00', 'inventario', '{EQ} antivirus NubeFirma: consulta la reputación de cada archivo por DNS a rep.nubefirma.example', 1],
      ['12:03:40', 'edr', 'equipo={EQ} proceso que consulta=nfagent.exe firma=válida', 1],
      ['12:05:00', 'firewall', '{EQ} sin conexiones salientes fuera de la línea base']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'equipo', label: 'Equipo de origen', ok: ['{EQ}'] },
      { id: 'proceso', label: 'Proceso que hace las consultas', ok: ['nfagent.exe'] }
    ],
    pistas: [], explica: 'Los 32 caracteres son hashes de archivos: el antivirus pregunta su reputación por DNS. Las respuestas de 4 bytes no sirven para sacar ni traer datos. La regla dijo «túnel» y no lo hay: falso positivo, con propuesta de excluir rep.nubefirma.example para ese proceso.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'SEG-4', ambito: 'seguridad', nivel: 1, dep: 'Licencias de conducir', sev: 'alta', fuente: 'Identidad',
    titulo: 'Una cuenta trabaja sin su dueño',
    resumen: 'Se usó la cuenta de un empleado mientras estaba de vacaciones.',
    vars: { USR: 'usr', ATQ: 'ip', N: [14, 19, 23] },
    logs: [
      ['11:00:00', 'rrhh', '{USR} de vacaciones hasta el lunes, sin tareas remotas', 1],
      ['11:05:21', 'identidad', 'login OK usuario={USR} ip={ATQ} pais=desconocido mfa=no_requerido', 1],
      ['11:12:40', 'licencias', 'usuario={USR} consulta {N} fichas de conductores con domicilio', 1],
      ['11:20:00', 'tickets', 'sin pedidos a nombre de {USR}']
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1078'],
    campos: [
      { id: 'd1', label: 'Cuenta usada', ok: ['{USR}'] },
      { id: 'd2', label: 'Fichas consultadas', ok: ['{N}'] }
    ],
    pistas: ['¿La persona debería estar conectada?', 'Mirá qué hizo la cuenta después de entrar.'],
    explica: '{USR} está de vacaciones y alguien entró con su cuenta desde {ATQ} para ver {N} fichas. Se bloquea la cuenta y se cierran las sesiones.'
  },
  {
    id: 'SEG-5', ambito: 'seguridad', nivel: 1, dep: 'Defensa Civil', sev: 'media', fuente: 'Red',
    titulo: 'Antenas nuevas en plena emergencia',
    resumen: 'Aparecieron equipos de red que no estaban en el inventario.',
    vars: { OP: ['OPER-12', 'OPER-17', 'OPER-23'], N: [4, 5, 6] },
    logs: [
      ['07:10:00', 'red', '{N} antenas nuevas conectadas, placas del mismo fabricante', 1],
      ['07:15:00', 'tickets', '{OP} emergencia climática: Defensa Civil instala {N} antenas entre 06:00 y 09:00', 1],
      ['07:18:00', 'inventario', 'las {N} placas coinciden con el depósito de Defensa Civil', 1],
      ['07:25:00', 'red', 'tráfico: radio y mapas, sin accesos a otras redes']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Operativo que lo autoriza', ok: ['{OP}'] },
      { id: 'd2', label: 'Antenas instaladas', ok: ['{N}'] }
    ],
    pistas: ['En una emergencia se instalan equipos rápido: buscá el operativo.', 'Compará la cantidad y las placas.'],
    explica: 'Las antenas son nuevas de verdad, y {OP} las autoriza: misma cantidad, mismo horario y placas del depósito propio. Benigno. Queda pendiente cargarlas en el inventario.'
  },
  {
    id: 'SEG-6', ambito: 'seguridad', nivel: 2, dep: 'Videovigilancia', sev: 'alta', fuente: 'Red',
    titulo: 'Un grabador de cámaras que envía de más',
    resumen: 'Un grabador de video superó su tráfico habitual.',
    vars: { NVR: ['NVR-07', 'NVR-12', 'NVR-19'], ATQ: 'ip', GB: [38, 45, 52] },
    logs: [
      ['03:10:00', 'inventario', '{NVR} envía solo al centro de monitoreo 10.40.30.5', 1],
      ['03:22:15', 'firewall', '{NVR} -> {ATQ}:554 PERMITIDO bytes_salida={GB}GB en 5h', 1],
      ['03:25:00', 'nvr', '{NVR} login OK usuario=admin clave=de fábrica origen={ATQ}', 1],
      ['03:30:00', 'nvr', 'grabación local activa, sin cortes'],
      ['03:33:00', 'inventario', 'N1 puede bloquear la salida a Internet de {NVR}; la grabación sigue local', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1078.001', 'T1125'],
    campos: [
      { id: 'd1', label: 'Grabador afectado', ok: ['{NVR}'] },
      { id: 'd2', label: 'IP que recibe el video', ok: ['{ATQ}'] }
    ],
    pistas: ['¿Con qué usuario entraron al grabador?', 'Fijate si se puede cortar la salida sin perder la grabación.'],
    explica: '{NVR} conservaba la clave de fábrica y desde {ATQ} están mirando las cámaras: ya salieron {GB} GB de video de personas. Se corta la salida a Internet y se cambia la clave. La grabación local sigue funcionando.'
  },
  {
    id: 'SEG-7', ambito: 'seguridad', nivel: 2, dep: 'Servicio penitenciario', sev: 'media', fuente: 'Auditoría',
    titulo: 'Un traslado que cambió de fecha tres veces',
    resumen: 'Una misma orden se modificó en forma repetida.',
    vars: { ORD: ['TRAS-2210', 'TRAS-2254', 'TRAS-2291'], USR: 'usr', OF: ['OF-JUD-330', 'OF-JUD-347', 'OF-JUD-361'] },
    logs: [
      ['09:10:00', 'traslados', '{ORD} fecha modificada 3 veces en 2 días por {USR}', 1],
      ['09:12:00', 'tickets', '{OF} primer cambio, por pedido del juzgado', 1],
      ['09:13:00', 'tickets', 'ampliaciones de {OF}: segundo y tercer cambio, por clima y por turno médico', 1],
      ['09:15:00', 'traslados', 'cada cambio de {ORD} cita su oficio y tiene doble firma', 1],
      ['09:20:00', 'identidad', '{USR} equipo habitual, horario laboral']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Orden modificada', ok: ['{ORD}'] },
      { id: 'd2', label: 'Oficio que lo respalda', ok: ['{OF}'] }
    ],
    pistas: ['Contá los cambios y contá los respaldos.', '¿Alguien más tuvo que aprobar cada cambio?'],
    explica: 'Los tres cambios de {ORD} existieron y cada uno tiene su oficio y doble firma. {OF} y sus ampliaciones los explican. Es benigno: repetir un cambio no lo vuelve irregular.'
  },
  {
    id: 'SEG-8', ambito: 'seguridad', nivel: 2, dep: 'Agencia Provincial de Seguridad Vial', sev: 'alta', fuente: 'Auditoría',
    titulo: 'Multas que desaparecen de a una',
    resumen: 'Bajó la cantidad de infracciones pendientes sin que se registraran pagos.',
    vars: { USR: 'usr', PC: 'pc', N: [33, 41, 37], DOM: ['ZZ-120-ZA', 'ZZ-884-ZB', 'ZZ-305-ZC'] },
    logs: [
      ['17:00:00', 'multas', 'usuario={USR} equipo={PC} anula {N} infracciones en 11 días, motivo="error de carga"', 1],
      ['17:02:00', 'multas', 'fotos de las {N} infracciones: patente legible y correcta', 1],
      ['17:05:00', 'multas', '9 de las {N} son del vehículo {DOM}', 1],
      ['17:10:00', 'inventario', 'las anulaciones requieren un segundo revisor; {USR} aprobó como revisor con otra cuenta de su área', 1],
      ['17:15:00', 'inventario', 'posible falta de un agente: preservar y dar intervención a N2']
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001'],
    campos: [
      { id: 'd1', label: 'Cuenta que anuló', ok: ['{USR}'] },
      { id: 'd2', label: 'Patente más beneficiada', ok: ['{DOM}'] }
    ],
    pistas: ['El motivo dice «error de carga»: ¿las fotos lo confirman?', 'Fijate quién hizo la segunda revisión.'],
    explica: 'Las fotos muestran que no había errores. {USR} anuló {N} multas, nueve del vehículo {DOM}, y se aprobó a sí mismo con otra cuenta. Es una posible conducta interna: no se bloquea ni se le avisa, se preservan los registros y se escala.'
  },
  {
    id: 'SEG-9', ambito: 'seguridad', nivel: 3, dep: 'Defensa Civil', sev: 'critica', fuente: 'Mensajería',
    titulo: 'Una alerta de evacuación que nadie redactó',
    resumen: 'Salió un mensaje masivo de emergencia por el canal oficial.',
    vars: { MSG: ['ALR-551', 'ALR-567', 'ALR-583'], USR: 'usr', ATQ: 'ip', LOC: ['Rawson', 'Playa Unión', 'Puerto Pirámides'] },
    logs: [
      ['21:00:00', 'meteorologia', 'sin alertas vigentes para la zona'],
      ['21:04:10', 'alertas', '{MSG} "Evacuar {LOC} ahora" enviada a 18000 teléfonos por {USR}', 1],
      ['21:04:40', 'identidad', '{USR} sesión iniciada desde ip={ATQ} 20:58 mfa=aprobado tras 14 pedidos', 1],
      ['21:06:00', 'alertas', 'borrador de simulacro {LOC} guardado la semana pasada con texto parecido'],
      ['21:09:00', 'tickets', 'simulacro de {LOC}: previsto para el mes próximo, sin envíos hoy', 1],
      ['21:10:30', 'alertas', '{USR} prepara otro mensaje para otros organismos: Salud y Educación', 1],
      ['21:12:00', 'inventario', 'el canal de alertas es crítico: lo suspende N2 con la jefatura de guardia', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1621', 'T1078'],
    campos: [
      { id: 'd1', label: 'Mensaje falso enviado', ok: ['{MSG}'] },
      { id: 'd2', label: 'Cuenta usada', ok: ['{USR}'] },
      { id: 'd3', label: 'IP desde donde se envió', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: 'Hay un simulacro parecido, pero es el mes próximo. A {USR} lo cansaron con 14 pedidos de aprobación y desde {ATQ} mandaron una evacuación falsa. Ya preparan otra para más organismos. El canal es crítico y no lo corta N1: se escala por teléfono, y hace falta desmentir el mensaje ya.'
  },
  {
    id: 'SEG-10', ambito: 'seguridad', nivel: 3, dep: 'Licencias de conducir', sev: 'alta', fuente: 'DLP',
    titulo: 'Un archivo de conductores viaja a la Nación',
    resumen: 'Salieron datos personales en gran cantidad hacia un sistema externo.',
    vars: { LOT: ['ENV-0912', 'ENV-0934', 'ENV-0958'], IP: 'ip', N: [18240, 19105, 17688] },
    logs: [
      ['02:00:12', 'dlp', 'SRV-LICENCIAS envía {LOT} registros={N} con DNI y foto a {IP}', 1],
      ['02:01:00', 'firewall', 'destino {IP}:443 certificado válido "Registro Nacional de Licencias (simulado)"', 1],
      ['02:05:00', 'inventario', '{IP} es el destino registrado del intercambio nocturno con el sistema nacional', 1],
      ['02:06:00', 'tickets', 'convenio vigente: envío diario 02:00, licencias renovadas en el mes, cifrado', 1],
      ['02:07:30', 'licencias', 'renovadas en el mes: {N}'],
      ['02:10:00', 'dlp', 'el envío de ayer tuvo 610 registros'],
      ['02:12:00', 'tickets', 'cambio aprobado: primer día del mes se envía el consolidado completo', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Envío observado', ok: ['{LOT}'] },
      { id: 'd2', label: 'Registros enviados', ok: ['{N}'] },
      { id: 'd3', label: 'Dirección de destino', ok: ['{IP}'] }
    ],
    pistas: [],
    explica: 'La diferencia con ayer llama la atención, pero hoy corresponde el consolidado mensual y las renovaciones del mes son justo {N}. Destino, horario, cifrado y contenido están en el convenio. Los datos salieron con autorización: benigno.'
  },
  {
    id: 'SEG-11', ambito: 'seguridad', nivel: 3, dep: 'Investigaciones', sev: 'media', fuente: 'Auditoría',
    titulo: 'Una búsqueda sin número de causa',
    resumen: 'Se consultó varias veces a una misma persona en la base de antecedentes.',
    vars: { USR: 'usr', PER: ['PERS-4410', 'PERS-4452', 'PERS-4497'], CAU: ['CAUSA-812', 'CAUSA-839', 'CAUSA-857'] },
    logs: [
      ['18:00:00', 'antecedentes', 'toda consulta exige una causa abierta asignada', 1],
      ['18:10:22', 'antecedentes', 'usuario={USR} consulta {PER} 11 veces en 3 semanas citando {CAU}', 1],
      ['18:12:00', 'causas', '{CAU} asignada a {USR}, sobre robo de ganado; {PER} no figura en la causa', 1],
      ['18:15:00', 'antecedentes', '{USR} hizo 64 consultas más, todas con causa correcta'],
      ['18:20:00', 'tickets', '{PER} pidió ayer medidas de protección contra {USR}', 1],
      ['18:22:00', 'inventario', 'posible falta de un agente: no bloquear ni contactar; N2 con Asuntos Internos', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1213'],
    campos: [
      { id: 'd1', label: 'Cuenta que consultó', ok: ['{USR}'] },
      { id: 'd2', label: 'Persona consultada', ok: ['{PER}'] },
      { id: 'd3', label: 'Causa citada sin relación', ok: ['{CAU}'] }
    ],
    pistas: [],
    explica: 'El acceso es válido y la causa existe, pero {CAU} no tiene relación con {PER}. Esa persona pidió protección contra {USR}. Es un uso personal de una base muy sensible, con alguien en riesgo. Se escala con prioridad y sin avisar al agente.'
  },
  {
    id: 'SEG-12', ambito: 'seguridad', nivel: 3, dep: 'Videovigilancia', sev: 'critica', fuente: 'SIEM',
    titulo: 'Las cámaras muestran una calle vacía',
    resumen: 'Dos cámaras repiten la misma imagen y el sistema las informa como sanas.',
    vars: { CAM: ['CAM-Centro-18', 'CAM-Costanera-07', 'CAM-Terminal-11'], SRV: ['SRV-VIDEO02', 'SRV-VIDEO04'], USR: 'usr', ATQ: 'ip' },
    logs: [
      ['23:00:00', 'tickets', 'mantenimiento de fibra en la zona hasta las 22:00, terminado'],
      ['23:05:40', 'video', '{CAM} y una vecina envían cuadros idénticos desde 22:41', 1],
      ['23:06:00', 'monitoreo', '{CAM} estado=OK, 25 cuadros por segundo'],
      ['23:09:12', 'video', '{SRV} reproduce un archivo grabado en lugar de la señal de {CAM}', 1],
      ['23:11:30', 'identidad', '{SRV} sesión remota de {USR} desde ip={ATQ} iniciada 22:38', 1],
      ['23:15:00', 'comisaria', 'robo informado frente a {CAM} a las 22:50'],
      ['23:17:00', 'inventario', '{SRV} atiende 60 cámaras de emergencia: no se aísla sin N2 y el centro de monitoreo', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.003', 'T1078'],
    campos: [
      { id: 'd1', label: 'Cámara reemplazada', ok: ['{CAM}'] },
      { id: 'd2', label: 'Servidor manipulado', ok: ['{SRV}'] },
      { id: 'd3', label: 'Cuenta usada', ok: ['{USR}'] }
    ],
    pistas: [],
    explica: 'El sistema dice «OK» porque recibe imágenes, pero son grabadas. Alguien entró a {SRV} con la cuenta de {USR} y tapó {CAM} mientras ocurría un robo. Aislar el servidor apagaría 60 cámaras, por eso se escala. Hay que preservar el video y los accesos como evidencia.'
  }
);
