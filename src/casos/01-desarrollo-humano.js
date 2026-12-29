/* Ministerio de Desarrollo Humano (escenarios ficticios) */
CASOS.push(
  {
    id: 'DHU-1', ambito: 'desarrollo-humano', nivel: 1, dep: 'Operativos territoriales', sev: 'alta', fuente: 'Gestión de equipos',
    titulo: 'Una notebook robada volvió a conectarse',
    resumen: 'Un equipo denunciado como robado durante un operativo apareció en línea.',
    vars: { USR: 'usr', PC: 'pc', IP: 'ip', TK: ['INC-3101', 'INC-3144', 'INC-3179'] },
    logs: [
      ['16:10:00', 'tickets', '{TK} robo de {PC} denunciado por {USR} hoy 11:30', 1],
      ['16:12:40', 'inventario', '{PC} disco sin cifrar; copia local de solicitudes de asistencia con DNI', 1],
      ['16:18:05', 'equipos', '{PC} en línea ip={IP} usuario local={USR}', 1],
      ['16:19:30', 'identidad', 'sesión recordada activa usuario={USR} equipo={PC}', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['NA'],
    campos: [{ id: 'equipo', label: 'Equipo robado', ok: ['{PC}'] }, { id: 'ticket', label: 'Ticket de la denuncia', ok: ['{TK}'] }],
    pistas: ['¿Qué información guarda ese equipo y está cifrada?', 'Mirá si todavía queda alguna sesión abierta.'],
    explica: 'El equipo robado tiene datos sin cifrar y una sesión abierta. Se ordena el bloqueo y borrado remoto de {PC} y se revocan las sesiones. Un robo físico también es un incidente de seguridad, aunque no haya una técnica ATT&CK que asignar.'
  },
  {
    id: 'DHU-2', ambito: 'desarrollo-humano', nivel: 2, dep: 'Programas de asistencia', sev: 'alta', fuente: 'Portal',
    titulo: 'Cientos de ingresos fallidos en el portal de beneficiarios',
    resumen: 'El portal muestra muchos intentos de ingreso con CUIL distintos en pocos minutos.',
    vars: { ATQ: 'ip', N: [418, 522, 640], OK: [6, 7, 9] },
    logs: [
      ['06:20:00', 'portal', 'ip={ATQ} intentos={N} cuil_distintos={N} fallidos en 8m agente="python-requests"', 1],
      ['06:28:41', 'portal', 'ip={ATQ} login OK en {OK} cuentas de beneficiarios', 1],
      ['06:31:15', 'portal', 'ip={ATQ} cambio de CBU en 3 cuentas sin segundo factor', 1],
      ['06:33:02', 'pagos', 'próxima liquidación: mañana 05:00. Cambios de CBU en proceso=3'],
      ['06:34:10', 'firewall', '{ATQ} sin otras conexiones a servicios del ministerio']
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1110.004'],
    campos: [
      { id: 'ip', label: 'IP de origen', ok: ['{ATQ}'] },
      { id: 'cuentas', label: 'Cantidad de cuentas a las que entró', ok: ['{OK}'] }
    ],
    pistas: ['No te quedes en los fallos: buscá si alguno terminó bien.', 'Un intento por cada CUIL sugiere claves filtradas de otro sitio.'],
    explica: 'Un intento por cuenta con {N} CUIL distintos es relleno de credenciales: prueban claves filtradas en otros sitios. Entraron en {OK} cuentas y cambiaron tres CBU. Se bloquea {ATQ}, se cierran las sesiones y se avisa a Pagos antes de la liquidación.'
  },
  {
    id: 'DHU-3', ambito: 'desarrollo-humano', nivel: 3, dep: 'Legajos sociales', sev: 'media', fuente: 'Auditoría',
    titulo: 'Consultas a legajos fuera de los casos asignados',
    resumen: 'Un usuario interno consultó legajos sociales que no tiene asignados.',
    vars: { USR: 'usr', PC: 'pc', N: [63, 78, 91], DEST: ['archivo.compartido.example', 'mi-nube.example', 'subir-rapido.example'] },
    logs: [
      ['17:48:02', 'identidad', 'login OK usuario={USR} equipo={PC} mfa=ok'],
      ['17:52:44', 'legajos', 'usuario={USR} consultas={N} casos_asignados=0 incluye=violencia de género motivo=(vacío)', 1],
      ['18:06:31', 'legajos', 'usuario={USR} exporta legajos.xlsx filas={N}', 1],
      ['18:09:12', 'proxy', 'usuario={USR} equipo={PC} PUT https://{DEST}/legajos.xlsx 201', 1],
      ['18:20:00', 'tickets', 'búsqueda por usuario={USR}: sin pedidos ni autorizaciones vigentes', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1567.002', 'T1213'],
    campos: [
      { id: 'cuenta', label: 'Cuenta interna', ok: ['{USR}'] },
      { id: 'destino', label: 'Sitio al que subió el archivo', ok: ['{DEST}'] }
    ],
    pistas: [], explica: 'Una persona del organismo consultó y sacó legajos muy sensibles sin motivo ni autorización. Cuando el posible responsable es un agente, el nivel 1 no bloquea ni lo contacta: preserva la evidencia y escala, porque intervienen Asuntos Jurídicos y Recursos Humanos.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'DHU-4', ambito: 'desarrollo-humano', nivel: 1, dep: 'Comedores comunitarios', sev: 'alta', fuente: 'Correo',
    titulo: 'Un pedido de alimentos con un archivo comprimido',
    resumen: 'El filtro de correo marcó tarde un adjunto que ya se había entregado.',
    vars: { USR: 'usr', PC: 'pc', ATQ: 'ip', F: ['pedido_viandas.exe', 'lista_alimentos.exe', 'remito_comedor.exe'] },
    logs: [
      ['09:05:11', 'correo', "entregado de=proveedor@viandas-sur.example para={USR} asunto='Pedido de la semana' adjunto=pedido.zip"],
      ['09:11:47', 'edr', 'equipo={PC} usuario={USR} proceso={F} padre=explorer.exe firma=ninguna', 1],
      ['09:12:03', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:8443 proceso={F} cada 60 s', 1],
      ['09:20:00', 'tickets', 'sin instalaciones pedidas para {PC}']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1204.002', 'T1566.001'],
    campos: [
      { id: 'd1', label: 'Equipo donde se ejecutó el archivo', ok: ['{PC}'] },
      { id: 'd2', label: 'Programa ejecutado', ok: ['{F}'] }
    ],
    pistas: ['Buscá qué pasó en el equipo después de que llegó el correo.', 'Un programa sin firma que se conecta cada un minuto está esperando órdenes.'],
    explica: 'El adjunto traía {F}, sin firma, que quedó conectado con {ATQ} cada un minuto. Hay un equipo comprometido y el nivel 1 puede aislarlo. Un remito no necesita ejecutarse.'
  },
  {
    id: 'DHU-5', ambito: 'desarrollo-humano', nivel: 1, dep: 'Programas de asistencia', sev: 'media', fuente: 'Identidad',
    titulo: 'Diez contraseñas mal escritas al empezar el día',
    resumen: 'Una cuenta acumuló fallos de ingreso y quedó bloqueada.',
    vars: { USR: 'usr', PC: 'pc', TK: ['INC-4410', 'INC-4437', 'INC-4462'] },
    logs: [
      ['08:01:10', 'identidad', 'login FALLÓ usuario={USR} equipo={PC} intentos=10 en 3m motivo=clave vencida', 1],
      ['08:04:30', 'identidad', 'cuenta {USR} bloqueada por intentos'],
      ['08:09:15', 'tickets', '{TK} abierto por {USR}: volvió de licencia y no recuerda la clave. Identidad verificada en persona', 1],
      ['08:16:40', 'identidad', 'clave restablecida para {USR}; login OK equipo={PC} mfa=ok', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Cuenta bloqueada', ok: ['{USR}'] },
      { id: 'd2', label: 'Ticket que lo explica', ok: ['{TK}'] }
    ],
    pistas: ['Mirá desde qué equipo se hicieron los intentos.', 'Soporte pudo haber hablado con la persona: revisá los tickets.'],
    explica: 'Los fallos ocurrieron, pero los hizo la propia persona desde su equipo habitual, al volver de una licencia. {TK} lo confirma con identidad verificada en persona. Es benigno: la regla contó bien.'
  },
  {
    id: 'DHU-6', ambito: 'desarrollo-humano', nivel: 2, dep: 'Tarjeta alimentaria', sev: 'alta', fuente: 'Portal',
    titulo: 'Cuarenta domicilios cambiados en una tarde',
    resumen: 'Una cuenta interna modificó muchos domicilios de entrega en poco tiempo.',
    vars: { USR: 'usr', PC: 'pc', ATQ: 'ip', CP: ['Pasaje Tehuelche 1180', 'Los Álamos 455', 'Ruta 25 km 8'] },
    logs: [
      ['14:02:00', 'inventario', '{USR} trabaja siempre desde {PC}, sin acceso remoto asignado', 1],
      ['14:21:33', 'identidad', 'login OK usuario={USR} ip={ATQ} equipo=desconocido mfa=código por SMS', 1],
      ['14:29:10', 'tarjetas', 'usuario={USR} ip={ATQ} cambia domicilio de entrega en 40 tarjetas, todas a "{CP}"', 1],
      ['14:31:55', 'identidad', 'usuario={USR} equipo={PC} sesión abierta en simultáneo'],
      ['14:40:00', 'tickets', '{USR} informa que perdió la señal del celular a las 14:00']
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'organismo', mitre: ['T1078', 'T1111'],
    campos: [
      { id: 'd1', label: 'Cuenta usada', ok: ['{USR}'] },
      { id: 'd2', label: 'IP desde donde entró el atacante', ok: ['{ATQ}'] }
    ],
    pistas: ['Compará los dos lugares desde los que se usó la cuenta.', 'El celular sin señal y el código por SMS están relacionados.'],
    explica: 'Le duplicaron el chip a {USR}: perdió la señal y el código por SMS le llegó a otra persona. Desde {ATQ} desviaron 40 tarjetas a un mismo domicilio. Se bloquea la cuenta, se cierran las sesiones y se pide revertir los cambios.'
  },
  {
    id: 'DHU-7', ambito: 'desarrollo-humano', nivel: 2, dep: 'Legajos sociales', sev: 'alta', fuente: 'DLP',
    titulo: 'Trescientos documentos de identidad hacia afuera',
    resumen: 'El control de salida de datos detectó números de DNI en un envío web.',
    vars: { USR: 'usr', EX: ['EX-2026-3308', 'EX-2026-3371', 'EX-2026-3425'], N: [312, 340, 298] },
    logs: [
      ['10:12:05', 'dlp', 'usuario={USR} envío web patrón=8 dígitos coincidencias={N} destino=mapas.athena.example', 1],
      ['10:12:06', 'dlp', 'muestra: "Lat 43300125 Lon 65102233" "Lat 43300871 Lon 65104410"', 1],
      ['10:14:20', 'proxy', 'usuario={USR} PUT https://mapas.athena.example/capas/{EX} 201'],
      ['10:16:00', 'inventario', 'mapas.athena.example es el sistema provincial de mapas; {EX} contiene coordenadas de recorridos, sin personas', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Expediente de la capa enviada', ok: ['{EX}'] },
      { id: 'd2', label: 'Cantidad de coincidencias', ok: ['{N}'] }
    ],
    pistas: ['Leé la muestra: ¿son documentos de identidad?', 'Ocho dígitos seguidos pueden representar otra cosa.'],
    explica: 'Los números de ocho dígitos son coordenadas sin punto decimal, no documentos. La capa {EX} fue al sistema de mapas propio y no incluye personas. La regla se equivocó. Conviene que exija la palabra DNI cerca del número.'
  },
  {
    id: 'DHU-8', ambito: 'desarrollo-humano', nivel: 2, dep: 'Hogares y residencias', sev: 'media', fuente: 'Mensajería',
    titulo: 'La directora pide un favor por mensaje',
    resumen: 'Una empleada consultó por un mensaje de su directora desde un número nuevo.',
    vars: { USR: 'usr', TEL: ['280-555-0142', '280-555-0177', '280-555-0119'], MON: [480000, 615000, 530000] },
    logs: [
      ['11:02:10', 'mensajeria', 'número={TEL} foto de perfil=directora del área mensaje="Cambié de número. Necesito que pagues {MON} hoy, después te lo devuelven"', 1],
      ['11:09:44', 'reportes', '{USR} reporta el mensaje: no respondió'],
      ['11:18:00', 'mensajeria', 'número={TEL} mismo texto enviado a 9 empleados; 2 respondieron y 1 transfirió {MON}', 1],
      ['11:25:00', 'tickets', 'la directora confirma por teléfono interno que no cambió de número', 1],
      ['11:30:00', 'inventario', 'el freno de una transferencia lo pide N2 con Tesorería al banco', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1684.001', 'T1566.003'],
    campos: [
      { id: 'd1', label: 'Número que se hace pasar por la directora', ok: ['{TEL}'] },
      { id: 'd2', label: 'Monto transferido', ok: ['{MON}'] }
    ],
    pistas: ['Quien reportó no cayó, pero no fue la única persona contactada.', 'Hay plata en camino: fijate quién puede pedir que la frenen.'],
    explica: 'Usaron la foto de la directora desde {TEL} y una persona ya transfirió {MON}. No hay cuenta ni equipo que aislar. El tiempo importa porque el freno del pago depende de N2 y Tesorería: se escala de inmediato.'
  },
  {
    id: 'DHU-9', ambito: 'desarrollo-humano', nivel: 3, dep: 'Programas de asistencia', sev: 'media', fuente: 'Auditoría',
    titulo: 'Altas aprobadas después de hora',
    resumen: 'Se aprobaron beneficios fuera del horario habitual del área.',
    vars: { USR: 'usr', PC: 'pc', LT: ['LOTE-218', 'LOTE-233', 'LOTE-247'], N: [27, 31, 24] },
    logs: [
      ['18:40:00', 'tickets', 'operativo de fin de mes: {USR} autorizado a aprobar hasta las 22:00 en {PC}'],
      ['19:12:20', 'identidad', 'login OK usuario={USR} equipo={PC} mfa=ok'],
      ['19:30:41', 'beneficios', 'usuario={USR} aprueba {LT} casos={N} documentación adjunta=0', 1],
      ['19:31:02', 'beneficios', '{LT} casos={N}: 19 titulares con la misma cuenta bancaria', 1],
      ['19:40:00', 'inventario', '{USR} carga solicitudes; no puede aprobar lo que cargó', 1],
      ['19:42:15', 'beneficios', '{LT} cargado por {USR} a las 15:20', 1],
      ['19:50:00', 'beneficios', '{LT} pago programado para mañana 06:00']
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'organismo', mitre: ['T1565.001', 'T1657'],
    campos: [
      { id: 'd1', label: 'Cuenta que aprobó el lote', ok: ['{USR}'] },
      { id: 'd2', label: 'Lote observado', ok: ['{LT}'] },
      { id: 'd3', label: 'Casos del lote', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'El permiso cubre la hora y el equipo, no aprobar lo que la misma persona cargó. {LT} tiene {N} casos sin documentación y 19 cobran en la misma cuenta. Puede haber una persona del organismo involucrada y un pago que sale a las 06:00: se escala sin contactarla para que N2 retenga el lote.'
  },
  {
    id: 'DHU-10', ambito: 'desarrollo-humano', nivel: 3, dep: 'Operativos territoriales', sev: 'alta', fuente: 'Red',
    titulo: 'Doce tabletas aparecen en otra ciudad',
    resumen: 'Los equipos de campo se conectaron desde una red que no está registrada.',
    vars: { NT: ['NOTA-2281', 'NOTA-2307', 'NOTA-2339'], IP: 'ip', CA: ['Gaiman', 'Dolavon', 'Gobernador Costa'] },
    logs: [
      ['07:50:00', 'equipos', '12 tabletas DHU-CAMPO conectadas desde ip={IP} red no registrada', 1],
      ['07:51:30', 'equipos', 'certificados=válidos cifrado=activo versión=al día en las 12'],
      ['08:02:00', 'identidad', '12 sesiones mfa=ok usuarios=equipo territorial'],
      ['08:10:00', 'inventario', '{IP} pertenece al enlace de la escuela sede del operativo en {CA}', 1],
      ['08:12:20', 'tickets', '{NT} operativo en {CA}, hoy 07:00 a 19:00, 12 tabletas DHU-CAMPO, equipo territorial completo', 1],
      ['08:30:00', 'legajos', 'altas=14 consultas=14 motivo=operativo']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Nota que autoriza el operativo', ok: ['{NT}'] },
      { id: 'd2', label: 'Localidad del operativo', ok: ['{CA}'] },
      { id: 'd3', label: 'IP de la red usada', ok: ['{IP}'] }
    ],
    pistas: [],
    explica: 'Los equipos se movieron de verdad. {NT} coincide en lugar, horario, personas y cantidad de tabletas, y la dirección {IP} es de la escuela sede. Cada consulta tiene su alta. Es benigno. Faltó registrar la red antes del operativo.'
  },
  {
    id: 'DHU-11', ambito: 'desarrollo-humano', nivel: 3, dep: 'Línea de violencia de género', sev: 'critica', fuente: 'Base de datos',
    titulo: 'Una consulta que no pasó por el sistema',
    resumen: 'La base de casos recibió una lectura directa.',
    vars: { USR: 'usr', PC: 'pc', SRV: ['SRV-INFORMES', 'SRV-REPORTES', 'SRV-TABLEROS'], N: [418, 506, 467] },
    logs: [
      ['02:10:00', 'inventario', 'la base de casos se lee solo desde la aplicación de guardia y el proceso de respaldo de las 02:00'],
      ['02:14:32', 'respaldo', 'copia nocturna terminada OK'],
      ['02:47:05', 'base', 'origen={SRV} usuario=lectura_informes SELECT casos_proteccion filas={N} columnas=domicilio,teléfono', 1],
      ['02:47:50', 'edr', 'equipo={SRV} archivo casos.csv creado por=cmd.exe sesión remota desde {PC}', 1],
      ['02:49:10', 'identidad', '{PC} usuario={USR} sesión iniciada 02:31 mfa=ok', 1],
      ['02:55:00', 'tickets', 'sin tareas programadas en {SRV}; {USR} está de vacaciones', 1],
      ['03:00:00', 'inventario', '{SRV} publica los informes de todos los organismos: N1 no puede aislarlo', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: true, rep: 'provincia', mitre: ['T1213', 'T1078'],
    campos: [
      { id: 'd1', label: 'Servidor desde donde se leyó la base', ok: ['{SRV}'] },
      { id: 'd2', label: 'Equipo que abrió la sesión remota', ok: ['{PC}'] },
      { id: 'd3', label: 'Registros leídos', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'El respaldo había terminado: la lectura de las 02:47 es otra cosa. Alguien usó {PC} con la cuenta de una persona de vacaciones, saltó a {SRV} y copió domicilios de {N} personas en riesgo. {SRV} lo usan todos los organismos y N1 no puede aislarlo. Se escala como urgente, porque hay personas que proteger hoy.'
  },
  {
    id: 'DHU-12', ambito: 'desarrollo-humano', nivel: 3, dep: 'Registro de proveedores sociales', sev: 'alta', fuente: 'SIEM',
    titulo: 'Una alerta cerrada que vuelve a abrirse',
    resumen: 'Tres alertas menores del mismo servidor se cerraron esta semana por separado.',
    vars: { ATQ: 'ip', OTR: 'ip', SV: ['svc_padron', 'svc_viandas', 'svc_turnos'], F: ['ayuda.aspx', 'estilo.aspx', 'fecha.aspx'] },
    logs: [
      ['09:00:00', 'tickets', 'lunes: "escaneo externo", cerrado como bloqueado, origen {OTR}'],
      ['09:01:00', 'tickets', 'martes: "error 500 en el portal", cerrado como falla de la aplicación'],
      ['09:02:00', 'tickets', 'miércoles: "cuenta de servicio con clave vieja", cerrado como pendiente'],
      ['10:11:40', 'web', '{ATQ} POST /portal/{F} 200 agente=curl; archivo creado el martes 23:58', 1],
      ['10:12:02', 'edr', 'equipo=SRV-SOCIAL usuario={SV} proceso=cmd.exe padre=w3wp.exe', 1],
      ['10:13:30', 'identidad', '{SV} login OK en SRV-ARCHIVOS y SRV-NOMINA tipo=red', 1],
      ['10:15:00', 'inventario', 'SRV-SOCIAL tiene reemplazo listo y N1 puede aislarlo; {SV} no es crítica', 1],
      ['10:18:00', 'dlp', 'sin salidas de datos registradas desde SRV-ARCHIVOS ni SRV-NOMINA']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1505.003', 'T1190'],
    campos: [
      { id: 'd1', label: 'Archivo que recibe las órdenes', ok: ['{F}'] },
      { id: 'd2', label: 'Cuenta de servicio usada para moverse', ok: ['{SV}'] },
      { id: 'd3', label: 'IP que envía las órdenes', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: 'Las tres alertas eran una sola historia. El martes, detrás del error 500, dejaron {F}, y hoy {ATQ} lo usa para ejecutar comandos y moverse con {SV}. El escaneo de {OTR} no prueba nada por sí solo. Hay reemplazo y la cuenta no es crítica: se aísla SRV-SOCIAL y se bloquea {SV} antes de que salgan datos.'
  }
);
