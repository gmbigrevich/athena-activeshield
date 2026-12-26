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
