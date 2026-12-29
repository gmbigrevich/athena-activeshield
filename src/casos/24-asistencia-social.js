/* Instituto de Asistencia Social (Lotería del Chubut) (escenarios ficticios) */
CASOS.push(
  {
    id: 'IAS-1', ambito: 'asistencia-social', nivel: 1, dep: 'Sorteos en línea', sev: 'media', fuente: 'Monitoreo web',
    titulo: 'Una avalancha de pedidos durante el sorteo',
    resumen: 'El sitio de resultados recibió un volumen enorme de tráfico inválido.',
    vars: { N: ['1,8', '2,4', '3,1'], RED: ['botnet-Kora', 'botnet-Lince', 'botnet-Tero'] },
    logs: [
      ['21:00:00', 'monitoreo', 'tráfico={N} millones de pedidos por minuto, sin navegador, origen={RED}', 1],
      ['21:00:20', 'proveedor', 'mitigación automática activa: descartado 100% del tráfico de {RED}', 1],
      ['21:05:00', 'monitoreo', 'sitio disponible, respuesta normal, errores=0', 1],
      ['21:30:00', 'proveedor', 'fin del ataque; sin otros eventos asociados a {RED}', 1]
    ],
    veredicto: 'vp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['T1498'],
    campos: [{ id: 'red', label: 'Red atacante', ok: ['{RED}'] }, { id: 'trafico', label: 'Millones de pedidos por minuto', ok: ['{N}'] }],
    pistas: ['¿Son personas o programas?', '¿El servicio llegó a caerse?'],
    explica: 'Fue un ataque de denegación de servicio real, y la mitigación lo absorbió sin afectar el sitio. Verdadero positivo sin efecto: se cierra y se documenta en el registro semanal. La diferencia con un pico de público es que aquí no hay navegadores ni recorrido por páginas.'
  },
  {
    id: 'IAS-2', ambito: 'asistencia-social', nivel: 2, dep: 'Red de agencias', sev: 'media', fuente: 'Portal',
    titulo: 'Una dirección consulta boletas sin descanso',
    resumen: 'La regla antirrobots marcó una dirección que consulta sin descanso.',
    vars: { IP: 'ip', N: [240, 285, 330], AG: ['RED-SUR', 'RED-VALLE', 'RED-COSTA'] },
    logs: [
      ['20:10:00', 'portal', 'regla=robot ip={IP} consultas={N} en 10 min', 1],
      ['20:12:00', 'inventario', '{IP} salida única a Internet de {AG}, 46 agencias', 1],
      ['20:13:00', 'portal', 'las {N} consultas vienen de 46 terminales con usuario propio, unas 6 cada una', 1],
      ['20:14:00', 'agenda', 'sorteo a las 21:00; las consultas suben siempre a esta hora']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'red', label: 'Red de agencias', ok: ['{AG}'] }, { id: 'ip', label: 'IP marcada', ok: ['{IP}'] }],
    pistas: ['Una misma IP puede ser mucha gente.', 'Dividí las consultas por la cantidad de terminales.'],
    explica: 'No hay ningún robot: 46 agencias comparten la salida {IP} y cada una consulta lo normal. Falso positivo. La regla debería contar por terminal y no por dirección.'
  },
  {
    id: 'IAS-3', ambito: 'asistencia-social', nivel: 3, dep: 'Control de juego', sev: 'alta', fuente: 'Auditoría',
    titulo: 'Una apuesta que conocía el resultado',
    resumen: 'El control posterior detectó apuestas ganadoras con horarios extraños.',
    vars: { TER: ['TERM-0418', 'TERM-0733', 'TERM-1026'], SOR: ['SORT-5511', 'SORT-5534', 'SORT-5579'] },
    logs: [
      ['21:00:00', 'juego', '{SOR} cierre de apuestas'],
      ['21:12:00', 'juego', '{SOR} resultado publicado', 1],
      ['21:14:30', 'juego', 'terminal={TER} carga apuesta ganadora de {SOR} con hora declarada=20:58', 1],
      ['21:15:00', 'red', '{TER} reloj atrasado 16 min por cambio manual', 1],
      ['21:20:00', 'inventario', 'retener premios o suspender una terminal: Control de Juego con N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001'],
    campos: [{ id: 'terminal', label: 'Terminal involucrada', ok: ['{TER}'] }, { id: 'sorteo', label: 'Sorteo afectado', ok: ['{SOR}'] }],
    pistas: [], explica: 'Atrasaron el reloj de {TER} para cargar una apuesta con el resultado ya conocido. Hay dinero por pagar y una posible maniobra de personas concretas: se escala para retener el premio de {SOR} y preservar la terminal.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'IAS-4', ambito: 'asistencia-social', nivel: 1, dep: 'Agencia central', sev: 'alta', fuente: 'Identidad',
    titulo: 'La cajera que entra a las cinco de la mañana',
    resumen: 'Una cuenta de agencia trabajó antes de abrir.',
    vars: { CTA: ['ag.central4', 'ag.central7', 'ag.central9'], ATQ: 'ip', N: [33, 38, 45] },
    logs: [
      ['05:02:10', 'identidad', 'login OK usuario={CTA} ip={ATQ} pais=desconocido mfa=no_requerido', 1],
      ['05:06:00', 'agencias', '{CTA} consulta {N} premios sin cobrar', 1],
      ['05:10:00', 'inventario', '{CTA} trabaja 08:00 a 20:00 desde la agencia', 1],
      ['05:12:00', 'agencias', 'pagos de premios: abren 08:00']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1078'],
    campos: [
      { id: 'd1', label: 'Cuenta usada', ok: ['{CTA}'] },
      { id: 'd2', label: 'Premios consultados', ok: ['{N}'] }
    ],
    pistas: ['¿Desde dónde trabaja siempre esa cuenta?', '¿Qué estaba buscando?'],
    explica: 'Entraron con {CTA} desde {ATQ} para buscar premios sin cobrar. Todavía no abrieron los pagos: se bloquea la cuenta ahora y se marcan esos {N} premios para control.'
  },
  {
    id: 'IAS-5', ambito: 'asistencia-social', nivel: 1, dep: 'Juego responsable', sev: 'media', fuente: 'Correo',
    titulo: 'Cientos de personas recibieron un aviso de exclusión',
    resumen: 'Un sistema envió avisos delicados en cantidad.',
    vars: { N: [240, 265, 310], RES: ['RES-330', 'RES-347', 'RES-361'] },
    logs: [
      ['10:00:10', 'correo', 'svc_juego envía {N} avisos "renová tu autoexclusión", uno por persona', 1],
      ['10:03:00', 'tickets', '{RES}: aviso anual a las {N} personas inscriptas, hoy', 1],
      ['10:05:00', 'correo', 'cada mensaje con un solo destinatario; sin copia visible a otros', 1],
      ['10:07:00', 'inventario', 'svc_juego cuenta de avisos oficial']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Resolución', ok: ['{RES}'] },
      { id: 'd2', label: 'Avisos enviados', ok: ['{N}'] }
    ],
    pistas: ['Es un tema sensible: ¿se vieron los datos entre sí?', 'Buscá si estaba previsto.'],
    explica: '{RES} ordena este aviso anual, y salió a las {N} personas inscriptas, una por una y sin mostrar otros destinatarios. Benigno.'
  },
  {
    id: 'IAS-6', ambito: 'asistencia-social', nivel: 2, dep: 'Sorteos en línea', sev: 'alta', fuente: 'Auditoría',
    titulo: 'El bolillero digital se reinició solo',
    resumen: 'Un equipo de sorteo se apagó unos minutos antes de empezar.',
    vars: { EQ: ['SORTEADOR-1', 'SORTEADOR-2', 'SORTEADOR-3'], ACTA: ['ACTA-N-551', 'ACTA-N-578', 'ACTA-N-596'], V: ['9.1', '9.3', '9.4'] },
    logs: [
      ['20:30:10', 'sorteos', '{EQ} reiniciado 20:22, sorteo 21:00; regla=manipulación', 1],
      ['20:33:00', 'tickets', 'protocolo: reinicio obligatorio 30 a 40 minutos antes, ante escribana', 1],
      ['20:36:00', 'sorteos', '{ACTA}: escribana presente, precinto intacto, huella del programa {V} verificada', 1],
      ['20:40:00', 'sorteos', 'pruebas de azar previas: aprobadas', 1],
      ['20:42:00', 'camaras', 'dos personas en la sala, ambas autorizadas']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Equipo de sorteo', ok: ['{EQ}'] },
      { id: 'd2', label: 'Acta notarial', ok: ['{ACTA}'] }
    ],
    pistas: ['¿El reinicio es una falla o un paso del protocolo?', '¿Quién estuvo presente?'],
    explica: '{EQ} se reinició porque el protocolo lo exige antes de cada sorteo. {ACTA} deja constancia de la escribana, el precinto y la huella del programa. Benigno.'
  },
  {
    id: 'IAS-7', ambito: 'asistencia-social', nivel: 2, dep: 'Red de agencias', sev: 'alta', fuente: 'EDR',
    titulo: 'La terminal imprime boletas de ayer',
    resumen: 'Una agencia emitió apuestas con hora atrasada.',
    vars: { TER: ['TERM-2207', 'TERM-2261', 'TERM-2294'], F: ['ticketfix.exe', 'horaprint.exe', 'cuponera.exe'], N: [8, 11, 13], ATQ: 'ip' },
    logs: [
      ['21:20:10', 'agencias', '{TER} imprime {N} boletas con hora 20:55, después del sorteo de 21:00', 1],
      ['21:22:00', 'agencias', 'las {N} no existen en el sistema central', 1],
      ['21:25:30', 'edr', '{TER} proceso={F} firma=ninguna intercepta la impresora; control desde {ATQ}', 1],
      ['21:28:00', 'inventario', 'N1 puede bloquear terminales; el agenciero reportó lentitud hoy', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1565.001', 'T1219'],
    campos: [
      { id: 'd1', label: 'Terminal', ok: ['{TER}'] },
      { id: 'd2', label: 'Programa', ok: ['{F}'] }
    ],
    pistas: ['¿El sistema central conoce esas boletas?', 'Buscá qué corre en la terminal.'],
    explica: '{F} imprime boletas falsas con hora anterior al sorteo, para reclamar premios en ventanilla. No están en el sistema central. Se bloquea {TER} y se avisa a Pagos que rechace esas {N}.'
  },
  {
    id: 'IAS-8', ambito: 'asistencia-social', nivel: 2, dep: 'Pago de premios', sev: 'media', fuente: 'Portal',
    titulo: 'Premios menores cobrados por la misma persona',
    resumen: 'Una cuenta digital cobró muchos premios chicos.',
    vars: { CTA: ['JUG-7102', 'JUG-7148', 'JUG-7183'], N: [52, 61, 58], AG: ['AG-31', 'AG-44', 'AG-57'] },
    logs: [
      ['12:00:10', 'premios', '{CTA} cobra {N} premios menores de {AG} en un mes; regla=lavado o robo', 1],
      ['12:04:00', 'premios', '{CTA} registrada como cuenta de la agencia {AG}, no de una persona', 1],
      ['12:07:00', 'inventario', 'las agencias pagan en efectivo premios chicos y los recuperan en su cuenta', 1],
      ['12:10:00', 'premios', '{N} boletas originales rendidas y escaneadas por {AG}', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Cuenta que cobra', ok: ['{CTA}'] },
      { id: 'd2', label: 'Agencia', ok: ['{AG}'] }
    ],
    pistas: ['¿La cuenta es de una persona?', 'Averiguá quién le pagó al apostador.'],
    explica: 'La regla supone que una persona cobró {N} premios. {CTA} es la cuenta de {AG}: la agencia le paga en efectivo al apostador y después recupera el dinero, con cada boleta rendida. Falso positivo: hay que excluir las cuentas de agencias.'
  },
  {
    id: 'IAS-9', ambito: 'asistencia-social', nivel: 3, dep: 'Control de juego', sev: 'alta', fuente: 'Base de datos',
    titulo: 'Los números menos vendidos',
    resumen: 'Una cuenta consultó datos de apuestas antes del cierre.',
    vars: { USR: 'usr', PC: 'pc', SOR: ['SORT-6620', 'SORT-6658', 'SORT-6694'], N: [9, 12, 14] },
    logs: [
      ['20:00:00', 'inventario', 'ventas por número de un sorteo abierto: nadie puede verlas hasta el cierre, 20:55', 1],
      ['20:10:10', 'base', '{USR} desde {PC} consulta ventas por número de {SOR}, 20:08', 1],
      ['20:12:00', 'tickets', '{USR} con permiso para informes de ventas "por agencia y por día"'],
      ['20:14:00', 'base', 'misma consulta en {N} sorteos anteriores, siempre antes del cierre', 1],
      ['20:17:00', 'agencias', 'en los {N}, un mismo apostador jugó fuerte a números poco vendidos, premio compartido entre menos', 1],
      ['20:20:00', 'rrhh', '{USR} sin sanciones'],
      ['20:22:00', 'inventario', 'conducta interna: preservar; N2 con Control de Juego', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1213'],
    campos: [
      { id: 'd1', label: 'Cuenta que consultó', ok: ['{USR}'] },
      { id: 'd2', label: 'Sorteo abierto', ok: ['{SOR}'] },
      { id: 'd3', label: 'Sorteos anteriores consultados', ok: ['{N}'] }
    ],
    pistas: [],
    explica: 'No sabe qué número va a salir, pero sí cuáles tienen menos apuestas, y así comparte el premio con menos gente. El permiso de {USR} era para informes por agencia, no por número en un sorteo abierto. Se repite en {N} sorteos con el mismo apostador. Es una ventaja indebida y puede ser interna: se preserva y se escala.'
  },
  {
    id: 'IAS-10', ambito: 'asistencia-social', nivel: 3, dep: 'Sorteos en línea', sev: 'critica', fuente: 'SIEM',
    titulo: 'El sorteo se vio antes en Internet',
    resumen: 'Un sitio publicó los números ganadores con anticipación.',
    vars: { SOR: ['SORT-7011', 'SORT-7043', 'SORT-7086'], SIT: ['quinielaya.example', 'resultados-sur.example', 'cabezas-hoy.example'], SEG: [38, 44, 52], IP: 'ip' },
    logs: [
      ['21:05:00', 'inteligencia', '{SIT} publica {SOR} a las 21:00:12; la web oficial a las 21:01:04', 1],
      ['21:06:00', 'siem', 'regla=resultado filtrado severidad=crítica'],
      ['21:09:00', 'sorteos', 'transmisión en vivo oficial: último número a las 21:00:09', 1],
      ['21:11:00', 'web', 'la web oficial carga los números a mano, demora habitual {SEG} s', 1],
      ['21:14:00', 'sorteos', 'apuestas cerradas 20:55 en el sistema central; 0 posteriores', 1],
      ['21:18:00', 'web', '{SIT} ({IP}) mira la transmisión y copia los números de forma automática', 1],
      ['21:22:00', 'sorteos', 'huella y acta sin observaciones']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Sorteo', ok: ['{SOR}'] },
      { id: 'd2', label: 'Sitio que publicó primero', ok: ['{SIT}'] },
      { id: 'd3', label: 'Demora de la web oficial en segundos', ok: ['{SEG}'] }
    ],
    pistas: [],
    explica: 'La regla dice que el resultado se filtró antes de tiempo. En realidad {SIT} lo copió de la transmisión pública, tres segundos después del último número, y la web oficial demora {SEG} segundos porque se carga a mano. Las apuestas habían cerrado cinco minutos antes. Falso positivo: hay que comparar con la hora del sorteo, no con la de la web.'
  },
  {
    id: 'IAS-11', ambito: 'asistencia-social', nivel: 3, dep: 'Red de agencias', sev: 'alta', fuente: 'Nube',
    titulo: 'Una actualización que solo reciben algunas agencias',
    resumen: 'Un grupo de terminales recibió una versión distinta.',
    vars: { V: ['5.6.1-b', '5.7.0-b', '5.8.2-b'], N: [18, 22, 27], ATQ: 'ip', USR: 'usr' },
    logs: [
      ['13:00:00', 'tickets', 'versión nueva para todas las terminales: aprobada, sale el lunes'],
      ['13:10:10', 'distribucion', '{N} terminales reciben hoy la versión {V}; no figura en los cambios', 1],
      ['13:12:00', 'distribucion', 'publicada por {USR} desde ip={ATQ}, con la clave de publicación guardada en un documento compartido', 1],
      ['13:15:00', 'edr', '{V} manda una copia de cada boleta a {ATQ}', 1],
      ['13:18:00', 'distribucion', 'las otras terminales esperan el lunes'],
      ['13:20:00', 'inventario', 'N1 puede volver {N} terminales a la versión anterior y frenar la distribución', 1],
      ['13:23:00', 'identidad', '{USR} en el edificio, sin sesión remota propia']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1195.002', 'T1552.001'],
    campos: [
      { id: 'd1', label: 'Versión falsa', ok: ['{V}'] },
      { id: 'd2', label: 'Terminales alcanzadas', ok: ['{N}'] },
      { id: 'd3', label: 'IP que la publicó', ok: ['{ATQ}'] }
    ],
    pistas: [],
    explica: 'Eligieron pocas terminales y una fecha cercana a la actualización real para no llamar la atención. Publicaron {V} con la clave de {USR}, que estaba en un documento compartido, y ahora copian cada boleta. N1 puede volver atrás: se frena la distribución, se restauran las {N} terminales y se cambia la clave antes del lunes, o la próxima versión falsa va a todas.'
  },
  {
    id: 'IAS-12', ambito: 'asistencia-social', nivel: 3, dep: 'Control de juego', sev: 'critica', fuente: 'SIEM',
    titulo: 'Las apuestas que cruzan la provincia',
    resumen: 'Una plataforma de juego recibió depósitos desde cuentas de varios organismos.',
    vars: { N: [26, 31, 35], CTA: ['JUG-9914', 'JUG-9952', 'JUG-9987'], ATQ: 'ip', MONTO: [18400000, 21700000, 19900000] },
    logs: [
      ['23:00:00', 'pagos', 'final de campeonato: volumen alto esperado'],
      ['23:10:10', 'pagos', '{CTA} recibe {N} depósitos con tarjetas corporativas de viáticos', 1],
      ['23:12:00', 'pagos', 'las tarjetas son de Vialidad y también de otros organismos: Salud, Pesca y Turismo', 1],
      ['23:15:00', 'pagos', 'total {MONTO}, retiro pedido hacia una billetera externa, sale 23:59', 1],
      ['23:18:00', 'identidad', '{CTA} creada hoy desde ip={ATQ} con documento de otra persona', 1],
      ['23:21:00', 'inteligencia', 'tarjetas de viáticos copiadas en una estación de servicio', 1],
      ['23:25:00', 'inventario', 'retener retiros grandes y anular tarjetas: N2 con Tesorería y el banco', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1657'],
    campos: [
      { id: 'd1', label: 'Cuenta de juego', ok: ['{CTA}'] },
      { id: 'd2', label: 'Depósitos recibidos', ok: ['{N}'] },
      { id: 'd3', label: 'Total depositado', ok: ['{MONTO}'] }
    ],
    pistas: [],
    explica: 'La final tapa el movimiento, pero nadie deposita en un juego con {N} tarjetas de viáticos. Las copiaron y usan {CTA} para convertirlas en dinero limpio: {MONTO} salen a las 23:59. Las tarjetas son de varios organismos y N1 no puede anularlas ni retener el retiro. Se escala por teléfono con la cuenta y la hora.'
  }
);
