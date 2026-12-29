/* Administraciones Portuarias (escenarios ficticios) */
CASOS.push(
  {
    id: 'POR-1', ambito: 'puertos', nivel: 1, dep: 'Puerto Madryn', sev: 'alta', fuente: 'VPN',
    titulo: 'El proveedor de grúas entra un domingo',
    resumen: 'La cuenta de mantenimiento de un proveedor se conectó fuera de su calendario.',
    vars: { ATQ: 'ip', EXT: ['ext.gruas01', 'ext.gruas02', 'ext.gruas03'], F: ['escaner_red.exe', 'mapa_lan.exe', 'sondeo.exe'] },
    logs: [
      ['03:40:00', 'vpn', 'login OK usuario={EXT} ip={ATQ} pais=no habitual', 1],
      ['03:42:00', 'tickets', 'sin tareas para {EXT}; el proveedor informa que no está trabajando', 1],
      ['03:47:00', 'edr', 'usuario={EXT} ejecuta {F} en SRV-SALTO-PUERTO', 1],
      ['03:50:00', 'inventario', '{EXT} acceso solo para mantenimiento; bloquearla no detiene grúas; N1 autorizado', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1133', 'T1078'],
    campos: [{ id: 'cuenta', label: 'Cuenta del proveedor', ok: ['{EXT}'] }, { id: 'programa', label: 'Programa que ejecutó', ok: ['{F}'] }],
    pistas: ['¿Qué dijo el proveedor?', 'Antes de bloquear, comprobá si afecta la operación.'],
    explica: 'Usan la cuenta del proveedor para reconocer la red del puerto. El inventario aclara que bloquearla no detiene la operación: se corta ya. Los accesos de terceros deberían habilitarse solo durante cada tarea.'
  },
  {
    id: 'POR-2', ambito: 'puertos', nivel: 2, dep: 'Puerto de Comodoro Rivadavia', sev: 'alta', fuente: 'Tráfico marítimo',
    titulo: 'Un buque en dos lugares',
    resumen: 'La regla de suplantación detectó la misma identificación en dos posiciones.',
    vars: { BUQ: ['BUQUE-317', 'BUQUE-342', 'BUQUE-368'], ANT: ['ANTENA-NORTE', 'ANTENA-SUR', 'ANTENA-MUELLE'] },
    logs: [
      ['17:30:00', 'marítimo', 'regla=señal_suplantada {BUQ} en dos posiciones, separadas 3 km', 1],
      ['17:32:00', 'marítimo', 'la segunda posición la entrega solo {ANT}, con 9 min de atraso', 1],
      ['17:34:00', 'marítimo', '{ANT} muestra el mismo atraso en todos los buques', 1],
      ['17:36:00', 'operaciones', 'radio y radar confirman a {BUQ} en una única posición', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'buque', label: 'Buque señalado', ok: ['{BUQ}'] }, { id: 'antena', label: 'Antena con atraso', ok: ['{ANT}'] }],
    pistas: ['¿Qué antena entrega cada posición?', '¿Le pasa a un solo buque?'],
    explica: 'Nadie suplantó la señal: {ANT} entrega posiciones viejas y el buque parece duplicado. Falso positivo. Se cierra y se pide corregir el reloj de la antena, porque un dato atrasado también es un riesgo para la navegación.'
  },
  {
    id: 'POR-3', ambito: 'puertos', nivel: 3, dep: 'Unidad Ejecutora Provincial Portuaria, puerto de Rawson', sev: 'critica', fuente: 'Monitoreo OT',
    titulo: 'Las luces de la entrada obedecen a otro',
    resumen: 'El sistema de balizas del puerto recibió órdenes desde un equipo no previsto.',
    vars: { ATQ: 'pc', BAL: ['BALIZA-ACCESO-1', 'BALIZA-ACCESO-2', 'BALIZA-ACCESO-4'] },
    logs: [
      ['20:45:00', 'ot', '{BAL} orden de apagado origen={ATQ}', 1],
      ['20:45:30', 'inventario', '{BAL} solo acepta órdenes de CONSOLA-PUERTO; {ATQ} es un puesto administrativo', 1],
      ['20:46:00', 'operaciones', '6 lanchas ingresando de noche con marejada', 1],
      ['20:47:00', 'tickets', 'sin mantenimiento previsto para {BAL}'],
      ['20:47:30', 'inventario', 'sistema de balizas: toda acción la decide Operaciones Portuarias con N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1692.001'],
    campos: [{ id: 'baliza', label: 'Baliza afectada', ok: ['{BAL}'] }, { id: 'origen', label: 'Equipo que dio la orden', ok: ['{ATQ}'] }],
    pistas: [], explica: 'Apagaron una baliza con embarcaciones entrando de noche: hay vidas en juego. El nivel 1 no toca el sistema; llama a Operaciones y a N2 para que avisen por radio y pasen a control manual. La investigación de {ATQ} viene después.'
  }
);
// Segunda serie
CASOS.push(
  {
    id: 'POR-4', ambito: 'puertos', nivel: 1, dep: 'Puerto Madryn', sev: 'alta', fuente: 'EDR',
    titulo: 'El turno de camiones que no era un turno',
    resumen: 'Un puesto de la entrada abrió un archivo recibido por mensajería.',
    vars: { PC: 'pc', ATQ: 'ip', F: ['turno_camion.exe', 'ingreso_playa.exe', 'pase_muelle.exe'] },
    logs: [
      ['06:10:10', 'edr', '{PC} ejecuta {F} firma=ninguna, recibido por mensajería web', 1],
      ['06:11:00', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:443 proceso={F}', 1],
      ['06:15:00', 'inventario', '{PC} es uno de 4 puestos de entrada; puede aislarse', 1],
      ['06:18:00', 'tickets', 'los turnos llegan solo por el sistema del puerto']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1204.002', 'T1566.003'],
    campos: [
      { id: 'd1', label: 'Puesto afectado', ok: ['{PC}'] },
      { id: 'd2', label: 'Archivo', ok: ['{F}'] }
    ],
    pistas: ['¿Por dónde llegan los turnos de verdad?', 'Mirá si la entrada puede seguir sin ese puesto.'],
    explica: '{F} se hizo pasar por un turno y se conectó con {ATQ}. Hay otros tres puestos, así que se aísla {PC} sin frenar los camiones.'
  },
  {
    id: 'POR-5', ambito: 'puertos', nivel: 1, dep: 'Puerto de Comodoro Rivadavia', sev: 'media', fuente: 'Control de accesos',
    titulo: 'Una tarjeta abre diez puertas seguidas',
    resumen: 'Una credencial recorrió todo el edificio en minutos.',
    vars: { TAR: ['TARJ-0451', 'TARJ-0488', 'TARJ-0497'], TK: ['OT-2201', 'OT-2237', 'OT-2264'], N: [10, 12, 14] },
    logs: [
      ['07:00:10', 'accesos', '{TAR} abre {N} puertas en 9 minutos; regla=recorrido anormal', 1],
      ['07:03:00', 'tickets', '{TK}: prueba mensual de cerraduras, {N} puertas, hoy 07:00, con {TAR}', 1],
      ['07:05:00', 'inventario', '{TAR} asignada a Mantenimiento', 1],
      ['07:07:00', 'camaras', 'una persona de Mantenimiento con planilla', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Tarjeta', ok: ['{TAR}'] },
      { id: 'd2', label: 'Orden de trabajo', ok: ['{TK}'] }
    ],
    pistas: ['¿De quién es la tarjeta?', 'Buscá una razón para abrir todas las puertas.'],
    explica: '{TAR} recorrió {N} puertas para la prueba mensual de cerraduras de {TK}. Coinciden cantidad, horario y persona. Benigno.'
  },
  {
    id: 'POR-6', ambito: 'puertos', nivel: 2, dep: 'Puerto Madryn', sev: 'alta', fuente: 'Auditoría',
    titulo: 'Un contenedor sin revisión',
    resumen: 'Cambió el canal de control asignado a una carga.',
    vars: { CON: ['CONT-MSKU-771', 'CONT-TGHU-804', 'CONT-CAIU-839'], USR: 'usr', PC: 'pc' },
    logs: [
      ['14:00:10', 'cargas', '{CON} pasa de "revisar" a "libre" por {USR} desde {PC}', 1],
      ['14:03:00', 'cargas', 'motivo "revisado"; escáner: 0 imágenes de {CON}', 1],
      ['14:06:00', 'camaras', '{USR} no estuvo en la playa hoy', 1],
      ['14:09:00', 'cargas', 'salida de {CON} prevista 16:30', 1],
      ['14:12:00', 'inventario', 'retener cargas y tratar al agente: N2 con la autoridad portuaria', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.001'],
    campos: [
      { id: 'd1', label: 'Contenedor', ok: ['{CON}'] },
      { id: 'd2', label: 'Cuenta que lo liberó', ok: ['{USR}'] }
    ],
    pistas: ['Si se revisó, ¿dónde está la imagen?', 'Mirá a qué hora sale.'],
    explica: '{USR} marcó {CON} como revisado sin escáner y sin haber ido a la playa. Sale a las 16:30. Puede haber una persona del organismo involucrada y solo la autoridad puede retener la carga: se escala ya.'
  },
  {
    id: 'POR-7', ambito: 'puertos', nivel: 2, dep: 'Unidad Ejecutora Provincial Portuaria, puerto de Camarones', sev: 'alta', fuente: 'Red',
    titulo: 'Un barco se conecta al wifi del muelle',
    resumen: 'Una red interna recibió equipos de una embarcación.',
    vars: { BUQ: ['Lancha Tonina', 'Lancha Pingüino', 'Lancha Cormorán'], ATQ: 'ip', CAM: ['CAM-MUELLE-1', 'CAM-MUELLE-3', 'CAM-MUELLE-4'], N: [5, 6, 8] },
    logs: [
      ['22:00:10', 'red', '{N} equipos de "{BUQ}" en la red interna del muelle, con la clave de la oficina', 1],
      ['22:03:00', 'red', 'la clave está escrita en un cartel de la oficina'],
      ['22:06:00', 'ids', 'uno de los equipos entra a {CAM} y la apaga', 1],
      ['22:09:00', 'firewall', 'ese equipo -> {ATQ}:443', 1],
      ['22:12:00', 'inventario', 'N1 puede cambiar la clave, expulsar equipos y encender {CAM} a distancia', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1078', 'T1133'],
    campos: [
      { id: 'd1', label: 'Embarcación', ok: ['{BUQ}'] },
      { id: 'd2', label: 'Cámara apagada', ok: ['{CAM}'] }
    ],
    pistas: ['Usar el wifi puede ser inocente. ¿Y apagar una cámara?', 'Fijate qué puede hacer N1 a distancia.'],
    explica: 'Con la clave del cartel, {N} equipos de {BUQ} entraron a la red interna y uno apagó {CAM}. Se los expulsa, se cambia la clave y se enciende la cámara. También conviene mandar a alguien al muelle: apagarla tuvo un motivo.'
  },
  {
    id: 'POR-8', ambito: 'puertos', nivel: 2, dep: 'Puerto de Comodoro Rivadavia', sev: 'media', fuente: 'Monitoreo OT',
    titulo: 'El guinche se mueve sin operador',
    resumen: 'Un sensor informó movimiento en un equipo apagado.',
    vars: { GUI: ['GUINCHE-2', 'GUINCHE-3', 'GUINCHE-5'], V: [78, 85, 92], MM: [14, 18, 21] },
    logs: [
      ['03:00:10', 'scada', '{GUI} giro de {MM} grados sin operador ni órdenes; regla=control no autorizado', 1],
      ['03:03:00', 'scada', '{GUI} en modo "veleta": gira libre con el viento para no volcar', 1],
      ['03:06:00', 'meteorologia', 'ráfagas de {V} km/h desde 02:50', 1],
      ['03:08:00', 'scada', 'registro de órdenes: 0; accesos remotos: 0', 1],
      ['03:10:00', 'scada', 'los otros guinches giraron en igual dirección']
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Guinche', ok: ['{GUI}'] },
      { id: 'd2', label: 'Ráfaga en km/h', ok: ['{V}'] }
    ],
    pistas: ['¿Alguien le dio una orden?', 'Mirá el tiempo.'],
    explica: 'Nadie controló {GUI}: con ráfagas de {V} km/h el equipo gira solo, porque así está diseñado para no volcar. No hubo órdenes ni accesos. Falso positivo.'
  },
  {
    id: 'POR-9', ambito: 'puertos', nivel: 3, dep: 'Puerto Madryn', sev: 'alta', fuente: 'Tráfico marítimo',
    titulo: 'Una grúa y un crucero a la misma hora',
    resumen: 'El sistema asignó el mismo sitio de amarre a dos buques.',
    vars: { BA: ['Crucero Aurora', 'Crucero Estela', 'Crucero Boreal'], BB: ['Granelero Tehuel', 'Granelero Kosten', 'Granelero Yamana'], SIT: ['Sitio 2', 'Sitio 4', 'Sitio 5'], USR: 'usr', PR: ['PRACT-81', 'PRACT-87', 'PRACT-94'] },
    logs: [
      ['05:00:10', 'amarres', '{SIT}: {BA} y {BB} asignados 08:00; regla=planificación alterada', 1],
      ['05:03:00', 'amarres', '{BB} movido a {SIT} por {USR} 04:40', 1],
      ['05:06:00', 'tickets', '{PR}: práctico de turno pide cambio de sitio de {BB} por viento, y pasar {BA} a las 13:00', 1],
      ['05:09:00', 'amarres', '{BA} reprogramado 13:00 a las 05:08; entre 04:40 y 05:08 se vieron los dos', 1],
      ['05:12:00', 'identidad', '{USR} jefe de tráfico de turno, mfa=ok'],
      ['05:15:00', 'radio', '{BA} confirma 13:00', 1],
      ['05:18:00', 'meteorologia', 'viento sur 60 km/h']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'd1', label: 'Sitio de amarre', ok: ['{SIT}'] },
      { id: 'd2', label: 'Buque reubicado', ok: ['{BB}'] },
      { id: 'd3', label: 'Pedido del práctico', ok: ['{PR}'] }
    ],
    pistas: [],
    explica: 'Dos buques en {SIT} a la misma hora sería un accidente. Duró 28 minutos en la pantalla, mientras {USR} aplicaba en dos pasos lo que pidió {PR}. El crucero confirmó por radio. Los cambios existieron y estaban autorizados: benigno. El sistema debería permitir hacerlos en un solo paso.'
  },
  {
    id: 'POR-10', ambito: 'puertos', nivel: 3, dep: 'Unidad Ejecutora Provincial Portuaria, puerto de Rawson', sev: 'alta', fuente: 'SIEM',
    titulo: 'La balanza del pescado y el amigo invisible',
    resumen: 'Los pesos declarados y los medidos difieren siempre igual.',
    vars: { BAL: ['BAL-MUELLE-1', 'BAL-MUELLE-2', 'BAL-MUELLE-4'], PCT: [12, 14, 17], USR: 'usr', ATQ: 'ip', EMP: ['PLANTA-07', 'PLANTA-11', 'PLANTA-15'] },
    logs: [
      ['13:00:00', 'tickets', '{BAL} calibrada hace 10 días, con certificado'],
      ['13:10:10', 'balanzas', '{BAL} registra {PCT} % menos solo en descargas de {EMP}', 1],
      ['13:13:00', 'balanzas', 'ajuste "{EMP}" agregado hace 8 días con la cuenta de {USR} desde ip={ATQ}', 1],
      ['13:16:00', 'identidad', '{USR} usa siempre la red del puerto; {ATQ} es la oficina de {EMP}', 1],
      ['13:19:00', 'correo', '{USR} denunció hace 9 días que le robaron el celular con sus claves', 1],
      ['13:22:00', 'inventario', '{BAL} tiene reemplazo; N1 puede bloquear la cuenta y volver al ajuste certificado', 1],
      ['13:25:00', 'pagos', 'el canon de {EMP} se liquida a fin de mes']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1078', 'T1565.001'],
    campos: [
      { id: 'd1', label: 'Balanza', ok: ['{BAL}'] },
      { id: 'd2', label: 'Planta beneficiada', ok: ['{EMP}'] },
      { id: 'd3', label: 'Cuenta usada', ok: ['{USR}'] }
    ],
    pistas: [],
    explica: 'Todo apunta a {USR}, pero le robaron el celular un día antes y el ajuste se hizo desde {ATQ}, la oficina de {EMP}. La balanza está bien calibrada: el descuento de {PCT} % es un ajuste agregado. Se bloquea la cuenta, se vuelve al valor certificado y se recalculan ocho días. La denuncia del robo no la atendió nadie.'
  },
  {
    id: 'POR-11', ambito: 'puertos', nivel: 3, dep: 'Puerto Madryn', sev: 'critica', fuente: 'Monitoreo OT',
    titulo: 'El gas que nadie huele',
    resumen: 'Los sensores de una cámara frigorífica no registran variaciones.',
    vars: { SEN: ['NH3-04', 'NH3-07', 'NH3-09'], GW: ['GW-FRIO-1', 'GW-FRIO-2', 'GW-FRIO-3'], EXT: ['ext.frio2', 'ext.frio5', 'ext.frio6'], ATQ: 'ip', PPM: [38, 44, 51] },
    logs: [
      ['02:00:00', 'tickets', 'cambio de sensores de amoníaco previsto para el jueves'],
      ['02:10:10', 'scada', '{SEN} informa 0 desde ayer 23:15; {GW} con límite de alarma subido de 25 a 900', 1],
      ['02:13:00', 'scada', 'cambio hecho por {EXT} desde ip={ATQ}', 1],
      ['02:16:00', 'operarios', 'medidor portátil cerca de {SEN}: {PPM} ppm', 1],
      ['02:19:00', 'proveedor', '{EXT} no trabajó anoche; clave compartida entre técnicos', 1],
      ['02:22:00', 'scada', 'tablero en verde'],
      ['02:25:00', 'inventario', 'sistema de seguridad de personas: Operaciones evacúa y corrige; N1 escala, no toca {GW}', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T0836', 'T0859'],
    campos: [
      { id: 'd1', label: 'Sensor silenciado', ok: ['{SEN}'] },
      { id: 'd2', label: 'Concentrador modificado', ok: ['{GW}'] },
      { id: 'd3', label: 'Medición manual en ppm', ok: ['{PPM}'] }
    ],
    pistas: [],
    explica: 'El trabajo del jueves podría explicar un sensor apagado, no un límite subido a 900. Desde {ATQ} dejaron la alarma muda, y el medidor portátil marca {PPM} ppm: hay gas de verdad. Primero, las personas: llamar a Operaciones para evacuar. Recién después viene la investigación de {EXT}. N1 no modifica un sistema de seguridad industrial.'
  },
  {
    id: 'POR-12', ambito: 'puertos', nivel: 3, dep: 'Puerto de Comodoro Rivadavia', sev: 'critica', fuente: 'Identidad',
    titulo: 'La agencia marítima con llave maestra',
    resumen: 'Un acceso externo se usó en sistemas que no le corresponden.',
    vars: { EXT: ['ag.maritima3', 'ag.maritima6', 'ag.maritima8'], SRV: ['SRV-VENTANILLA', 'SRV-MANIFIESTO', 'SRV-ADUANAP'], ATQ: 'ip', ROL: ['rol_puente', 'rol_total', 'rol_migra'] },
    logs: [
      ['04:00:00', 'tickets', 'migración de permisos: terminada ayer, "sin novedades"'],
      ['04:12:10', 'identidad', '{EXT} entra a {SRV} con "{ROL}", permiso temporal de la migración que nadie quitó', 1],
      ['04:15:00', 'identidad', 'sesión desde ip={ATQ}; la agencia cerró a las 20:00', 1],
      ['04:18:00', 'manifiestos', '{EXT} descarga cargas peligrosas y horarios de custodia', 1],
      ['04:21:00', 'identidad', '"{ROL}" abre también a otros organismos: Seguridad, Pesca y Producción', 1],
      ['04:24:00', 'inteligencia', '{ATQ} vinculada a robos de carga'],
      ['04:27:00', 'inventario', '"{ROL}" lo usan 40 agencias: quitarlo detiene despachos, decide N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'provincia', mitre: ['T1078', 'T1199'],
    campos: [
      { id: 'd1', label: 'Cuenta externa', ok: ['{EXT}'] },
      { id: 'd2', label: 'Permiso que quedó abierto', ok: ['{ROL}'] },
      { id: 'd3', label: 'Servidor consultado', ok: ['{SRV}'] }
    ],
    pistas: [],
    explica: '«Sin novedades» no era cierto: «{ROL}» quedó puesto y cualquiera de las 40 agencias entra a todo. Con la cuenta de {EXT}, desde {ATQ}, ya tienen horarios de custodia. N1 puede sospechar de una cuenta, pero el problema es el permiso, que alcanza a varios organismos y sostiene los despachos. Se escala, y se avisa que cambien los horarios de custodia hoy.'
  }
);
