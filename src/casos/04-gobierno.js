/* Ministerio de Gobierno (escenarios ficticios) */
CASOS.push(
  {
    id: 'GOB-1', ambito: 'gobierno', nivel: 1, dep: 'Registro Civil', sev: 'baja', fuente: 'Firewall',
    titulo: 'Una IP externa recorre los puertos del Registro Civil',
    resumen: 'El firewall perimetral registró cientos de conexiones rechazadas desde una misma dirección.',
    vars: { ATQ: 'ip', N: [860, 940, 1015] },
    logs: [
      ['04:10:02', 'firewall', 'BLOQUEADO origen={ATQ} destino=perímetro conexiones={N} puertos_distintos={N}', 1],
      ['04:12:40', 'firewall', '{ATQ} permitidas=0 bloqueadas={N}', 1],
      ['04:15:00', 'firewall', '{ATQ} agregado a lista de bloqueo automática por 24 h', 1],
      ['04:20:00', 'ids', 'sin actividad posterior de {ATQ}']
    ],
    veredicto: 'vp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['T1595.001', 'T1595'],
    campos: [
      { id: 'ip', label: 'IP que hace el barrido', ok: ['{ATQ}'] },
      { id: 'cant', label: 'Conexiones bloqueadas', ok: ['{N}'] }
    ],
    pistas: ['Compará conexiones permitidas y bloqueadas.', 'Un ataque real que no logró nada sigue siendo real, pero no siempre se escala.'],
    explica: 'Es reconocimiento hostil real, así que el veredicto es verdadero positivo. Como el firewall bloqueó todo y no hubo actividad posterior, se cierra y se documenta en el registro mensual: escalar cada barrido de Internet satura al nivel 2.'
  },
  {
    id: 'GOB-2', ambito: 'gobierno', nivel: 2, dep: 'Registro Civil', sev: 'alta', fuente: 'EDR',
    titulo: 'El servidor web de partidas ejecuta comandos',
    resumen: 'El proceso del servidor web lanzó una consola en el portal de partidas digitales.',
    vars: { ATQ: 'ip', F: ['partida_scan.php', 'dni_frente.php', 'adjunto_77.php'], N: [1240, 1875, 2310] },
    logs: [
      ['13:02:17', 'web', '{ATQ} POST /tramites/adjuntar 200 archivo={F} tipo_declarado=image/jpeg', 1],
      ['13:04:51', 'web', '{ATQ} GET /adjuntos/{F}?c=whoami 200', 1],
      ['13:04:51', 'edr', 'equipo=SRV-PARTIDAS proceso=sh padre=php-fpm args="whoami" usuario=www-data', 1],
      ['13:11:26', 'base', 'origen=SRV-PARTIDAS usuario=app_partidas SELECT partidas filas={N}', 1],
      ['13:12:00', 'inventario', 'SRV-PARTIDAS tiene réplica: puede aislarse. Comparte datos con Educación, Salud y Desarrollo Humano', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'provincia', mitre: ['T1505.003'],
    campos: [
      { id: 'archivo', label: 'Archivo malicioso subido', ok: ['{F}'] },
      { id: 'ip', label: 'IP del atacante', ok: ['{ATQ}'] }
    ],
    pistas: ['Mirá qué subieron poco antes y con qué extensión.', 'Revisá en el inventario si el servidor puede aislarse.'],
    explica: 'Subieron {F} haciéndolo pasar por una imagen y lo usan como consola remota: es una web shell. Ya leyeron {N} partidas. El servidor tiene réplica, así que se aísla sin cortar el trámite. Comparte datos con otros organismos: hay que contener en cada uno y reportarlo a la ATI con ese alcance.'
  },
  {
    id: 'GOB-3', ambito: 'gobierno', nivel: 3, dep: 'Registro Civil, oficina móvil', sev: 'alta', fuente: 'Identidad',
    titulo: 'La misma cuenta, en dos lugares a la vez',
    resumen: 'La regla de viaje imposible detectó dos ingresos separados por 1100 km en doce minutos.',
    vars: { USR: 'usr', IP: 'ip', REQ: ['REQ-3391', 'REQ-3427', 'REQ-3480'], PC: 'pc' },
    logs: [
      ['09:30:12', 'identidad', 'login OK usuario={USR} equipo={PC} ip=10.40.4.18 lugar=Sede central mfa=ok'],
      ['09:42:05', 'identidad', 'login OK usuario={USR} equipo=MOVIL-REG-01 ip={IP} lugar=Buenos Aires mfa=ok certificado=válido', 1],
      ['09:43:00', 'inventario', 'MOVIL-REG-01 oficina móvil, enlace satelital con salida a Internet en Buenos Aires ({IP})', 1],
      ['09:44:10', 'tickets', '{REQ} "Operativo de documentación rural" equipo=MOVIL-REG-01 responsable={USR} fecha=hoy estado=APROBADO', 1],
      ['09:50:31', 'registro', 'usuario={USR} equipo=MOVIL-REG-01 trámites=4 tipo=habitual']
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [
      { id: 'req', label: 'Pedido que lo explica', ok: ['{REQ}'] },
      { id: 'ip', label: 'IP de salida del enlace satelital', ok: ['{IP}'] }
    ],
    pistas: [], explica: 'La geolocalización ubica la IP donde el enlace satelital sale a Internet, no donde está la camioneta. El equipo es del organismo, el certificado y el segundo factor son válidos, y {REQ} lo respalda. Los ingresos ocurrieron: es benigno, no un error de la regla.'
  }
);
