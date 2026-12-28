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
