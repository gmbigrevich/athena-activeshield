/* Secretaría de Trabajo (escenarios ficticios) */
CASOS.push(
  {
    id: 'TRA-1', ambito: 'trabajo', nivel: 1, dep: 'Conciliación laboral', sev: 'alta', fuente: 'SIEM',
    titulo: 'Fuerza bruta contra el servidor de audiencias',
    resumen: 'Hay cientos de fallos de escritorio remoto contra el servidor que administra las audiencias.',
    vars: { ATQ: 'ip', N: [312, 377, 455], USR: ['audiencias', 'conciliacion', 'ventanilla'] },
    logs: [
      ['05:10:00', 'windows', 'SRV-AUDIENCIAS EventID=4625 fallos={N} usuario={USR} ip={ATQ} tipo=10', 1],
      ['05:38:27', 'windows', 'SRV-AUDIENCIAS EventID=4624 login OK usuario={USR} ip={ATQ} tipo=10', 1],
      ['05:40:11', 'edr', 'equipo=SRV-AUDIENCIAS usuario={USR} proceso=netscan.exe firma=ninguna', 1],
      ['05:41:00', 'inventario', 'SRV-AUDIENCIAS atención al público desde las 08:00; aislamiento permitido']
    ],
    veredicto: 'vp', accion: 'contener', dp: null, rep: 'organismo', mitre: ['T1110.001', 'T1110'],
    campos: [
      { id: 'cuenta', label: 'Cuenta vulnerada', ok: ['{USR}'] },
      { id: 'ip', label: 'IP de origen', ok: ['{ATQ}'] }
    ],
    pistas: ['Un 4625 es un fallo. ¿Hay algún 4624 después?', 'Mirá qué se ejecutó luego del ingreso.'],
    explica: 'Después de {N} fallos hubo un ingreso correcto desde la misma IP y enseguida un escáner de red. El atacante está adentro: se aísla SRV-AUDIENCIAS y se bloquea la cuenta «{USR}». Además, el escritorio remoto no debería estar expuesto a Internet.'
  },
  {
    id: 'TRA-2', ambito: 'trabajo', nivel: 2, dep: 'Higiene y seguridad', sev: 'media', fuente: 'Auditoría',
    titulo: 'Dos mil expedientes abiertos en una noche',
    resumen: 'Una cuenta abrió expedientes a una velocidad imposible para una persona.',
    vars: { BOT: ['bot.digital01', 'bot.digital02', 'bot.digital03'], CHG: ['CHG-6110', 'CHG-6145', 'CHG-6192'], N: [2040, 2210, 2385] },
    logs: [
      ['01:00:00', 'expedientes', 'usuario={BOT} abre {N} expedientes en 3 h', 1],
      ['01:01:00', 'inventario', '{BOT} proceso automático de digitalización, corre en SRV-AUTOM01', 1],
      ['01:02:00', 'tickets', '{CHG} reindexado de expedientes ejecutor={BOT} cantidad={N} ventana=01:00-05:00 APROBADO', 1],
      ['04:01:00', 'expedientes', '{BOT} origen=SRV-AUTOM01 modificaciones=solo índice, descargas=0', 1]
    ],
    veredicto: 'benigno', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'cuenta', label: 'Cuenta que abrió los expedientes', ok: ['{BOT}'] }, { id: 'cambio', label: 'Cambio aprobado', ok: ['{CHG}'] }],
    pistas: ['¿La cuenta es de una persona?', 'Compará cantidad y horario con el cambio.'],
    explica: 'Es un proceso automático que trabajó dentro de {CHG}, desde su servidor y con la cantidad prevista. Benigno. En las cuentas automáticas conviene mirar siempre el equipo de origen: usada desde un puesto común, sería grave.'
  },
  {
    id: 'TRA-3', ambito: 'trabajo', nivel: 3, dep: 'Conciliación laboral', sev: 'media', fuente: 'EDR',
    titulo: 'El equipo que ya se había limpiado',
    resumen: 'Un equipo desinfectado la semana pasada volvió a generar una alerta menor.',
    vars: { PC: 'pc', ATQ: 'ip', T: ['ActualizadorGrafico', 'ServicioImpresion2', 'SincronizaHora'] },
    logs: [
      ['07:59:00', 'tickets', 'equipo={PC} malware eliminado hace 6 días, ticket cerrado'],
      ['08:00:01', 'windows', 'equipo={PC} EventID=4698 tarea programada={T} repetición=diaria 08:00', 1],
      ['08:00:03', 'edr', 'equipo={PC} tarea={T} lanza powershell.exe oculto', 1],
      ['08:00:10', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:8443 misma IP del incidente anterior', 1],
      ['08:05:00', 'inventario', '{PC} puesto de atención; aislamiento permitido']
    ],
    veredicto: 'vp', accion: 'contener', dp: null, rep: 'organismo', mitre: ['T1053.005'],
    campos: [{ id: 'tarea', label: 'Tarea que lo reactiva', ok: ['{T}'] }, { id: 'ip', label: 'IP con la que se comunica', ok: ['{ATQ}'] }],
    pistas: [], explica: 'La limpieza anterior quitó el programa, pero dejó la tarea «{T}», que lo vuelve a traer cada mañana. Se aísla {PC} y se pide reinstalarlo. Una alerta «menor» en un equipo con antecedentes no es menor.'
  }
);
