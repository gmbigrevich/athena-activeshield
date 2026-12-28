/* Ministerio de Producción (escenarios ficticios) */
CASOS.push(
  {
    id: 'PRO-1', ambito: 'produccion', nivel: 1, dep: 'Certificados de origen', sev: 'media', fuente: 'EDR',
    titulo: 'Un servidor al 100 % en plena madrugada',
    resumen: 'El servidor de certificados de origen usa toda su capacidad de cálculo sin tareas programadas.',
    vars: { ATQ: 'ip', P: ['kworkerd', 'sysupd8', 'netsvcx'] },
    logs: [
      ['03:10:00', 'edr', 'equipo=SRV-ORIGEN cpu=100% proceso={P} ruta=/tmp/.x firma=ninguna', 1],
      ['03:11:20', 'firewall', 'PERMITIDO tcp SRV-ORIGEN -> {ATQ}:3333 protocolo=stratum (minería)', 1],
      ['03:12:00', 'tickets', 'sin tareas ni cambios programados para SRV-ORIGEN', 1],
      ['03:13:00', 'inventario', 'SRV-ORIGEN con servidor de reemplazo; no guarda datos personales']
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1496'],
    campos: [{ id: 'proc', label: 'Proceso que consume la CPU', ok: ['{P}'] }, { id: 'ip', label: 'IP con la que se comunica', ok: ['{ATQ}'] }],
    pistas: ['Fijate desde qué carpeta corre el proceso.', 'El protocolo de la conexión dice para qué usan el equipo.'],
    explica: '«{P}» corre oculto en /tmp y habla un protocolo de minería de criptomonedas con {ATQ}. El consumo es lo de menos: alguien pudo ejecutar código en el servidor. Hay reemplazo, así que se aísla.'
  },
  {
    id: 'PRO-2', ambito: 'produccion', nivel: 2, dep: 'Parques industriales', sev: 'media', fuente: 'Identidad',
    titulo: 'Ingreso desde un país no permitido',
    resumen: 'La regla de geolocalización ubicó en el exterior el ingreso de una cuenta del ministerio.',
    vars: { USR: 'usr', IP: 'ip', PC: 'pc', BASE: ['GEO-55', 'GEO-61', 'GEO-68'] },
    logs: [
      ['09:00:14', 'identidad', 'regla=pais_no_permitido usuario={USR} ip={IP} pais=Estonia equipo={PC} mfa=ok', 1],
      ['09:02:00', 'inventario', '{IP} enlace contratado para la oficina de Trelew, proveedor local', 1],
      ['09:03:30', 'identidad', '{USR} mismo equipo {PC} e IP {IP} en los últimos 90 días, con pais=Argentina', 1],
      ['09:06:00', 'inteligencia', 'boletín {BASE}: la base de geolocalización asignó mal el bloque de {IP}; corregido', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'ip', label: 'IP mal ubicada', ok: ['{IP}'] }, { id: 'boletin', label: 'Boletín que lo corrige', ok: ['{BASE}'] }],
    pistas: ['Averiguá de quién es la IP.', '¿Qué cambió: el lugar de la persona o la base que lo calcula?'],
    explica: 'Nadie ingresó desde el exterior: {IP} es el enlace de la oficina y la base de geolocalización la ubicó mal, como reconoce {BASE}. Lo que afirma la regla no pasó, por eso es falso positivo y no benigno.'
  },
  {
    id: 'PRO-3', ambito: 'produccion', nivel: 3, dep: 'Comercio exterior', sev: 'media', fuente: 'Nube',
    titulo: 'Una aplicación pide leer todo el correo',
    resumen: 'Una cuenta autorizó una aplicación externa con permisos amplios.',
    vars: { USR: 'usr', APP: ['Conversor PDF Plus', 'Firma Rápida 365', 'Agenda Export'], ATQ: 'ip' },
    logs: [
      ['11:30:22', 'correo', "entregado de=documentos@visor-aduana.example para={USR} asunto='Documento de embarque'"],
      ['11:33:40', 'nube', 'usuario={USR} autoriza app="{APP}" permisos=leer correo, leer archivos, acceso sin conexión editor=no verificado', 1],
      ['11:36:02', 'nube', 'app="{APP}" ip={ATQ} descarga 2100 mensajes de {USR}, con DNI y domicilios de exportadores', 1],
      ['11:38:00', 'identidad', '{USR} cambió su contraseña; app="{APP}" sigue con acceso', 1],
      ['11:40:00', 'nube', 'app="{APP}" también autorizada en Pesca y en Turismo; N1 puede revocar aplicaciones', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: true, rep: 'provincia', mitre: ['T1528', 'T1566.002'],
    campos: [{ id: 'app', label: 'Aplicación maliciosa', ok: ['{APP}'] }, { id: 'ip', label: 'IP desde la que descarga', ok: ['{ATQ}'] }],
    pistas: [], explica: 'No robaron la contraseña: la persona le dio permiso a «{APP}», y por eso cambiar la clave no la expulsa. Se revoca la autorización. Como la misma aplicación entró en otros dos organismos, se contiene en cada uno y se reporta a la ATI con ese alcance.'
  }
);
