/* Ente Regulador de Servicios Públicos (escenarios ficticios) */
CASOS.push(
  {
    id: 'ENR-1', ambito: 'ente-regulador', nivel: 1, dep: 'Atención a usuarios', sev: 'media', fuente: 'Identidad',
    titulo: 'La misma clave probada en sesenta cuentas',
    resumen: 'Se registraron fallos de ingreso repartidos entre muchas cuentas.',
    vars: { ATQ: 'ip', N: [58, 63, 71] },
    logs: [
      ['23:00:00', 'identidad', 'ip={ATQ} un intento por cuenta en {N} cuentas distintas', 1],
      ['23:20:00', 'identidad', 'ip={ATQ} exitosos=0 fallidos={N}', 1],
      ['23:21:00', 'identidad', 'las {N} cuentas tienen segundo factor activo', 1],
      ['23:22:00', 'firewall', '{ATQ} bloqueada automáticamente; sin nuevos intentos', 1]
    ],
    veredicto: 'vp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['T1110.003'],
    campos: [{ id: 'ip', label: 'IP de origen', ok: ['{ATQ}'] }, { id: 'cuentas', label: 'Cuentas probadas', ok: ['{N}'] }],
    pistas: ['¿Alguna cuenta cedió?', 'Pocos intentos por cuenta buscan no activar el bloqueo.'],
    explica: 'Es un rociado de contraseñas: una clave común contra muchas cuentas. No entró en ninguna, todas tienen segundo factor y {ATQ} quedó bloqueada. Se cierra y se documenta en el registro mensual.'
  },
  {
    id: 'ENR-2', ambito: 'ente-regulador', nivel: 2, dep: 'Audiencias públicas', sev: 'alta', fuente: 'Red',
    titulo: 'Un aparato de más en la sala de audiencias',
    resumen: 'Un puerto de red de la sala muestra un dispositivo que no estaba ayer.',
    vars: { PTO: ['BOCA-12', 'BOCA-17', 'BOCA-23'], ATQ: 'ip', MAC: ['equipo-9f3a', 'equipo-c71e', 'equipo-42bd'] },
    logs: [
      ['12:30:00', 'red', 'puerto={PTO} dispositivo nuevo={MAC} fabricante desconocido', 1],
      ['12:31:00', 'agenda', 'audiencia pública hoy 09:00-12:00, sala abierta al público'],
      ['12:33:00', 'red', '{MAC} barre la red interna y crea un túnel hacia {ATQ}', 1],
      ['12:35:00', 'tickets', 'sin instalaciones previstas en la sala', 1],
      ['12:36:00', 'inventario', '{PTO} de uso general; N1 puede deshabilitarlo', 1]
    ],
    veredicto: 'vp', accion: 'contener', dp: false, rep: 'organismo', mitre: ['T1200'],
    campos: [{ id: 'puerto', label: 'Puerto de red', ok: ['{PTO}'] }, { id: 'equipo', label: 'Dispositivo desconocido', ok: ['{MAC}'] }],
    pistas: ['¿Quién pudo entrar a la sala esa mañana?', 'Mirá qué hace el dispositivo desde que se conectó.'],
    explica: 'Alguien aprovechó la audiencia para dejar conectado un aparato que abre un túnel hacia afuera. Se deshabilita {PTO} y se pide retirar el dispositivo sin manipularlo: es evidencia. Las salas abiertas no deberían tener acceso a la red interna.'
  },
  {
    id: 'ENR-3', ambito: 'ente-regulador', nivel: 3, dep: 'Control de prestadores', sev: 'media', fuente: 'Auditoría',
    titulo: 'Dos versiones del mismo informe',
    resumen: 'El informe de cortes recibido no coincide con el que dice haber enviado un prestador.',
    vars: { INF: ['CORTES-088', 'CORTES-094', 'CORTES-102'], DOM: ['prestador-electric0.example', 'prestador-electrlco.example', 'prestadorr-electrico.example'] },
    logs: [
      ['11:00:00', 'tickets', 'el prestador avisa: {INF} enviado con 41 cortes; el ente tiene uno con 14', 1],
      ['11:05:00', 'correo', '{INF} recibido desde {DOM}; dominio registrado del prestador=prestador-electrico.example', 1],
      ['11:08:00', 'correo', 'el mensaje original del prestador nunca llegó', 1],
      ['11:12:00', 'inventario', 'el correo comprometido puede ser del prestador; el contacto formal lo hace N2', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: false, rep: 'organismo', mitre: ['T1565.002', 'T1656'],
    campos: [{ id: 'informe', label: 'Informe alterado', ok: ['{INF}'] }, { id: 'dominio', label: 'Dominio desde el que llegó', ok: ['{DOM}'] }],
    pistas: [], explica: 'Interceptaron el informe y lo reemplazaron por otro, enviado desde un dominio casi igual. Afecta a una decisión de control y compromete a un tercero. El nivel 1 no puede contener lo que ocurre en el prestador: conserva ambas versiones y escala.'
  }
);
