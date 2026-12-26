/* Fiscalía de Estado (escenarios ficticios) */
CASOS.push(
  {
    id: 'FIS-1', ambito: 'fiscalia', nivel: 1, dep: 'Mesa de entradas', sev: 'alta', fuente: 'EDR',
    titulo: 'Un programa lee las claves del navegador',
    resumen: 'El EDR vio un proceso que abre el almacén de contraseñas del navegador.',
    vars: { USR: 'usr', PC: 'pc', ATQ: 'ip', F: ['oficio_escaneado.exe', 'pericia_final.exe', 'demanda_anexo.exe'] },
    logs: [
      ['11:02:10', 'edr', 'equipo={PC} usuario={USR} ejecuta {F} desde Descargas firma=ninguna', 1],
      ['11:02:15', 'edr', 'equipo={PC} {F} lee contraseñas y cookies del navegador', 1],
      ['11:02:30', 'firewall', 'PERMITIDO tcp {PC} -> {ATQ}:443 envío=1,8 MB', 1],
      ['11:05:00', 'inventario', '{PC} puesto común; aislamiento permitido']
    ],
    veredicto: 'vp', accion: 'contener', dp: null, rep: 'organismo', mitre: ['T1555.003'],
    campos: [{ id: 'archivo', label: 'Programa malicioso', ok: ['{F}'] }, { id: 'ip', label: 'IP que recibió los datos', ok: ['{ATQ}'] }],
    pistas: ['Un escaneo no debería terminar en .exe.', 'Después de leer las claves, ¿adónde fueron?'],
    explica: '{F} robó las contraseñas guardadas y las envió a {ATQ}. Se aísla {PC}, pero lo urgente es cambiar todas las claves de {USR} desde otro equipo: el atacante ya las tiene.'
  },
  {
    id: 'FIS-2', ambito: 'fiscalia', nivel: 2, dep: 'Archivo de causas', sev: 'alta', fuente: 'Archivos',
    titulo: 'Tres mil archivos borrados de golpe',
    resumen: 'La regla de borrado masivo saltó en la carpeta de causas judiciales.',
    vars: { N: [3012, 3245, 3480], R: ['/causas2027', '/causas_nuevo', '/archivo_causas'], USR: 'usr' },
    logs: [
      ['20:00:00', 'archivos', 'regla=borrado_masivo carpeta=/causas eventos={N} usuario={USR}', 1],
      ['20:00:02', 'archivos', 'operación real=MOVER origen=/causas destino={R} archivos={N}', 1],
      ['20:03:00', 'archivos', '{R} contiene {N} archivos con hash idéntico al original', 1],
      ['20:04:00', 'archivos', 'papelera=0 eliminaciones definitivas=0', 1]
    ],
    veredicto: 'fp', accion: 'cerrar', dp: false, rep: 'no', mitre: ['NA'],
    campos: [{ id: 'destino', label: 'Carpeta de destino', ok: ['{R}'] }, { id: 'cant', label: 'Archivos movidos', ok: ['{N}'] }],
    pistas: ['¿Qué operación registró realmente el servidor?', 'Compará la cantidad de archivos antes y después.'],
    explica: 'Los archivos se movieron a {R}, completos e intactos: el borrado que anuncia la regla no ocurrió. Falso positivo. La regla debería descontar los archivos que reaparecen en otra carpeta.'
  },
  {
    id: 'FIS-3', ambito: 'fiscalia', nivel: 3, dep: 'Causas judiciales', sev: 'alta', fuente: 'Identidad',
    titulo: 'La cuenta del abogado, a dos horas del vencimiento',
    resumen: 'Una cuenta que presenta escritos judiciales se usó desde una dirección desconocida.',
    vars: { USR: 'usr', ATQ: 'ip', CAU: ['CAUSA-1127', 'CAUSA-1163', 'CAUSA-1198'] },
    logs: [
      ['11:40:00', 'identidad', 'login OK usuario={USR} ip={ATQ} dispositivo=nuevo mfa=código por SMS', 1],
      ['11:46:30', 'expedientes', 'usuario={USR} ip={ATQ} descarga estrategia de {CAU}', 1],
      ['11:50:00', 'identidad', '{USR} conectado a la vez desde su equipo habitual en Rawson', 1],
      ['11:52:00', 'agenda', '{CAU} vence hoy 13:30; solo {USR} puede presentar el escrito', 1],
      ['11:53:00', 'inventario', 'cuentas con plazos judiciales: el bloqueo lo decide N2 con el área', 1]
    ],
    veredicto: 'vp', accion: 'escalar', dp: null, rep: 'organismo', mitre: ['T1078'],
    campos: [{ id: 'ip', label: 'IP desconocida', ok: ['{ATQ}'] }, { id: 'causa', label: 'Causa afectada', ok: ['{CAU}'] }],
    pistas: [], explica: 'Hay un intruso en la cuenta, y bloquearla sin más puede hacer que la Provincia pierda el plazo de {CAU}. Se escala por teléfono, ya: N2 y el área definen cómo cortar la sesión ajena y asegurar la presentación.'
  }
);
