import json, subprocess
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.utils import get_column_letter as L

datos = json.loads(subprocess.run(['node', '--input-type=module', '-e', """
import { codigo } from './scripts/build.mjs';
const { CASOS, AMBITOS, TECNICAS, Motor } = new Function(codigo({ app: false }) + ';return { CASOS, AMBITOS, TECNICAS, Motor }')();
const orden = CASOS.slice().sort((a, b) => AMBITOS.findIndex((x) => x.id === a.ambito) - AMBITOS.findIndex((x) => x.id === b.ambito) || a.nivel - b.nivel);
console.log(JSON.stringify(orden.map((c) => { const al = Motor.instanciar(c, 'revision'); return { ...al, org: AMBITOS.findIndex((x) => x.id === c.ambito), tec: c.mitre.map((k) => k === 'NA' ? TECNICAS.NA : TECNICAS[k] ? k + ' ' + TECNICAS[k] : k) }; })));
"""], capture_output=True, text=True, check=True).stdout)
ULTIMA = len(datos) + 1

VER = {'vp': 'Verdadero positivo', 'fp': 'Falso positivo', 'benigno': 'Benigno'}
ACC = {'cerrar': 'Cerrar', 'escalar': 'Escalar a N2', 'contener': 'Contener'}
REP = {'no': 'Sin efecto: registro semanal', 'organismo': 'Un organismo: se reporta a la ATI', 'provincia': 'Varios organismos: se reporta a la ATI', None: 'Opinable, no puntúa'}
DP = {True: 'Sí', False: 'No', None: 'Opinable, no puntúa'}
SEV = {'critica': 'Crítica', 'alta': 'Alta', 'media': 'Media', 'baja': 'Baja'}
# Decisiones de criterio que un revisor con experiencia podría resolver de otra manera.
DISCUTIR = {
    'DHU-1': 'Un robo de equipo: ¿lo maneja el SOC o Soporte?',
    'EDU-3': 'Se escala porque N1 no tiene permiso. En SFC-1, muy parecido, sí lo tiene y contiene.',
    'SFC-1': 'Se contiene porque N1 tiene permiso. En EDU-3, muy parecido, no lo tiene y escala.',
    'GOB-1': 'Barrido bloqueado: algunos SOC lo clasifican como benigno o informativo.',
    'PES-1': 'Ataque bloqueado: algunos SOC lo clasifican como benigno o informativo.',
    'AMB-1': 'Phishing retenido por el filtro: ¿se cierra sin avisar a los destinatarios?',
    'ENR-1': 'Rociado de claves sin éxito: ¿se cierra o se avisa al organismo?',
    'IAS-1': 'Ataque mitigado: ¿se cierra o se informa a N2 por su magnitud?',
    'GAB-1': '¿Falso positivo o benigno? Los fallos existieron, pero no hubo fuerza bruta.',
    'FIS-2': '¿Falso positivo o benigno? Hubo movimiento de archivos, no borrado.',
    'DGS-2': '¿Falso positivo o benigno? La falla fue real, pero no hubo sabotaje.',
    'TUR-1': '¿Falso positivo o benigno? El pico fue real, pero no hubo ataque.',
    'CYT-3': 'Uso de IA externa: ¿se escala siempre o primero se avisa al área?',
    'TUR-2': 'N1 restaura la portada: ¿tendría ese permiso en un organismo real?',
    'GOB-2': 'N1 aísla un servidor compartido porque hay réplica: ¿debería decidirlo N2?',
    'VIN-3': 'Datos personales marcados como afectados aunque los sistemas propios están intactos.',
    'POR-3': 'Baliza apagada: ¿alcanza con escalar o N1 debe llamar antes a Prefectura?',
    'BAN-3': 'El banco tendría su propio SOC: ¿es realista que lo atienda este?',
}
assert set(DISCUTIR) <= {c['id'] for c in datos}

AZUL, CELESTE = PatternFill('solid', fgColor='DCEBF8'), PatternFill('solid', fgColor='FFF6D6')
ajuste = Alignment(wrap_text=True, vertical='top')
wb = Workbook(); r = wb.active; r.title = 'Resumen'; w = wb.create_sheet('Casos')

COL = [('ID', 9), ('Caso', 30), ('Revisor', 14), ('Estado', 16), ('Observaciones', 38), ('Punto a discutir', 32), ('Veredicto', 18), ('Acción', 14), ('Alcance y reporte', 26),
       ('Datos personales', 16), ('Técnica ATT&CK', 26), ('Datos clave', 32), ('Registros del caso (» = evidencia clave)', 66), ('Fundamento', 54), ('Qué informa la alerta', 36),
       ('Organismo', 32), ('Área', 24), ('Nivel', 8), ('Severidad', 11)]
w.append([c for c, _ in COL])
for i, c in enumerate(datos):
    fila_revisor = 6 + (c['org'] + c['nivel']) % 3
    regs = '\n'.join(f"{'»' if l['clave'] else '·'} {l['t']} [{l['f']}] {l['m']}" for l in c['registros'] if l['n'] < 100)
    w.append([c['id'], c['titulo'], f'=Resumen!$A${fila_revisor}', 'Pendiente', None, DISCUTIR.get(c['id']), VER[c['veredicto']], ACC[c['accion']], REP[c['rep']], DP[c['dp']],
              ' o '.join(c['tec']), '\n'.join(f"{f['label']}: {f['ok'][0]}" for f in c['campos']), regs, c['explica'], c['resumen'], c['ambito']['organismo'], c['dep'], c['nivel'], SEV[c['sev']]])
for j, (_, ancho) in enumerate(COL, 1):
    w.column_dimensions[L(j)].width = ancho
    w.cell(1, j).fill = AZUL
    for f in range(2, ULTIMA + 1): w.cell(f, j).alignment = ajuste
w.freeze_panes = 'B2'
for f in range(2, ULTIMA + 1):
    for j in (4, 5): w.cell(f, j).fill = CELESTE

est = ['Pendiente', 'De acuerdo', 'Cambiar', 'Dudoso']
r['A1'] = 'Revisión de casos de Athena ActiveShield'; r['A1'].font = Font(bold=True, size=16)
r['A2'] = f'=COUNTIFS(Casos!$D$2:$D${ULTIMA},"<>Pendiente")&" de "&COUNTA(Casos!$A$2:$A${ULTIMA})&" casos revisados"'; r['A2'].font = Font(size=12)
r['A4'] = 'Avance por revisor (cambiá los tres nombres acá y se actualizan en Casos)'; r['A4'].font = Font(bold=True)
for j, t in enumerate(['Revisor', 'Asignados'] + est + ['Avance'], 1): r.cell(5, j, t).fill = AZUL
for k in range(3):
    f = 6 + k; r.cell(f, 1, f'Socio {k + 1}').fill = CELESTE
    r.cell(f, 2, f'=COUNTIFS(Casos!$C$2:$C${ULTIMA},$A{f})')
    for j in range(4): r.cell(f, 3 + j, f'=COUNTIFS(Casos!$C$2:$C${ULTIMA},$A{f},Casos!$D$2:$D${ULTIMA},{L(3 + j)}$5)')
    r.cell(f, 7, f'=IF($B{f}=0,0,1-C{f}/$B{f})').number_format = '0%'
r['A10'] = 'Cómo revisar'; r['A10'].font = Font(bold=True)
pasos = ['1. En Casos, filtrá la columna Revisor por tu nombre.',
         '2. Leé los registros sin mirar la solución y decidí qué harías.',
         '3. Compará con Veredicto, Acción y Fundamento, y elegí un Estado.',
         '4. Si marcás Cambiar o Dudoso, escribí el motivo en Observaciones.',
         f'5. Empezá por los {len(DISCUTIR)} casos con texto en «Punto a discutir»: son los más opinables.']
notas = ['Los datos (cuentas, IP, trámites) son un ejemplo: en el simulador cambian en cada intento.',
         'En el simulador se suma actividad normal como distracción; acá solo están los registros propios de cada caso.',
         'La ATI es la Agencia de Tecnologías de la Información: una propuesta de Grupo Athena que hoy no existe.',
         'Los organismos son reales; los incidentes y las personas son inventados.']
for k, t in enumerate(pasos): r.cell(11 + k, 1, t)
r['A17'] = 'Para tener en cuenta'; r['A17'].font = Font(bold=True)
for k, t in enumerate(notas): r.cell(18 + k, 1, t)
r.column_dimensions['A'].width = 24
for j in range(2, 8): r.column_dimensions[L(j)].width = 13
wb.save('revision-casos.xlsx')
from collections import Counter
print(Counter((c['org'] + c['nivel']) % 3 for c in datos), len(DISCUTIR), max(len(w.cell(f, 13).value) for f in range(2, ULTIMA + 1)))
