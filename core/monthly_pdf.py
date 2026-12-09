"""PDF del informe mensual para dirección, con el mismo contexto (y la misma marca) que la página."""
from . import branding
from .branding import pdf_logo
from html import escape
from io import BytesIO
from pathlib import Path

import reportlab
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from django.utils import timezone


def render_monthly_pdf(context):
    if 'SOCVera' not in pdfmetrics.getRegisteredFontNames():
        fonts = Path(reportlab.__file__).parent / 'fonts'
        pdfmetrics.registerFont(TTFont('SOCVera', str(fonts / 'Vera.ttf')))
        pdfmetrics.registerFont(TTFont('SOCVera-Bold', str(fonts / 'VeraBd.ttf')))
        pdfmetrics.registerFontFamily('SOCVera', normal='SOCVera', bold='SOCVera-Bold')
    palette = {'ink': colors.HexColor('#063B2B'), 'teal': colors.HexColor('#0B612D'), 'light': colors.HexColor('#ECF4E8')}
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle('SOCBody', fontName='SOCVera', fontSize=9, leading=12.5, textColor=palette['ink'], spaceAfter=6))
    styles.add(ParagraphStyle('SOCTitle', parent=styles['SOCBody'], fontName='SOCVera-Bold', fontSize=22, leading=26, spaceAfter=9))
    styles.add(ParagraphStyle('SOCHeading', parent=styles['SOCBody'], fontName='SOCVera-Bold', fontSize=12, leading=16,
                              textColor=palette['teal'], spaceBefore=11, spaceAfter=6, keepWithNext=True))
    styles.add(ParagraphStyle('SOCSmall', parent=styles['SOCBody'], fontSize=8, leading=10.5, textColor=colors.HexColor('#526579')))

    def p(text, style='SOCBody'):
        return Paragraph(escape(str(text)).replace('\n', '<br/>'), styles[style])

    def table(rows, widths):
        result = Table(rows, colWidths=widths, repeatRows=1, hAlign='LEFT')
        result.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, 0), palette['light']), ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                                    ('LINEBELOW', (0, 0), (-1, -1), .3, colors.HexColor('#D7EAD9')), ('TOPPADDING', (0, 0), (-1, -1), 6)]))
        return result

    client, totals, previous = context['client'], context['totals'], context['previous']
    marca = branding.get()
    stream = BytesIO()
    doc = SimpleDocTemplate(stream, pagesize=A4, leftMargin=20*mm, rightMargin=20*mm, topMargin=18*mm, bottomMargin=20*mm,
                            title=f"Informe mensual - {client.name}", author=f'{marca.short_name} - Equipo SOC')
    story = [pdf_logo(), Spacer(1, 2*mm),
             p(f'{marca.name} | Servicio de seguridad gestionada', 'SOCSmall'), p('Informe mensual', 'SOCTitle'),
             p(client.name), p(f"{context['month_label'].capitalize()} · semanas del {context['period_start']:%d/%m} al "
                               f"{context['period_end']:%d/%m/%Y}", 'SOCSmall'),
             p('Lo más importante', 'SOCHeading'), p(context['summary_title']), p(context['summary_text'])]
    if context['soc_summary']:
        story.extend([p('Valoración del SOC', 'SOCHeading'), p(context['soc_summary'])])
    metrics = Table([[p(f'{value}\n{label}') for value, label in (
        (totals['security'], 'Detecciones'), (totals['blocked'], 'Bloqueadas'), (totals['allowed'], 'Permitidas'),
        (totals['availability'], 'Disponibilidad'))]], colWidths=[42.5*mm]*4, hAlign='LEFT')
    metrics.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, -1), palette['light']), ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                                 ('TOPPADDING', (0, 0), (-1, -1), 9), ('BOTTOMPADDING', (0, 0), (-1, -1), 6)]))
    story.extend([Spacer(1, 4*mm), metrics])
    if previous:
        story.append(p(f"Mes anterior: {previous['security']} detecciones, {previous['blocked']} bloqueadas y "
                       f"{previous['allowed']} permitidas.", 'SOCSmall'))
    index = context.get('index')
    if index:
        story.append(p('Índice de seguridad', 'SOCHeading'))
        story.append(p(f"{index['score']} de 100 · {index['label']} al {index['day']:%d/%m/%Y}"
                       + (f" (mes anterior: {index['previous']})." if index['previous'] is not None else '.')))
        for f in index['weak']:
            story.append(p(f"· {f['label']}: {f['detail']}" + (f" {f['action']}" if f.get('action') else '')))
    connectivity = context.get('connectivity') or {}
    if connectivity.get('firewalls'):
        story.append(p('Conexión a Internet', 'SOCHeading'))
        if connectivity['reporting']:
            story.append(p(f"{connectivity['total']} caída{'s' if connectivity['total'] != 1 else ''} de Internet notificada"
                           f"{'s' if connectivity['total'] != 1 else ''} por los firewalls durante el mes."))
        for row in connectivity['rows']:
            story.append(p(f"· {row['site']} / {row['firewall']}: " + (
                (f"{row['outages']} caída{'s' if row['outages'] != 1 else ''}" + (f", la última el {row['last']:%d/%m %H:%M}" if row['last'] else ''))
                if row['reports'] else 'no informa de caídas') + '.'))
        story.append(p('El fabricante no informa de cuándo vuelve la conexión, así que no se indica la duración.', 'SOCSmall'))
    plan = context.get('plan')
    if plan:
        story.append(p('Plan de seguridad', 'SOCHeading'))
        if plan['done']:
            count = len(plan['done'])
            story.append(p(f"{count} mejora{'s' if count != 1 else ''} hecha{'s' if count != 1 else ''} este mes:"))
            for title in plan['done']:
                story.append(p(f'· {title}.'))
        else:
            story.append(p('Ninguna mejora del plan se completó este mes.'))
        story.append(p(f"{plan['pending']} pendiente{'s' if plan['pending'] != 1 else ''}"
                       + (f", {plan['client_pending']} a vuestro cargo" if plan['client_pending'] else '') + '.'
                       + (f" Fuera de plazo: {', '.join(plan['late'])}." if plan['late'] else '')))
        for review in plan['reviews']:
            story.append(p(f"Revisión del plan el {timezone.localtime(review['reviewed_at']):%d/%m/%Y}"
                           + (f" con {review['reviewer']}" if review['reviewer'] else '') + '.'))
        story.append(p((f"Vuestro analista: {plan['analyst']}. " if plan['analyst'] else '')
                       + (f"Próxima revisión prevista el {plan['next_review']:%d/%m/%Y}. " if plan['next_review'] else '')
                       + 'El detalle está en «Plan de seguridad» del portal.', 'SOCSmall'))
    m365 = context.get('m365')
    if m365:
        story.append(p('Microsoft 365', 'SOCHeading'))
        if m365['total']:
            story.append(p(f"{m365['total']} detección{'es' if m365['total'] != 1 else ''} en vuestro Microsoft 365 durante el mes"
                           + (f", {m365['high']} importante{'s' if m365['high'] != 1 else ''}" if m365['high'] else '')
                           + (f"; {m365['incidents']} acabaron en incidencia" if m365['incidents'] else '') + '.'))
            for label, n in m365['by_kind']:
                story.append(p(f'· {label}: {n}.'))
        else:
            story.append(p('Sin detecciones en vuestro Microsoft 365 durante el mes.'))
        story.append(p('Una detección no significa que una cuenta esté comprometida; el detalle está en el portal.', 'SOCSmall'))
    service = context.get('service') or {}
    if service.get('any'):
        story.append(p('Trabajo del SOC con vuestra empresa', 'SOCHeading'))
        v, r, c = service['vulnerabilities'], service['requests'], service['policies']
        if v['advised'] or v['fixed'] or v['pending']:
            story.append(p(f"Vulnerabilidades de los firewalls: {v['advised']} avisadas en el mes, {v['fixed']} corregidas y "
                           f"{v['pending']} pendientes de actualizar al publicar"
                           + (f" ({', '.join(v['pending_firewalls'])})" if v['pending_firewalls'] else '') + '.'
                           + (' Alguna de las pendientes se está explotando activamente: conviene actualizar cuanto antes.' if v['exploited'] else '')))
        if r['opened'] or r['resolved'] or r['open']:
            story.append(p(f"Solicitudes al SOC: {r['opened']} recibidas en el mes, {r['resolved']} resueltas y {r['open']} abiertas al publicar."
                           + (f" Tiempo habitual hasta la primera respuesta: {r['median_response_hours']} h." if r['median_response_hours'] is not None else '')))
        if c['offered'] or c['applied'] or c['verified'] or c['awaiting']:
            story.append(p(f"Cambios de seguridad propuestos: {c['offered']} propuestos en el mes, {len(c['applied'])} aplicados y "
                           f"{len(c['verified'])} comprobados."))
            for title in c['applied']:
                story.append(p(f'· Aplicado: {title}'))
            for title in c['awaiting']:
                story.append(p(f'· Pendiente de vuestra decisión: {title}'))
    metrics = context.get('metrics') or {}
    if metrics.get('any'):
        story.append(p('Tiempos de atención', 'SOCHeading'))
        cases = metrics['cases']
        if cases:
            story.append(p(f"{len(cases)} incidencia{'s' if len(cases) != 1 else ''} comunicada{'s' if len(cases) != 1 else ''} "
                           f"que entr{'aron' if len(cases) != 1 else 'ó'} en el SOC este mes. Tiempo desde que entró cada una:"))
            head = ['Hito', 'Mediana', 'Media', 'Casos'] + (['Dentro de plazo'] if metrics['sla_active'] else [])
            rows = [[p(h, 'SOCSmall') for h in head]]
            for m in metrics['milestones']:
                values = [m['label'], (m['stats'] or {}).get('median_label', '—'), (m['stats'] or {}).get('mean_label', '—'),
                          f"{(m['stats'] or {}).get('count', 0)}" + (f" · {m['pending']} pendiente{'s' if m['pending'] != 1 else ''}" if m['pending'] else '')]
                if metrics['sla_active']:
                    values.append(f"{m['met']} de {m['measured']}" if m['measured'] else '—')
                rows.append([p(v, 'SOCSmall') for v in values])
            story.append(table(rows, [42*mm, 28*mm, 28*mm, 40*mm, 32*mm][:len(head)]))
            rows = [[p(h, 'SOCSmall') for h in ('Incidencia', 'Gravedad', 'Acuse', 'Diagnóstico', 'Resolución')]]
            for c in cases:
                rows.append([p(f"{c['title']} ({timezone.localtime(c['created_at']):%d/%m %H:%M})", 'SOCSmall'), p(c['severity'], 'SOCSmall')]
                            + [p(c['labels'][k], 'SOCSmall') for k in ('acknowledge', 'investigate', 'resolve')])
            story.append(Spacer(1, 3*mm))
            story.append(table(rows, [68*mm, 22*mm, 26*mm, 26*mm, 26*mm]))
        else:
            story.append(p('Ninguna incidencia comunicada entró en el SOC este mes: no hay tiempos de incidencias que medir.'))
        r, a = metrics['requests'], metrics['alerts']
        if r['count']:
            story.append(p(f"Solicitudes: {r['count']} en el mes. Primera respuesta: "
                           + (f"mediana {r['first']['median_label']}" if r['first'] else 'ninguna todavía')
                           + (f" ({r['first_pending']} sin respuesta aún)" if r['first_pending'] else '') + '. Resolución: '
                           + (f"mediana {r['resolve']['median_label']}" if r['resolve'] else 'ninguna resuelta todavía') + '.'))
        if a['count']:
            story.append(p(f"Avisos urgentes: {a['count']} en el mes. Desde la detección hasta el envío: "
                           + (f"mediana {a['sent']['median_label']}" if a['sent'] else 'ninguno enviado') + '.'))
        story.append(p('Tiempo natural desde que cada caso entró en el SOC. La resolución no cuenta el tiempo que el caso esperó '
                       'vuestra respuesta. El aviso se mide hasta que el servicio de correo lo aceptó, no hasta que llegó.', 'SOCSmall'))
    story.append(p('Evolución por semanas', 'SOCHeading'))
    rows = [[p(label, 'SOCSmall') for label in ('Semana', 'Detecciones', 'Bloqueadas', 'Permitidas', 'Sin confirmar', 'Firewalls con datos')]]
    for week in context['weeks']:
        rows.append([p(f"{week['start']:%d/%m} – {week['end']:%d/%m}", 'SOCSmall')] + (
            [p('Sin datos', 'SOCSmall')] + [p('', 'SOCSmall')] * 4 if week['missing'] else
            [p(week[k], 'SOCSmall') for k in ('security', 'blocked', 'allowed', 'unknown')] + [p(f"{week['observed']} de {week['devices']}", 'SOCSmall')]))
    story.append(table(rows, [32*mm, 26*mm, 26*mm, 26*mm, 26*mm, 34*mm]))
    proactive = context.get('proactive') or {}
    if proactive:
        story.append(p('Bloqueo proactivo del SOC', 'SOCHeading'))
        if proactive.get('inbound'):
            item = proactive['inbound']
            sources = item.get('sources') or {}
            story.append(p(f"Lista de {item['entries']} direcciones IP maliciosas en {', '.join(item['firewalls'])}."
                           + (f" De ellas, {sources['crowdsec']} figuran en las listas de CrowdSec y {sources['qfeeds']} en las de Q-Feeds."
                              if sources.get('qfeeds') else '')
                           + (f" Durante el mes bloqueó {item['packets']} paquetes." if item['measured'] else ' La medición está empezando.')))
        if proactive.get('outbound'):
            item = proactive['outbound']
            story.append(p(f"Bloqueo de salida hacia {item['entries']} destinos asociados a malware o control remoto"
                           + (f": {item['packets']} paquetes cortados en el mes." if item['measured'] else '.')))
        if proactive.get('dns'):
            item = proactive['dns']
            story.append(p(f"En {', '.join(item['firewalls'])} se bloquean {item['entries']} dominios maliciosos de Q-Feeds"
                           + (f"; el DNS bloqueó {item['queries']} consultas en el mes." if item['measured'] else '.')
                           + ' Una consulta bloqueada no significa que un equipo esté infectado.'))
        if proactive.get('preventive'):
            item = proactive['preventive']
            story.append(p(f"Lista preventiva de {item['entries']} direcciones de Q-Feeds, una fuente de inteligencia de amenazas, "
                           'aunque todavía no hayan atacado a ningún cliente'
                           + (f": {item['packets']} paquetes cortados en el mes." if item['measured'] else '.')))
    story.append(p('Recomendaciones del mes', 'SOCHeading'))
    for index, item in enumerate(context['recommendations'], 1):
        assets = ', '.join(item['assets']) + (f" y {item['more_assets']} más" if item['more_assets'] else '')
        story.append(p(f"{index}. {item['text']} (Equipos: {assets}; {item['weeks']} semana{'s' if item['weeks'] != 1 else ''}.)"))
    if not context['recommendations']:
        story.append(p('No hay recomendaciones concretas en los informes semanales del mes.'))
    story.append(p('Seguimiento y actuaciones', 'SOCHeading'))
    story.append(p(f"Comunicaciones publicadas en el mes: {len(context['publications'])}."))
    for item in context['publications']:
        story.append(p(f"· {item['title']} — {item['status']}"))
    story.append(p(f"Actuaciones validadas en el mes: {len(context['validated_tasks'])}. Pendientes al publicar: {len(context['pending_tasks'])}."))
    for item in context['validated_tasks']:
        story.append(p(f"· Validada: {item['title']}"))
    for item in context['pending_tasks']:
        story.append(p(f"· {item['title']} — {item['status']}" + (f" (fecha acordada {item['due_at']:%d/%m/%Y})" if item['due_at'] else '')))
    story.extend([p('Alcance', 'SOCHeading'),
                  p('Las cifras suman los informes semanales de las semanas que empiezan en el mes, los mismos que recibió cada '
                    'semana. Describen los eventos recibidos por el SOC para las fuentes verificadas: un cero no confirma recepción '
                    'continua ni ausencia de ataques, y una detección aislada no demuestra un compromiso. Más o menos detecciones '
                    'no indica por sí solo más o menos riesgo.'),
                  p(f'Para consultas y aclaraciones: {marca.support_email}', 'SOCSmall')] + ([p(marca.legal_footer, 'SOCSmall')] if marca.legal_footer else []))

    def footer(canvas, document):
        canvas.saveState()
        canvas.setFont('SOCVera', 8)
        canvas.setFillColor(colors.HexColor('#526579'))
        canvas.drawString(20*mm, 12*mm, f'{marca.short_name} | Informe confidencial')
        canvas.drawRightString(190*mm, 12*mm, f'Página {document.page}')
        canvas.restoreState()
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return stream.getvalue()
