"""ExportaÃ§Ã£o de relatÃ³rio de histÃ³rico em PDF (sem dependÃªncias externas â€” usa HTML+CSS)."""

import io
import datetime


def build_pdf_html(analyses: list) -> str:
    """Gera HTML estilizado para conversÃ£o em PDF via print-to-pdf."""
    rows = ''
    for a in analyses:
        risk_color = {'low': '#10b981', 'medium': '#f59e0b', 'high': '#ef4444'}.get(a.get('risk_level', ''), '#94a3b8')
        rows += (
            f'<tr>'
            f'<td>{a.get("id", "")}</td>'
            f'<td>{a.get("analysis_type", "")}</td>'
            f'<td style="max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{a.get("content", "")}</td>'
            f'<td style="color:{risk_color};font-weight:600">{a.get("risk_level", "")}</td>'
            f'<td>{a.get("created_at", "")}</td>'
            f'</tr>'
        )
    now = datetime.datetime.now().strftime('%Y-%m-%d %H:%M')
    return f'''<!DOCTYPE html>
<html lang="pt">
<head>
<meta charset="UTF-8">
<title>CyberGuard AI â€” RelatÃ³rio de AnÃ¡lises</title>
<style>
  body {{ font-family: Arial, sans-serif; font-size: 12px; color: #1e293b; padding: 24px; }}
  h1 {{ font-size: 18px; margin-bottom: 4px; }}
  .meta {{ color: #64748b; font-size: 11px; margin-bottom: 20px; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th {{ background: #0f172a; color: #fff; padding: 8px 10px; text-align: left; font-size: 11px; }}
  td {{ padding: 7px 10px; border-bottom: 1px solid #e2e8f0; }}
  tr:nth-child(even) {{ background: #f8fafc; }}
</style>
</head>
<body>
<h1>CyberGuard AI â€” RelatÃ³rio de AnÃ¡lises</h1>
<p class="meta">Gerado em {now} Â· Total: {len(analyses)} anÃ¡lise(s)</p>
<table>
  <thead><tr><th>#</th><th>Tipo</th><th>ConteÃºdo</th><th>Risco</th><th>Data</th></tr></thead>
  <tbody>{rows}</tbody>
</table>
</body>
</html>'''


def get_pdf_response(analyses: list):
    """Devolve um Response Flask com o HTML do relatÃ³rio (download)."""
    from flask import Response
    html = build_pdf_html(analyses)
    return Response(
        html,
        mimetype='text/html',
        headers={'Content-Disposition': 'attachment; filename="cyberguard-relatorio.html"'}
    )
