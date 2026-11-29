"""html_report.py
----------------
HtmlReport: Genera una vista visual e interactiva
en HTML del reporte de auto-inspección.
"""
from pathlib import Path


class HtmlReport:
    """Genera una vista visual e interactiva en HTML del reporte de auto-inspección."""

    def __init__(self, result) -> None:
        self.result = result

    def write(self, path: Path) -> None:
        """Genera y escribe el archivo HTML con la información de los issues."""
        issues_html = "".join(
            f"""
                <li class="issue-card">
                    <div class="issue-info">
                        <div>
                            <span class="issue-file">{i.file}</span>
                            <span class="issue-line">[Línea {i.line}]</span>
                        </div>
                        <div class="issue-message">
                            <span class="issue-code">{i.code}</span> - {i.message}
                        </div>
                    </div>
                    <div>
                        <span class="severity-badge severity-{i.severity.lower()}">{i.severity}</span>
                    </div>
                </li>
            """
            for i in self.result.issues
        ) or '<li class="success-card">🎉 No se detectaron problemas críticos. ¡Excelente trabajo!</li>'

        html_content = f"""<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>ATOMUM - Reporte de Auto-Inspección</title>
    <style>
        :root {{
            --bg-primary: #0f172a;
            --bg-card: #1e293b;
            --text-primary: #f8fafc;
            --text-secondary: #94a3b8;
            --accent: #38bdf8;
            --border: #334155;
            --severity-high: #f43f5e;
            --severity-medium: #f59e0b;
            --severity-low: #10b981;
        }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
            background: var(--bg-primary);
            color: var(--text-primary);
            margin: 0;
            padding: 20px;
            line-height: 1.5;
        }}
        .container {{
            max-width: 800px;
            margin: 0 auto;
        }}
        header {{
            text-align: center;
            margin-bottom: 30px;
        }}
        h1 {{
            color: var(--accent);
            margin-bottom: 10px;
        }}
        .issues-list {{
            list-style-type: none;
            padding: 0;
        }}
        .issue-card {{
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 16px;
            margin-bottom: 16px;
            display: flex;
            align-items: flex-start;
            justify-content: space-between;
            box-shadow: 0 4px 6px -1px rgb(0 0 0 / 0.1);
        }}
        .issue-info {{
            flex: 1;
            margin-right: 16px;
        }}
        .issue-file {{
            font-weight: bold;
            color: var(--accent);
        }}
        .issue-line {{
            color: var(--text-secondary);
            font-size: 0.9em;
            margin-left: 8px;
        }}
        .issue-code {{
            font-family: monospace;
            background: #0f172a;
            padding: 2px 6px;
            border-radius: 4px;
            color: #cbd5e1;
        }}
        .issue-message {{
            margin-top: 8px;
        }}
        .severity-badge {{
            padding: 4px 8px;
            border-radius: 4px;
            font-size: 0.8em;
            font-weight: bold;
            text-transform: uppercase;
        }}
        .severity-high {{
            background: rgba(244, 63, 94, 0.1);
            color: var(--severity-high);
            border: 1px solid rgba(244, 63, 94, 0.2);
        }}
        .severity-medium {{
            background: rgba(245, 158, 11, 0.1);
            color: var(--severity-medium);
            border: 1px solid rgba(245, 158, 11, 0.2);
        }}
        .severity-low {{
            background: rgba(16, 185, 129, 0.1);
            color: var(--severity-low);
            border: 1px solid rgba(16, 185, 129, 0.2);
        }}
        .success-card {{
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 24px;
            text-align: center;
            color: var(--severity-low);
            font-size: 1.2em;
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🤖 ATOMUM: Reporte de Auditoría Interna</h1>
            <p>Resultados del análisis estático y generación de parches del núcleo cognitivo.</p>
        </header>
        <h2>Issues Detectados:</h2>
        <ul class="issues-list">
            {issues_html}
        </ul>
    </div>
</body>
</html>"""
        path.write_text(html_content, encoding="utf-8")
