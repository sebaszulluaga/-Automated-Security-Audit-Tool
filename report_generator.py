"""
report_generator.py - Generación de reportes HTML tipo pentest profesional
Automated Security Audit Tool
"""

import os
from datetime import datetime
from typing import Optional


# ─────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────

RISK_COLORS = {
    "HIGH":   "#ef4444",
    "MEDIUM": "#f59e0b",
    "LOW":    "#3b82f6",
    "INFO":   "#6b7280",
}

RISK_BG = {
    "HIGH":   "#fef2f2",
    "MEDIUM": "#fffbeb",
    "LOW":    "#eff6ff",
    "INFO":   "#f9fafb",
}

RISK_BADGE = {
    "HIGH":   "risk-high",
    "MEDIUM": "risk-medium",
    "LOW":    "risk-low",
    "INFO":   "risk-info",
}


def _badge(level: str) -> str:
    cls = RISK_BADGE.get(level, "risk-info")
    return f'<span class="badge {cls}">{level}</span>'


def _safe(text) -> str:
    """Escapa caracteres HTML básicos."""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# ─────────────────────────────────────────────
# SECCIONES HTML
# ─────────────────────────────────────────────

def _css() -> str:
    return """
    <style>
      @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Sora:wght@300;400;600;700;800&display=swap');

      :root {
        --bg:        #0a0e1a;
        --surface:   #111827;
        --surface2:  #1a2236;
        --border:    #1e2d45;
        --accent:    #00d4ff;
        --accent2:   #7c3aed;
        --text:      #e2e8f0;
        --muted:     #64748b;
        --high:      #ef4444;
        --medium:    #f59e0b;
        --low:       #3b82f6;
        --info:      #6b7280;
      }

      *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

      body {
        font-family: 'Sora', sans-serif;
        background: var(--bg);
        color: var(--text);
        min-height: 100vh;
        line-height: 1.6;
      }

      /* ── HEADER ── */
      .header {
        background: linear-gradient(135deg, #0a0e1a 0%, #111827 50%, #0f1929 100%);
        border-bottom: 1px solid var(--border);
        padding: 3rem 4rem 2.5rem;
        position: relative;
        overflow: hidden;
      }
      .header::before {
        content: '';
        position: absolute;
        top: -80px; right: -80px;
        width: 400px; height: 400px;
        border-radius: 50%;
        background: radial-gradient(circle, rgba(0,212,255,0.08) 0%, transparent 70%);
        pointer-events: none;
      }
      .header::after {
        content: '';
        position: absolute;
        bottom: -60px; left: 200px;
        width: 300px; height: 300px;
        border-radius: 50%;
        background: radial-gradient(circle, rgba(124,58,237,0.06) 0%, transparent 70%);
        pointer-events: none;
      }
      .header-top {
        display: flex;
        justify-content: space-between;
        align-items: flex-start;
        flex-wrap: wrap;
        gap: 1rem;
      }
      .brand {
        display: flex;
        align-items: center;
        gap: 0.75rem;
      }
      .brand-icon {
        width: 42px; height: 42px;
        background: linear-gradient(135deg, var(--accent), var(--accent2));
        border-radius: 10px;
        display: flex; align-items: center; justify-content: center;
        font-size: 1.2rem;
      }
      .brand-text {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.75rem;
        color: var(--accent);
        letter-spacing: 0.15em;
        text-transform: uppercase;
      }
      .report-title {
        font-size: 2.2rem;
        font-weight: 800;
        color: #fff;
        margin-top: 1.5rem;
        letter-spacing: -0.02em;
      }
      .report-title span { color: var(--accent); }
      .meta-grid {
        display: flex;
        gap: 2rem;
        margin-top: 1.5rem;
        flex-wrap: wrap;
      }
      .meta-item label {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.65rem;
        color: var(--muted);
        text-transform: uppercase;
        letter-spacing: 0.1em;
        display: block;
      }
      .meta-item span {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.9rem;
        color: var(--accent);
      }
      .confidential {
        background: rgba(239,68,68,0.1);
        border: 1px solid rgba(239,68,68,0.3);
        color: #ef4444;
        padding: 0.35rem 0.85rem;
        border-radius: 6px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.7rem;
        letter-spacing: 0.12em;
        text-transform: uppercase;
        white-space: nowrap;
        align-self: flex-start;
      }

      /* ── LAYOUT ── */
      .container { max-width: 1200px; margin: 0 auto; padding: 3rem 4rem; }

      /* ── EXECUTIVE SUMMARY ── */
      .summary-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
        gap: 1rem;
        margin-bottom: 3rem;
      }
      .stat-card {
        background: var(--surface);
        border: 1px solid var(--border);
        border-radius: 12px;
        padding: 1.5rem;
        text-align: center;
        transition: border-color 0.2s;
      }
      .stat-card:hover { border-color: var(--accent); }
      .stat-card .number {
        font-size: 2.5rem;
        font-weight: 800;
        font-family: 'JetBrains Mono', monospace;
        line-height: 1;
        margin-bottom: 0.35rem;
      }
      .stat-card .label {
        font-size: 0.75rem;
        color: var(--muted);
        text-transform: uppercase;
        letter-spacing: 0.08em;
      }
      .stat-card.high   .number { color: var(--high); }
      .stat-card.medium .number { color: var(--medium); }
      .stat-card.low    .number { color: var(--low); }
      .stat-card.info   .number { color: var(--info); }
      .stat-card.hosts  .number { color: var(--accent); }

      /* ── RISK BAR ── */
      .risk-bar-wrap { margin-bottom: 3rem; }
      .risk-bar-wrap h3 {
        font-size: 0.7rem;
        color: var(--muted);
        text-transform: uppercase;
        letter-spacing: 0.15em;
        margin-bottom: 0.75rem;
      }
      .risk-bar {
        height: 12px;
        border-radius: 999px;
        display: flex;
        overflow: hidden;
        background: var(--surface);
      }
      .risk-segment { height: 100%; transition: width 0.6s ease; }
      .risk-segment.seg-high   { background: var(--high); }
      .risk-segment.seg-medium { background: var(--medium); }
      .risk-segment.seg-low    { background: var(--low); }
      .risk-segment.seg-info   { background: var(--info); }

      /* ── SECTIONS ── */
      .section { margin-bottom: 3.5rem; }
      .section-header {
        display: flex;
        align-items: center;
        gap: 0.75rem;
        margin-bottom: 1.5rem;
        padding-bottom: 0.75rem;
        border-bottom: 1px solid var(--border);
      }
      .section-header h2 {
        font-size: 1.1rem;
        font-weight: 700;
        color: #fff;
        letter-spacing: -0.01em;
      }
      .section-num {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.65rem;
        color: var(--accent);
        background: rgba(0,212,255,0.08);
        border: 1px solid rgba(0,212,255,0.2);
        padding: 0.2rem 0.55rem;
        border-radius: 4px;
      }

      /* ── HOST CARD ── */
      .host-card {
        background: var(--surface);
        border: 1px solid var(--border);
        border-radius: 14px;
        margin-bottom: 2rem;
        overflow: hidden;
      }
      .host-header {
        padding: 1.25rem 1.75rem;
        display: flex;
        align-items: center;
        justify-content: space-between;
        flex-wrap: wrap;
        gap: 0.75rem;
        border-bottom: 1px solid var(--border);
      }
      .host-ip {
        font-family: 'JetBrains Mono', monospace;
        font-size: 1.2rem;
        font-weight: 700;
        color: #fff;
      }
      .host-meta {
        display: flex;
        gap: 1.5rem;
        font-size: 0.8rem;
        color: var(--muted);
        font-family: 'JetBrains Mono', monospace;
        flex-wrap: wrap;
      }
      .host-meta span strong { color: var(--text); }

      /* ── PORTS TABLE ── */
      .ports-section { padding: 1.5rem 1.75rem; border-bottom: 1px solid var(--border); }
      .ports-section h4 {
        font-size: 0.7rem;
        text-transform: uppercase;
        letter-spacing: 0.12em;
        color: var(--muted);
        margin-bottom: 0.85rem;
      }
      table { width: 100%; border-collapse: collapse; }
      th {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.62rem;
        text-transform: uppercase;
        letter-spacing: 0.1em;
        color: var(--muted);
        text-align: left;
        padding: 0.5rem 0.75rem;
        border-bottom: 1px solid var(--border);
      }
      td {
        font-size: 0.82rem;
        padding: 0.6rem 0.75rem;
        border-bottom: 1px solid rgba(255,255,255,0.04);
        font-family: 'JetBrains Mono', monospace;
        color: var(--text);
      }
      tr:last-child td { border-bottom: none; }
      tr:hover td { background: var(--surface2); }
      td.port-num { color: var(--accent); font-weight: 700; }
      td.service  { color: #a78bfa; }
      td.version  { color: var(--muted); font-size: 0.75rem; }

      /* ── FINDINGS ── */
      .findings-section { padding: 1.5rem 1.75rem; }
      .findings-section h4 {
        font-size: 0.7rem;
        text-transform: uppercase;
        letter-spacing: 0.12em;
        color: var(--muted);
        margin-bottom: 0.85rem;
      }
      .finding {
        display: flex;
        gap: 1rem;
        padding: 1rem;
        border-radius: 8px;
        margin-bottom: 0.6rem;
        border: 1px solid transparent;
        align-items: flex-start;
      }
      .finding.high   { background: rgba(239,68,68,0.06);  border-color: rgba(239,68,68,0.15); }
      .finding.medium { background: rgba(245,158,11,0.06); border-color: rgba(245,158,11,0.15); }
      .finding.low    { background: rgba(59,130,246,0.06); border-color: rgba(59,130,246,0.15); }
      .finding.info   { background: rgba(107,114,128,0.06);border-color: rgba(107,114,128,0.15);}
      .finding-body { flex: 1; }
      .finding-title {
        font-size: 0.85rem;
        font-weight: 600;
        color: var(--text);
        margin-bottom: 0.3rem;
      }
      .finding-desc {
        font-size: 0.78rem;
        color: var(--muted);
        margin-bottom: 0.35rem;
      }
      .finding-rec {
        font-size: 0.73rem;
        color: var(--accent);
        font-family: 'JetBrains Mono', monospace;
      }
      .finding-rec::before { content: '→ '; }

      /* ── BADGE ── */
      .badge {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.62rem;
        font-weight: 700;
        padding: 0.25rem 0.6rem;
        border-radius: 4px;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        white-space: nowrap;
        flex-shrink: 0;
        margin-top: 0.15rem;
      }
      .risk-high   { background: rgba(239,68,68,0.15);  color: #ef4444; border: 1px solid rgba(239,68,68,0.3); }
      .risk-medium { background: rgba(245,158,11,0.15); color: #f59e0b; border: 1px solid rgba(245,158,11,0.3); }
      .risk-low    { background: rgba(59,130,246,0.15); color: #3b82f6; border: 1px solid rgba(59,130,246,0.3); }
      .risk-info   { background: rgba(107,114,128,0.15);color: #9ca3af; border: 1px solid rgba(107,114,128,0.3);}

      /* ── FOOTER ── */
      footer {
        border-top: 1px solid var(--border);
        padding: 2rem 4rem;
        display: flex;
        justify-content: space-between;
        align-items: center;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.7rem;
        color: var(--muted);
        flex-wrap: wrap;
        gap: 1rem;
      }

      /* ── DISCLAIMER ── */
      .disclaimer {
        background: var(--surface);
        border: 1px solid var(--border);
        border-left: 3px solid var(--medium);
        border-radius: 8px;
        padding: 1rem 1.25rem;
        font-size: 0.78rem;
        color: var(--muted);
        margin-bottom: 3rem;
      }
      .disclaimer strong { color: var(--medium); }

      @media (max-width: 768px) {
        .header, .container { padding: 1.5rem; }
        .report-title { font-size: 1.5rem; }
        footer { padding: 1.5rem; }
      }
    </style>
    """


def _generate_host_section(host: dict, index: int) -> str:
    """Genera HTML para una sección de host con sus puertos y hallazgos."""
    ip = _safe(host.get("ip", "N/A"))
    hostname = _safe(host.get("hostname", ""))
    os_info = _safe(host.get("os_info", "Desconocido"))
    global_risk = host.get("global_risk", "INFO")
    ports = host.get("ports_raw", [])
    findings = host.get("findings", [])
    stats = host.get("stats", {})

    # Ports table
    port_rows = ""
    for p in ports:
        svc = _safe(p.get("service", ""))
        prod = _safe(p.get("product", ""))
        ver = _safe(p.get("version", ""))
        ver_str = f"{prod} {ver}".strip() or "—"
        proto = _safe(p.get("protocol", "tcp").upper())
        port_rows += f"""
        <tr>
          <td class="port-num">{p.get('port','')}/{proto}</td>
          <td class="service">{svc}</td>
          <td class="version">{ver_str}</td>
          <td><span class="badge risk-info">OPEN</span></td>
        </tr>"""

    ports_table = f"""
    <div class="ports-section">
      <h4>Puertos Abiertos ({len(ports)})</h4>
      <table>
        <thead>
          <tr>
            <th>Puerto/Proto</th>
            <th>Servicio</th>
            <th>Versión</th>
            <th>Estado</th>
          </tr>
        </thead>
        <tbody>{port_rows if port_rows else '<tr><td colspan="4" style="color:var(--muted);text-align:center">Sin puertos abiertos</td></tr>'}</tbody>
      </table>
    </div>""" if ports else ""

    # Findings
    finding_items = ""
    for f in findings:
        level = f.get("level", "INFO").lower()
        cat = _safe(f.get("category", ""))
        desc = _safe(f.get("description", ""))
        rec = _safe(f.get("recommendation", ""))
        port_info = f.get("port", "")
        port_str = f" — Puerto {port_info}" if port_info else ""
        finding_items += f"""
        <div class="finding {level}">
          {_badge(f.get("level","INFO"))}
          <div class="finding-body">
            <div class="finding-title">{cat}{port_str}</div>
            <div class="finding-desc">{desc}</div>
            <div class="finding-rec">{rec}</div>
          </div>
        </div>"""

    hostname_str = f" / {hostname}" if hostname else ""
    os_str = f"OS: <strong>{os_info}</strong>" if os_info and os_info != "Desconocido" else ""
    stats_str = (
        f"HIGH: <strong>{stats.get('HIGH',0)}</strong> &nbsp; "
        f"MEDIUM: <strong>{stats.get('MEDIUM',0)}</strong> &nbsp; "
        f"LOW: <strong>{stats.get('LOW',0)}</strong>"
    )

    return f"""
    <div class="host-card">
      <div class="host-header">
        <div>
          <div class="host-ip">{ip}{hostname_str}</div>
          <div class="host-meta" style="margin-top:0.4rem">
            {f'<span>{os_str}</span>' if os_str else ''}
            <span>Hallazgos: {stats_str}</span>
          </div>
        </div>
        {_badge(global_risk)}
      </div>
      {ports_table}
      <div class="findings-section">
        <h4>Hallazgos de Seguridad</h4>
        {finding_items if finding_items else '<p style="color:var(--muted);font-size:0.82rem">Sin hallazgos significativos.</p>'}
      </div>
    </div>"""


def generate_html_report(analysis: dict, output_file: str = "security_report.html",
                          original_scan: Optional[dict] = None) -> str:
    """
    Genera el reporte HTML completo a partir del análisis.

    Args:
        analysis: Resultado de analyzer.analyze_scan()
        output_file: Nombre del archivo HTML de salida
        original_scan: Datos originales del parser (para mostrar puertos raw)

    Returns:
        Ruta absoluta al archivo HTML generado
    """
    now = datetime.now()
    date_str = now.strftime("%d %B %Y")
    time_str = now.strftime("%H:%M:%S UTC")
    scan_info = analysis.get("scan_info", {})
    global_stats = analysis.get("global_stats", {})

    total = global_stats.get("total_findings", 0)
    h = global_stats.get("HIGH", 0)
    m = global_stats.get("MEDIUM", 0)
    l = global_stats.get("LOW", 0)
    i = global_stats.get("INFO", 0)
    hosts_count = global_stats.get("total_hosts", 0)

    # Calcular porcentajes para la barra de riesgo
    def pct(x): return f"{(x / total * 100):.1f}" if total > 0 else "0"

    # Enriquecer hosts con datos raw de puertos si están disponibles
    hosts_with_raw = analysis.get("hosts", [])
    if original_scan:
        raw_map = {h_raw["ip"]: h_raw for h_raw in original_scan.get("hosts", [])}
        for host in hosts_with_raw:
            raw = raw_map.get(host.get("ip", ""), {})
            host["ports_raw"] = raw.get("ports", [])
    else:
        for host in hosts_with_raw:
            host["ports_raw"] = []

    # Nivel de riesgo global del reporte
    if h > 0:
        overall = ("HIGH", "#ef4444")
    elif m > 0:
        overall = ("MEDIUM", "#f59e0b")
    elif l > 0:
        overall = ("LOW", "#3b82f6")
    else:
        overall = ("INFO", "#6b7280")

    # Generar secciones de hosts
    host_sections = ""
    for idx, host in enumerate(hosts_with_raw, 1):
        host_sections += _generate_host_section(host, idx)

    # Destino
    targets = ", ".join(h.get("ip", "?") for h in hosts_with_raw) or "N/A"
    nmap_args = _safe(scan_info.get("args", "N/A"))
    elapsed = scan_info.get("elapsed", "?")

    html = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Security Audit Report – {targets}</title>
  {_css()}
</head>
<body>

<!-- ── HEADER ── -->
<header class="header">
  <div class="header-top">
    <div class="brand">
      <div class="brand-icon">🛡</div>
      <div>
        <div class="brand-text">Automated Security Audit Tool</div>
      </div>
    </div>
    <div class="confidential">⚠ CONFIDENCIAL</div>
  </div>
  <h1 class="report-title">Security Audit <span>Report</span></h1>
  <div class="meta-grid">
    <div class="meta-item"><label>Objetivo(s)</label><span>{_safe(targets)}</span></div>
    <div class="meta-item"><label>Fecha</label><span>{date_str}</span></div>
    <div class="meta-item"><label>Hora</label><span>{time_str}</span></div>
    <div class="meta-item"><label>Duración</label><span>{elapsed}s</span></div>
    <div class="meta-item"><label>Riesgo Global</label>
      <span style="color:{overall[1]};font-weight:800">{overall[0]}</span>
    </div>
  </div>
</header>

<!-- ── MAIN ── -->
<div class="container">

  <!-- DISCLAIMER -->
  <div class="disclaimer">
    <strong>⚠ Aviso Legal:</strong> Este reporte fue generado con fines de auditoría autorizada.
    La información contenida es confidencial y de uso exclusivo del equipo de seguridad.
    No distribuir sin autorización expresa.
  </div>

  <!-- EXECUTIVE SUMMARY -->
  <div class="section">
    <div class="section-header">
      <span class="section-num">01</span>
      <h2>Resumen Ejecutivo</h2>
    </div>

    <div class="summary-grid">
      <div class="stat-card hosts">
        <div class="number">{hosts_count}</div>
        <div class="label">Hosts Activos</div>
      </div>
      <div class="stat-card high">
        <div class="number">{h}</div>
        <div class="label">Riesgo Alto</div>
      </div>
      <div class="stat-card medium">
        <div class="number">{m}</div>
        <div class="label">Riesgo Medio</div>
      </div>
      <div class="stat-card low">
        <div class="number">{l}</div>
        <div class="label">Riesgo Bajo</div>
      </div>
      <div class="stat-card info">
        <div class="number">{i}</div>
        <div class="label">Informativos</div>
      </div>
    </div>

    <div class="risk-bar-wrap">
      <h3>Distribución de Riesgos ({total} hallazgos totales)</h3>
      <div class="risk-bar">
        <div class="risk-segment seg-high"   style="width:{pct(h)}%"  title="HIGH: {h}"></div>
        <div class="risk-segment seg-medium" style="width:{pct(m)}%"  title="MEDIUM: {m}"></div>
        <div class="risk-segment seg-low"    style="width:{pct(l)}%"  title="LOW: {l}"></div>
        <div class="risk-segment seg-info"   style="width:{pct(i)}%"  title="INFO: {i}"></div>
      </div>
    </div>

    <table>
      <thead>
        <tr>
          <th>Parámetro</th>
          <th>Valor</th>
        </tr>
      </thead>
      <tbody>
        <tr><td>Herramienta</td><td style="font-family:'JetBrains Mono',monospace">Automated Security Audit Tool v1.0</td></tr>
        <tr><td>Motor de escaneo</td><td style="font-family:'JetBrains Mono',monospace">Nmap (sV + sC scripts)</td></tr>
        <tr><td>Argumentos</td><td style="font-family:'JetBrains Mono',monospace;font-size:0.75rem;word-break:break-all">{nmap_args}</td></tr>
        <tr><td>Hosts objetivo</td><td style="font-family:'JetBrains Mono',monospace">{_safe(targets)}</td></tr>
        <tr><td>Tiempo de escaneo</td><td style="font-family:'JetBrains Mono',monospace">{elapsed} segundos</td></tr>
        <tr><td>Versión Nmap</td><td style="font-family:'JetBrains Mono',monospace">{_safe(scan_info.get('nmap_version','?'))}</td></tr>
      </tbody>
    </table>
  </div>

  <!-- HOSTS DETAIL -->
  <div class="section">
    <div class="section-header">
      <span class="section-num">02</span>
      <h2>Análisis por Host</h2>
    </div>
    {host_sections if host_sections else '<p style="color:var(--muted)">No se detectaron hosts activos.</p>'}
  </div>

  <!-- METHODOLOGY -->
  <div class="section">
    <div class="section-header">
      <span class="section-num">03</span>
      <h2>Metodología</h2>
    </div>
    <div class="host-card" style="padding:1.5rem 1.75rem">
      <p style="font-size:0.85rem;color:var(--muted);margin-bottom:1rem">
        El análisis fue realizado mediante escaneo activo de red con detección de versiones y
        scripts NSE (Nmap Scripting Engine). Los hallazgos se clasifican según impacto potencial:
      </p>
      <table>
        <thead><tr><th>Nivel</th><th>Criterio</th><th>Acción Recomendada</th></tr></thead>
        <tbody>
          <tr>
            <td>{_badge("HIGH")}</td>
            <td style="font-size:0.8rem">Servicio inseguro, versión con CVE conocido o exposición crítica</td>
            <td style="font-size:0.8rem;color:var(--high)">Remediación inmediata (&lt;48h)</td>
          </tr>
          <tr>
            <td>{_badge("MEDIUM")}</td>
            <td style="font-size:0.8rem">Configuración subóptima, servicio sin cifrado o sin soporte activo</td>
            <td style="font-size:0.8rem;color:var(--medium)">Remediación en ciclo próximo (&lt;30 días)</td>
          </tr>
          <tr>
            <td>{_badge("LOW")}</td>
            <td style="font-size:0.8rem">Hallazgo menor, exposición limitada de información</td>
            <td style="font-size:0.8rem;color:var(--low)">Planificar corrección</td>
          </tr>
          <tr>
            <td>{_badge("INFO")}</td>
            <td style="font-size:0.8rem">Puerto abierto o servicio sin riesgo identificado</td>
            <td style="font-size:0.8rem;color:var(--info)">Monitorear y documentar</td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>

</div><!-- /container -->

<footer>
  <div>Automated Security Audit Tool &nbsp;|&nbsp; Generado: {date_str} {time_str}</div>
  <div style="color:var(--high)">⚠ USO EXCLUSIVAMENTE INTERNO</div>
</footer>

</body>
</html>"""

    output_path = os.path.abspath(output_file)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    print(f"[+] Reporte HTML generado: {output_path}")
    return output_path


if __name__ == "__main__":
    import json
    import sys

    analysis_file = sys.argv[1] if len(sys.argv) > 1 else "analysis.json"
    try:
        with open(analysis_file) as f:
            analysis = json.load(f)
        generate_html_report(analysis, "security_report.html")
    except FileNotFoundError:
        print(f"[ERROR] Archivo no encontrado: {analysis_file}")
        sys.exit(1)
