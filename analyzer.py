"""
analyzer.py - Análisis de riesgos de seguridad sobre resultados de escaneo
Automated Security Audit Tool
"""

from typing import Optional


# ─────────────────────────────────────────────
# BASE DE CONOCIMIENTO DE RIESGOS
# ─────────────────────────────────────────────

# Servicios con riesgo inherente por ser inseguros o sin cifrado
INSECURE_SERVICES = {
    "ftp":     ("HIGH",   "FTP transmite credenciales en texto plano. Use SFTP o FTPS."),
    "telnet":  ("HIGH",   "Telnet no cifra el tráfico. Reemplazar por SSH."),
    "http":    ("MEDIUM", "HTTP sin cifrado expone datos. Migrar a HTTPS."),
    "smtp":    ("MEDIUM", "SMTP puede exponer correos sin cifrado si no usa STARTTLS."),
    "pop3":    ("MEDIUM", "POP3 sin cifrado. Usar POP3S (puerto 995)."),
    "imap":    ("MEDIUM", "IMAP sin cifrado. Usar IMAPS (puerto 993)."),
    "snmp":    ("HIGH",   "SNMP v1/v2 usa community strings en texto plano."),
    "rsh":     ("HIGH",   "RSH (Remote Shell) es inherentemente inseguro. Use SSH."),
    "rlogin":  ("HIGH",   "rlogin es inseguro. Reemplazar por SSH."),
    "finger":  ("LOW",    "Finger revela información de usuarios del sistema."),
    "tftp":    ("HIGH",   "TFTP no tiene autenticación. Evitar exposición pública."),
    "vnc":     ("MEDIUM", "VNC puede ser vulnerable si no está bien configurado."),
    "rdp":     ("MEDIUM", "RDP expuesto a internet es objetivo frecuente de ataques."),
    "smb":     ("HIGH",   "SMB expuesto puede ser vulnerable a EternalBlue/ransomware."),
    "netbios": ("MEDIUM", "NetBIOS puede revelar información de red."),
    "ldap":    ("MEDIUM", "LDAP sin cifrado expone datos del directorio."),
    "nfs":     ("HIGH",   "NFS mal configurado puede permitir acceso no autorizado."),
    "mysql":   ("HIGH",   "Base de datos expuesta directamente a internet."),
    "mssql":   ("HIGH",   "Base de datos expuesta directamente a internet."),
    "postgresql": ("HIGH","Base de datos expuesta directamente a internet."),
    "mongodb": ("HIGH",   "MongoDB sin autenticación es un riesgo crítico conocido."),
    "redis":   ("HIGH",   "Redis sin autenticación expuesto es riesgo crítico."),
    "elasticsearch": ("HIGH", "Elasticsearch sin auth puede exponer datos sensibles."),
}

# Puertos conocidos de alto riesgo por exposición
HIGH_RISK_PORTS = {
    23:    ("HIGH",   "Puerto Telnet estándar - tráfico en texto plano"),
    21:    ("HIGH",   "Puerto FTP estándar - credenciales en texto plano"),
    445:   ("HIGH",   "SMB directo - vulnerable a ataques tipo EternalBlue"),
    135:   ("MEDIUM", "RPC Endpoint Mapper - superficie de ataque MS"),
    139:   ("MEDIUM", "NetBIOS Session - revela información de red"),
    1433:  ("HIGH",   "MSSQL expuesto - base de datos accesible"),
    3306:  ("HIGH",   "MySQL expuesto - base de datos accesible"),
    5432:  ("HIGH",   "PostgreSQL expuesto - base de datos accesible"),
    27017: ("HIGH",   "MongoDB expuesto - frecuentemente sin autenticación"),
    6379:  ("HIGH",   "Redis expuesto - frecuentemente sin autenticación"),
    9200:  ("HIGH",   "Elasticsearch expuesto - puede revelar datos"),
    2049:  ("HIGH",   "NFS expuesto - acceso potencial a sistema de archivos"),
    111:   ("MEDIUM", "RPCbind expuesto - puede revelar servicios RPC"),
    512:   ("HIGH",   "rexec - servicio remoto inseguro"),
    513:   ("HIGH",   "rlogin - login remoto sin cifrado"),
    514:   ("HIGH",   "rsh/syslog - shell remoto inseguro"),
    5900:  ("MEDIUM", "VNC expuesto - acceso remoto de escritorio"),
    3389:  ("MEDIUM", "RDP expuesto - objetivo frecuente de fuerza bruta"),
}

# Patrones de versiones antiguas o vulnerables conocidas
VULNERABLE_VERSION_PATTERNS = [
    # (patrón_en_version, nivel_riesgo, descripción)
    ("OpenSSH 4.",   "HIGH",   "OpenSSH 4.x - versión muy antigua con múltiples CVEs"),
    ("OpenSSH 5.",   "HIGH",   "OpenSSH 5.x - versión antigua con vulnerabilidades"),
    ("OpenSSH 6.",   "MEDIUM", "OpenSSH 6.x - versión desactualizada"),
    ("Apache/1.",    "HIGH",   "Apache 1.x - versión EOL con vulnerabilidades críticas"),
    ("Apache/2.0",   "HIGH",   "Apache 2.0 - versión EOL"),
    ("Apache/2.2",   "MEDIUM", "Apache 2.2 - versión sin soporte activo"),
    ("nginx/0.",     "HIGH",   "nginx 0.x - versión muy antigua"),
    ("nginx/1.0",    "HIGH",   "nginx 1.0 - versión EOL"),
    ("nginx/1.2",    "HIGH",   "nginx 1.2 - versión EOL"),
    ("IIS/5.",       "HIGH",   "IIS 5 - versión sin soporte con vulnerabilidades"),
    ("IIS/6.",       "HIGH",   "IIS 6 - versión EOL vulnerable"),
    ("PHP/5.",       "HIGH",   "PHP 5.x - versión EOL con vulnerabilidades"),
    ("PHP/7.0",      "HIGH",   "PHP 7.0 - EOL desde 2018"),
    ("PHP/7.1",      "HIGH",   "PHP 7.1 - EOL desde 2019"),
    ("PHP/7.2",      "MEDIUM", "PHP 7.2 - EOL desde 2020"),
    ("OpenSSL/0.",   "HIGH",   "OpenSSL 0.x - versión crítica y obsoleta"),
    ("OpenSSL/1.0.1","HIGH",   "OpenSSL 1.0.1 - vulnerable a Heartbleed (CVE-2014-0160)"),
    ("OpenSSL/1.0.2","MEDIUM", "OpenSSL 1.0.2 - versión EOL"),
    ("vsftpd 2.3.4", "HIGH",   "vsftpd 2.3.4 - backdoor conocido (CVE-2011-2523)"),
    ("ProFTPD 1.3.3","HIGH",   "ProFTPD 1.3.3 - vulnerable a ejecución remota"),
    ("Samba 3.",     "HIGH",   "Samba 3.x - versión antigua con múltiples CVEs"),
    ("Samba 4.0",    "HIGH",   "Samba 4.0 - versión antigua"),
    ("MySQL 5.0",    "HIGH",   "MySQL 5.0 - EOL con vulnerabilidades"),
    ("MySQL 5.1",    "HIGH",   "MySQL 5.1 - EOL"),
    ("MySQL 5.5",    "MEDIUM", "MySQL 5.5 - EOL desde 2018"),
]

# Nivel numérico para ordenar por severidad
RISK_ORDER = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


# ─────────────────────────────────────────────
# FUNCIONES DE ANÁLISIS
# ─────────────────────────────────────────────

def analyze_port(port_data: dict) -> list:
    """
    Analiza un puerto individual y retorna lista de hallazgos de riesgo.

    Args:
        port_data: Diccionario con info del puerto (de parser.py)

    Returns:
        Lista de dicts con hallazgos: {level, category, description}
    """
    findings = []
    port_num = port_data.get("port", 0)
    service = port_data.get("service", "").lower()
    product = port_data.get("product", "")
    version = port_data.get("version", "")
    full_version = f"{product} {version}".strip()

    # 1. Verificar servicio inseguro por nombre
    for svc_name, (level, description) in INSECURE_SERVICES.items():
        if svc_name in service:
            findings.append({
                "level": level,
                "category": "Servicio Inseguro",
                "port": port_num,
                "service": service,
                "description": description,
                "recommendation": f"Considerar alternativa cifrada para '{svc_name}'"
            })
            break

    # 2. Verificar puerto de alto riesgo
    if port_num in HIGH_RISK_PORTS and not any(f["category"] == "Puerto de Alto Riesgo" for f in findings):
        level, desc = HIGH_RISK_PORTS[port_num]
        findings.append({
            "level": level,
            "category": "Puerto de Alto Riesgo",
            "port": port_num,
            "service": service,
            "description": desc,
            "recommendation": "Verificar necesidad de exposición. Restringir con firewall si no es requerido."
        })

    # 3. Verificar versiones vulnerables conocidas
    if full_version:
        for pattern, level, desc in VULNERABLE_VERSION_PATTERNS:
            if pattern.lower() in full_version.lower():
                findings.append({
                    "level": level,
                    "category": "Versión Vulnerable",
                    "port": port_num,
                    "service": service,
                    "description": f"{desc} (detectado: {full_version})",
                    "recommendation": "Actualizar a la versión estable más reciente inmediatamente."
                })
                break  # Un hallazgo por versión es suficiente

    # 4. Sin hallazgos = informativo
    if not findings:
        findings.append({
            "level": "INFO",
            "category": "Puerto Abierto",
            "port": port_num,
            "service": service,
            "description": f"Puerto abierto detectado: {full_version or service}",
            "recommendation": "Verificar que el servicio sea necesario y esté actualizado."
        })

    return findings


def analyze_host(host_data: dict) -> dict:
    """
    Analiza un host completo y genera el perfil de riesgo.

    Args:
        host_data: Diccionario del host (de parser.py)

    Returns:
        Diccionario con análisis completo del host
    """
    all_findings = []

    for port in host_data.get("ports", []):
        port_findings = analyze_port(port)
        all_findings.extend(port_findings)

    # Calcular nivel de riesgo global del host
    global_risk = _calculate_global_risk(all_findings)

    # Ordenar hallazgos por severidad descendente
    all_findings.sort(key=lambda x: RISK_ORDER.get(x["level"], 0), reverse=True)

    return {
        "ip": host_data.get("ip", ""),
        "hostname": host_data.get("hostname", ""),
        "os_info": host_data.get("os_info", ""),
        "global_risk": global_risk,
        "open_ports_count": len(host_data.get("ports", [])),
        "findings": all_findings,
        "stats": _count_by_level(all_findings)
    }


def analyze_scan(scan_data: dict) -> dict:
    """
    Analiza el resultado completo de un escaneo multi-host.

    Args:
        scan_data: Resultado completo de parser.parse_scan_xml()

    Returns:
        Diccionario con análisis de todos los hosts
    """
    analysis = {
        "scan_info": scan_data.get("scan_info", {}),
        "hosts": [],
        "global_stats": {
            "total_hosts": 0,
            "total_findings": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "INFO": 0
        }
    }

    for host in scan_data.get("hosts", []):
        host_analysis = analyze_host(host)
        analysis["hosts"].append(host_analysis)

        # Acumular estadísticas globales
        stats = host_analysis["stats"]
        analysis["global_stats"]["total_hosts"] += 1
        analysis["global_stats"]["total_findings"] += len(host_analysis["findings"])
        for level in ("HIGH", "MEDIUM", "LOW", "INFO"):
            analysis["global_stats"][level] += stats.get(level, 0)

    print(f"[+] Análisis completado: {analysis['global_stats']['total_hosts']} host(s), "
          f"{analysis['global_stats']['total_findings']} hallazgo(s) encontrados")
    print(f"    HIGH: {analysis['global_stats']['HIGH']} | "
          f"MEDIUM: {analysis['global_stats']['MEDIUM']} | "
          f"LOW: {analysis['global_stats']['LOW']}")

    return analysis


def _calculate_global_risk(findings: list) -> str:
    """
    Determina el nivel de riesgo global de un host basado en sus hallazgos.
    """
    if not findings:
        return "LOW"

    levels = [f["level"] for f in findings]

    if "HIGH" in levels:
        return "HIGH"
    elif "MEDIUM" in levels:
        return "MEDIUM"
    elif "LOW" in levels:
        return "LOW"
    return "INFO"


def _count_by_level(findings: list) -> dict:
    """
    Cuenta hallazgos por nivel de riesgo.
    """
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        level = f.get("level", "INFO")
        counts[level] = counts.get(level, 0) + 1
    return counts


def print_analysis(analysis: dict) -> None:
    """
    Imprime el análisis en consola de forma legible.
    """
    print("\n" + "=" * 60)
    print("  ANÁLISIS DE SEGURIDAD")
    print("=" * 60)

    for host in analysis["hosts"]:
        risk_color = {"HIGH": "!!!", "MEDIUM": "!!", "LOW": "!", "INFO": "-"}.get(
            host["global_risk"], "-"
        )
        print(f"\n  [{risk_color}] Host: {host['ip']} | Riesgo Global: {host['global_risk']}")
        print(f"       Puertos abiertos: {host['open_ports_count']}")

        for finding in host["findings"]:
            if finding["level"] in ("HIGH", "MEDIUM"):
                print(f"\n    [{finding['level']:6}] {finding['category']}")
                print(f"             Puerto: {finding['port']}/{finding['service']}")
                print(f"             {finding['description']}")

    gs = analysis["global_stats"]
    print(f"\n  TOTALES: HIGH={gs['HIGH']} | MEDIUM={gs['MEDIUM']} | LOW={gs['LOW']}")
    print("=" * 60)


if __name__ == "__main__":
    import json
    import sys

    json_file = sys.argv[1] if len(sys.argv) > 1 else "scan_results.json"
    try:
        with open(json_file, "r") as f:
            scan_data = json.load(f)
        result = analyze_scan(scan_data)
        print_analysis(result)
    except FileNotFoundError:
        print(f"[ERROR] Archivo no encontrado: {json_file}")
        sys.exit(1)
