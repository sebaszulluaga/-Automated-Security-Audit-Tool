"""
parser.py - Parseo de resultados XML de Nmap
Automated Security Audit Tool
"""

import xml.etree.ElementTree as ET
import json
import os
from typing import Optional


def parse_scan_xml(xml_file: str) -> dict:
    """
    Lee y parsea el archivo XML generado por Nmap.

    Args:
        xml_file: Ruta al archivo scan.xml

    Returns:
        Diccionario estructurado con todos los resultados del escaneo
    """
    if not os.path.exists(xml_file):
        raise FileNotFoundError(
            f"[ERROR] Archivo XML no encontrado: {xml_file}\n"
            "  Ejecute primero el scanner: python scanner.py --target <IP>"
        )

    try:
        tree = ET.parse(xml_file)
        root = tree.getroot()
    except ET.ParseError as e:
        raise ValueError(f"[ERROR] El archivo XML está malformado: {e}")

    scan_results = {
        "scan_info": _extract_scan_info(root),
        "hosts": []
    }

    # Iterar sobre cada host encontrado
    for host in root.findall("host"):
        host_data = _extract_host_data(host)
        if host_data:
            scan_results["hosts"].append(host_data)

    total_hosts = len(scan_results["hosts"])
    print(f"[+] Parseados {total_hosts} host(s) del archivo: {xml_file}")
    return scan_results


def _extract_scan_info(root: ET.Element) -> dict:
    """
    Extrae metadatos del escaneo (tiempo, versión nmap, args usados).
    """
    scan_info = {}

    # Atributos del nodo raíz
    scan_info["nmap_version"] = root.get("version", "unknown")
    scan_info["args"] = root.get("args", "")
    scan_info["start_time"] = root.get("startstr", "")

    # Nodo runstats con estadísticas finales
    runstats = root.find("runstats")
    if runstats is not None:
        finished = runstats.find("finished")
        if finished is not None:
            scan_info["end_time"] = finished.get("timestr", "")
            scan_info["elapsed"] = finished.get("elapsed", "")
            scan_info["summary"] = finished.get("summary", "")

        hosts_stats = runstats.find("hosts")
        if hosts_stats is not None:
            scan_info["hosts_up"] = hosts_stats.get("up", "0")
            scan_info["hosts_down"] = hosts_stats.get("down", "0")
            scan_info["hosts_total"] = hosts_stats.get("total", "0")

    return scan_info


def _extract_host_data(host: ET.Element) -> Optional[dict]:
    """
    Extrae toda la información de un host individual.
    """
    # Solo procesar hosts con estado 'up'
    status = host.find("status")
    if status is None or status.get("state") != "up":
        return None

    host_data = {
        "status": "up",
        "ip": "",
        "hostname": "",
        "os_info": "",
        "ports": []
    }

    # Extraer dirección IP
    for addr in host.findall("address"):
        addr_type = addr.get("addrtype", "")
        if addr_type == "ipv4":
            host_data["ip"] = addr.get("addr", "")
        elif addr_type == "mac":
            host_data["mac"] = addr.get("addr", "")
            host_data["vendor"] = addr.get("vendor", "")

    # Extraer hostname si existe
    hostnames = host.find("hostnames")
    if hostnames is not None:
        hostname_el = hostnames.find("hostname")
        if hostname_el is not None:
            host_data["hostname"] = hostname_el.get("name", "")

    # Extraer detección de OS
    os_el = host.find("os")
    if os_el is not None:
        osmatch = os_el.find("osmatch")
        if osmatch is not None:
            host_data["os_info"] = osmatch.get("name", "")

    # Extraer puertos
    ports_el = host.find("ports")
    if ports_el is not None:
        for port in ports_el.findall("port"):
            port_data = _extract_port_data(port)
            if port_data:
                host_data["ports"].append(port_data)

    # Extraer scripts ejecutados a nivel host (NSE)
    hostscripts = host.find("hostscript")
    if hostscripts is not None:
        host_data["host_scripts"] = []
        for script in hostscripts.findall("script"):
            host_data["host_scripts"].append({
                "id": script.get("id", ""),
                "output": script.get("output", "")
            })

    return host_data


def _extract_port_data(port: ET.Element) -> Optional[dict]:
    """
    Extrae información de un puerto específico.
    """
    # Solo puertos abiertos
    state_el = port.find("state")
    if state_el is None:
        return None

    state = state_el.get("state", "")
    if state not in ("open", "open|filtered"):
        return None

    port_data = {
        "port": int(port.get("portid", 0)),
        "protocol": port.get("protocol", "tcp"),
        "state": state,
        "service": "",
        "product": "",
        "version": "",
        "extra_info": "",
        "cpe": "",
        "scripts": []
    }

    # Extraer información del servicio
    service = port.find("service")
    if service is not None:
        port_data["service"] = service.get("name", "unknown")
        port_data["product"] = service.get("product", "")
        port_data["version"] = service.get("version", "")
        port_data["extra_info"] = service.get("extrainfo", "")

        # CPE (Common Platform Enumeration)
        cpe_el = service.find("cpe")
        if cpe_el is not None and cpe_el.text:
            port_data["cpe"] = cpe_el.text

    # Extraer scripts NSE ejecutados en el puerto
    for script in port.findall("script"):
        port_data["scripts"].append({
            "id": script.get("id", ""),
            "output": script.get("output", "")[:500]  # Limitar output largo
        })

    return port_data


def get_open_ports(scan_data: dict) -> list:
    """
    Retorna lista plana de todos los puertos abiertos en todos los hosts.
    """
    open_ports = []
    for host in scan_data.get("hosts", []):
        for port in host.get("ports", []):
            open_ports.append({
                "ip": host["ip"],
                "port": port["port"],
                "protocol": port["protocol"],
                "service": port["service"],
                "product": port["product"],
                "version": port["version"]
            })
    return open_ports


def save_json(data: dict, output_file: str = "scan_results.json") -> str:
    """
    Guarda los resultados parseados como JSON.
    """
    output_path = os.path.abspath(output_file)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    print(f"[+] Resultados JSON guardados en: {output_path}")
    return output_path


def print_summary(scan_data: dict) -> None:
    """
    Imprime un resumen rápido del escaneo en consola.
    """
    print("\n" + "=" * 60)
    print("  RESUMEN DEL ESCANEO")
    print("=" * 60)

    info = scan_data.get("scan_info", {})
    print(f"  Hosts activos : {info.get('hosts_up', '?')}")
    print(f"  Tiempo total  : {info.get('elapsed', '?')}s")
    print(f"  Versión nmap  : {info.get('nmap_version', '?')}")

    for host in scan_data.get("hosts", []):
        print(f"\n  Host: {host['ip']}")
        if host.get("hostname"):
            print(f"  Hostname: {host['hostname']}")
        if host.get("os_info"):
            print(f"  OS: {host['os_info']}")
        print(f"  Puertos abiertos: {len(host['ports'])}")
        for p in host["ports"]:
            svc = f"{p['product']} {p['version']}".strip() or p["service"]
            print(f"    [{p['protocol'].upper()}/{p['port']:5d}] {p['service']:15} {svc}")

    print("=" * 60)


if __name__ == "__main__":
    import sys
    xml_file = sys.argv[1] if len(sys.argv) > 1 else "scan.xml"

    try:
        results = parse_scan_xml(xml_file)
        print_summary(results)
        save_json(results)
    except (FileNotFoundError, ValueError) as e:
        print(str(e))
        sys.exit(1)
