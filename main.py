"""
main.py - Orquestador principal del Automated Security Audit Tool
Flujo: scanner → parser → analyzer → report_generator
"""

import argparse
import sys
import os
import json
from datetime import datetime


def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Automated Security Audit Tool v1.0",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos de uso:
  python main.py --target 192.168.1.1
  python main.py --target 192.168.1.0/24 --output-dir ./results
  python main.py --target example.com --skip-scan --xml existing_scan.xml
  python main.py --target 10.0.0.1 --verbose

Flujo interno:
  1. scanner.py  → Ejecuta nmap y guarda scan.xml
  2. parser.py   → Parsea XML y extrae puertos/servicios
  3. analyzer.py → Analiza riesgos (HIGH/MEDIUM/LOW)
  4. report_generator.py → Genera reporte HTML profesional
        """
    )
    parser.add_argument(
        "--target", "-t",
        required=True,
        help="IP, hostname o rango CIDR objetivo"
    )
    parser.add_argument(
        "--output-dir", "-d",
        default=".",
        help="Directorio donde guardar todos los archivos (default: .)"
    )
    parser.add_argument(
        "--skip-scan",
        action="store_true",
        help="Saltar el escaneo y usar un XML existente (requiere --xml)"
    )
    parser.add_argument(
        "--xml",
        default=None,
        help="Archivo XML de nmap a usar si --skip-scan está activo"
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Mostrar información detallada del proceso"
    )
    parser.add_argument(
        "--no-report",
        action="store_true",
        help="No generar reporte HTML, solo analizar"
    )
    return parser.parse_args()


def setup_output_dir(output_dir: str) -> str:
    """Crea el directorio de salida si no existe."""
    abs_dir = os.path.abspath(output_dir)
    os.makedirs(abs_dir, exist_ok=True)
    return abs_dir


def print_banner():
    """Imprime el banner de la herramienta."""
    print("""
╔══════════════════════════════════════════════════════════╗
║         AUTOMATED SECURITY AUDIT TOOL  v1.0             ║
║         Developed for authorized penetration testing     ║
╚══════════════════════════════════════════════════════════╝
    """)


def run(args) -> int:
    """
    Ejecuta el flujo completo de auditoría.
    Retorna 0 en éxito, 1 en error.
    """
    print_banner()

    # ── Importar módulos locales ──
    try:
        import scanner
        import parser
        import analyzer
        import report_generator
    except ImportError as e:
        print(f"[ERROR] No se pudo importar módulo: {e}")
        print("  Asegúrese de que todos los archivos .py estén en el mismo directorio.")
        return 1

    # ── Setup ──
    output_dir = setup_output_dir(args.output_dir)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    target_safe = args.target.replace("/", "_").replace(".", "_")

    xml_file   = os.path.join(output_dir, f"scan_{target_safe}_{timestamp}.xml")
    json_file  = os.path.join(output_dir, f"results_{target_safe}_{timestamp}.json")
    html_file  = os.path.join(output_dir, f"report_{target_safe}_{timestamp}.html")

    print(f"[*] Target   : {args.target}")
    print(f"[*] Salida   : {output_dir}")
    print(f"[*] Timestamp: {timestamp}")
    print()

    # ─────────────────────────────────────────
    # PASO 1: ESCANEO (scanner.py)
    # ─────────────────────────────────────────
    if args.skip_scan:
        xml_file = args.xml or "scan.xml"
        if not os.path.exists(xml_file):
            print(f"[ERROR] Archivo XML especificado no existe: {xml_file}")
            return 1
        print(f"[*] Usando XML existente: {xml_file}")
    else:
        print("[PASO 1/4] Ejecutando escaneo Nmap...")
        print("-" * 60)
        try:
            xml_file = scanner.run_scan(args.target, xml_file)
        except (EnvironmentError, ValueError, RuntimeError, TimeoutError) as e:
            print(str(e))
            return 1
        print()

    # ─────────────────────────────────────────
    # PASO 2: PARSEO (parser.py)
    # ─────────────────────────────────────────
    print("[PASO 2/4] Parseando resultados XML...")
    print("-" * 60)
    try:
        scan_data = parser.parse_scan_xml(xml_file)
    except (FileNotFoundError, ValueError) as e:
        print(str(e))
        return 1

    if args.verbose:
        parser.print_summary(scan_data)

    # Guardar JSON intermedio
    parser.save_json(scan_data, json_file)
    print()

    # ─────────────────────────────────────────
    # PASO 3: ANÁLISIS (analyzer.py)
    # ─────────────────────────────────────────
    print("[PASO 3/4] Analizando riesgos de seguridad...")
    print("-" * 60)
    analysis = analyzer.analyze_scan(scan_data)

    if args.verbose:
        analyzer.print_analysis(analysis)

    # Guardar análisis JSON
    analysis_json = os.path.join(output_dir, f"analysis_{target_safe}_{timestamp}.json")
    with open(analysis_json, "w", encoding="utf-8") as f:
        json.dump(analysis, f, indent=2, ensure_ascii=False)
    print(f"[+] Análisis guardado en: {analysis_json}")
    print()

    # ─────────────────────────────────────────
    # PASO 4: REPORTE HTML (report_generator.py)
    # ─────────────────────────────────────────
    if not args.no_report:
        print("[PASO 4/4] Generando reporte HTML...")
        print("-" * 60)
        try:
            report_path = report_generator.generate_html_report(
                analysis,
                output_file=html_file,
                original_scan=scan_data
            )
        except Exception as e:
            print(f"[ERROR] No se pudo generar el reporte: {e}")
            return 1
    else:
        print("[PASO 4/4] Reporte HTML omitido (--no-report)")
        report_path = None

    # ─────────────────────────────────────────
    # RESUMEN FINAL
    # ─────────────────────────────────────────
    gs = analysis.get("global_stats", {})
    print()
    print("╔══════════════════════════════════════════════════════════╗")
    print("║                   AUDITORÍA COMPLETADA                   ║")
    print("╚══════════════════════════════════════════════════════════╝")
    print(f"  Hosts analizados : {gs.get('total_hosts', 0)}")
    print(f"  Hallazgos HIGH   : {gs.get('HIGH', 0)}")
    print(f"  Hallazgos MEDIUM : {gs.get('MEDIUM', 0)}")
    print(f"  Hallazgos LOW    : {gs.get('LOW', 0)}")
    print(f"  Total hallazgos  : {gs.get('total_findings', 0)}")
    print()
    print(f"  XML Nmap    → {xml_file}")
    print(f"  JSON Data   → {json_file}")
    if report_path:
        print(f"  HTML Report → {report_path}")
    print()

    high_count = gs.get("HIGH", 0)
    if high_count > 0:
        print(f"  ⚠  ATENCIÓN: {high_count} hallazgo(s) de ALTO RIESGO detectados.")
        print("     Revisar el reporte HTML para detalles y recomendaciones.")

    return 0


if __name__ == "__main__":
    args = parse_arguments()
    sys.exit(run(args))
