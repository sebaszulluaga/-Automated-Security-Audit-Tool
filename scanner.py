"""
scanner.py - Módulo de escaneo de red con Nmap
Automated Security Audit Tool
"""

import subprocess
import shutil
import argparse
import sys
import os
import re


def validate_target(target: str) -> bool:
    """
    Valida que el target sea una IP o hostname válido.
    """
    # IPv4
    ip_pattern = re.compile(
        r"^(\d{1,3}\.){3}\d{1,3}$"
    )
    # Hostname básico
    hostname_pattern = re.compile(
        r"^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
    )
    # CIDR notation
    cidr_pattern = re.compile(
        r"^(\d{1,3}\.){3}\d{1,3}/\d{1,2}$"
    )

    if ip_pattern.match(target):
        # Validar rangos de octetos
        parts = target.split(".")
        return all(0 <= int(p) <= 255 for p in parts)
    elif hostname_pattern.match(target):
        return True
    elif cidr_pattern.match(target):
        return True

    return False


def check_nmap_installed() -> str:
    """
    Verifica que nmap esté instalado en el sistema.
    Retorna la ruta al ejecutable o lanza excepción.
    """
    nmap_path = shutil.which("nmap")
    if not nmap_path:
        raise EnvironmentError(
            "[ERROR] Nmap no está instalado o no está en el PATH.\n"
            "  - Linux: sudo apt install nmap\n"
            "  - macOS: brew install nmap\n"
            "  - Windows: https://nmap.org/download.html"
        )
    return nmap_path


def run_scan(target: str, output_file: str = "scan.xml", extra_args: list = None) -> str:
    """
    Ejecuta el escaneo Nmap contra el target especificado.

    Args:
        target: IP, hostname o rango CIDR a escanear
        output_file: Nombre del archivo XML de salida
        extra_args: Argumentos adicionales para nmap (opcional)

    Returns:
        Ruta absoluta al archivo XML generado
    """
    # Verificar nmap instalado
    nmap_path = check_nmap_installed()

    # Validar target
    if not validate_target(target):
        raise ValueError(
            f"[ERROR] Target inválido: '{target}'\n"
            "  Use una IP (192.168.1.1), hostname (example.com) o CIDR (192.168.1.0/24)"
        )

    # Construir comando
    output_path = os.path.abspath(output_file)
    cmd = [nmap_path, "-sV", "-sC", "-oX", output_path, target]

    if extra_args:
        cmd.extend(extra_args)

    print(f"[*] Iniciando escaneo sobre: {target}")
    print(f"[*] Comando: {' '.join(cmd)}")
    print(f"[*] Guardando resultado en: {output_path}")
    print("-" * 60)

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=300  # 5 minutos máximo
        )

        # Mostrar salida en tiempo real (stdout de nmap)
        if result.stdout:
            print(result.stdout)

        if result.returncode != 0:
            raise RuntimeError(
                f"[ERROR] Nmap terminó con código {result.returncode}.\n"
                f"Stderr: {result.stderr}"
            )

        if not os.path.exists(output_path):
            raise FileNotFoundError(
                f"[ERROR] No se generó el archivo de salida: {output_path}"
            )

        print(f"\n[+] Escaneo completado. XML guardado en: {output_path}")
        return output_path

    except subprocess.TimeoutExpired:
        raise TimeoutError(
            f"[ERROR] El escaneo excedió el tiempo límite de 300 segundos.\n"
            "  Intente con un rango más pequeño o use --timeout para ajustar."
        )
    except FileNotFoundError as e:
        raise FileNotFoundError(str(e))


def parse_arguments():
    """
    Parsea los argumentos de línea de comandos.
    """
    parser = argparse.ArgumentParser(
        description="Automated Security Audit Tool - Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos:
  python scanner.py --target 192.168.1.1
  python scanner.py --target 192.168.1.0/24 --output results.xml
  python scanner.py --target example.com
        """
    )
    parser.add_argument(
        "--target", "-t",
        required=True,
        help="IP, hostname o rango CIDR a escanear"
    )
    parser.add_argument(
        "--output", "-o",
        default="scan.xml",
        help="Archivo XML de salida (default: scan.xml)"
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_arguments()
    try:
        xml_path = run_scan(args.target, args.output)
        print(f"[+] Resultado disponible en: {xml_path}")
    except (EnvironmentError, ValueError, RuntimeError, TimeoutError) as e:
        print(str(e))
        sys.exit(1)