"""Analizador de seguridad para logs de acceso de Nginx.

Detecta patrones de ataque, comportamiento anómalo por IP, geolocalizalas
IPs maliciosas y bloquea las redes extranjeras en firewalld.
"""

import re
import gzip
import sys
import subprocess
import ipaddress
import argparse
import time
from collections import defaultdict
from datetime import datetime
from urllib.parse import unquote

import requests
from rich.console import Console
from rich.table import Table
from rich import box
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn
from rich.text import Text
from rich.rule import Rule

console = Console()
# Consola sin color para el informe en texto plano
plain = Console(highlight=False, markup=False, no_color=True)

# ── Patrones de ataque ────────────────────────────────────────────────────────
ATTACK_PATTERNS = {
    "SQLi": re.compile(
        r"(union\s+select|select\s+.*\s+from|insert\s+into|drop\s+table|"
        r"or\s+1\s*=\s*1|and\s+1\s*=\s*1|'\s*or\s*'|--\s|;\s*--|\bexec\b|\bxp_)",
        re.IGNORECASE,
    ),
    "XSS": re.compile(
        r"(<script|javascript:|onerror\s*=|onload\s*=|alert\s*\(|document\.cookie|"
        r"<iframe|<img[^>]+src\s*=)",
        re.IGNORECASE,
    ),
    "Path Traversal": re.compile(
        r"(\.\./|\.\.\\|%2e%2e%2f|%252e%252e)", re.IGNORECASE
    ),
    "LFI/RFI": re.compile(
        r"(etc/passwd|etc/shadow|proc/self|/var/log|php://|data://|expect://|"
        r"file://|http://.*\.(php|txt|sh))",
        re.IGNORECASE,
    ),
    "Command Injection": re.compile(
        r"(;|\||`|\$\(|&&|\|\|)\s*(ls|cat|id|whoami|uname|wget|curl|bash|sh|python|perl|nc\b)",
        re.IGNORECASE,
    ),
    "Scanner/Exploit Tool": re.compile(
        r"(nikto|sqlmap|nmap|masscan|zgrab|nuclei|dirbuster|gobuster|wfuzz|"
        r"hydra|metasploit|acunetix|nessus|openvas|burpsuite|w3af)",
        re.IGNORECASE,
    ),
    "Sensitive Files": re.compile(
        r"(\.(env|git|svn|htaccess|htpasswd|bak|sql|config|conf|ini|log|key|pem|crt)|"
        r"wp-config\.php|phpinfo\.php|adminer\.php|phpmyadmin)",
        re.IGNORECASE,
    ),
    "Admin/Login Brute Force": re.compile(
        r"/(admin|administrator|login|wp-login|wp-admin|panel|dashboard|"
        r"cpanel|phpmyadmin|xmlrpc\.php)",
        re.IGNORECASE,
    ),
}

# Color por severidad de ataque
ATTACK_SEVERITY = {
    "SQLi":                  "bold red",
    "Command Injection":     "bold red",
    "LFI/RFI":               "bold red",
    "XSS":                   "yellow",
    "Path Traversal":        "yellow",
    "Scanner/Exploit Tool":  "orange3",
    "Sensitive Files":       "orange3",
    "Admin/Login Brute Force": "cyan",
}

FLOOD_THRESHOLD = 100
ERROR_THRESHOLD = 20
GEO_RETRIES     = 3
GEO_BACKOFF     = 2   # segundos entre reintentos

PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
]


# ── Geolocalización ───────────────────────────────────────────────────────────
def get_location(ip: str) -> dict:
    """Consulta la geolocalización de una IP con reintentos ante timeout.

    Realiza hasta GEO_RETRIES intentos con espera exponencial entre ellos.
    Si todos fallan devuelve code='TIMEOUT' para distinguirlo de un error
    genérico y evitar bloqueos incorrectos.

    Args:
        ip: Dirección IP a consultar.
    Returns:
        Diccionario con 'country', 'region', 'city', 'code' y 'timeout'.
        'timeout' es True si todos los intentos fallaron por timeout.
    """
    for attempt in range(1, GEO_RETRIES + 1):
        try:
            r = requests.get(
                f"https://freeipapi.com/api/json/{ip}", timeout=5
            )
            r.raise_for_status()
            data = r.json()
            return {
                "country": data.get("countryName", "Desconocido"),
                "region":  data.get("regionName", "-"),
                "city":    data.get("cityName", "-"),
                "code":    data.get("countryCode", "--"),
                "timeout": False,
            }
        except requests.Timeout:
            if attempt < GEO_RETRIES:
                time.sleep(GEO_BACKOFF * attempt)
            continue
        except (requests.RequestException, KeyError, ValueError):
            return {
                "country": "Error API", "region": "-",
                "city": "-", "code": "--", "timeout": False,
            }

    return {
        "country": "Timeout", "region": "-",
        "city": "-", "code": "TIMEOUT", "timeout": True,
    }


def ip_to_network(ip: str) -> str:
    """Convierte una IP a su red /24 (clase C)."""
    return str(ipaddress.ip_network(ip + "/24", strict=False))


def is_private(ip: str) -> bool:
    """Devuelve True si la IP es privada/reservada o no válida."""
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in PRIVATE_NETWORKS)
    except ValueError:
        return True


# ── Parseo ────────────────────────────────────────────────────────────────────
def parse_nginx_log(file_path: str) -> list:
    """Parsea un log de Nginx combined (plain o .gz) y devuelve las entradas.

    Args:
        file_path: Ruta al archivo .log o .log.gz.
    Returns:
        Lista de dicts con ip, time, method, url, proto, status, bytes,
        referer y ua. Llama a sys.exit(1) si el archivo no es accesible.
    """
    log_pattern = re.compile(
        r'^(?P<ip>\S+)\s+(?P<ident>\S+)\s+(?P<user>\S+)\s+'
        r'\[(?P<time>[^\]]+)\]\s+"(?P<request>[^"]*)"\s+'
        r'(?P<status>\d+)\s+(?P<bytes>\S+)'
        r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
    )
    results = []
    opener, mode = (gzip.open, "rt") if file_path.endswith(".gz") else (open, "r")
    try:
        with opener(file_path, mode, encoding="utf-8", errors="ignore") as f:
            for line in f:
                m = log_pattern.match(line)
                if not m:
                    continue
                d = m.groupdict()
                parts  = d["request"].split()
                method = parts[0] if parts else "-"
                url    = unquote(parts[1]) if len(parts) > 1 else "-"
                proto  = parts[2] if len(parts) > 2 else "-"
                results.append({
                    "ip":      d["ip"],
                    "time":    d["time"],
                    "method":  method,
                    "url":     url,
                    "proto":   proto,
                    "status":  int(d["status"]),
                    "bytes":   d["bytes"],
                    "referer": d.get("referer") or "-",
                    "ua":      d.get("ua") or "-",
                })
    except FileNotFoundError:
        console.print(f"[bold red][ERROR][/] Archivo no encontrado: {file_path}")
        sys.exit(1)
    except OSError as e:
        console.print(f"[bold red][ERROR][/] {e}")
        sys.exit(1)
    return results


# ── Análisis ──────────────────────────────────────────────────────────────────
def detect_attacks(entries: list) -> list:
    """Detecta patrones de ataque en URL, user-agent y referer de cada entrada.

    Args:
        entries: Lista devuelta por parse_nginx_log.
    Returns:
        Lista de entradas sospechosas con campo extra 'attack_type'.
    """
    findings = []
    for e in entries:
        target = f"{e['url']} {e['ua']} {e['referer']}"
        for attack_type, pattern in ATTACK_PATTERNS.items():
            if pattern.search(target):
                findings.append({**e, "attack_type": attack_type})
                break
    return findings


def analyze_ips(entries: list) -> dict:
    """Detecta IPs con flood o alta tasa de errores HTTP.

    Args:
        entries: Lista devuelta por parse_nginx_log.
    Returns:
        Dict {ip: {total, errors, reasons}} para IPs que superan umbrales.
    """
    ip_requests: dict = defaultdict(int)
    ip_errors:   dict = defaultdict(int)
    for e in entries:
        ip_requests[e["ip"]] += 1
        if e["status"] >= 400:
            ip_errors[e["ip"]] += 1

    suspicious = {}
    for ip, count in ip_requests.items():
        reasons = []
        if count >= FLOOD_THRESHOLD:
            reasons.append(f"flood ({count} peticiones)")
        if ip_errors[ip] >= ERROR_THRESHOLD:
            reasons.append(f"alto error rate ({ip_errors[ip]} errores)")
        if reasons:
            suspicious[ip] = {
                "total":   count,
                "errors":  ip_errors[ip],
                "reasons": ", ".join(reasons),
            }
    return suspicious


def collect_malicious_ips(findings: list, suspicious_ips: dict) -> set:
    """Une IPs de hallazgos de ataque e IPs con comportamiento anómalo,
    excluyendo rangos privados/reservados.

    Args:
        findings:      Lista devuelta por detect_attacks.
        suspicious_ips: Dict devuelto por analyze_ips.
    Returns:
        Conjunto de IPs públicas candidatas a bloqueo.
    """
    ips = {f["ip"] for f in findings}
    ips.update(suspicious_ips.keys())
    return {ip for ip in ips if not is_private(ip)}


# ── Firewall ──────────────────────────────────────────────────────────────────
def block_network(network: str, dry_run: bool = False) -> tuple:
    """Añade una regla de rechazo permanente en firewalld para una red /24.

    Args:
        network: Red CIDR (p.ej. '43.153.27.0/24').
        dry_run: Si True, devuelve el comando sin ejecutarlo.
    Returns:
        Tupla (ok: bool, mensaje: str).
    """
    cmd = [
        "sudo", "firewall-cmd", "--permanent",
        f"--add-rich-rule=rule family='ipv4' source address='{network}' reject",
    ]
    if dry_run:
        return True, f"[DRY-RUN] {' '.join(cmd)}"
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=15, check=False
        )
        if result.returncode == 0:
            return True, result.stdout.strip() or "success"
        return False, result.stderr.strip()
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        return False, str(e)


def reload_firewall(dry_run: bool = False) -> str:
    """Recarga firewalld para aplicar las reglas permanentes añadidas.

    Args:
        dry_run: Si True, devuelve el comando sin ejecutarlo.
    Returns:
        Mensaje de resultado o error.
    """
    if dry_run:
        return "[DRY-RUN] sudo firewall-cmd --reload"
    try:
        result = subprocess.run(
            ["sudo", "firewall-cmd", "--reload"],
            capture_output=True, text=True, timeout=15, check=False,
        )
        return result.stdout.strip() or result.stderr.strip()
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        return str(e)


# ── Secciones del informe (texto plano) ───────────────────────────────────────
def report_section(title: str, out: list) -> None:
    """Añade un separador de sección al buffer del informe en texto plano.

    Args:
        title: Título de la sección.
        out:   Buffer de líneas del informe.
    """
    sep = "═" * 70
    out.extend(["", sep, f"  {title}", sep])


# ── Visualización con rich ────────────────────────────────────────────────────
def print_summary(total: int, ip_count: dict, method_count: dict, status_count: dict) -> None:
    """Imprime el resumen general del log con rich."""
    console.print(Rule("[bold cyan]RESUMEN GENERAL[/]"))
    t = Table(box=box.SIMPLE, show_header=True, header_style="bold cyan")
    t.add_column("Métrica", style="dim")
    t.add_column("Valor", justify="right")
    t.add_row("Total peticiones", str(total))
    t.add_row("IPs únicas", str(len(ip_count)))
    for method, cnt in sorted(method_count.items(), key=lambda x: -x[1]):
        t.add_row(f"Método {method}", str(cnt))
    for code, cnt in sorted(status_count.items()):
        color = "green" if code < 400 else ("yellow" if code < 500 else "red")
        t.add_row(f"HTTP {code}", f"[{color}]{cnt}[/]")
    console.print(t)


def print_top_ips(ip_count: dict) -> None:
    """Imprime la tabla de top 10 IPs por número de peticiones."""
    console.print(Rule("[bold cyan]TOP 10 IPs POR PETICIONES[/]"))
    t = Table(box=box.SIMPLE, header_style="bold cyan")
    t.add_column("IP")
    t.add_column("Peticiones", justify="right")
    for ip, cnt in sorted(ip_count.items(), key=lambda x: -x[1])[:10]:
        t.add_row(ip, str(cnt))
    console.print(t)


def print_suspicious_ips(suspicious_ips: dict) -> None:
    """Imprime la tabla de IPs con comportamiento anómalo."""
    console.print(Rule(f"[bold yellow]IPs SOSPECHOSAS ({len(suspicious_ips)})[/]"))
    if not suspicious_ips:
        console.print("  [dim]Ninguna IP supera los umbrales definidos.[/]")
        return
    t = Table(box=box.SIMPLE, header_style="bold yellow")
    t.add_column("IP")
    t.add_column("Total", justify="right")
    t.add_column("Errores", justify="right")
    t.add_column("Razón")
    for ip, info in sorted(suspicious_ips.items(), key=lambda x: -x[1]["total"]):
        t.add_row(ip, str(info["total"]), str(info["errors"]), info["reasons"])
    console.print(t)


def print_findings(findings: list) -> None:
    """Imprime los hallazgos de seguridad agrupados por tipo con colores."""
    console.print(Rule(f"[bold red]HALLAZGOS DE SEGURIDAD ({len(findings)})[/]"))
    if not findings:
        console.print("  [green]No se detectaron patrones de ataque conocidos.[/]")
        return
    by_type: dict = defaultdict(list)
    for f in findings:
        by_type[f["attack_type"]].append(f)
    for attack_type, items in sorted(by_type.items(), key=lambda x: -len(x[1])):
        color = ATTACK_SEVERITY.get(attack_type, "white")
        console.print(f"\n  [{color}][{attack_type}][/] — {len(items)} ocurrencia(s)")
        t = Table(box=box.MINIMAL, show_header=False, padding=(0, 1))
        t.add_column("IP", style="dim", width=18)
        t.add_column("Status", justify="center", width=6)
        t.add_column("Método", width=7)
        t.add_column("URL")
        for item in items[:5]:
            url_t = item["url"][:70] + ("…" if len(item["url"]) > 70 else "")
            t.add_row(item["ip"], str(item["status"]), item["method"], url_t)
        if len(items) > 5:
            t.add_row("", "", "", f"[dim]... y {len(items) - 5} más[/]")
        console.print(t)


def print_block_table(results: list) -> None:
    """Imprime la tabla de geolocalización y estado de bloqueo por IP."""
    console.print(Rule("[bold magenta]GEOLOCALIZACIÓN Y BLOQUEO[/]"))
    t = Table(box=box.ROUNDED, header_style="bold magenta")
    t.add_column("IP", style="cyan", width=18)
    t.add_column("Red /24", width=20)
    t.add_column("País", width=22)
    t.add_column("Ciudad", width=20)
    t.add_column("Estado", justify="center", width=18)
    for row in results:
        status_text = row["block_status"]
        if "OK" in status_text:
            styled = Text(status_text, style="bold green")
        elif "TIMEOUT" in status_text or "pendiente" in status_text:
            styled = Text(status_text, style="bold yellow")
        elif "omitida" in status_text:
            styled = Text(status_text, style="dim")
        elif "FAIL" in status_text:
            styled = Text(status_text, style="bold red")
        else:
            styled = Text(status_text, style="dim")
        t.add_row(row["ip"], row["network"], row["loc_str"], row["city_str"], styled)
    console.print(t)


# ── Geolocalización + bloqueo ─────────────────────────────────────────────────
def geolocate_and_block(malicious_ips: set, do_block: bool, dry_run: bool) -> tuple:
    """Geolocalizalas IPs maliciosas con barra de progreso y las bloquea.

    Para cada IP:
    - Si es española (ES): se omite.
    - Si hay timeout tras GEO_RETRIES intentos: se marca como pendiente, no se bloquea.
    - Si es extranjera: se bloquea su red /24 en firewalld.

    Args:
        malicious_ips: Conjunto de IPs públicas a procesar.
        do_block:      Si True, ejecuta los comandos de bloqueo reales.
        dry_run:       Si True, simula el bloqueo sin ejecutarlo.
    Returns:
        Tupla (block_rows, blocked_networks, timeout_ips):
          - block_rows: lista de dicts para la tabla de resultados.
          - blocked_networks: dict {network: {ok, msg}}.
          - timeout_ips: lista de IPs que no pudieron geolocalizarse.
    """
    block_rows:       list = []
    blocked_networks: dict = {}
    timeout_ips:      list = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task(
            "[cyan]Geolocalizando IPs...", total=len(malicious_ips)
        )

        for ip in sorted(malicious_ips):
            network = ip_to_network(ip)
            progress.update(task, description=f"[cyan]Consultando {ip}...")

            location = get_location(ip)
            loc_str  = f"{location['country']} ({location['code']})"
            city_str = f"{location['city']}, {location['region']}"

            if location["timeout"]:
                block_status = "pendiente (TIMEOUT)"
                timeout_ips.append(ip)
                console.print(
                    f"  [bold yellow][TIMEOUT][/] {ip} — sin geolocalización, "
                    "no se bloquea"
                )
            elif location["code"] == "ES":
                block_status = "omitida (ES)"
                console.print(
                    f"  [dim][OMITIDA][/] {ip} — España, no se bloquea"
                )
            elif do_block or dry_run:
                if network not in blocked_networks:
                    ok, msg = block_network(network, dry_run=dry_run)
                    block_status = "OK" if ok else f"FAIL: {msg}"
                    blocked_networks[network] = {"ok": ok, "msg": msg}
                    tag_color = "bold green" if ok else "bold red"
                    tag       = "DRY-RUN" if dry_run else ("OK" if ok else "FAIL")
                    console.print(
                        f"  [{tag_color}][{tag}][/] {network} "
                        f"[dim]({loc_str})[/] — {msg}"
                    )
                else:
                    block_status = "ya bloqueada"
                    console.print(
                        f"  [dim][SKIP][/] {network} — ya procesada"
                    )
            else:
                block_status = "no bloqueada (--no-block)"

            block_rows.append({
                "ip":           ip,
                "network":      network,
                "loc_str":      loc_str,
                "city_str":     city_str,
                "block_status": block_status,
            })
            progress.advance(task)

    return block_rows, blocked_networks, timeout_ips


# ── Informe en texto plano ────────────────────────────────────────────────────
def build_report(
    log_file:       str,
    entries:        list,
    ip_count:       dict,
    method_count:   dict,
    status_count:   dict,
    suspicious_ips: dict,
    findings:       list,
    block_rows:     list,
    blocked_networks: dict,
    timeout_ips:    list,
) -> list:
    """Construye el informe completo en texto plano (sin ANSI).

    Args:
        Todos los datos recopilados durante el análisis.
    Returns:
        Lista de strings lista para unir con newline y escribir a fichero.
    """
    out: list = []
    total = len(entries)

    out.append("INFORME DE SEGURIDAD NGINX")
    out.append(f"Generado : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    out.append(f"Archivo  : {log_file}")

    report_section("RESUMEN GENERAL", out)
    out.append(f"  Total de peticiones   : {total}")
    out.append(f"  IPs únicas            : {len(ip_count)}")
    out.append(f"  Métodos HTTP          : "
               f"{dict(sorted(method_count.items(), key=lambda x: -x[1]))}")
    out.append("  Códigos de estado     :")
    for code, cnt in sorted(status_count.items()):
        out.append(f"    {code}  {cnt:>6}")

    report_section("TOP 10 IPs POR PETICIONES", out)
    out.append(f"  {'IP':<20} {'Peticiones':>12}")
    out.append(f"  {'-'*20} {'-'*12}")
    for ip, cnt in sorted(ip_count.items(), key=lambda x: -x[1])[:10]:
        out.append(f"  {ip:<20} {cnt:>12}")

    report_section(f"IPs SOSPECHOSAS ({len(suspicious_ips)} encontradas)", out)
    if suspicious_ips:
        out.append(f"  {'IP':<20} {'Total':>7} {'Errores':>8}  Razón")
        out.append(f"  {'-'*20} {'-'*7} {'-'*8}  {'-'*30}")
        for ip, info in sorted(suspicious_ips.items(), key=lambda x: -x[1]["total"]):
            out.append(
                f"  {ip:<20} {info['total']:>7} {info['errors']:>8}  {info['reasons']}"
            )
    else:
        out.append("  Ninguna IP supera los umbrales definidos.")

    by_type: dict = defaultdict(list)
    for f in findings:
        by_type[f["attack_type"]].append(f)
    report_section(f"HALLAZGOS DE SEGURIDAD ({len(findings)} entradas)", out)
    if findings:
        for attack_type, items in sorted(by_type.items(), key=lambda x: -len(x[1])):
            out.append(f"\n  [{attack_type}] — {len(items)} ocurrencia(s)")
            for item in items[:5]:
                url_t = item["url"][:60] + ("…" if len(item["url"]) > 60 else "")
                out.append(
                    f"    {item['ip']:<18} {item['status']}  {item['method']:<6} {url_t}"
                )
            if len(items) > 5:
                out.append(f"    ... y {len(items) - 5} más")
    else:
        out.append("  No se detectaron patrones de ataque conocidos.")

    report_section(f"GEOLOCALIZACIÓN Y BLOQUEO ({len(block_rows)} IPs)", out)
    if block_rows:
        out.append(
            f"  {'IP':<18} {'Red /24':<20} {'País':<25} {'Ciudad':<22} Estado"
        )
        out.append(f"  {'-'*18} {'-'*20} {'-'*25} {'-'*22} {'-'*20}")
        for row in block_rows:
            out.append(
                f"  {row['ip']:<18} {row['network']:<20} "
                f"{row['loc_str']:<25} {row['city_str']:<22} {row['block_status']}"
            )
        successful = [n for n, v in blocked_networks.items() if v["ok"]]
        failed     = [n for n, v in blocked_networks.items() if not v["ok"]]
        out.append("")
        out.append(f"  Redes bloqueadas OK  : {len(successful)}")
        out.append(f"  Redes con error      : {len(failed)}")
        for net in failed:
            out.append(f"    FAIL {net}: {blocked_networks[net]['msg']}")
        if timeout_ips:
            out.append(f"  IPs pendientes (timeout): {len(timeout_ips)}")
            for tip in timeout_ips:
                out.append(f"    {tip}")
    else:
        out.append("  No se identificaron IPs maliciosas externas.")

    successful_count = len([v for v in blocked_networks.values() if v["ok"]])
    report_section("CONCLUSIÓN", out)
    risk = "ALTO" if findings or suspicious_ips else "BAJO"
    out.append(f"  Nivel de riesgo estimado      : {risk}")
    out.append(f"  Entradas con patrón de ataque : {len(findings)}")
    out.append(f"  IPs con comportamiento anómalo: {len(suspicious_ips)}")
    out.append(f"  IPs maliciosas identificadas  : {len(block_rows)}")
    out.append(f"  Redes /24 bloqueadas          : {successful_count}")
    out.append(f"  IPs pendientes por timeout    : {len(timeout_ips)}")
    out.append("")
    return out


# ── Main ──────────────────────────────────────────────────────────────────────
def main() -> None:
    """Punto de entrada principal del analizador.

    Orquesta parseo, análisis, geolocalización, bloqueo en firewalld y
    generación del informe en texto plano.

    Argumentos CLI:
        log_file        Ruta al archivo .log o .log.gz de Nginx.
        --no-block      Analizar sin bloquear IPs (por defecto sí bloquea).
        --dry-run       Muestra los comandos de bloqueo sin ejecutarlos.
        --report PATH   Ruta personalizada para el informe de salida.
    """
    parser = argparse.ArgumentParser(
        description="Analizador de seguridad Nginx con bloqueo de IPs"
    )
    parser.add_argument("log_file", help="Ruta al archivo .log o .log.gz")
    parser.add_argument(
        "--no-block", action="store_true",
        help="Analizar sin bloquear IPs en el firewall"
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Mostrar comandos de bloqueo sin ejecutarlos"
    )
    parser.add_argument(
        "--report", default="",
        help="Ruta del informe de salida (por defecto: auto)"
    )
    args     = parser.parse_args()
    do_block = not args.no_block and not args.dry_run

    timestamp   = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = args.report or f"informe_nginx_{timestamp}.txt"

    console.print(Panel(
        f"[bold cyan]Analizador de Seguridad Nginx[/]\n"
        f"[dim]Archivo:[/] {args.log_file}",
        expand=False
    ))

    # Parseo
    with console.status("[cyan]Parseando log..."):
        entries = parse_nginx_log(args.log_file)
    if not entries:
        console.print("[bold red]No se encontraron registros válidos.[/]")
        return
    console.print(f"[green]✓[/] {len(entries)} registros parseados")

    # Estadísticas base
    status_count: dict = defaultdict(int)
    method_count: dict = defaultdict(int)
    ip_count:     dict = defaultdict(int)
    for e in entries:
        status_count[e["status"]] += 1
        method_count[e["method"]] += 1
        ip_count[e["ip"]]         += 1

    # Análisis
    with console.status("[cyan]Detectando ataques..."):
        findings       = detect_attacks(entries)
        suspicious_ips = analyze_ips(entries)
        malicious_ips  = collect_malicious_ips(findings, suspicious_ips)

    # Visualización en consola
    print_summary(len(entries), ip_count, method_count, status_count)
    print_top_ips(ip_count)
    print_suspicious_ips(suspicious_ips)
    print_findings(findings)

    # Geolocalización y bloqueo
    block_rows, blocked_networks, timeout_ips = geolocate_and_block(
        malicious_ips, do_block, args.dry_run
    )
    print_block_table(block_rows)

    # Reload firewall si hubo bloqueos exitosos
    successful = [n for n, v in blocked_networks.items() if v["ok"]]
    if successful:
        console.print(
            f"\n[cyan]Recargando firewall[/] ({len(successful)} red(es) bloqueada(s))..."
        )
        reload_msg = reload_firewall(dry_run=args.dry_run)
        console.print(f"[green]✓[/] Recarga firewall: {reload_msg}")
    elif blocked_networks:
        console.print("[yellow]⚠[/] Recarga omitida — ningún bloqueo exitoso")

    if timeout_ips:
        console.print(
            f"\n[bold yellow]⚠ {len(timeout_ips)} IP(s) pendientes por timeout:[/] "
            + ", ".join(timeout_ips)
        )

    # Conclusión en consola
    risk        = "ALTO" if findings or suspicious_ips else "BAJO"
    risk_color  = "bold red" if risk == "ALTO" else "bold green"
    success_cnt = len([v for v in blocked_networks.values() if v["ok"]])
    console.print(Panel(
        f"[{risk_color}]Nivel de riesgo: {risk}[/]\n"
        f"Entradas con ataque    : {len(findings)}\n"
        f"IPs anómalas           : {len(suspicious_ips)}\n"
        f"IPs maliciosas         : {len(malicious_ips)}\n"
        f"Redes bloqueadas       : {success_cnt}\n"
        f"IPs pendientes timeout : {len(timeout_ips)}",
        title="[bold]CONCLUSIÓN[/]",
        expand=False,
    ))

    # Informe en texto plano
    report_lines = build_report(
        args.log_file, entries, ip_count, method_count, status_count,
        suspicious_ips, findings, block_rows, blocked_networks, timeout_ips,
    )
    with open(report_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(report_lines) + "\n")
    console.print(f"\n[green]✓[/] Informe guardado en: [bold]{report_path}[/]")


if __name__ == "__main__":
    main()
