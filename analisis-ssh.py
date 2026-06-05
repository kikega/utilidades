#!/usr/bin/python3
"""Analizador de seguridad para logs de acceso SSH.

Lee los logs del dia actual via journalctl -xeu sshd, detecta intentos
de acceso sospechosos, geolocalizalas IPs y bloquea redes extranjeras
en firewalld. Comparte logica con analisis-nginx.py.
"""

import re
import sys
import subprocess
import ipaddress
import argparse
import time
from collections import defaultdict
from datetime import datetime

import requests
from rich.console import Console
from rich.table import Table
from rich import box
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn
from rich.text import Text
from rich.rule import Rule

console = Console()

# ---------------------------------------------------------------------------
# Constantes
# ---------------------------------------------------------------------------
GEO_RETRIES = 3
GEO_BACKOFF = 2  # segundos entre reintentos

# Umbral: IPs con >= N intentos fallidos se consideran sospechosas
BRUTE_THRESHOLD = 5

PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
]

# Patrones de linea journalctl sshd
RE_INVALID_USER   = re.compile(r"Invalid user (\S+) from ([\d.]+) port (\d+)")
RE_DISCONNECTED   = re.compile(r"Disconnected from (?:authenticating|invalid) user (\S+) ([\d.]+) port (\d+)")
RE_ACCEPTED_KEY   = re.compile(r"Accepted publickey for (\S+) from ([\d.]+) port (\d+)")
RE_ACCEPTED_PASS  = re.compile(r"Accepted password for (\S+) from ([\d.]+) port (\d+)")
RE_FAILED_PASS    = re.compile(r"Failed password for (?:invalid user )?(\S+) from ([\d.]+) port (\d+)")
RE_CONNECTION     = re.compile(r"Connection from ([\d.]+) port (\d+)")
RE_TIMESTAMP      = re.compile(r"^(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})")


# ---------------------------------------------------------------------------
# Geolocalización (misma logica que analisis-nginx.py)
# ---------------------------------------------------------------------------
def get_location(ip: str) -> dict:
    """Consulta la geolocalizacion de una IP con reintentos ante timeout."""
    for attempt in range(1, GEO_RETRIES + 1):
        try:
            r = requests.get(f"https://freeipapi.com/api/json/{ip}", timeout=5)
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
            return {"country": "Error API", "region": "-",
                    "city": "-", "code": "--", "timeout": False}
    return {"country": "Timeout", "region": "-",
            "city": "-", "code": "TIMEOUT", "timeout": True}


def ip_to_network(ip: str) -> str:
    """Convierte una IP a su red /24."""
    return str(ipaddress.ip_network(ip + "/24", strict=False))


def is_private(ip: str) -> bool:
    """Devuelve True si la IP es privada/reservada o no valida."""
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in PRIVATE_NETWORKS)
    except ValueError:
        return True


# ---------------------------------------------------------------------------
# Firewall (misma logica que analisis-nginx.py)
# ---------------------------------------------------------------------------
def block_network(network: str, dry_run: bool = False) -> tuple:
    """Anade una regla de rechazo permanente en firewalld para una red /24."""
    cmd = [
        "sudo", "firewall-cmd", "--permanent",
        f"--add-rich-rule=rule family='ipv4' source address='{network}' reject",
    ]
    if dry_run:
        return True, f"[DRY-RUN] {' '.join(cmd)}"
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
        if result.returncode == 0:
            return True, result.stdout.strip() or "success"
        return False, result.stderr.strip()
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as e:
        return False, str(e)


def reload_firewall(dry_run: bool = False) -> str:
    """Recarga firewalld para aplicar las reglas permanentes anadidas."""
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


# ---------------------------------------------------------------------------
# Lectura de logs SSH via journalctl
# ---------------------------------------------------------------------------
def get_ssh_logs_today() -> list[str]:
    """Ejecuta journalctl -xeu sshd filtrando solo el dia de hoy.

    Returns:
        Lista de lineas del log del dia actual.
    """
    today = datetime.now().strftime("%Y-%m-%d")
    try:
        result = subprocess.run(
            ["journalctl", "-xeu", "sshd", "--since", today, "--no-pager",
             "--output", "short-iso"],
            capture_output=True, text=True, timeout=30, check=False,
        )
        if result.returncode not in (0, 1):
            console.print(f"[bold red]Error al ejecutar journalctl:[/] {result.stderr.strip()}")
            sys.exit(1)
        return result.stdout.splitlines()
    except FileNotFoundError:
        console.print("[bold red]journalctl no encontrado.[/] Este script requiere systemd.")
        sys.exit(1)
    except subprocess.TimeoutExpired:
        console.print("[bold red]Timeout al leer journalctl.[/]")
        sys.exit(1)


# ---------------------------------------------------------------------------
# Parseo y clasificacion de eventos
# ---------------------------------------------------------------------------
def parse_ssh_logs(lines: list[str]) -> dict:
    """Parsea las lineas de journalctl sshd y clasifica los eventos.

    Categorias detectadas:
    - invalid_user   : usuario inexistente en el sistema
    - failed_password: contrasena incorrecta
    - accepted       : login exitoso (clave publica o contrasena)
    - connections    : todas las conexiones entrantes

    Returns:
        Dict con listas de eventos por categoria y contadores por IP.
    """
    events = {
        "invalid_user":    [],   # {time, ip, port, user}
        "failed_password": [],   # {time, ip, port, user}
        "accepted":        [],   # {time, ip, port, user, method}
        "connections":     [],   # {time, ip, port}
    }
    ip_attempts:  dict = defaultdict(int)   # intentos fallidos por IP
    ip_users:     dict = defaultdict(set)   # usuarios probados por IP

    for line in lines:
        ts_match = RE_TIMESTAMP.search(line)
        ts = ts_match.group(1) if ts_match else ""

        if m := RE_INVALID_USER.search(line):
            user, ip, port = m.group(1), m.group(2), m.group(3)
            events["invalid_user"].append({"time": ts, "ip": ip, "port": port, "user": user})
            ip_attempts[ip] += 1
            ip_users[ip].add(user)

        elif m := RE_FAILED_PASS.search(line):
            user, ip, port = m.group(1), m.group(2), m.group(3)
            events["failed_password"].append({"time": ts, "ip": ip, "port": port, "user": user})
            ip_attempts[ip] += 1
            ip_users[ip].add(user)

        elif m := RE_ACCEPTED_KEY.search(line):
            user, ip, port = m.group(1), m.group(2), m.group(3)
            events["accepted"].append({"time": ts, "ip": ip, "port": port,
                                       "user": user, "method": "publickey"})

        elif m := RE_ACCEPTED_PASS.search(line):
            user, ip, port = m.group(1), m.group(2), m.group(3)
            events["accepted"].append({"time": ts, "ip": ip, "port": port,
                                       "user": user, "method": "password"})

        elif m := RE_CONNECTION.search(line):
            ip, port = m.group(1), m.group(2)
            events["connections"].append({"time": ts, "ip": ip, "port": port})

    return {
        "events":       events,
        "ip_attempts":  dict(ip_attempts),
        "ip_users":     {ip: list(users) for ip, users in ip_users.items()},
    }


def classify_risk(ip: str, attempts: int, users: list) -> tuple[str, str]:
    """Devuelve (nivel, descripcion) de riesgo para una IP.

    Niveles: ALTO, MEDIO, BAJO
    """
    if attempts >= BRUTE_THRESHOLD * 3 or len(users) > 5:
        return "ALTO",  f"{attempts} intentos, {len(users)} usuarios distintos"
    if attempts >= BRUTE_THRESHOLD:
        return "MEDIO", f"{attempts} intentos, usuarios: {', '.join(users[:3])}"
    return "BAJO", f"{attempts} intento(s)"


# ---------------------------------------------------------------------------
# Visualizacion Rich
# ---------------------------------------------------------------------------
def print_header(today: str, total_lines: int) -> None:
    console.print(Panel(
        f"[bold cyan]Analizador de Seguridad SSH[/]\n"
        f"[dim]Fecha:[/]  [white]{today}[/]\n"
        f"[dim]Lineas de log procesadas:[/]  [white]{total_lines}[/]",
        border_style="cyan",
        padding=(1, 2),
    ))


def print_summary(events: dict, ip_attempts: dict) -> None:
    console.print(Rule("[bold cyan]RESUMEN DEL DIA[/]"))
    t = Table(box=box.SIMPLE, header_style="bold cyan", show_header=True)
    t.add_column("Evento", style="dim")
    t.add_column("Total", justify="right")

    total_failed = len(events["invalid_user"]) + len(events["failed_password"])
    t.add_row("Conexiones entrantes",       str(len(events["connections"])))
    t.add_row("Usuarios invalidos",         f"[yellow]{len(events['invalid_user'])}[/]")
    t.add_row("Contrasenas fallidas",       f"[yellow]{len(events['failed_password'])}[/]")
    t.add_row("Total intentos fallidos",    f"[bold red]{total_failed}[/]")
    t.add_row("Logins exitosos",            f"[bold green]{len(events['accepted'])}[/]")
    t.add_row("IPs atacantes unicas",       f"[bold red]{len(ip_attempts)}[/]")
    console.print(t)


def print_accepted_logins(accepted: list) -> None:
    console.print(Rule("[bold green]ACCESOS EXITOSOS[/]"))
    if not accepted:
        console.print("  [dim]No hubo accesos exitosos hoy.[/]")
        return
    t = Table(box=box.SIMPLE, header_style="bold green")
    t.add_column("Hora",    width=10)
    t.add_column("Usuario", style="bold white")
    t.add_column("IP",      style="cyan")
    t.add_column("Metodo",  style="dim")
    for ev in accepted:
        method_color = "green" if ev["method"] == "publickey" else "yellow"
        t.add_row(ev["time"], ev["user"], ev["ip"],
                  f"[{method_color}]{ev['method']}[/]")
    console.print(t)


def print_suspicious_ips(ip_attempts: dict, ip_users: dict) -> None:
    console.print(Rule(f"[bold red]IPs SOSPECHOSAS ({len(ip_attempts)})[/]"))
    if not ip_attempts:
        console.print("  [green]No se detectaron IPs con intentos fallidos.[/]")
        return

    t = Table(box=box.ROUNDED, header_style="bold red", show_lines=True)
    t.add_column("IP",             style="cyan",    width=18)
    t.add_column("Intentos",       justify="right", width=10)
    t.add_column("Usuarios probados",               width=35)
    t.add_column("Riesgo",         justify="center",width=10)

    for ip, attempts in sorted(ip_attempts.items(), key=lambda x: -x[1]):
        users = ip_users.get(ip, [])
        nivel, _ = classify_risk(ip, attempts, users)
        color = {"ALTO": "bold red", "MEDIO": "yellow", "BAJO": "dim"}.get(nivel, "white")
        users_str = ", ".join(users[:5]) + ("..." if len(users) > 5 else "")
        t.add_row(ip, str(attempts), users_str, f"[{color}]{nivel}[/]")
    console.print(t)


def print_top_users(events: dict) -> None:
    """Muestra los usuarios mas atacados (invalidos + fallidos)."""
    console.print(Rule("[bold yellow]USUARIOS MAS ATACADOS[/]"))
    user_count: dict = defaultdict(int)
    for ev in events["invalid_user"] + events["failed_password"]:
        user_count[ev["user"]] += 1
    if not user_count:
        console.print("  [dim]Sin datos.[/]")
        return
    t = Table(box=box.SIMPLE, header_style="bold yellow")
    t.add_column("Usuario", style="bold white")
    t.add_column("Intentos", justify="right")
    for user, cnt in sorted(user_count.items(), key=lambda x: -x[1])[:10]:
        t.add_row(user, str(cnt))
    console.print(t)


def print_block_table(block_rows: list) -> None:
    console.print(Rule("[bold magenta]GEOLOCALIZACION Y BLOQUEO[/]"))
    if not block_rows:
        console.print("  [dim]No hay IPs externas para bloquear.[/]")
        return
    t = Table(box=box.ROUNDED, header_style="bold magenta", show_lines=True)
    t.add_column("IP",       style="cyan",  width=18)
    t.add_column("Red /24",               width=20)
    t.add_column("Pais",                  width=22)
    t.add_column("Ciudad",                width=20)
    t.add_column("Riesgo",  justify="center", width=8)
    t.add_column("Estado",  justify="center", width=18)

    for row in block_rows:
        status = row["block_status"]
        if "OK" in status:
            styled = Text(status, style="bold green")
        elif "TIMEOUT" in status or "pendiente" in status:
            styled = Text(status, style="bold yellow")
        elif "omitida" in status or "SKIP" in status:
            styled = Text(status, style="dim")
        elif "FAIL" in status:
            styled = Text(status, style="bold red")
        else:
            styled = Text(status, style="dim")

        nivel = row.get("risk", "")
        risk_color = {"ALTO": "bold red", "MEDIO": "yellow", "BAJO": "dim"}.get(nivel, "white")

        t.add_row(
            row["ip"], row["network"], row["loc_str"], row["city_str"],
            f"[{risk_color}]{nivel}[/]", styled,
        )
    console.print(t)


# ---------------------------------------------------------------------------
# Geolocalizacion + bloqueo
# ---------------------------------------------------------------------------
def geolocate_and_block(
    ip_attempts: dict,
    ip_users: dict,
    do_block: bool,
    dry_run: bool,
    whitelist: set,
) -> tuple:
    """Geolocalizalas IPs sospechosas y bloquea las extranjeras.

    - IPs en whitelist: nunca se bloquean.
    - IPs espanolas (ES): se omiten.
    - IPs con timeout de geolocalizacion: se marcan como pendientes.
    - Resto: se bloquea su red /24 en firewalld.

    Returns:
        (block_rows, blocked_networks, timeout_ips)
    """
    # Solo IPs publicas con intentos fallidos
    malicious = {ip for ip in ip_attempts if not is_private(ip)}

    block_rows:       list = []
    blocked_networks: dict = {}
    timeout_ips:      list = []

    if not malicious:
        return block_rows, blocked_networks, timeout_ips

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task("[cyan]Geolocalizando IPs...", total=len(malicious))

        for ip in sorted(malicious):
            network  = ip_to_network(ip)
            attempts = ip_attempts.get(ip, 0)
            users    = ip_users.get(ip, [])
            nivel, _ = classify_risk(ip, attempts, users)

            progress.update(task, description=f"[cyan]Consultando {ip}...")
            location = get_location(ip)
            loc_str  = f"{location['country']} ({location['code']})"
            city_str = f"{location['city']}, {location['region']}"

            if ip in whitelist:
                block_status = "omitida (whitelist)"
                console.print(f"  [dim][WHITELIST][/] {ip} — protegida, no se bloquea")

            elif location["timeout"]:
                block_status = "pendiente (TIMEOUT)"
                timeout_ips.append(ip)
                console.print(f"  [bold yellow][TIMEOUT][/] {ip} — sin geolocalizacion, no se bloquea")

            elif location["code"] == "ES":
                block_status = "omitida (ES)"
                console.print(f"  [dim][OMITIDA][/] {ip} — Espana, no se bloquea")

            elif do_block or dry_run:
                if network not in blocked_networks:
                    ok, msg = block_network(network, dry_run=dry_run)
                    block_status = "OK" if ok else f"FAIL: {msg}"
                    blocked_networks[network] = {"ok": ok, "msg": msg}
                    tag_color = "bold green" if ok else "bold red"
                    tag = "DRY-RUN" if dry_run else ("OK" if ok else "FAIL")
                    console.print(f"  [{tag_color}][{tag}][/] {network} [dim]({loc_str})[/] — {msg}")
                else:
                    block_status = "ya bloqueada"
                    console.print(f"  [dim][SKIP][/] {network} — ya procesada")
            else:
                block_status = "no bloqueada (--no-block)"

            block_rows.append({
                "ip":           ip,
                "network":      network,
                "loc_str":      loc_str,
                "city_str":     city_str,
                "risk":         nivel,
                "block_status": block_status,
            })
            progress.advance(task)

    return block_rows, blocked_networks, timeout_ips


# ---------------------------------------------------------------------------
# Informe en texto plano
# ---------------------------------------------------------------------------
def build_report(today: str, parsed: dict, block_rows: list,
                 blocked_networks: dict, timeout_ips: list) -> list:
    """Construye el informe completo en texto plano (sin ANSI)."""
    events      = parsed["events"]
    ip_attempts = parsed["ip_attempts"]
    ip_users    = parsed["ip_users"]
    out: list   = []
    sep = "=" * 70

    out += [sep, "  INFORME DE SEGURIDAD SSH", sep]
    out.append(f"  Generado : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    out.append(f"  Fecha analizada : {today}")

    out += ["", sep, "  RESUMEN", sep]
    total_failed = len(events["invalid_user"]) + len(events["failed_password"])
    out.append(f"  Conexiones entrantes   : {len(events['connections'])}")
    out.append(f"  Usuarios invalidos     : {len(events['invalid_user'])}")
    out.append(f"  Contrasenas fallidas   : {len(events['failed_password'])}")
    out.append(f"  Total intentos fallidos: {total_failed}")
    out.append(f"  Logins exitosos        : {len(events['accepted'])}")
    out.append(f"  IPs atacantes unicas   : {len(ip_attempts)}")

    out += ["", sep, "  ACCESOS EXITOSOS", sep]
    if events["accepted"]:
        for ev in events["accepted"]:
            out.append(f"  {ev['time']}  {ev['user']:<15} {ev['ip']:<18} {ev['method']}")
    else:
        out.append("  No hubo accesos exitosos.")

    out += ["", sep, f"  IPs SOSPECHOSAS ({len(ip_attempts)})", sep]
    out.append(f"  {'IP':<18} {'Intentos':>9}  {'Riesgo':<8}  Usuarios")
    out.append(f"  {'-'*18} {'-'*9}  {'-'*8}  {'-'*30}")
    for ip, attempts in sorted(ip_attempts.items(), key=lambda x: -x[1]):
        users = ip_users.get(ip, [])
        nivel, _ = classify_risk(ip, attempts, users)
        users_str = ", ".join(users[:5]) + ("..." if len(users) > 5 else "")
        out.append(f"  {ip:<18} {attempts:>9}  {nivel:<8}  {users_str}")

    out += ["", sep, f"  GEOLOCALIZACION Y BLOQUEO ({len(block_rows)} IPs)", sep]
    if block_rows:
        out.append(f"  {'IP':<18} {'Red /24':<20} {'Pais':<25} {'Ciudad':<22} Estado")
        out.append(f"  {'-'*18} {'-'*20} {'-'*25} {'-'*22} {'-'*20}")
        for row in block_rows:
            out.append(
                f"  {row['ip']:<18} {row['network']:<20} "
                f"{row['loc_str']:<25} {row['city_str']:<22} {row['block_status']}"
            )
        ok_count   = len([v for v in blocked_networks.values() if v["ok"]])
        fail_count = len([v for v in blocked_networks.values() if not v["ok"]])
        out.append(f"\n  Redes bloqueadas OK : {ok_count}")
        out.append(f"  Redes con error     : {fail_count}")
        if timeout_ips:
            out.append(f"  IPs pendientes (timeout): {', '.join(timeout_ips)}")
    else:
        out.append("  No se identificaron IPs externas maliciosas.")

    risk = "ALTO" if ip_attempts else "BAJO"
    out += ["", sep, "  CONCLUSION", sep]
    out.append(f"  Nivel de riesgo estimado : {risk}")
    out.append(f"  Total intentos fallidos  : {len(events['invalid_user']) + len(events['failed_password'])}")
    out.append(f"  IPs sospechosas          : {len(ip_attempts)}")
    out.append(f"  Redes bloqueadas         : {len([v for v in blocked_networks.values() if v['ok']])}")
    out.append(f"  IPs pendientes timeout   : {len(timeout_ips)}")
    out.append("")
    return out


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(
        description="Analizador de seguridad SSH con bloqueo de IPs en firewalld"
    )
    parser.add_argument(
        "--no-block", action="store_true",
        help="Analizar sin bloquear IPs en el firewall",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Mostrar comandos de bloqueo sin ejecutarlos",
    )
    parser.add_argument(
        "--whitelist", default="",
        help="IPs separadas por coma que nunca se bloquearan (ej: 79.150.200.178)",
    )
    parser.add_argument(
        "--report", default="",
        help="Ruta del informe de salida (por defecto: auto)",
    )
    args = parser.parse_args()

    do_block  = not args.no_block and not args.dry_run
    whitelist = {ip.strip() for ip in args.whitelist.split(",") if ip.strip()}
    today     = datetime.now().strftime("%Y-%m-%d")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = args.report or f"informe_ssh_{timestamp}.txt"

    # Cabecera
    console.print(Panel(
        f"[bold cyan]Analizador de Seguridad SSH[/]\n"
        f"[dim]Fecha:[/]        [white]{today}[/]\n"
        f"[dim]Modo:[/]         [white]{'DRY-RUN' if args.dry_run else ('SIN BLOQUEO' if args.no_block else 'BLOQUEO ACTIVO')}[/]\n"
        f"[dim]Whitelist:[/]    [white]{', '.join(whitelist) if whitelist else 'ninguna'}[/]",
        title="[bold green]SSH Security Analyzer[/]",
        border_style="green",
        padding=(1, 2),
    ))

    # Leer logs
    with console.status("[cyan]Leyendo logs SSH de hoy via journalctl..."):
        lines = get_ssh_logs_today()

    if not lines:
        console.print("[bold yellow]No se encontraron entradas SSH para hoy.[/]")
        return

    console.print(f"[green]✓[/] {len(lines)} lineas de log procesadas")

    # Parsear y analizar
    with console.status("[cyan]Analizando eventos..."):
        parsed = parse_ssh_logs(lines)

    events      = parsed["events"]
    ip_attempts = parsed["ip_attempts"]
    ip_users    = parsed["ip_users"]

    # Mostrar resultados
    print_summary(events, ip_attempts)
    print_accepted_logins(events["accepted"])
    print_top_users(events)
    print_suspicious_ips(ip_attempts, ip_users)

    # Geolocalizacion y bloqueo
    block_rows, blocked_networks, timeout_ips = geolocate_and_block(
        ip_attempts, ip_users, do_block, args.dry_run, whitelist
    )
    print_block_table(block_rows)

    # Recargar firewall si hubo bloqueos
    successful = [n for n, v in blocked_networks.items() if v["ok"]]
    if successful:
        console.print(f"\n[cyan]Recargando firewall[/] ({len(successful)} red(es) bloqueada(s))...")
        msg = reload_firewall(dry_run=args.dry_run)
        console.print(f"[green]✓[/] Recarga firewall: {msg}")
    elif blocked_networks:
        console.print("[yellow]Recarga omitida — ningun bloqueo exitoso[/]")

    if timeout_ips:
        console.print(
            f"\n[bold yellow]{len(timeout_ips)} IP(s) pendientes por timeout:[/] "
            + ", ".join(timeout_ips)
        )

    # Panel de conclusion
    total_failed = len(events["invalid_user"]) + len(events["failed_password"])
    risk = "ALTO" if ip_attempts else "BAJO"
    risk_color = "bold red" if risk == "ALTO" else "bold green"
    success_cnt = len([v for v in blocked_networks.values() if v["ok"]])

    console.print(Panel(
        f"[{risk_color}]Nivel de riesgo: {risk}[/]\n"
        f"Intentos fallidos    : {total_failed}\n"
        f"IPs sospechosas      : {len(ip_attempts)}\n"
        f"Logins exitosos      : {len(events['accepted'])}\n"
        f"Redes bloqueadas     : {success_cnt}\n"
        f"Pendientes timeout   : {len(timeout_ips)}",
        title="[bold]CONCLUSION[/]",
        expand=False,
    ))

    # Guardar informe
    report_lines = build_report(today, parsed, block_rows, blocked_networks, timeout_ips)
    with open(report_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(report_lines) + "\n")
    console.print(f"\n[green]✓[/] Informe guardado en: [bold]{report_path}[/]")


if __name__ == "__main__":
    main()
