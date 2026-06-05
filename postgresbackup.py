#!/usr/bin/python3
"""
Script de backup automático para múltiples bases de datos PostgreSQL.
- Configuración mediante archivo .env
- Cada base de datos se guarda en su propio subdirectorio
- Rotación automática configurable por días
- Salida de consola con Rich + logging a fichero
"""

import os
import sys
import shutil
import logging
import subprocess
import datetime
from pathlib import Path

from dotenv import load_dotenv
from rich.console import Console
from rich.logging import RichHandler
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
from rich import box
from rich.text import Text

# ---------------------------------------------------------------------------
# Consola Rich (stderr=False → todo por stdout, coherente con redirección)
# ---------------------------------------------------------------------------
console = Console()

# ---------------------------------------------------------------------------
# Logging: RichHandler para consola + FileHandler para fichero plano
# ---------------------------------------------------------------------------
script_dir = Path(__file__).parent
log_file = script_dir / "postgresbackup.log"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
    handlers=[
        RichHandler(console=console, show_path=False, rich_tracebacks=True),
        logging.FileHandler(log_file, encoding="utf-8"),
    ],
)
log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Carga del .env
# ---------------------------------------------------------------------------
env_path = script_dir / ".env"

if not env_path.exists():
    console.print(Panel(
        f"[bold red]No se encuentra el archivo .env[/]\n"
        f"Ruta buscada: [yellow]{env_path}[/]\n\n"
        f"Crea el archivo .env con la configuración necesaria\n"
        f"(ver [cyan].env.example[/] como plantilla)",
        title="[red]Error de configuración[/]",
        border_style="red",
    ))
    sys.exit(1)

load_dotenv(env_path)


# ---------------------------------------------------------------------------
# Helpers de configuración
# ---------------------------------------------------------------------------

def _get_required(key: str) -> str:
    value = os.getenv(key, "").strip()
    if not value:
        console.print(f"[bold red]✗[/] La variable [yellow]{key}[/] es obligatoria y no está definida en .env")
        sys.exit(1)
    return value


def _get_optional(key: str, default: str = "") -> str:
    return os.getenv(key, default).strip() or default


def _parse_databases(raw: str) -> list[str]:
    return [db.strip() for db in raw.split(",") if db.strip()]


# ---------------------------------------------------------------------------
# Lectura de configuración global
# ---------------------------------------------------------------------------
DB_HOST         = _get_optional("DB_HOST", "localhost")
DB_PORT         = _get_optional("DB_PORT", "5432")
DB_USER         = _get_required("DB_USER")
PGPASSWORD      = _get_required("PGPASSWORD")
BACKUP_BASE_DIR = Path(_get_required("BACKUP_BASE_DIR"))
ROTATION_DAYS   = int(_get_optional("ROTATION_DAYS", "7"))
DB_NAMES        = _parse_databases(_get_required("DB_NAMES"))

if not DB_NAMES:
    console.print("[bold red]✗[/] [yellow]DB_NAMES[/] está vacío. Define al menos una base de datos en .env")
    sys.exit(1)

if not shutil.which("pg_dump"):
    console.print("[bold red]✗[/] [cyan]pg_dump[/] no encontrado en el PATH. Instala [cyan]postgresql-client[/].")
    sys.exit(1)

if not DB_PORT.isdigit():
    console.print(f"[bold red]✗[/] [yellow]DB_PORT[/] debe ser un número. Valor actual: [red]{DB_PORT!r}[/]")
    sys.exit(1)


# ---------------------------------------------------------------------------
# Funciones de backup
# ---------------------------------------------------------------------------

def backup_dir_for(db_name: str) -> Path:
    return BACKUP_BASE_DIR / f"backup-{db_name}"


def nombre_archivo_backup(db_name: str) -> Path:
    dia = datetime.datetime.now().weekday()   # 0=Lunes … 6=Domingo
    fecha = datetime.datetime.now().strftime("%Y-%m-%d")
    return backup_dir_for(db_name) / f"backup_{db_name}_dia{dia}_{fecha}.dump"


def realizar_backup(db_name: str, progress: Progress, task_id) -> bool:
    """Ejecuta pg_dump para una base de datos. Devuelve True si tuvo éxito."""
    destino = nombre_archivo_backup(db_name)
    destino.parent.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["PGPASSWORD"] = PGPASSWORD  # Nunca como argumento CLI (visible en ps/top)

    comando = [
        "pg_dump",
        "-h", DB_HOST,
        "-p", DB_PORT,
        "-U", DB_USER,
        "-F", "c",   # Formato custom comprimido
        "-b",        # Incluir large objects
        "-f", str(destino),
        db_name,
    ]

    log.info("Iniciando backup de '%s' → %s", db_name, destino)
    progress.update(task_id, description=f"[cyan]Backup[/] [bold]{db_name}[/]…")

    try:
        resultado = subprocess.run(
            comando,
            env=env,
            capture_output=True,
            text=True,
            timeout=3600,
        )

        if resultado.returncode != 0:
            if destino.exists():
                destino.unlink()
            log.error("pg_dump falló para '%s':\n%s", db_name, resultado.stderr.strip())
            return False

        if not destino.exists() or destino.stat().st_size == 0:
            log.error("El archivo de backup no se creó o está vacío: %s", destino)
            return False

        tamaño_mb = destino.stat().st_size / (1024 * 1024)
        log.info("Backup completado: %s (%.2f MB)", destino.name, tamaño_mb)
        return True

    except subprocess.TimeoutExpired:
        log.error("Timeout al hacer backup de '%s' (límite: 3600 s)", db_name)
        if destino.exists():
            destino.unlink()
        return False
    except Exception as exc:
        log.exception("Error inesperado al hacer backup de '%s': %s", db_name, exc)
        return False


def limpiar_backups_antiguos(db_name: str) -> int:
    """Elimina backups sobrantes. Devuelve el número de ficheros eliminados."""
    directorio = backup_dir_for(db_name)
    if not directorio.exists():
        return 0

    archivos = sorted(
        directorio.glob(f"backup_{db_name}_dia*.dump"),
        key=lambda f: f.stat().st_mtime,
    )

    eliminados = 0
    for archivo in archivos[: max(0, len(archivos) - ROTATION_DAYS)]:
        try:
            archivo.unlink()
            log.info("Eliminado backup antiguo: %s", archivo.name)
            eliminados += 1
        except OSError as exc:
            log.warning("No se pudo eliminar %s: %s", archivo.name, exc)

    return eliminados


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    inicio = datetime.datetime.now()

    # ── Cabecera ────────────────────────────────────────────────────────────
    console.print(Panel(
        f"[bold cyan]Host:[/]      [white]{DB_HOST}:{DB_PORT}[/]\n"
        f"[bold cyan]Usuario:[/]   [white]{DB_USER}[/]\n"
        f"[bold cyan]Bases:[/]     [white]{', '.join(DB_NAMES)}[/]\n"
        f"[bold cyan]Rotación:[/]  [white]{ROTATION_DAYS} días[/]\n"
        f"[bold cyan]Destino:[/]   [white]{BACKUP_BASE_DIR}[/]",
        title="[bold green]PostgreSQL Backup[/]",
        border_style="green",
        padding=(1, 2),
    ))

    resultados: dict[str, dict] = {}

    # ── Progreso ─────────────────────────────────────────────────────────────
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        TimeElapsedColumn(),
        console=console,
        transient=False,
    ) as progress:
        tarea_global = progress.add_task("[green]Progreso total", total=len(DB_NAMES))

        for db in DB_NAMES:
            tarea_db = progress.add_task(f"[cyan]Backup[/] [bold]{db}[/]…", total=1)

            t0 = datetime.datetime.now()
            exito = realizar_backup(db, progress, tarea_db)
            duracion = (datetime.datetime.now() - t0).total_seconds()

            eliminados = 0
            if exito:
                eliminados = limpiar_backups_antiguos(db)
                destino = nombre_archivo_backup(db)
                tamaño_mb = destino.stat().st_size / (1024 * 1024) if destino.exists() else 0.0
            else:
                tamaño_mb = 0.0

            resultados[db] = {
                "exito": exito,
                "duracion": duracion,
                "tamaño_mb": tamaño_mb,
                "eliminados": eliminados,
            }

            progress.update(tarea_db, completed=1,
                            description=f"{'[green]✓[/]' if exito else '[red]✗[/]'} [bold]{db}[/]")
            progress.advance(tarea_global)

    # ── Tabla resumen ────────────────────────────────────────────────────────
    tabla = Table(
        title="Resumen de backups",
        box=box.ROUNDED,
        border_style="bright_black",
        header_style="bold cyan",
        show_lines=True,
    )
    tabla.add_column("Base de datos", style="bold white", no_wrap=True)
    tabla.add_column("Estado",        justify="center")
    tabla.add_column("Tamaño",        justify="right",  style="yellow")
    tabla.add_column("Duración",      justify="right",  style="magenta")
    tabla.add_column("Directorio",    style="dim")
    tabla.add_column("Purgados",      justify="center", style="dim")

    todos_ok = True
    for db, info in resultados.items():
        if info["exito"]:
            estado = Text("✓  OK", style="bold green")
        else:
            estado = Text("✗  FALLO", style="bold red")
            todos_ok = False

        tabla.add_row(
            db,
            estado,
            f"{info['tamaño_mb']:.2f} MB" if info["exito"] else "—",
            f"{info['duracion']:.1f} s",
            str(backup_dir_for(db)),
            str(info["eliminados"]) if info["eliminados"] else "—",
        )

    console.print()
    console.print(tabla)

    # ── Pie ──────────────────────────────────────────────────────────────────
    duracion_total = (datetime.datetime.now() - inicio).total_seconds()
    color_pie = "green" if todos_ok else "red"
    icono_pie = "✓" if todos_ok else "✗"
    mensaje_pie = "Todos los backups completados correctamente" if todos_ok else "Algunos backups fallaron"

    console.print(Panel(
        f"[bold {color_pie}]{icono_pie}  {mensaje_pie}[/]\n"
        f"Duración total: [magenta]{duracion_total:.1f} s[/]   "
        f"Log: [cyan]{log_file}[/]",
        border_style=color_pie,
        padding=(0, 2),
    ))

    if not todos_ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
