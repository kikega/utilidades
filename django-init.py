"""
Script para automatizar el inicio de un proyecto en Django 4.x con uv y PostgreSQL 13
"""

import subprocess
import os
import sys
import re
import secrets
import string

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt, Confirm
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

console = Console()


def run(cmd_list, cwd=None, description="Ejecutando..."):
    """Ejecuta un comando como lista de args (sin shell) con spinner."""
    with Progress(
        SpinnerColumn(),
        TextColumn("[bold cyan]{task.description}"),
        transient=True,
        console=console,
    ) as progress:
        progress.add_task(description, total=None)
        result = subprocess.run(
            cmd_list, cwd=cwd, check=False,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

    if result.returncode != 0:
        console.print(f"\n[bold red]✗ Error al ejecutar:[/] {' '.join(cmd_list)}")
        console.print(result.stderr.decode(errors="replace"), style="red")
        sys.exit(1)

    console.print(f"  [green]✓[/] {description}")


def ask(prompt, default=None, password=False):
    """Solicita un dato con estilo rich."""
    if password:
        return Prompt.ask(f"  [cyan]{prompt}[/]", password=True, console=console)
    if default is not None:
        return Prompt.ask(f"  [cyan]{prompt}[/]", default=default, console=console)
    value = Prompt.ask(f"  [cyan]{prompt}[/]", console=console)
    while not value:
        console.print("  [yellow]Este campo es obligatorio.[/]")
        value = Prompt.ask(f"  [cyan]{prompt}[/]", console=console)
    return value


def gather_project_info():
    """Recoge todos los datos necesarios al usuario."""
    console.print("\n[bold yellow]▸ Proyecto[/]")
    project_name = ask("Nombre del proyecto Django")
    base_dir     = ask("Directorio base", default="/home/kike/Proyectos/Python")

    console.print("\n[bold yellow]▸ Base de datos PostgreSQL 13[/]")
    db_name     = ask("Nombre de la base de datos", default=project_name)
    db_user     = ask("Usuario", default="postgres")
    db_password = ask("Contraseña", password=True)
    db_host     = ask("Host", default="localhost")
    db_port     = ask("Puerto", default="5432")

    console.print("\n[bold yellow]▸ Configuración Django[/]")
    secret_key    = ask("SECRET_KEY (vacío = generar automáticamente)", default="")
    debug         = ask("DEBUG", default="False")
    allowed_hosts = ask("ALLOWED_HOSTS (separados por coma)", default="localhost,127.0.0.1")

    if not secret_key:
        alphabet   = string.ascii_letters + string.digits + "!@#$%^&*(-_=+)"
        secret_key = "".join(secrets.choice(alphabet) for _ in range(50))
        console.print("  [dim]SECRET_KEY generada automáticamente.[/]")

    return {
        "project_name":  project_name,
        "base_dir":      base_dir,
        "db_name":       db_name,
        "db_user":       db_user,
        "db_password":   db_password,
        "db_host":       db_host,
        "db_port":       db_port,
        "secret_key":    secret_key,
        "debug":         debug,
        "allowed_hosts": allowed_hosts,
    }


def show_summary(cfg, project_path):
    """Muestra tabla resumen y pide confirmación."""
    table = Table(title="Resumen de configuración", border_style="blue", show_lines=True)
    table.add_column("Parámetro", style="cyan", no_wrap=True)
    table.add_column("Valor", style="white")
    table.add_row("Proyecto",       cfg["project_name"])
    table.add_row("Ruta",           project_path)
    table.add_row("DB nombre",      cfg["db_name"])
    table.add_row("DB usuario",     cfg["db_user"])
    table.add_row("DB host:puerto", f"{cfg['db_host']}:{cfg['db_port']}")
    table.add_row("DEBUG",          cfg["debug"])
    table.add_row("ALLOWED_HOSTS",  cfg["allowed_hosts"])
    console.print()
    console.print(table)

    if not Confirm.ask("\n¿Continuar con la creación del proyecto?", console=console):
        console.print("[yellow]Operación cancelada.[/]")
        sys.exit(0)
    console.print()


def create_env_file(project_path, cfg):
    """Crea el archivo .env con las variables de entorno."""
    content = (
        "# Django\n"
        f"SECRET_KEY={cfg['secret_key']}\n"
        f"DEBUG={cfg['debug']}\n"
        f"ALLOWED_HOSTS={cfg['allowed_hosts']}\n\n"
        "# PostgreSQL 13\n"
        "DB_ENGINE=django.db.backends.postgresql\n"
        f"DB_NAME={cfg['db_name']}\n"
        f"DB_USER={cfg['db_user']}\n"
        f"DB_PASSWORD={cfg['db_password']}\n"
        f"DB_HOST={cfg['db_host']}\n"
        f"DB_PORT={cfg['db_port']}\n"
    )
    with open(os.path.join(project_path, ".env"), "w", encoding="utf-8") as f:
        f.write(content)
    console.print("  [green]✓[/] Archivo .env creado")


def update_gitignore(project_path):
    """Añade entradas al .gitignore."""
    entries = "\n# Entorno\n.env\n__pycache__/\n*.pyc\n.venv/\ndb.sqlite3\n"
    with open(os.path.join(project_path, ".gitignore"), "a", encoding="utf-8") as f:
        f.write(entries)
    console.print("  [green]✓[/] .gitignore actualizado")


def patch_settings(settings_path):
    """Reemplaza la configuración en settings.py para leer desde .env."""
    with open(settings_path, "r", encoding="utf-8") as f:
        content = f.read()

    dotenv_import = "import os\nfrom dotenv import load_dotenv\n\nload_dotenv()\n\n"
    if "load_dotenv" not in content:
        content = dotenv_import + content

    content = re.sub(
        r"SECRET_KEY\s*=\s*['\"].*?['\"]",
        "SECRET_KEY = os.getenv('SECRET_KEY')",
        content,
    )
    content = re.sub(
        r"DEBUG\s*=\s*(True|False)",
        "DEBUG = os.getenv('DEBUG', 'False') == 'True'",
        content,
    )
    content = re.sub(
        r"ALLOWED_HOSTS\s*=\s*\[.*?\]",
        "ALLOWED_HOSTS = os.getenv('ALLOWED_HOSTS', '').split(',')",
        content,
    )

    db_block = (
        "DATABASES = {\n"
        "    'default': {\n"
        "        'ENGINE': os.getenv('DB_ENGINE', 'django.db.backends.postgresql'),\n"
        "        'NAME': os.getenv('DB_NAME'),\n"
        "        'USER': os.getenv('DB_USER'),\n"
        "        'PASSWORD': os.getenv('DB_PASSWORD'),\n"
        "        'HOST': os.getenv('DB_HOST', 'localhost'),\n"
        "        'PORT': os.getenv('DB_PORT', '5432'),\n"
        "    }\n"
        "}"
    )
    content = re.sub(
        r"DATABASES\s*=\s*\{.*?\}\s*\}",
        db_block,
        content,
        flags=re.DOTALL,
    )

    with open(settings_path, "w", encoding="utf-8") as f:
        f.write(content)
    console.print("  [green]✓[/] settings.py configurado para leer desde .env")


def main():
    console.print(Panel.fit(
        "[bold green]Asistente de creación de proyecto[/]\n"
        "[white]Django 4.x · uv · PostgreSQL 13[/]",
        border_style="green",
        padding=(1, 4),
    ))

    cfg          = gather_project_info()
    base_dir     = os.path.abspath(os.path.expanduser(cfg["base_dir"]))
    project_path = os.path.join(base_dir, cfg["project_name"])

    show_summary(cfg, project_path)

    # 1. Directorio
    os.makedirs(project_path, exist_ok=True)
    console.print("  [green]✓[/] Directorio creado")

    # 2. uv init
    run(["uv", "init", "--no-readme", "."], cwd=project_path,
        description="Inicializando entorno virtual con uv...")

    # 3. Dependencias — cada paquete es un argumento separado, sin shell
    run(
        ["uv", "add",
         "django",
         "psycopg2-binary",
         "python-dotenv",
         "gunicorn",
         "whitenoise",
         "django-environ"],
        cwd=project_path,
        description="Instalando dependencias (Django 4.x, psycopg2, gunicorn...)...",
    )

    # 4. Crear proyecto Django
    run(
        ["uv", "run", "django-admin", "startproject", cfg["project_name"], "."],
        cwd=project_path,
        description="Creando estructura del proyecto Django...",
    )

    # 5. .env
    create_env_file(project_path, cfg)

    # 6. .gitignore
    update_gitignore(project_path)

    # 7. settings.py
    settings_path = os.path.join(project_path, cfg["project_name"], "settings.py")
    patch_settings(settings_path)

    console.print(Panel(
        f"[bold green]¡Proyecto '{cfg['project_name']}' creado con éxito![/]\n\n"
        f"[white]Ruta:[/] [cyan]{project_path}[/]\n\n"
        "[bold white]Próximos pasos:[/]\n"
        f"  [yellow]cd {project_path}[/]\n"
        "  [yellow]uv run python manage.py migrate[/]\n"
        "  [yellow]uv run python manage.py createsuperuser[/]\n"
        "  [yellow]uv run python manage.py runserver[/]",
        border_style="green",
        padding=(1, 3),
    ))


if __name__ == "__main__":
    main()
