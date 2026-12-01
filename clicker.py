import typer
from rich.console import Console
from rich.panel import Panel
from core.state import StateManager
from core.scope import ScopeGuard
from core.tools import check_and_setup_tools
from core.api_manager import APIManager
from core.proxy_manager import ProxyManager
from modules.recon import ReconEngine

app = typer.Typer(
    help="Clicker: Advanced Security Assessment Tool",
    context_settings={"help_option_names": ["-h", "--help"]}
)
console = Console()

# ---------------------------------------------------------
# رسالة ترحيبية تظهر عند تشغيل الأداة بدون أوامر
# ---------------------------------------------------------
@app.callback(invoke_without_command=True)
def main(ctx: typer.Context):
    """Clicker: Advanced Security Assessment Tool"""
    if ctx.invoked_subcommand is None:
        welcome_text = """[bold cyan]Welcome to Clicker![/bold cyan]

[green]Quick Start:[/green]
  • Check and install tools:  [yellow]python3 clicker.py tools[/yellow]
  • Start a scan:             [yellow]python3 clicker.py scan example.com[/yellow]
  • Aggressive scan:          [yellow]python3 clicker.py scan example.com --aggressive[/yellow]
  • Configure API keys:       [yellow]python3 clicker.py config --setup[/yellow]
  • Manage proxies:           [yellow]python3 clicker.py proxy --refresh[/yellow]

[green]Help:[/green]
  • Show all commands:        [yellow]python3 clicker.py -h[/yellow]
  • Help for scan:            [yellow]python3 clicker.py scan -h[/yellow]
"""
        console.print(Panel(welcome_text, title="Clicker", border_style="cyan"))

# ---------------------------------------------------------
# أمر مستقل تماماً لفحص وتثبيت الأدوات
# ---------------------------------------------------------
@app.command()
def tools():
    """Check and install required external tools (subfinder, httpx, ffuf, etc.)"""
    console.print("[bold cyan]Starting dependency check...[/bold cyan]")
    check_and_setup_tools()

# ---------------------------------------------------------
# أمر إدارة مفاتيح API
# ---------------------------------------------------------
@app.command()
def config(
    setup: bool = typer.Option(False, "--setup", help="Interactive setup for API keys"),
    status: bool = typer.Option(False, "--status", help="Show current API keys status")
):
    """Manage API keys for various security tools."""
    api_manager = APIManager()
    
    if setup:
        api_manager.setup_interactive()
    elif status:
        api_manager.show_status()
    else:
        console.print("[yellow]No action specified. Use --setup or --status.[/yellow]")
        console.print("[dim]Example: python3 clicker.py config --setup[/dim]")

# ---------------------------------------------------------
# أمر إدارة البروكسيات
# ---------------------------------------------------------
@app.command()
def proxy(
    refresh: bool = typer.Option(False, "--refresh", help="Fetch and verify new proxies"),
    status: bool = typer.Option(False, "--status", help="Show current proxy status")
):
    """Manage HTTP proxies for rotating requests."""
    proxy_manager = ProxyManager()
    
    if refresh:
        proxy_manager.refresh_proxies()
    elif status:
        proxy_manager.show_status()
    else:
        console.print("[yellow]No action specified. Use --refresh or --status.[/yellow]")
        console.print("[dim]Example: python3 clicker.py proxy --refresh[/dim]")

# ---------------------------------------------------------
# أمر الفحص الرئيسي (يتطلب هدفاً)
# ---------------------------------------------------------
@app.command()
def scan(
    target: str = typer.Argument(..., help="The main target for scanning (e.g., example.com)"),
    aggressive: bool = typer.Option(False, "--aggressive", "-a", help="Enable aggressive checks like Permutation and VHost"),
    skip_tool_check: bool = typer.Option(False, "--skip-tool-check", help="Skip the automatic tool check before scanning")
):
    """
    Start a security assessment scan against a target.
    """
    console.print(f"[bold green]Starting Clicker for target: {target}[/bold green]")

    if not skip_tool_check:
        console.print("[dim]Pre-flight check: Verifying tools...[/dim]")
        check_and_setup_tools()

    state = StateManager()
    scan_id = state.start_scan(target, profile="aggressive" if aggressive else "safe")
    console.print(f"[cyan]Scan ID: {scan_id}[/cyan]")

    scope = ScopeGuard(primary_target=target)

    try:
        recon = ReconEngine(
            target=target,
            state_manager=state,
            scope_guard=scope,
            aggressive=aggressive
        )
        recon.run_all()
        console.print("[bold green]✓ Recon scan completed successfully. Check the storage/ directory.[/bold green]")
    except KeyboardInterrupt:
        console.print("[bold red]! Scan interrupted manually. State saved for later resumption.[/bold red]")
        state.update_phase("global", "PAUSED")
    except Exception as e:
        console.print(f"[bold red]✗ Critical error occurred: {e}[/bold red]")
        state.update_phase("global", "FAILED", {"error": str(e)})

if __name__ == "__main__":
    app()
