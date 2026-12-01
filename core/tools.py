from pathlib import Path
import shutil
import subprocess
import os
from rich.console import Console
from core.config import check_and_prompt_api_keys
from core.wordlists import check_and_download_wordlists

console = Console()

REQUIRED_TOOLS = [
    "subfinder", "httpx", "dnsx", "ffuf", "gau", 
    "waybackurls", "katana", "wafw00f", "unfurl", "uro"
]

COMMON_PATHS = [
    "/usr/bin", "/usr/local/bin", "/usr/sbin", "/usr/local/sbin",
    os.path.expanduser("~/go/bin"), os.path.expanduser("~/.local/bin"),
    "/opt/homebrew/bin", "/home/linuxbrew/.linuxbrew/bin"
]

def find_tool_in_system(tool_name: str) -> str:
    tool_path = shutil.which(tool_name)
    if tool_path: return tool_path
    for base_path in COMMON_PATHS:
        full_path = os.path.join(base_path, tool_name)
        if os.path.isfile(full_path) and os.access(full_path, os.X_OK):
            return full_path
    try:
        result = subprocess.run(["find", "/usr", "-name", tool_name, "-type", "f", "-executable"], capture_output=True, text=True, timeout=5)
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip().split('\n')[0]
    except: pass
    return None

def check_and_setup_tools():
    """فحص وتثبيت الأدوات المستخدمة فعلياً في المشروع"""
    import subprocess
    import os
    
    console.print("[bold cyan]Checking for required tools...[/bold cyan]")
    
    install_methods = {
        "subfinder": {"method": "go", "repo": "https://github.com/projectdiscovery/subfinder", "build_path": "./cmd/subfinder"},
        "httpx": {"method": "go", "repo": "https://github.com/projectdiscovery/httpx", "build_path": "./cmd/httpx"},
        "dnsx": {"method": "go", "repo": "https://github.com/projectdiscovery/dnsx", "build_path": "./cmd/dnsx"},
        "ffuf": {"method": "go", "repo": "https://github.com/ffuf/ffuf", "build_path": "."},
        "gau": {"method": "go", "repo": "https://github.com/lc/gau", "build_path": "./cmd/gau"},
        "waybackurls": {"method": "go", "repo": "https://github.com/tomnomnom/waybackurls", "build_path": "."},
        "katana": {"method": "go", "repo": "https://github.com/projectdiscovery/katana", "build_path": "./cmd/katana"},
        "wafw00f": {"method": "pip", "cmd": "pip3 install wafw00f"},
        "nuclei": {"method": "go", "repo": "https://github.com/projectdiscovery/nuclei", "build_path": "./cmd/nuclei"},
        "trufflehog": {"method": "go", "repo": "https://github.com/trufflesecurity/trufflehog", "build_path": "."},
        "unfurl": {"method": "go", "repo": "https://github.com/tomnomnom/unfurl", "build_path": "."},
        "uro": {"method": "go", "repo": "https://github.com/s0md3v/uro", "build_path": "."},
        "dig": {"method": "apt", "cmd": "apt-get install -y dnsutils"},
        "curl": {"method": "apt", "cmd": "apt-get install -y curl"},
        "whois": {"method": "apt", "cmd": "apt-get install -y whois"},
        "go": {"method": "manual", "cmd": "Download from https://go.dev/dl/"},
        "amass": {"method": "go", "repo": "https://github.com/owasp-amass/amass", "build_path": "./cmd/amass"},
    }
    
    required_tools = {
        "subfinder": "اكتشاف النطاقات الفرعية",
        "httpx": "فحص الخوادم الحية",
        "dnsx": "فحص سجلات DNS",
        "ffuf": "اكتشاف الملفات الحساسة",
        "gau": "جمع الروابط من الأرشيف",
        "waybackurls": "جمع الروابط التاريخية",
        "katana": "الزحف النشط",
        "wafw00f": "كشف جدار الحماية",
    }
    
    recommended_tools = {
        "nuclei": "فحص ثغرات الاختطاف",
        "trufflehog": "فحص الأسرار",
        "unfurl": "تحليل الروابط",
        "uro": "تنقية الروابط",
    }
    
    optional_tools = {
        "dig": "استخراج سجلات CNAME/SPF",
        "curl": "تحميل الملفات",
        "whois": "فحص سجلات النطاقات",
        "go": "تثبيت أدوات Go",
        "amass": "استكشاف شامل",
    }
    
    missing_required = []
    missing_recommended = []
    available_optional = []
    installed_tools = []
    failed_tools = []
    
    def install_tool(tool_name, install_info):
        method = install_info["method"]
        console.print(f"  [dim]🔧 Installing {tool_name} via {method}...[/dim]")
        try:
            if method == "apt":
                subprocess.run(["apt-get", "update", "-qq"], capture_output=True, timeout=60)
                result = subprocess.run(install_info["cmd"].split(), capture_output=True, text=True, timeout=120)
            elif method == "go":
                repo = install_info["repo"]
                build_path = install_info.get("build_path", ".")
                temp_dir = f"/tmp/{tool_name}_build"
                subprocess.run(["rm", "-rf", temp_dir], capture_output=True, timeout=5)
                console.print(f"    [dim]→ Cloning repository...[/dim]")
                clone_res = subprocess.run(["git", "clone", "--depth", "1", repo, temp_dir], capture_output=True, text=True, timeout=120)
                if clone_res.returncode != 0:
                    console.print(f"    [red]✗ Git clone failed[/red]")
                    return False
                console.print(f"    [dim]→ Building binary...[/dim]")
                build_res = subprocess.run(["go", "build", "-o", f"/tmp/{tool_name}", build_path], cwd=temp_dir, capture_output=True, text=True, timeout=300)
                if build_res.returncode != 0:
                    console.print(f"    [red]✗ Go build failed[/red]")
                    return False
                console.print(f"    [dim]→ Installing to /usr/bin...[/dim]")
                subprocess.run(["mv", f"/tmp/{tool_name}", f"/usr/bin/{tool_name}"], capture_output=True, timeout=5)
                subprocess.run(["chmod", "+x", f"/usr/bin/{tool_name}"], capture_output=True, timeout=5)
                subprocess.run(["rm", "-rf", temp_dir], capture_output=True, timeout=5)
                result = build_res
            elif method == "pip":
                result = subprocess.run(install_info["cmd"].split(), capture_output=True, text=True, timeout=120)
            else:
                console.print(f"  [yellow]⚠ {tool_name} requires manual installation[/yellow]")
                return False
            
            if result.returncode == 0:
                console.print(f"  [green]✓ {tool_name} installed successfully![/green]")
                return True
            else:
                console.print(f"  [red]✗ {tool_name} installation failed[/red]")
                return False
        except subprocess.TimeoutExpired:
            console.print(f"  [red]✗ {tool_name} installation timed out[/red]")
            return False
        except Exception as e:
            console.print(f"  [red]✗ {tool_name} error: {str(e)[:50]}[/red]")
            return False

    console.print("\n[bold]🔴 Required Tools (8):[/bold]")
    for tool, desc in required_tools.items():
        if shutil.which(tool):
            console.print(f"  [green]✓ {tool:<15}[/green] [dim]- {desc}[/dim]")
        else:
            console.print(f"  [red]✗ {tool:<15}[/red] [dim]- {desc}[/dim]")
            missing_required.append(tool)
            if tool in install_methods:
                if install_tool(tool, install_methods[tool]):
                    installed_tools.append(tool)
                else:
                    failed_tools.append(tool)
    
    console.print("\n[bold]🟡 Recommended Tools (4):[/bold]")
    for tool, desc in recommended_tools.items():
        if shutil.which(tool):
            console.print(f"  [green]✓ {tool:<15}[/green] [dim]- {desc}[/dim]")
        else:
            console.print(f"  [yellow]⚠ {tool:<15}[/yellow] [dim]- {desc}[/dim]")
            missing_recommended.append(tool)
            if tool in install_methods:
                if install_tool(tool, install_methods[tool]):
                    installed_tools.append(tool)
                else:
                    failed_tools.append(tool)
    
    console.print("\n[bold]🟢 Optional Tools (5):[/bold]")
    for tool, desc in optional_tools.items():
        if shutil.which(tool):
            console.print(f"  [green]✓ {tool:<15}[/green] [dim]- {desc}[/dim]")
            available_optional.append(tool)
        else:
            console.print(f"  [dim]○ {tool:<15}[/dim] [dim]- {desc}[/dim]")
            if tool in install_methods and tool != "go":
                console.print(f"  [dim]🔧 Attempting to install {tool}...[/dim]")
                if install_tool(tool, install_methods[tool]):
                    installed_tools.append(tool)
                    available_optional.append(tool)
                else:
                    failed_tools.append(tool)
    
    console.print("\n" + "="*60)
    console.print("[bold]📊 Tools Summary (17 tools used in code):[/bold]")
    req_installed = len(required_tools) - len(missing_required) + len([t for t in missing_required if t in installed_tools])
    rec_installed = len(recommended_tools) - len(missing_recommended) + len([t for t in missing_recommended if t in installed_tools])
    console.print(f"  [green]✓ Required:[/] {req_installed}/8 installed")
    console.print(f"  [yellow]✓ Recommended:[/] {rec_installed}/4 installed")
    console.print(f"  [dim]✓ Optional:[/] {len(available_optional)}/5 installed")
    
    if installed_tools:
        console.print(f"  [green]🔧 Auto-installed:[/] {', '.join(installed_tools)}")
    if failed_tools:
        console.print(f"  [red]❌ Failed to install:[/] {', '.join(failed_tools)}")
    console.print("="*60)
    
    still_missing_required = [t for t in missing_required if t not in installed_tools]
    if still_missing_required:
        console.print(f"\n[bold red]✗ Missing required tools: {', '.join(still_missing_required)}[/bold red]")
        console.print("[yellow]Please install missing tools manually before proceeding.[/yellow]")
        return False
    
    still_missing_recommended = [t for t in missing_recommended if t not in installed_tools]
    if still_missing_recommended:
        console.print(f"\n[yellow]⚠ Missing recommended tools: {', '.join(still_missing_recommended)}[/yellow]")
        console.print("[dim]The tool will use built-in fallbacks, but installing these is recommended.[/dim]")
    
    console.print("\n[bold green]✓ All required tools are installed. Ready to scan![/bold green]")
    return True

    def install_tool(tool_name, install_info):
        """محاولة تثبيت أداة مفقودة باستخدام الطريقة الأنسب"""
        method = install_info["method"]
        
        console.print(f"  [dim]🔧 Installing {tool_name} via {method}...[/dim]")
        
        try:
            if method == "apt":
                # تحديث قائمة الحزم أولاً
                subprocess.run(["apt-get", "update", "-qq"], capture_output=True, timeout=60)
                cmd = install_info["cmd"]
                result = subprocess.run(cmd.split(), capture_output=True, text=True, timeout=120)
                
            elif method == "go":
                # الطريقة السريعة: git clone + go build + نقل إلى /usr/bin
                repo_url = install_info["repo"]
                binary_path = install_info["binary"]
                temp_dir = f"/tmp/{tool_name}_install"
                
                # 1. إزالة أي تثبيت سابق
                subprocess.run(["rm", "-rf", temp_dir], capture_output=True, timeout=10)
                
                # 2. git clone (سريع جداً)
                console.print(f"    [dim]→ Cloning repository...[/dim]")
                clone_result = subprocess.run(
                    ["git", "clone", "--depth", "1", repo_url, temp_dir],
                    capture_output=True, text=True, timeout=120
                )
                
                if clone_result.returncode != 0:
                    console.print(f"    [red]✗ Git clone failed[/red]")
                    return False
                
                # 3. go build (محلياً - يستخدم cache)
                console.print(f"    [dim]→ Building binary...[/dim]")
                build_result = subprocess.run(
                    ["go", "build", "-o", f"/tmp/{tool_name}", binary_path],
                    cwd=temp_dir,
                    capture_output=True, text=True, timeout=300
                )
                
                if build_result.returncode != 0:
                    console.print(f"    [red]✗ Go build failed[/red]")
                    return False
                
                # 4. نقل إلى /usr/bin
                console.print(f"    [dim]→ Installing to /usr/bin...[/dim]")
                install_result = subprocess.run(
                    ["mv", f"/tmp/{tool_name}", f"/usr/bin/{tool_name}"],
                    capture_output=True, text=True, timeout=10
                )
                
                # 5. إعطاء صلاحيات التنفيذ
                subprocess.run(["chmod", "+x", f"/usr/bin/{tool_name}"], capture_output=True, timeout=5)
                
                # 6. تنظيف
                subprocess.run(["rm", "-rf", temp_dir], capture_output=True, timeout=10)
                
                result = install_result
                
            elif method == "pip":
                cmd = install_info["cmd"]
                result = subprocess.run(cmd.split(), capture_output=True, text=True, timeout=120)
                
            else:
                console.print(f"  [yellow]⚠ {tool_name} requires manual installation[/yellow]")
                return False
            
            if result.returncode == 0:
                console.print(f"  [green]✓ {tool_name} installed successfully![/green]")
                return True
            else:
                console.print(f"  [red]✗ {tool_name} installation failed[/red]")
                return False
                
        except subprocess.TimeoutExpired:
            console.print(f"  [red]✗ {tool_name} installation timed out[/red]")
            return False
        except Exception as e:
            console.print(f"  [red]✗ {tool_name} installation error: {str(e)[:50]}[/red]")
            return False
    
            
            if result.returncode == 0:
                console.print(f"  [green]✓ {tool_name} installed successfully![/green]")
                return True
            else:
                console.print(f"  [red]✗ {tool_name} installation failed[/red]")
                return False
        except subprocess.TimeoutExpired:
            console.print(f"  [red]✗ {tool_name} installation timed out[/red]")
            return False
        except Exception as e:
            console.print(f"  [red]✗ {tool_name} installation error: {str(e)[:50]}[/red]")
            return False
    
    # فحص وتثبيت الأدوات الأساسية
    console.print("\n[bold]🔴 Required Tools (8):[/bold]")
    for tool, desc in required_tools.items():
        if shutil.which(tool):
            console.print(f"  [green]✓ {tool:<15}[/green] [dim]- {desc}[/dim]")
        else:
            console.print(f"  [red]✗ {tool:<15}[/red] [dim]- {desc}[/dim]")
            missing_required.append(tool)
            
            # محاولة التثبيت التلقائي
            if tool in install_methods:
                if install_tool(tool, install_methods[tool]):
                    installed_tools.append(tool)
                else:
                    failed_tools.append(tool)
    
    # فحص وتثبيت الأدوات الموصى بها
    console.print("\n[bold]🟡 Recommended Tools (4):[/bold]")
    for tool, desc in recommended_tools.items():
        if shutil.which(tool):
            console.print(f"  [green]✓ {tool:<15}[/green] [dim]- {desc}[/dim]")
        else:
            console.print(f"  [yellow]⚠ {tool:<15}[/yellow] [dim]- {desc}[/dim]")
            missing_recommended.append(tool)
            
            # محاولة التثبيت التلقائي
            if tool in install_methods:
                if install_tool(tool, install_methods[tool]):
                    installed_tools.append(tool)
                else:
                    failed_tools.append(tool)
    
    # فحص وتثبيت الأدوات الاختيارية
    console.print("\n[bold]🟢 Optional Tools (5):[/bold]")
    for tool, desc in optional_tools.items():
        if shutil.which(tool):
            console.print(f"  [green]✓ {tool:<15}[/green] [dim]- {desc}[/dim]")
            available_optional.append(tool)
        else:
            console.print(f"  [dim]○ {tool:<15}[/dim] [dim]- {desc}[/dim]")
            
            # محاولة التثبيت التلقائي (اختياري)
            if tool in install_methods and tool != "go":  # لا نحاول تثبيت Go تلقائياً
                console.print(f"  [dim]🔧 Attempting to install {tool}...[/dim]")
                if install_tool(tool, install_methods[tool]):
                    installed_tools.append(tool)
                    available_optional.append(tool)
                else:
                    failed_tools.append(tool)
    
    # عرض الملخص
    console.print("\n" + "="*60)
    console.print("[bold]📊 Tools Summary (17 tools used in code):[/bold]")
    console.print(f"  [green]✓ Required:[/] {len(required_tools) - len(missing_required) + len([t for t in missing_required if t in installed_tools])}/8 installed")
    console.print(f"  [yellow]✓ Recommended:[/] {len(recommended_tools) - len(missing_recommended) + len([t for t in missing_recommended if t in installed_tools])}/4 installed")
    console.print(f"  [dim]✓ Optional:[/] {len(available_optional)}/5 installed")
    
    if installed_tools:
        console.print(f"  [green]🔧 Auto-installed:[/] {', '.join(installed_tools)}")
    if failed_tools:
        console.print(f"  [red]❌ Failed to install:[/] {', '.join(failed_tools)}")
    
    console.print("="*60)
    
    # التحقق النهائي
    still_missing_required = [t for t in missing_required if t not in installed_tools]
    if still_missing_required:
        console.print(f"\n[bold red]✗ Missing required tools: {', '.join(still_missing_required)}[/bold red]")
        console.print("[yellow]Please install missing tools manually before proceeding.[/yellow]")
        return False
    
    still_missing_recommended = [t for t in missing_recommended if t not in installed_tools]
    if still_missing_recommended:
        console.print(f"\n[yellow]⚠ Missing recommended tools: {', '.join(still_missing_recommended)}[/yellow]")
        console.print("[dim]The tool will use built-in fallbacks, but installing these is recommended.[/dim]")
    
    console.print("\n[bold green]✓ All required tools are installed. Ready to scan![/bold green]")
    return True



def install_cloudfail():
    """Download and setup CloudFail v2.0 in an isolated virtual environment"""
    cf_dir = Path("tools/cloudfail")
    if cf_dir.exists():
        return True
    
    console.print("[cyan]⬇️ Downloading CloudFail v2.0...[/cyan]")
    try:
        subprocess.run(["git", "clone", "https://github.com/anmolksachan/CloudFail.git", str(cf_dir)], check=True, capture_output=True)
        console.print("[cyan]📦 Creating isolated virtual environment...[/cyan]")
        subprocess.run(["python3", "-m", "venv", str(cf_dir / "venv")], check=True, capture_output=True)
        console.print("[cyan]⚙️ Installing requirements...[/cyan]")
        pip_path = cf_dir / "venv" / "bin" / "pip"
        req_path = cf_dir / "requirements.txt"
        subprocess.run([str(pip_path), "install", "-r", str(req_path)], check=True, capture_output=True)
        console.print("[green]✓ CloudFail v2.0 installed successfully.[/green]")
        return True
    except Exception as e:
        console.print(f"[red]✗ Failed to install CloudFail: {e}[/red]")
        return False
