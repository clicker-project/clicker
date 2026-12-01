import os
import subprocess
import requests
from pathlib import Path
from rich.console import Console

console = Console()
WORDLISTS_DIR = Path("storage/wordlists")

WORDLISTS_CONFIG = {
    "vhost_optimized": {
        "keyword": "subdomains-top1million-5000",
        "repo": "danielmiessler/SecLists",
        "path": "Discovery/DNS",
        "description": "Top 5,000 subdomains (Optimized for fast VHost discovery)"
    },
    "directories": {
        "keyword": "directory-list-2.3-medium",
        "repo": "danielmiessler/SecLists",
        "path": "Discovery/Web-Content",
        "description": "Medium directory list for brute-forcing"
    }
}

def _find_in_system(keyword: str, search_dirs: list) -> str:
    for base_dir in search_dirs:
        if not os.path.isdir(base_dir):
            continue
        try:
            result = subprocess.run(
                ["find", base_dir, "-name", f"*{keyword}*", "-type", "f"],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0 and result.stdout.strip():
                found_path = result.stdout.strip().split('\n')[0]
                if os.path.isfile(found_path) and os.path.getsize(found_path) > 1000:
                    return found_path
        except (subprocess.TimeoutExpired, Exception):
            continue
    return None

def _copy_to_local(system_path: str, local_name: str) -> bool:
    try:
        WORDLISTS_DIR.mkdir(parents=True, exist_ok=True)
        local_path = WORDLISTS_DIR / local_name
        try:
            os.link(system_path, local_path)
        except OSError:
            subprocess.run(["cp", system_path, str(local_path)], check=True)
        return True
    except Exception as e:
        console.print(f"  [red]✗ Failed to copy: {e}[/red]")
        return False

def _search_github_for_wordlist(repo: str, path: str, keyword: str) -> str:
    api_url = f"https://api.github.com/repos/{repo}/contents/{path}"
    headers = {"Accept": "application/vnd.github.v3+json", "User-Agent": "Clicker-Security-Tool"}
    try:
        console.print(f"  [dim]Searching GitHub ({repo}/{path}) for '{keyword}'...[/dim]")
        response = requests.get(api_url, headers=headers, timeout=15)
        response.raise_for_status()
        files = response.json()
        if not isinstance(files, list):
            return None
        for file_info in files:
            if file_info["type"] == "file" and keyword in file_info["name"].lower():
                console.print(f"  [green]✓ Found matching file: {file_info['name']}[/green]")
                return file_info["download_url"]
        console.print(f"  [yellow]⚠ Keyword '{keyword}' not found in this GitHub path.[/yellow]")
        return None
    except requests.exceptions.RequestException as e:
        console.print(f"  [red]✗ GitHub API search failed: {e}[/red]")
        return None

def _download_wordlist(filename: str, url: str) -> bool:
    WORDLISTS_DIR.mkdir(parents=True, exist_ok=True)
    output_path = WORDLISTS_DIR / filename
    try:
        console.print(f"  [cyan]Downloading from dynamic URL...[/cyan]")
        headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
        response = requests.get(url, headers=headers, timeout=300, stream=True)
        response.raise_for_status()
        with open(output_path, 'wb') as f:
            for chunk in response.iter_content(chunk_size=8192):
                f.write(chunk)
        if output_path.exists() and output_path.stat().st_size > 1000:
            size_mb = output_path.stat().st_size / (1024 * 1024)
            console.print(f"  [green]✓ Downloaded {filename} ({size_mb:.1f} MB)[/green]")
            return True
        return False
    except Exception as e:
        console.print(f"  [red]✗ Download failed: {e}[/red]")
        return False

def check_and_download_wordlists():
    WORDLISTS_DIR.mkdir(parents=True, exist_ok=True)
    missing = []
    found_locally = []
    found_in_system = []
    
    for key, config in WORDLISTS_CONFIG.items():
        keyword = config["keyword"]
        local_filename = f"{keyword}.txt"
        local_path = WORDLISTS_DIR / local_filename
        
        if local_path.exists() and local_path.stat().st_size > 1000:
            found_locally.append(local_filename)
            continue
            
        search_dirs = ["/usr/share/wordlists", "/usr/share/wordlists/dirbuster", "/usr/share/seclists", "/usr/share/SecLists", "/opt/SecLists", "/opt/seclists", os.path.expanduser("~/wordlists"), os.path.expanduser("~/SecLists")]
        console.print(f"  [dim]Searching system for '*{keyword}'...[/dim]")
        system_path = _find_in_system(keyword, search_dirs)
        
        if system_path:
            console.print(f"  [green]✓ Found in system: {system_path}[/green]")
            if _copy_to_local(system_path, local_filename):
                found_in_system.append(local_filename)
                continue
        missing.append((key, config, local_filename))
    
    if found_locally:
        console.print(f"[green]✓ {len(found_locally)} wordlist(s) already available locally.[/green]")
    if found_in_system:
        console.print(f"[green]✓ Copied {len(found_in_system)} wordlist(s) from system.[/green]")
    
    if not missing:
        console.print("[bold green]✓ All required wordlists are ready.[/bold green]")
        return True
    
    console.print(f"\n[yellow]! {len(missing)} wordlist(s) missing. Searching GitHub dynamically...[/yellow]\n")
    success = 0
    for key, config, local_filename in missing:
        console.print(f"[*] Resolving '{config['description']}'...")
        raw_url = _search_github_for_wordlist(config["repo"], config["path"], config["keyword"])
        if raw_url:
            if _download_wordlist(local_filename, raw_url):
                success += 1
        else:
            console.print(f"  [red]✗ Could not find a matching file on GitHub.[/red]")
    
    if success == len(missing):
        console.print(f"\n[bold green]✓ All wordlists are now ready.[/bold green]")
        return True
    else:
        console.print(f"\n[bold red]✗ Could not obtain {len(missing) - success} wordlist(s).[/bold red]")
        return False

def get_wordlist_path(keyword: str) -> str:
    clean_keyword = keyword.replace(".txt", "")
    if WORDLISTS_DIR.exists():
        for file in WORDLISTS_DIR.iterdir():
            if clean_keyword in file.name and file.stat().st_size > 1000:
                return str(file)
    search_dirs = ["/usr/share/wordlists", "/usr/share/seclists", "/opt/SecLists"]
    system_path = _find_in_system(clean_keyword, search_dirs)
    if system_path:
        return system_path
    return None
