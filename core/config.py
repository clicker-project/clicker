import os
import json
from pathlib import Path
from rich.console import Console
from rich.prompt import Prompt

console = Console()
CONFIG_DIR = Path("config")
API_KEYS_FILE = CONFIG_DIR / "api_keys.json"

def load_api_keys() -> dict:
    """تحميل مفاتيح API المحفوظة محلياً"""
    if API_KEYS_FILE.exists():
        try:
            with open(API_KEYS_FILE, 'r') as f:
                return json.load(f)
        except Exception:
            return {}
    return {}

def save_api_keys(keys: dict):
    """حفظ مفاتيح API محلياً"""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    with open(API_KEYS_FILE, 'w') as f:
        json.dump(keys, f, indent=4)

def check_and_prompt_api_keys():
    """فحص المفاتيح وطلبها من المستخدم تفاعلياً إذا كانت مفقودة"""
    keys = load_api_keys()
    updated = False
    
    # التحقق من مفتاح Chaos
    if not keys.get("CHAOS_API_KEY"):
        console.print("\n[bold yellow]! Missing API Key for Chaos[/bold yellow]")
        console.print("[dim]Chaos provides access to ProjectDiscovery's subdomain database.[/dim]")
        console.print("[dim]Get a free key at: https://cloud.projectdiscovery.io[/dim]")
        
        # طلب المفتاح مع إخفاء الإدخال (password=True)
        key = Prompt.ask(
            "Enter your CHAOS_API_KEY (or press Enter to skip)",
            password=True
        )
        
        if key.strip():
            keys["CHAOS_API_KEY"] = key.strip()
            updated = True
            console.print("[green]✓ API Key saved successfully to config/api_keys.json[/green]")
        else:
            console.print("[yellow]⚠ Skipping Chaos. You can add the key later by running 'python3 clicker.py tools'[/yellow]")
            
    if updated:
        save_api_keys(keys)
        
    return keys
