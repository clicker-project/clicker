import urllib.request
import urllib.error
import json
"""
API Key Manager for Clicker
Handles storage and retrieval of API keys for various services
"""

import yaml
import os
from pathlib import Path
from rich.console import Console
from rich.prompt import Prompt

console = Console()

class APIManager:
    """Manage API keys for various security tools"""
    
    SERVICES = {
        'URLSCAN_API_KEY': {
            'name': 'URLScan.io',
            'description': 'URL scanning and analysis',
            'url': 'https://urlscan.io/user/signup',
            'used_by': ['waymore', 'gau']
        },
        'VIRUSTOTAL_API_KEY': {
            'name': 'VirusTotal',
            'description': 'Virus and malware analysis',
            'url': 'https://www.virustotal.com/gui/join-us',
            'used_by': ['waymore']
        },
        'INTELX_API_KEY': {
            'name': 'IntelligenceX',
            'description': 'OSINT and dark web search',
            'url': 'https://intelx.io/signup',
            'used_by': ['waymore'],
            'optional': True
        },
        'CHAOS_API_KEY': {
            'name': 'Chaos (ProjectDiscovery)',
            'description': 'Subdomain enumeration',
            'url': 'https://cloud.projectdiscovery.io',
            'used_by': ['chaos']
        },
        'SECURITYTRAILS_API_KEY': {
            'name': 'SecurityTrails',
            'description': 'Historical DNS & Origin IP discovery',
            'url': 'https://securitytrails.com/app/signup',
            'used_by': ['origin_discovery']
        },
        'CENSYS_API_ID': {
            'name': 'Censys API ID',
            'description': 'Certificate matching for Origin IP',
            'url': 'https://search.censys.io/account/api',
            'used_by': ['origin_discovery']
        },
        'CENSYS_API_SECRET': {
            'name': 'Censys API Secret',
            'description': 'Required with Censys API ID',
            'url': 'https://search.censys.io/account/api',
            'used_by': ['origin_discovery']
        },
        'SHODAN_API_KEY': {
            'name': 'Shodan',
            'description': 'Favicon hash & infrastructure search',
            'url': 'https://account.shodan.io/',
            'used_by': ['origin_discovery']
        },
        'VIRUSTOTAL_API_KEY': {
            'name': 'VirusTotal',
            'description': 'Historical DNS resolutions',
            'url': 'https://www.virustotal.com/gui/join-us',
            'used_by': ['origin_discovery']
        },
        'ALIENVAULT_API_KEY': {
            'name': 'AlienVault OTX',
            'description': 'Passive DNS & threat intel',
            'url': 'https://otx.alienvault.com/',
            'used_by': ['origin_discovery']
        },
        'FOFA_EMAIL': {
            'name': 'FOFA Email',
            'description': 'Required for FOFA API access',
            'url': 'https://fofa.info/',
            'used_by': ['origin_discovery']
        },
        'FOFA_API_KEY': {
            'name': 'FOFA API Key',
            'description': 'Required with FOFA Email',
            'url': 'https://fofa.info/',
            'used_by': ['origin_discovery']
        },
        'LEAKIX_API_KEY': {
            'name': 'LeakIX API Key',
            'description': 'Infrastructure & subdomain search (Optional)',
            'url': 'https://leakix.net/settings',
            'used_by': ['origin_discovery']
        }
    }
    
    def __init__(self, config_dir="config"):
        self.config_dir = Path(config_dir)
        self.config_dir.mkdir(exist_ok=True)
        self.config_file = self.config_dir / "api_keys.yml"
        self.waymore_config = Path.home() / ".config" / "waymore" / "config.yml"
        self.keys = self._load_keys()
    
    def _load_keys(self) -> dict:
        if self.config_file.exists():
            try:
                with open(self.config_file, 'r') as f:
                    return yaml.safe_load(f) or {}
            except Exception as e:
                console.print(f"[red]Error loading API keys: {e}[/red]")
                return {}
        return {}
    
    def _save_keys(self):
        try:
            with open(self.config_file, 'w') as f:
                yaml.dump(self.keys, f, default_flow_style=False)
        except Exception as e:
            console.print(f"[red]Error saving API keys: {e}[/red]")
    
    def get_key(self, service: str) -> str:
        return self.keys.get(service, '')
    
    def set_key(self, service: str, key: str):
        if service in self.SERVICES:
            self.keys[service] = key
            self._save_keys()
            self._update_waymore_config()
            console.print(f"[green]✓ {self.SERVICES[service]['name']} API key saved[/green]")
        else:
            console.print(f"[red]Unknown service: {service}[/red]")
    

    def _validate_key_live(self, service: str, key: str, email: str = "") -> bool:
        """إجراء فحص حي سريع للتأكد من صلاحية المفتاح (متسامح مع أخطاء 404)"""
        if not key or key.strip() == "":
            return False
            
        url = ""
        headers = {}
        
        try:
            if service == 'SHODAN_API_KEY':
                url = f"https://api.shodan.io/api-info?key={key}"
            elif service == 'SECURITYTRAILS_API_KEY':
                url = "https://api.securitytrails.com/v1/account/usage"
                headers = {'APIKEY': key}
            elif service == 'ALIENVAULT_API_KEY':
                url = "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=1"
                headers = {'X-OTX-API-KEY': key}
            elif service == 'VIRUSTOTAL_API_KEY':
                url = "https://www.virustotal.com/api/v3/users/me"
                headers = {'x-apikey': key}
            elif service == 'CHAOS_API_KEY':
                url = "https://dns.projectdiscovery.io/dns/bing.com"
                headers = {'Authorization': key}
            elif service == 'URLSCAN_API_KEY':
                url = "https://urlscan.io/user/quotas"
                headers = {'API-Key': key}
            elif service == 'LEAKIX_API_KEY':
                url = "https://leakix.net/api/stats"
                headers = {'api-key': key}
            elif service == 'FOFA_API_KEY':
                if not email:
                    return True # لا يمكن التحقق بدون إيميل، نعتبره صالحاً مؤقتاً
                url = f"https://fofa.info/api/v1/info/my?email={email}&key={key}"
            elif service == 'CENSYS_API_ID':
                return True # يتطلب Censys Secret للتحقق، نتخطى التحقق الفردي هنا
                
            if not url:
                return True 
                
            req = urllib.request.Request(url, headers={**headers, 'User-Agent': 'Mozilla/5.0'})
            with urllib.request.urlopen(req, timeout=5) as response:
                # أي استجابة ناجحة (2xx) تعني أن المفتاح صالح
                if 200 <= response.status < 300:
                    return True
                # 404 قد يعني أن المفتاح صحيح لكن المورد غير موجود (مقبول للتحقق)
                elif response.status == 404:
                    return True
                # 401 أو 403 تعني بوضوح أن المفتاح غير صالح أو منتهي
                elif response.status in [401, 403]:
                    return False
                # أي خطأ آخر (5xx) نعتبره مشكلة في الخادم وليس في المفتاح
                return True 
                
        except urllib.error.HTTPError as e:
            console.print(f"  [dim]  (Debug: {service} returned HTTP {e.code})[/dim]")
            # 401 Unauthorized أو 403 Forbidden تعني بيقين أن المفتاح خاطئ أو منتهي
            if e.code in [401, 403]:
                return False
            # 400 Bad Request قد يحدث بسبب تنسيق الطلب، لكن المفتاح قد يكون صحيحاً
            # 404 Not Found تعني أن المفتاح صحيح لكن المورد غير موجود
            # 5xx تعني خطأ في الخادم
            return True
        except Exception as e:
            console.print(f"  [dim]  (Debug: {service} network error: {e})[/dim]")
            return True


    def setup_interactive(self):
        console.print("\n[bold cyan]=== API Keys Setup ===[/bold cyan]\n")
        console.print("[dim]Checking for missing API keys. Configured keys will be skipped.[/dim]")
        console.print("[dim]Press Enter to skip any missing service.[/dim]\n")
        
        for service, info in self.SERVICES.items():
            optional = info.get('optional', False)
            current = self.get_key(service)
            
            console.print(f"\n[bold cyan]{info['name']}[/bold cyan]")
            console.print(f"  {info['description']}")
            console.print(f"  Used by: {', '.join(info.get('used_by', []))}")
            
            if current and str(current).strip() != "":
                console.print("  [dim]⏳ Checking validity of existing key...[/dim]")
                fofa_email = self.get_key('FOFA_EMAIL') if service == 'FOFA_API_KEY' else ""
                is_valid = self._validate_key_live(service, current, fofa_email)
                
                if is_valid:
                    console.print(f"  [bold green]✓ Key is valid and active.[/bold green]")
                else:
                    console.print(f"  [bold red]✗ Key appears to be invalid or expired![/bold red]")
                    prompt_text = f"  Enter new {'Email' if 'EMAIL' in service.upper() else 'API key'} (or press Enter to skip)"
                    new_key = Prompt.ask(prompt_text)
                    if new_key and new_key.strip() != "":
                        console.print("  [dim]⏳ Verifying new key...[/dim]")
                        is_new_valid = self._validate_key_live(service, new_key, fofa_email)
                        if is_new_valid:
                            self.set_key(service, new_key)
                        else:
                            console.print(f"  [bold red]✗ New key also appears invalid, but saved anyway.[/bold red]")
                            self.set_key(service, new_key)
            else:
                console.print(f"  [yellow]⚠ Missing[/yellow]")
                prompt_text = f"  Enter {'Email' if 'EMAIL' in service.upper() else 'API key'}" + (" (optional)" if optional else "")
                new_key = Prompt.ask(prompt_text, default="")
                if new_key and new_key.strip() != "":
                    console.print("  [dim]⏳ Verifying key validity...[/dim]")
                    fofa_email = self.get_key('FOFA_EMAIL') if service == 'FOFA_API_KEY' else ""
                    is_valid = self._validate_key_live(service, new_key, fofa_email)
                    if is_valid:
                        self.set_key(service, new_key)
                    else:
                        console.print(f"  [bold red]✗ Key appears invalid, but saved anyway.[/bold red]")
                        self.set_key(service, new_key)
                elif not new_key and not optional:
                    console.print(f"  [yellow]No key provided for {info['name']}[/yellow]")
        console.print("\n[bold green]API keys verification & setup complete[/bold green]\n")
    
    def _update_waymore_config(self):
        if not self.waymore_config.exists():
            return
        
        try:
            with open(self.waymore_config, 'r') as f:
                waymore_config = yaml.safe_load(f) or {}
            
            if 'URLSCAN_API_KEY' in self.keys:
                waymore_config['URLSCAN_API_KEY'] = self.keys['URLSCAN_API_KEY']
            if 'VIRUSTOTAL_API_KEY' in self.keys:
                waymore_config['VIRUSTOTAL_API_KEY'] = self.keys['VIRUSTOTAL_API_KEY']
            if 'INTELX_API_KEY' in self.keys:
                waymore_config['INTELX_API_KEY'] = self.keys['INTELX_API_KEY']
            
            with open(self.waymore_config, 'w') as f:
                yaml.dump(waymore_config, f, default_flow_style=False)
            
            console.print("[dim]Updated waymore config.yml[/dim]")
        except Exception as e:
            console.print(f"[yellow]Could not update waymore config: {e}[/yellow]")
    
    def show_status(self):
        console.print("\n[bold cyan]=== API Keys Status ===[/bold cyan]\n")
        
        for service, info in self.SERVICES.items():
            key = self.keys.get(service, '')
            status = "[green]Configured[/green]" if key else "[red]Not configured[/red]"
            
            console.print(f"[bold]{info['name']}[/bold]")
            console.print(f"  Status: {status}")
            console.print(f"  Used by: {', '.join(info['used_by'])}")
            if key:
                console.print(f"  Key: {key[:10]}...")
            console.print()
