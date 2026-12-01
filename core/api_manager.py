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
    
    def setup_interactive(self):
        console.print("\n[bold cyan]=== API Keys Setup ===[/bold cyan]\n")
        console.print("[dim]This will configure API keys for various security tools.[/dim]")
        console.print("[dim]You can skip any service by pressing Enter.[/dim]\n")
        
        for service, info in self.SERVICES.items():
            optional = info.get('optional', False)
            current = self.keys.get(service, '')
            
            console.print(f"\n[bold]{info['name']}[/bold]")
            console.print(f"  [dim]{info['description']}[/dim]")
            console.print(f"  [dim]Used by: {', '.join(info['used_by'])}[/dim]")
            console.print(f"  [blue]Get your key at: {info['url']}[/blue]")
            
            if current:
                console.print(f"  [green]Current key: {current[:10]}...[/green]")
            
            prompt_text = f"  Enter API key" + (" (optional)" if optional else "") + ": "
            new_key = Prompt.ask(prompt_text, default=current if current else "")
            
            if new_key and new_key != current:
                self.set_key(service, new_key)
            elif not new_key and not optional:
                console.print(f"  [yellow]No key provided for {info['name']}[/yellow]")
        
        console.print("\n[bold green]API keys configuration complete[/bold green]\n")
    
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
