"""
Proxy Manager for Clicker
Fetches, verifies, and rotates HTTP proxies
"""

import requests
import time
import json
import random
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from rich.console import Console
from rich.progress import Progress

console = Console()

class ProxyManager:
    """Manage HTTP proxies for security tools"""
    
    PROXY_SOURCES = [
        "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=5000&country=all&ssl=all&anonymity=all",
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
        "https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt"
    ]
    
    def __init__(self, cache_file="config/proxies.json", max_proxies=10):
        self.cache_file = Path(cache_file)
        self.cache_file.parent.mkdir(exist_ok=True, parents=True)
        self.max_proxies = max_proxies
        self.proxies = []
        self.current_index = 0
        self._load_cache()
    
    def _load_cache(self):
        if self.cache_file.exists():
            try:
                with open(self.cache_file, 'r') as f:
                    cache = json.load(f)
                    if time.time() - cache.get('timestamp', 0) < 3600:
                        self.proxies = cache.get('proxies', [])
                        if self.proxies:
                            console.print(f"[dim]Loaded {len(self.proxies)} proxies from cache[/dim]")
            except Exception:
                pass
    
    def _save_cache(self):
        try:
            with open(self.cache_file, 'w') as f:
                json.dump({
                    'timestamp': time.time(),
                    'proxies': self.proxies
                }, f)
        except Exception as e:
            console.print(f"[yellow]Could not save proxy cache: {e}[/yellow]")
    
    def fetch_proxies(self) -> list:
        console.print("\n[bold cyan]=== Fetching Proxies ===[/bold cyan]\n")
        
        all_proxies = []
        
        with Progress() as progress:
            task = progress.add_task("Fetching from sources...", total=len(self.PROXY_SOURCES))
            
            for source in self.PROXY_SOURCES:
                try:
                    response = requests.get(source, timeout=10)
                    if response.status_code == 200:
                        proxies = response.text.strip().split('\n')
                        all_proxies.extend(proxies)
                        progress.update(task, advance=1, description=f"Fetched {len(proxies)} from {source.split('/')[-1]}")
                except Exception:
                    progress.update(task, advance=1, description=f"Failed: {source.split('/')[-1]}")
        
        all_proxies = list(set(p.strip() for p in all_proxies if p.strip()))
        console.print(f"[green]Fetched {len(all_proxies)} unique proxies[/green]\n")
        
        return all_proxies
    
    def verify_proxy(self, proxy: str) -> dict:
        proxy_url = f"http://{proxy}"
        proxies_dict = {'http': proxy_url, 'https': proxy_url}
        
        try:
            start = time.time()
            response = requests.get(
                "http://httpbin.org/ip",
                proxies=proxies_dict,
                timeout=5
            )
            elapsed = time.time() - start
            
            if response.status_code == 200:
                return {
                    'proxy': proxy,
                    'speed': elapsed,
                    'working': True
                }
        except Exception:
            pass
        
        return {'proxy': proxy, 'speed': float('inf'), 'working': False}
    
    def verify_proxies(self, proxies: list) -> list:
        console.print("[bold cyan]Verifying proxies...[/bold cyan]\n")
        
        working_proxies = []
        
        with ThreadPoolExecutor(max_workers=20) as executor:
            futures = {executor.submit(self.verify_proxy, proxy): proxy for proxy in proxies}
            
            with Progress() as progress:
                task = progress.add_task("Verifying...", total=len(proxies))
                
                for future in as_completed(futures):
                    result = future.result()
                    if result['working']:
                        working_proxies.append(result)
                    progress.update(task, advance=1)
        
        working_proxies.sort(key=lambda x: x['speed'])
        top_proxies = working_proxies[:self.max_proxies]
        
        console.print(f"\n[green]Found {len(working_proxies)} working proxies[/green]")
        console.print(f"[green]Selected top {len(top_proxies)} fastest proxies[/green]\n")
        
        return top_proxies
    
    def refresh_proxies(self):
        proxies = self.fetch_proxies()
        verified = self.verify_proxies(proxies)
        
        self.proxies = [p['proxy'] for p in verified]
        self._save_cache()
        
        if self.proxies:
            console.print("[bold green]Proxy list refreshed successfully[/bold green]\n")
        else:
            console.print("[bold red]No working proxies found[/bold red]\n")
    
    def get_proxy(self) -> str:
        if not self.proxies:
            return None
        
        proxy = self.proxies[self.current_index]
        self.current_index = (self.current_index + 1) % len(self.proxies)
        
        return proxy
    
    def get_random_proxy(self) -> str:
        if not self.proxies:
            return None
        
        return random.choice(self.proxies)
    
    def show_status(self):
        console.print("\n[bold cyan]=== Proxy Status ===[/bold cyan]\n")
        console.print(f"Total proxies: {len(self.proxies)}")
        
        if self.proxies:
            console.print("\n[bold]Top 5 fastest proxies:[/bold]")
            for i, proxy in enumerate(self.proxies[:5], 1):
                console.print(f"  {i}. {proxy}")
        else:
            console.print("[yellow]No proxies available. Run refresh first.[/yellow]")
        
        console.print()
