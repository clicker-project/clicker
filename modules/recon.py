import subprocess
import os
import time
import json
import hashlib
import requests
import urllib3
import mmh3
import base64
import re
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
import threading
import signal
import ipaddress
import socket
from pathlib import Path
from rich.console import Console
from rich.panel import Panel
from core.waf import detect_waf, get_waf_profile
from core.wordlists import get_wordlist_path
from core.api_manager import APIManager
from core.proxy_manager import ProxyManager

console = Console()

def _generate_smart_preview(output_file: str) -> str:
    try:
        with open(output_file, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read().strip()
        if not content: return "File is empty."
        if content.startswith('{') or content.startswith('['):
            try:
                data = json.loads(content)
                if isinstance(data, dict) and 'results' in data:
                    results = data.get('results', [])
                    if not results: return "No matches found (Empty results)."
                    snippet = []
                    for res in results[:3]:
                        url = res.get('url', 'Unknown URL')
                        status = res.get('status', 0)
                        length = res.get('length', 0)
                        snippet.append(f"• {url}  [Status: {status}, Length: {length}]")
                    return "\n".join(snippet)
            except json.JSONDecodeError: pass
        lines = [line.strip() for line in content.split('\n') if line.strip()]
        seen_domains = {}
        for line in lines[:10]:
            domain = line.replace('http://', '').replace('https://', '').rstrip('/')
            if 'https://' in line: seen_domains[domain] = line
            elif domain not in seen_domains: seen_domains[domain] = line
        snippet = list(seen_domains.values())[:3]
        return "\n".join(snippet) if snippet else "No items found."
    except Exception: return "Could not generate preview."

class ReconEngine:
    def __init__(self, target: str, state_manager, scope_guard, aggressive: bool = False):
        self.target = target
        self.state = state_manager
        self.scope = scope_guard
        self.aggressive = aggressive
        
        target_hash = hashlib.md5(self.target.encode('utf-8')).hexdigest()[:6].upper()
        deterministic_scan_id = f"CLICKER-SCAN-{target_hash}"
        
        self.state.scan_id = deterministic_scan_id
        self.work_dir = Path(f"storage/{self.state.scan_id}")
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.start_time = time.time()
        self.waf_profile = {}  # تهيئة كقاموس فارغ لتجنب أخطاء NoneType
        
        self.state_file = self.work_dir / "scan_state.json"
        self.completed_phases = self._load_state()
        
        # 🔴 تهيئة مديري المفاتيح والبروكسيات
        self.api_manager = APIManager()
        self.proxy_manager = ProxyManager()
        
        self._internet_event = threading.Event()
        self._internet_event.set()
        self._monitor_running = True
        self._start_internet_monitor()
        
        console.print(f"\n[cyan][*] Reconnaissance Engine Initialized for: {target}[/cyan]")
        console.print(f"[dim]    ↳ Using deterministic Scan ID: {deterministic_scan_id} (Enables Resume)[/]")
        console.print(f"[dim]    ↳ Internet monitoring: Active (stable mode)[/]")
        console.print(f"[dim]    ↳ API keys: {len([k for k in self.api_manager.keys.values() if k])} configured[/dim]")
        console.print(f"[dim]    ↳ Proxies: {len(self.proxy_manager.proxies)} available[/]\n")

    def _start_internet_monitor(self):
        def probe_once():
            tcp_targets = [("1.1.1.1", 443), ("8.8.8.8", 53), ("9.9.9.9", 443), ("1.1.1.1", 80)]
            for host, port in tcp_targets:
                try:
                    with socket.create_connection((host, port), timeout=2):
                        return True
                except OSError:
                    pass
            urls = ["https://www.cloudflare.com/cdn-cgi/trace", "https://example.com"]
            for url in urls:
                try:
                    r = requests.get(url, timeout=3)
                    if r.status_code < 500:
                        return True
                except requests.exceptions.RequestException:
                    pass
            return False

        def monitor():
            consecutive_failures = 0
            consecutive_successes = 0
            offline_threshold = 3
            online_threshold = 2
            check_interval = 2

            while self._monitor_running:
                ok = probe_once()
                if ok:
                    consecutive_successes += 1
                    consecutive_failures = 0
                    if not self._internet_event.is_set() and consecutive_successes >= online_threshold:
                        self._internet_event.set()
                        console.print("\n[bold green]✓ Internet connection restored![/bold green]\n")
                else:
                    consecutive_failures += 1
                    consecutive_successes = 0
                    if self._internet_event.is_set() and consecutive_failures >= offline_threshold:
                        self._internet_event.clear()
                        console.print("\n[bold red]⚠️ CRITICAL: Internet connection lost![/bold red]")
                        console.print("[bold yellow]⏸ Scan paused. Waiting for network reconnection...[/bold yellow]")
                        console.print("[dim]Confirmed after 3 consecutive failed checks.[/]\n")
                    elif not self._internet_event.is_set():
                        console.print("[dim]Still offline... waiting for stable connection.[/]")
                time.sleep(check_interval)

        monitor_thread = threading.Thread(target=monitor, daemon=True)
        monitor_thread.start()

    def _wait_for_internet(self):
        self._internet_event.wait()

    def _load_state(self) -> list:
        if self.state_file.exists():
            try:
                with open(self.state_file, 'r') as f:
                    return json.load(f).get("completed_phases", [])
            except:
                return []
        return []

    def _save_state(self):
        with open(self.state_file, 'w') as f:
            json.dump({"completed_phases": self.completed_phases}, f, indent=2)

    def _mark_phase_done(self, phase_name: str):
        if phase_name not in self.completed_phases:
            self.completed_phases.append(phase_name)
            self._save_state()

    def _should_skip(self, phase_name: str, display_name: str) -> bool:
        if phase_name in self.completed_phases:
            console.print(f"[yellow]⏭ Skipping {display_name} (Already completed in previous run)[/yellow]")
            return True
        return False

    def run_all(self):
        """تنفيذ جميع مراحل الفحص بالترتيب المنهجي الصحيح"""
        try:
            self._load_state()
            self._start_internet_monitor()
            self._wait_for_internet()

            if not self._should_skip("_enumerate_subdomains", " Enumerate Subdomains"):
                self._wait_for_internet()
                self._enumerate_subdomains()
                self._mark_phase_done("_enumerate_subdomains")
                self._save_state()

            if not self._should_skip("_probe_alive", " Probe Alive"):
                self._wait_for_internet()
                self._probe_alive()
                self._mark_phase_done("_probe_alive")
                self._save_state()

            if not self._should_skip("_detect_tech", " Detect Tech"):
                self._wait_for_internet()
                self._detect_tech()
                self._mark_phase_done("_detect_tech")
                self._save_state()

            if not self._should_skip("_find_origin_ips", " Find Origin Ips"):
                self._wait_for_internet()
                self._find_origin_ips()
                self._mark_phase_done("_find_origin_ips")
                self._save_state()

            if not self._should_skip("_advanced_origin_search", " Advanced Origin Search"):
                self._wait_for_internet()
                self._advanced_origin_search()
                self._mark_phase_done("_advanced_origin_search")
                self._save_state()

            if not self._should_skip("_verify_origin_ips", " Verify Origin Ips"):
                self._wait_for_internet()
                self._verify_origin_ips()
                self._mark_phase_done("_verify_origin_ips")
                self._save_state()

            if not self._should_skip("_advanced_origin_fingerprinting", " Advanced Origin Fingerprinting"):
                self._wait_for_internet()
                self._advanced_origin_fingerprinting()
                self._mark_phase_done("_advanced_origin_fingerprinting")
                self._save_state()

            if not self._should_skip("_automated_favicon_origin_verify", " Automated Favicon Origin Verify"):
                self._wait_for_internet()
                self._automated_favicon_origin_verify()
                self._mark_phase_done("_automated_favicon_origin_verify")
                self._save_state()

            if not self._should_skip("_run_cloudfail", " Run Cloudfail"):
                self._wait_for_internet()
                self._run_cloudfail()
                self._mark_phase_done("_run_cloudfail")
                self._save_state()

            if not self._should_skip("_permutation_and_vhost", " Permutation And Vhost"):
                self._wait_for_internet()
                self._permutation_and_vhost()
                self._mark_phase_done("_permutation_and_vhost")
                self._save_state()

            if not self._should_skip("_collect_urls", " Collect Urls"):
                self._wait_for_internet()
                self._collect_urls()
                self._mark_phase_done("_collect_urls")
                self._save_state()

            if not self._should_skip("_crawl", " Crawl"):
                self._wait_for_internet()
                self._crawl()
                self._mark_phase_done("_crawl")
                self._save_state()

            if not self._should_skip("_unified_js_deep_analysis", " Unified Js Deep Analysis"):
                self._wait_for_internet()
                self._unified_js_deep_analysis()
                self._mark_phase_done("_unified_js_deep_analysis")
                self._save_state()

            if not self._should_skip("_verify_trufflehog_secrets", " Verify Trufflehog Secrets"):
                self._wait_for_internet()
                self._verify_trufflehog_secrets()
                self._mark_phase_done("_verify_trufflehog_secrets")
                self._save_state()

            if not self._should_skip("_subdomain_takeover_scan", " Subdomain Takeover Scan"):
                self._wait_for_internet()
                self._subdomain_takeover_scan()
                self._mark_phase_done("_subdomain_takeover_scan")
                self._save_state()

            if not self._should_skip("_cloud_bucket_scan", " Cloud Bucket Scan"):
                self._wait_for_internet()
                self._cloud_bucket_scan()
                self._mark_phase_done("_cloud_bucket_scan")
                self._save_state()

            if not self._should_skip("_find_sensitive", " Find Sensitive"):
                self._wait_for_internet()
                self._find_sensitive()
                self._mark_phase_done("_find_sensitive")
                self._save_state()

            if not self._should_skip("_check_common_ports", " Check Common Ports"):
                self._wait_for_internet()
                self._check_common_ports(self.target)
                self._mark_phase_done("_check_common_ports")
                self._save_state()

            if not self._should_skip("_is_cloudflare_ip", " Is Cloudflare Ip"):
                self._wait_for_internet()
                self._is_cloudflare_ip(self.target)
                self._mark_phase_done("_is_cloudflare_ip")
                self._save_state()

            if not self._should_skip("_is_known_cdn_ip", " Is Known Cdn Ip"):
                self._wait_for_internet()
                self._is_known_cdn_ip(self.target)
                self._mark_phase_done("_is_known_cdn_ip")
                self._save_state()

            if not self._should_skip("_probe_ip_http", " Probe Ip Http"):
                self._wait_for_internet()
                self._probe_ip_http()
                self._mark_phase_done("_probe_ip_http")
                self._save_state()

            if not self._should_skip("_probe_ip_ssl", " Probe Ip Ssl"):
                self._wait_for_internet()
                self._probe_ip_ssl()
                self._mark_phase_done("_probe_ip_ssl")
                self._save_state()

            if not self._should_skip("_run_cmd", " Run Cmd"):
                self._wait_for_internet()
                self._run_cmd()
                self._mark_phase_done("_run_cmd")
                self._save_state()

            self._save_state()
            console.print("\n[bold green]=== Reconnaissance Phase Completed ===[/bold green]")
        except KeyboardInterrupt:
            console.print("[bold red]! Scan interrupted manually. State saved.[/bold red]")
            self.state.update_phase("global", "PAUSED")
        except Exception as e:
            console.print(f"[bold red]✗ Critical error occurred: {e}[/bold red]")
            self.state.update_phase("global", "FAILED", {"error": str(e)})



    def _run_cmd(self, cmd=None, output_file=None, description=None):
        if not cmd: return False
        self._wait_for_internet()
        self.state.update_phase(phase_name, "RUNNING")
        console.print(f"[bold blue]▶ {phase_name}[/bold blue]")
        console.print(f"  [dim]Executing: {cmd[:100]}...[/dim]")
        max_retries = 3
        retry_count = 0
        while retry_count < max_retries:
            try:
                start = time.time()
                process = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, preexec_fn=os.setsid)
                while process.poll() is None:
                    time.sleep(1)
                    if not self._internet_event.is_set():
                        console.print("[yellow]⚠ Internet lost during execution. Saving partial results...[/yellow]")
                        try:
                            os.killpg(os.getpgid(process.pid), signal.SIGTERM)
                            process.wait(timeout=5)
                        except:
                            try:
                                os.killpg(os.getpgid(process.pid), signal.SIGKILL)
                            except:
                                pass
                        if os.path.exists(output_file):
                            import shutil
                            partial_file = Path(output_file).with_suffix('.partial')
                            shutil.copy2(output_file, partial_file)
                            console.print(f"[green]💾 Saved partial results to {partial_file.name}[/green]")
                        console.print("[yellow]⏸ Waiting for internet reconnection...[/yellow]")
                        self._wait_for_internet()
                        time.sleep(2)
                        if not self._internet_event.is_set():
                            console.print("[red]✗ Internet still unstable. Retrying...[/red]")
                            retry_count += 1
                            continue
                        console.print("[cyan]🔄 Resuming from where we left off...[/cyan]")
                        retry_count += 1
                        break
                if process.returncode == 0:
                    elapsed = time.time() - start
                    if os.path.exists(output_file):
                        file_size = os.path.getsize(output_file)
                        if file_size <= 10:
                            os.remove(output_file)
                            console.print(f"  [yellow]⚠ Completed in {elapsed:.1f}s, but found 0 items. (Empty file cleaned up)[/yellow]")
                            self.state.update_phase(phase_name, "SKIPPED", {"reason": "No results"})
                            return False
                        snippet = _generate_smart_preview(output_file)
                        if snippet == "No matches found (Empty results).": lines_count = 0
                        else:
                            try:
                                with open(output_file, 'r', encoding='utf-8', errors='ignore') as f:
                                    content = f.read().strip()
                                    if content.startswith('{'): lines_count = len(json.loads(content).get('results', []))
                                    else: lines_count = sum(1 for line in content.split('\n') if line.strip())
                            except: lines_count = 1
                        console.print(f"  [green]✓ Completed in {elapsed:.1f}s. Found {lines_count} items.[/green]")
                        console.print(Panel(snippet, title=f"Preview: {phase_name}", border_style="green", expand=False))
                        self.state.update_phase(phase_name, "DONE", {"output": output_file, "count": lines_count})
                        return True
                    else:
                        console.print(f"  [yellow]⚠ Completed in {elapsed:.1f}s, but found 0 items (No output file generated).[/yellow]")
                        self.state.update_phase(phase_name, "SKIPPED", {"reason": "No results"})
                        return False
            except Exception as e:
                console.print(f"  [red]✗ Exception: {e}[/red]")
                self.state.update_phase(phase_name, "FAILED", {"error": str(e)})
                return False
        console.print(f"  [red]✗ Max retries ({max_retries}) reached. Moving to next phase.[/red]")
        self.state.update_phase(phase_name, "FAILED", {"error": "Max retries exceeded"})
        return False

    def _enumerate_subdomains(self):
        output = self.work_dir / "subdomains.txt"
        temp_files = []
        sub_out = self.work_dir / "subfinder.txt"
        self._run_cmd(f"subfinder -d {self.target} -silent -all -o {sub_out} 2>/dev/null || true", str(sub_out), "subdomain_enum (subfinder)")
        if os.path.exists(sub_out) and os.path.getsize(sub_out) > 10: temp_files.append(sub_out)
        
        chaos_out = self.work_dir / "chaos.txt"
        chaos_key = self.api_manager.get_key('CHAOS_API_KEY')
        if chaos_key:
            self._run_cmd(f"chaos -d {self.target} -silent -key {chaos_key} -o {chaos_out} 2>/dev/null || true", str(chaos_out), "subdomain_enum (chaos)")
            if os.path.exists(chaos_out) and os.path.getsize(chaos_out) > 10: temp_files.append(chaos_out)
        
        waymore_raw = self.work_dir / "waymore_raw.txt"
        waymore_subs = self.work_dir / "waymore_subs.txt"
        
        # 🔴 استخدام بروكسي عشوائي إذا كان متاحاً لتجنب الحظر
        proxy = self.proxy_manager.get_random_proxy()
        proxy_arg = f"-sip {proxy.split(':')[0]}" if proxy else ""
        
        wm_cmd = f"timeout 120s waymore -i {self.target} -mode U -oU {waymore_raw} -p 2 --providers wayback,commoncrawl -ow {proxy_arg} 2>/dev/null || true"
        self._run_cmd(wm_cmd, str(waymore_raw), "subdomain_enum (waymore raw)")
        
        safe_target = self.target.replace(".", "\\.")
        filter_cmd = f"cat {waymore_raw} 2>/dev/null | unfurl domains | grep -Ei '(^|\\.){safe_target}$' | sort -u > {waymore_subs}"
        subprocess.run(filter_cmd, shell=True, check=False)
        if os.path.exists(waymore_subs) and os.path.getsize(waymore_subs) > 10:
            temp_files.append(waymore_subs)
            with open(waymore_subs, 'r') as f:
                waymore_count = len([line for line in f if line.strip()])
            console.print(f"  [dim]↳ waymore contributed {waymore_count} unique subdomains after filtering.[/]")
        if temp_files:
            merge_cmd = f"cat {' '.join(str(f) for f in temp_files)} 2>/dev/null | sort -u > {output}"
            subprocess.run(merge_cmd, shell=True, check=False)
            if os.path.exists(output) and os.path.getsize(output) > 10:
                with open(output, 'r') as f: lines = len([line for line in f if line.strip()])
                console.print(f"  [green]✓ Merged subdomains: {lines} unique items.[/green]")
            else:
                console.print("  [yellow]⚠ No subdomains found from any source.[/yellow]")
                output.touch()

    def _probe_alive(self):
        console.print("[bold cyan]--- Probing Alive Targets ---[/bold cyan]")
        all_targets = [self.target]
        subs_file = self.work_dir / "subdomains.txt"
        if subs_file.exists() and os.path.getsize(subs_file) > 10:
            with open(subs_file, 'r') as f:
                all_targets.extend([line.strip() for line in f if line.strip()])
        targets_file = self.work_dir / "targets.txt"
        raw_alive_file = self.work_dir / "alive_raw.txt"
        alive_file = self.work_dir / "alive.txt"
        with open(targets_file, 'w') as f:
            f.write('\n'.join(all_targets) + '\n')
        # Safe fallback in case waf_profile is None
        waf_profile = getattr(self, 'waf_profile', None) or {}
        rl = waf_profile.get('rate_limit', 50)
        threads = waf_profile.get('threads', 50)
        ports = "80,443,8080,8443,8000,8888"
        cmd = f"cat {targets_file} | httpx -silent -rl {rl} -t {threads} -p {ports} -timeout 5 -o {raw_alive_file} 2>/dev/null || true"
        success = self._run_cmd(cmd, str(raw_alive_file), "alive_probe (httpx)")
        clean_cmd = f"cat {raw_alive_file} 2>/dev/null | cut -d '/' -f 3 | cut -d ':' -f 1 | sort -u > {alive_file}"
        subprocess.run(clean_cmd, shell=True, check=False)
        if os.path.exists(alive_file) and os.path.getsize(alive_file) > 10:
            with open(alive_file, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read().strip()
                lines = [line.strip() for line in content.split('\n') if line.strip()]
                lines_count = len(lines)
            snippet = "\n".join(lines[:3])
            console.print(f"  [green]✓ Cleaned output: {lines_count} unique domains.[/green]")
            console.print(Panel(snippet, title="Preview: alive_probe (cleaned)", border_style="green", expand=False))

    def _permutation_and_vhost(self):
        output = self.work_dir / "vhosts.txt"
        delay = (self.waf_profile or {}).get('delay', 0)
        wordlist = get_wordlist_path("subdomains-top1million-5000")
        if not wordlist:
            console.print("  [yellow]⚠ SKIPPED: Optimized VHost wordlist not found.[/yellow]")
            return
        console.print(f"  [dim]Using optimized wordlist: {Path(wordlist).name}[/]")
        cmd = f"ffuf -w {wordlist} -u https://{self.target} -H 'Host: FUZZ.{self.target}' -p {delay} -mc 200,301,302,403 -t 20 -rate 50 -timeout 10 -maxtime 120 -t 20 -rate 50 -timeout 10 -maxtime 120 -timeout 10 -rate 100 -o {output} -of json -s 2>/dev/null || true"
        self._run_cmd(cmd, str(output), "permutation_vhost (ffuf)")


    def _detect_tech(self):
        console.print("[bold cyan]--- Technology Detection (Active Subdomains Only) ---[/bold cyan]")
        alive_file = self.work_dir / "alive.txt"
        if not alive_file.exists() or os.path.getsize(alive_file) <= 10:
            console.print("  [yellow]⚠ SKIPPED: No alive targets found.[/yellow]")
            return
            
        tech_file = self.work_dir / "tech_detect.json"
        console.print("  [dim]Scanning for technologies...[/]")
        
        # الأمر مع capture_output=True لمنع أي طباعة عرضية على الشاشة
        cmd = f"cat {alive_file} | httpx -silent -tech-detect -json -o {tech_file}"
        
        start = time.time()
        # نستخدم capture_output=True لضمان عدم تسرب أي JSON للشاشة
        subprocess.run(cmd, shell=True, capture_output=True, text=True, check=False)
        elapsed = time.time() - start
        
        if os.path.exists(tech_file) and os.path.getsize(tech_file) > 10:
            try:
                from rich.table import Table
                table = Table(title="Detected Technologies", show_header=True, header_style="bold cyan", expand=True)
                table.add_column("Domain", style="green", width=40)
                table.add_column("Technologies", style="yellow")
                
                detected_count = 0
                with open(tech_file, 'r', encoding='utf-8') as f:
                    for line in f:
                        try:
                            data = json.loads(line)
                            domain = data.get('input', 'Unknown')
                            techs = data.get('tech', [])
                            
                            if techs:
                                detected_count += 1
                                tech_str = ", ".join(techs)
                                table.add_row(domain, tech_str)
                        except json.JSONDecodeError:
                            continue
                
                if detected_count > 0:
                    console.print(f"  [green]✓ Completed in {elapsed:.1f}s. Found tech on {detected_count} domains.[/green]")
                    console.print(table)
                    self.state.update_phase("tech_detect", "DONE", {"output": str(tech_file), "count": detected_count})
                else:
                    console.print(f"  [yellow]⚠ Completed in {elapsed:.1f}s, but no technologies detected.[/yellow]")
                    self.state.update_phase("tech_detect", "SKIPPED", {"reason": "No tech detected"})
                    
            except Exception as e:
                console.print(f"  [red]✗ Error parsing tech data: {e}[/red]")
                self.state.update_phase("tech_detect", "FAILED", {"error": str(e)})
        else:
            console.print(f"  [yellow]⚠ Completed in {elapsed:.1f}s, but found 0 items.[/yellow]")
            self.state.update_phase("tech_detect", "SKIPPED", {"reason": "No results"})



    def _find_origin_ips(self):
        console.print("[bold cyan]--- Origin IP Discovery (Bypassing Cloudflare) ---[/bold cyan]")
        subs_file = self.work_dir / "subdomains.txt"
        if not subs_file.exists() or os.path.getsize(subs_file) <= 10:
            console.print("  [yellow]⚠ SKIPPED: No subdomains found to resolve.[/yellow]")
            return
            
        resolved_file = self.work_dir / "dns_resolved.txt"
        console.print("  [dim]Resolving all subdomains to find non-Cloudflare IPs...[/]")
        
        # استخدام dnsx لحل جميع النطاقات والحصول على الـ IPs
        cmd = f"dnsx -l {subs_file} -a -resp -silent -o {resolved_file} 2>/dev/null || true"
        start = time.time()
        subprocess.run(cmd, shell=True, capture_output=True, text=True, check=False)
        elapsed = time.time() - start
        
        # قائمة بأشهر نطاقات IP الخاصة بـ Cloudflare للتصفية
        cf_networks = [
            ipaddress.ip_network('104.16.0.0/13'), ipaddress.ip_network('104.24.0.0/14'),
            ipaddress.ip_network('172.64.0.0/13'), ipaddress.ip_network('173.245.48.0/20'),
            ipaddress.ip_network('103.21.244.0/22'), ipaddress.ip_network('103.22.200.0/22'),
            ipaddress.ip_network('103.31.4.0/22'), ipaddress.ip_network('141.101.64.0/18'),
            ipaddress.ip_network('108.162.192.0/18'), ipaddress.ip_network('190.93.240.0/20'),
            ipaddress.ip_network('188.114.96.0/20'), ipaddress.ip_network('197.234.240.0/22'),
            ipaddress.ip_network('198.41.128.0/17'), ipaddress.ip_network('162.158.0.0/15'),
            ipaddress.ip_network('131.0.72.0/22')
        ]
        
        def is_cloudflare(ip_str):
            try:
                ip = ipaddress.ip_address(ip_str)
                return any(ip in net for net in cf_networks)
            except ValueError:
                return False

        potential_leaks = {}
        
        if os.path.exists(resolved_file) and os.path.getsize(resolved_file) > 10:
            try:
                with open(resolved_file, 'r', encoding='utf-8') as f:
                    for line in f:
                        # تنسيق مخرجات dnsx: domain [A: ip]
                        if '[A:' in line:
                            parts = line.strip().split('[A:')
                            if len(parts) == 2:
                                domain = parts[0].strip()
                                ip = parts[1].replace(']', '').strip()
                                
                                if not is_cloudflare(ip):
                                    if ip not in potential_leaks:
                                        potential_leaks[ip] = []
                                    potential_leaks[ip].append(domain)
                
                if potential_leaks:
                    from rich.table import Table
                    table = Table(title="⚠️ Potential Origin IP Leaks Found", show_header=True, header_style="bold red", expand=True)
                    table.add_column("Potential Origin IP", style="bold yellow", width=20)
                    table.add_column("Leaking Subdomains", style="cyan")
                    table.add_column("Confidence", style="green")
                    
                    for ip, domains in potential_leaks.items():
                        # كلما زادت عدد النطاقات التي تشير لنفس الـ IP، زادت الثقة بأنه الـ IP الأصلي
                        confidence = "HIGH" if len(domains) >= 3 else "MEDIUM" if len(domains) == 2 else "LOW"
                        color = "green" if confidence == "HIGH" else "yellow" if confidence == "MEDIUM" else "white"
                        
                        domains_str = ", ".join(domains[:5])
                        if len(domains) > 5:
                            domains_str += f" (+{len(domains)-5} more)"
                            
                        table.add_row(ip, domains_str, f"[{color}]{confidence}[/{color}]")
                    
                    console.print(f"  [green]✓ Completed in {elapsed:.1f}s. Found {len(potential_leaks)} potential origin IPs.[/green]")
                    console.print(table)
                    console.print("  [dim]💡 Tip: Try adding these IPs to your /etc/hosts file to bypass Cloudflare.[/]")
                    self.state.update_phase("origin_ip_discovery", "DONE", {"count": len(potential_leaks)})
                else:
                    console.print(f"  [yellow]⚠ Completed in {elapsed:.1f}s. All resolved IPs belong to Cloudflare (No obvious leaks).[/yellow]")
                    self.state.update_phase("origin_ip_discovery", "SKIPPED", {"reason": "No non-CF IPs found"})
                    
            except Exception as e:
                console.print(f"  [red]✗ Error parsing DNS data: {e}[/red]")
                self.state.update_phase("origin_ip_discovery", "FAILED", {"error": str(e)})
        else:
            console.print(f"  [yellow]⚠ Completed in {elapsed:.1f}s, but dnsx returned no results.[/yellow]")
            self.state.update_phase("origin_ip_discovery", "SKIPPED", {"reason": "No DNS results"})



    def _advanced_origin_search(self):
        console.print("[bold cyan]--- Advanced Origin IP Discovery (API Based) ---[/bold cyan]")
        
        st_key = self.api_manager.get_key('SECURITYTRAILS_API_KEY')
        censys_id = self.api_manager.get_key('CENSYS_API_ID')
        censys_secret = self.api_manager.get_key('CENSYS_API_SECRET')
        
        if not (st_key or (censys_id and censys_secret)):
            console.print("  [yellow]⚠ SKIPPED: No SecurityTrails or Censys API keys configured.[/yellow]")
            console.print("  [dim]💡 Run: python3 clicker.py config --setup to add them.[/]")
            self.state.update_phase("advanced_origin_discovery", "SKIPPED", {"reason": "No API keys"})
            return

        potential_ips = {}
        console.print("  [dim]Querying historical DNS and certificate databases...[/]")
        
        # 1. SecurityTrails Historical DNS
        if st_key:
            try:
                url = f"https://api.securitytrails.com/v1/history/{self.target}/dns/a"
                headers = {"APIKEY": st_key}
                response = requests.get(url, headers=headers, timeout=15)
                if response.status_code == 200:
                    data = response.json()
                    for record in data.get('records', []):
                        for val in record.get('values', []):
                            ip = val.get('ip', '')
                            if ip and not self._is_cloudflare_ip(ip):
                                if ip not in potential_ips:
                                    potential_ips[ip] = []
                                potential_ips[ip].append("SecurityTrails Historical")
            except Exception as e:
                console.print(f"  [dim]SecurityTrails query failed: {e}[/]")

        # 2. Censys Certificate Matching
        if censys_id and censys_secret:
            try:
                # البحث في Censys عن أي مضيف يقدم شهادة تحتوي على اسم النطاق
                query = f'services.tls.certificates.leaf_data.names: "{self.target}"'
                url = "https://search.censys.io/api/v2/hosts/search"
                params = {"q": query, "per_page": 20}
                
                response = requests.get(url, params=params, auth=(censys_id, censys_secret), timeout=15)
                if response.status_code == 200:
                    data = response.json()
                    for result in data.get('result', {}).get('hits', []):
                        ip = result.get('ip', '')
                        if ip and not self._is_cloudflare_ip(ip):
                            if ip not in potential_ips:
                                potential_ips[ip] = []
                            potential_ips[ip].append("Censys Cert Match")
            except Exception as e:
                console.print(f"  [dim]Censys query failed: {e}[/]")

        # عرض النتائج
        # حفظ الـ IPs للتحقق منها لاحقاً
        with open(self.work_dir / "potential_origins.json", 'w') as f:
            json.dump(list(potential_ips.keys()), f)
        
        if potential_ips:
            from rich.table import Table
            table = Table(title="🎯 Advanced Origin IP Leaks Found", show_header=True, header_style="bold red", expand=True)
            table.add_column("Potential Origin IP", style="bold yellow", width=20)
            table.add_column("Discovery Source", style="cyan")
            table.add_column("Confidence", style="green")
            
            for ip, sources in potential_ips.items():
                confidence = "HIGH" if len(sources) >= 2 or "Censys Cert Match" in sources else "MEDIUM"
                color = "green" if confidence == "HIGH" else "yellow"
                sources_str = ", ".join(sources)
                
                table.add_row(ip, sources_str, f"[{color}]{confidence}[/{color}]")
            
            console.print(f"  [green]✓ Found {len(potential_ips)} potential origin IPs via APIs.[/green]")
            console.print(table)
            console.print("  [dim]💡 Tip: Add these IPs to your /etc/hosts file to bypass Cloudflare WAF.[/]")
            self.state.update_phase("advanced_origin_discovery", "DONE", {"count": len(potential_ips)})
        else:
            console.print("  [yellow]⚠ No non-Cloudflare IPs found via advanced APIs.[/yellow]")
            self.state.update_phase("advanced_origin_discovery", "SKIPPED", {"reason": "No results"})

    def _is_cloudflare_ip(self, ip_str: str) -> bool:
        try:
            import ipaddress
            ip = ipaddress.ip_address(ip_str)
            cf_networks = [
                ipaddress.ip_network('104.16.0.0/13'), ipaddress.ip_network('104.24.0.0/14'),
                ipaddress.ip_network('172.64.0.0/13'), ipaddress.ip_network('173.245.48.0/20'),
                ipaddress.ip_network('103.21.244.0/22'), ipaddress.ip_network('103.22.200.0/22'),
                ipaddress.ip_network('103.31.4.0/22'), ipaddress.ip_network('141.101.64.0/18'),
                ipaddress.ip_network('108.162.192.0/18'), ipaddress.ip_network('190.93.240.0/20'),
                ipaddress.ip_network('188.114.96.0/20'), ipaddress.ip_network('197.234.240.0/22'),
                ipaddress.ip_network('198.41.128.0/17'), ipaddress.ip_network('162.158.0.0/15'),
                ipaddress.ip_network('131.0.72.0/22')
            ]
            return any(ip in net for net in cf_networks)
        except ValueError:
            return False



    def _verify_origin_ips(self):
        console.print("[bold cyan]--- Verifying Origin IPs (Advanced Filtering & Probing) ---[/bold cyan]")
        
        origin_ips_file = self.work_dir / "potential_origins.json"
        if not origin_ips_file.exists() or os.path.getsize(origin_ips_file) <= 10:
            console.print("  [yellow]⚠ SKIPPED: No potential origin IPs to verify.[/yellow]")
            return
        
        try:
            with open(origin_ips_file, 'r') as f:
                potential_ips = json.load(f)
        except:
            console.print("  [red]✗ Could not load potential IPs.[/red]")
            return
        
        if not potential_ips:
            console.print("  [yellow]⚠ No potential IPs to verify.[/yellow]")
            return
        
        console.print(f"  [dim]Filtering and verifying {len(potential_ips)} potential origin IPs...[/]")
        
        verified_origins = []
        
        baseline_title = ""
        try:
            resp = requests.get(f"https://{self.target}", timeout=10, verify=False, headers={'User-Agent': 'Mozilla/5.0'})
            baseline_title = resp.text.split('<title>')[1].split('</title>')[0].strip() if '<title>' in resp.text else ""
        except:
            pass

        for ip in potential_ips:
            if self._is_known_cdn_ip(ip):
                continue 
            
            score = 0
            details = []
            
            ssl_result = self._probe_ip_ssl(ip, self.target)
            if ssl_result['matches_domain']:
                score += 50
                details.append("✓ SSL Cert Matches Domain")
            elif ssl_result['has_cert']:
                score += 10
                details.append("SSL Cert Exists (No Domain Match)")
            
            http_result = self._probe_ip_http(ip, self.target)
            if http_result['success']:
                status = http_result['status']
                if status in [200, 301, 302, 403]:
                    score += 20
                    details.append(f"HTTP {status}")
                
                if baseline_title and baseline_title in http_result.get('text_snippet', ''):
                    score += 30
                    details.append("✓ Content Matches Target")
                elif len(http_result.get('text_snippet', '')) > 500:
                    score += 10
                    details.append("Has Substantial Content")
            
            open_ports = self._check_common_ports(ip)
            if 443 in open_ports or 80 in open_ports:
                score += 10
                details.append(f"Ports: {','.join(map(str, open_ports[:3]))}")
            
            if score >= 30:
                verified_origins.append({
                    'ip': ip,
                    'score': score,
                    'details': details
                })
        
        verified_origins.sort(key=lambda x: x['score'], reverse=True)
        
        if verified_origins:
            from rich.table import Table
            table = Table(title="🎯 Verified Origin IPs (Filtered & Scored)", show_header=True, header_style="bold green", expand=True)
            table.add_column("IP Address", style="bold yellow", width=20)
            table.add_column("Score", style="cyan", width=10)
            table.add_column("Evidence", style="white")
            
            for origin in verified_origins[:10]:
                score = origin['score']
                if score >= 80:
                    confidence = "[bold green]VERY HIGH[/bold green]"
                elif score >= 50:
                    confidence = "[green]HIGH[/green]"
                else:
                    confidence = "[yellow]MEDIUM[/yellow]"
                
                details_str = ", ".join(origin['details'])
                table.add_row(origin['ip'], f"{score}/100 {confidence}", details_str)
            
            console.print(f"  [green]✓ Found {len(verified_origins)} credible candidates (filtered out known CDNs).[/green]")
            console.print(table)
            
            if verified_origins and verified_origins[0]['score'] >= 80:
                console.print("")
                console.print(f"  [bold green]🎯 Most Likely Origin IP: {verified_origins[0]['ip']}[/bold green]")
                console.print(f"  [dim]💡 Add to /etc/hosts: echo '{verified_origins[0]['ip']} {self.target}' | sudo tee -a /etc/hosts[/dim]")
            
            with open(self.work_dir / "verified_origins.json", 'w') as f:
                json.dump(verified_origins, f, indent=2)
            
            self.state.update_phase("verify_origin_ips", "DONE", {"count": len(verified_origins)})
        else:
            console.print("  [yellow]⚠ No credible origin IPs found after strict CDN filtering and verification.[/yellow]")
            console.print("  [dim]💡 This usually means the target is well-secured or uses multiple CDN layers.[/]")
            self.state.update_phase("verify_origin_ips", "SKIPPED", {"reason": "No credible matches"})

    def _is_known_cdn_ip(self, ip_str: str) -> bool:
        import ipaddress
        try:
            ip = ipaddress.ip_address(ip_str)
            cdn_networks = [
                ipaddress.ip_network('104.16.0.0/13'), ipaddress.ip_network('104.24.0.0/14'),
                ipaddress.ip_network('172.64.0.0/13'), ipaddress.ip_network('173.245.48.0/20'),
                ipaddress.ip_network('103.21.244.0/22'), ipaddress.ip_network('103.22.200.0/22'),
                ipaddress.ip_network('103.31.4.0/22'), ipaddress.ip_network('141.101.64.0/18'),
                ipaddress.ip_network('108.162.192.0/18'), ipaddress.ip_network('190.93.240.0/20'),
                ipaddress.ip_network('188.114.96.0/20'), ipaddress.ip_network('197.234.240.0/22'),
                ipaddress.ip_network('198.41.128.0/17'), ipaddress.ip_network('162.158.0.0/15'),
                ipaddress.ip_network('131.0.72.0/22'),
                ipaddress.ip_network('13.224.0.0/14'), ipaddress.ip_network('13.249.0.0/16'),
                ipaddress.ip_network('18.64.0.0/14'), ipaddress.ip_network('18.154.0.0/15'),
                ipaddress.ip_network('18.160.0.0/15'), ipaddress.ip_network('52.84.0.0/15'),
                ipaddress.ip_network('54.192.0.0/16'), ipaddress.ip_network('54.230.0.0/16'),
                ipaddress.ip_network('99.84.0.0/16'), ipaddress.ip_network('205.251.192.0/19'),
                ipaddress.ip_network('173.254.0.0/16'), ipaddress.ip_network('192.185.0.0/16')
            ]
            return any(ip in net for net in cdn_networks)
        except ValueError:
            return False

    def _probe_ip_http(self, ip=None, domain=None):
        if not ip or not domain: return False
        result = {'success': False, 'text_snippet': ''}
        for scheme in ['https', 'http']:
            try:
                url = f"{scheme}://{ip}"
                headers = {'Host': domain, 'User-Agent': 'Mozilla/5.0'}
                response = requests.get(url, headers=headers, timeout=5, verify=False, allow_redirects=True)
                result['success'] = True
                result['status'] = response.status_code
                result['text_snippet'] = response.text[:1000]
                break
            except:
                continue
        return result

    def _probe_ip_ssl(self, ip=None, domain=None):
        if not ip or not domain: return False
        result = {'has_cert': False, 'matches_domain': False}
        try:
            import ssl, socket
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with socket.create_connection((ip, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    if cert:
                        result['has_cert'] = True
                        for item in cert.get('subject', ()):
                            for key, value in item:
                                if key == 'commonName' and (domain in value or value == domain):
                                    result['matches_domain'] = True
                        for ext in cert.get('extensions', ()):
                            if ext[0] == 'subjectAltName':
                                for name_type, name_value in ext[1]:
                                    if name_type == 'DNS' and (domain in name_value or name_value == domain):
                                        result['matches_domain'] = True
        except:
            pass
        return result

    def _check_common_ports(self, ip: str) -> list:
        import socket
        open_ports = []
        for port in [80, 443, 8080, 8443]:
            try:
                with socket.create_connection((ip, port), timeout=2):
                    open_ports.append(port)
            except:
                pass
        return open_ports


    def _advanced_origin_fingerprinting(self):
        console.print("[bold cyan]--- Advanced Origin Fingerprinting (Favicon, MX, & IDs) ---[/bold cyan]")
        
        target_url = f"https://{self.target}" if not self.target.startswith('http') else self.target
        clean_target = self.target.replace('https://', '').replace('http://', '').rstrip('/')
        
        findings = []
        console.print("  [dim]Analyzing target for unique fingerprints...[/]")

        # 1. Favicon Hash Matching
        try:
            favicon_url = f"https://{clean_target}/favicon.ico"
            response = requests.get(favicon_url, timeout=10, verify=False, headers={'User-Agent': 'Mozilla/5.0'})
            if response.status_code == 200:
                favicon_base64 = base64.encodebytes(response.content).decode('utf-8')
                favicon_hash = mmh3.hash(favicon_base64)
                findings.append(f"🎯 Favicon Hash: {favicon_hash} (Search on Shodan: http.favicon.hash:{favicon_hash})")
        except:
            pass

        # 2. Unique Identifiers Extraction (Google Analytics, reCAPTCHA)
        try:
            resp = requests.get(target_url, timeout=10, verify=False, headers={'User-Agent': 'Mozilla/5.0'})
            html = resp.text
            
            # Google Analytics
            ga_matches = re.findall(r'(UA-\d+-\d+|G-[A-Z0-9]+)', html)
            if ga_matches:
                unique_ga = list(set(ga_matches))
                findings.append(f"🎯 Google Analytics IDs: {', '.join(unique_ga)} (Search on Shodan: http.html:'{unique_ga[0]}')")
            
            # reCAPTCHA Site Key
            recaptcha_matches = re.findall(r"sitekey=['\"]([a-zA-Z0-9_-]{40})['\"]", html)
            if recaptcha_matches:
                findings.append(f"🎯 reCAPTCHA Site Key: {recaptcha_matches[0]}")
        except:
            pass

        # 3. MX Record IP Leakage Check
        try:
            import subprocess
            mx_result = subprocess.run(['dig', '+short', 'MX', clean_target], capture_output=True, text=True, timeout=10)
            if mx_result.stdout:
                mx_records = mx_result.stdout.strip().split('\n')
                for mx in mx_records:
                    mx_host = mx.split(' ')[1].rstrip('.') if ' ' in mx else mx.rstrip('.')
                    a_result = subprocess.run(['dig', '+short', 'A', mx_host], capture_output=True, text=True, timeout=10)
                    mx_ips = a_result.stdout.strip().split('\n')
                    for ip in mx_ips:
                        if ip and not self._is_known_cdn_ip(ip):
                            findings.append(f"⚠️ Potential Origin Leak via MX Record: {mx_host} resolves to {ip}")
        except:
            pass


        # 4. SPF Record Leakage Check (Gold Mine)
        try:
            import subprocess
            spf_result = subprocess.run(['dig', '+short', 'TXT', clean_target], capture_output=True, text=True, timeout=10)
            if spf_result.stdout:
                # البحث عن عناوين IP مباشرة في سجل SPF
                spf_ips = re.findall(r'ip[46]:(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)', spf_result.stdout)
                if spf_ips:
                    unique_ips = list(set(spf_ips))
                    findings.append(f"🎯 Potential Origin IPs leaked in SPF Record: {', '.join(unique_ips)}")
                
                # البحث عن توجيهات a: أو include: التي قد تكشف الاستضافة
                spf_includes = re.findall(r'(?:include|a|mx):([^\s]+)', spf_result.stdout)
                if spf_includes:
                    findings.append(f"💡 SPF includes/points to: {', '.join(list(set(spf_includes))[:3])} (Check their IPs)")
        except:
            pass

        # 5. SSL Certificate Serial Number Extraction (Highly Precise)
        try:
            import subprocess
            ssl_cmd = f"echo | openssl s_client -connect {clean_target}:443 2>/dev/null | openssl x509 -noout -serial"
            ssl_result = subprocess.run(ssl_cmd, shell=True, capture_output=True, text=True, timeout=10)
            if ssl_result.stdout and "serial=" in ssl_result.stdout:
                serial = ssl_result.stdout.split("=")[1].strip()
                findings.append(f"🎯 SSL Certificate Serial: {serial}")
                findings.append(f"  [dim]💡 Search Shodan: ssl.cert.serial:{serial}[/]")
                findings.append(f"  [dim]💡 Search Censys: services.tls.certificates.leaf_data.serial_number: '{serial}'[/]")
        except:
            pass

        # عرض النتائج
        if findings:

            console.print("  [green]✓ Analysis complete. Potential leads found:[/green]")
            for finding in findings:
                console.print(f"  • {finding}")
            
            # حفظ النتائج
            with open(self.work_dir / "origin_fingerprints.txt", 'w') as f:
                f.write("\n".join(findings))
            self.state.update_phase("advanced_origin_fingerprinting", "DONE", {"count": len(findings)})
        else:
            console.print("  [yellow]⚠ No unique fingerprints or MX leaks found.[/yellow]")
            self.state.update_phase("advanced_origin_fingerprinting", "SKIPPED", {"reason": "No fingerprints found"})



    def _automated_favicon_origin_verify(self):
        console.print("[bold cyan]--- Automated Origin IP Verification (SSL & Favicon) ---[/bold cyan]")
        
        clean_target = self.target.replace('https://', '').replace('http://', '').rstrip('/')
        verified_candidates = []
        
        # 0. CRITICAL: Apex vs WWW Split DNS Check
        console.print("  [dim]Method 0: Checking for Apex vs WWW Split DNS misconfiguration...[/]")
        apex_ips = []
        www_ips = []
        try:
            import subprocess
            apex_res = subprocess.run(['dig', '+short', 'A', clean_target], capture_output=True, text=True, timeout=5)
            www_res = subprocess.run(['dig', '+short', 'A', f'www.{clean_target}'], capture_output=True, text=True, timeout=5)
            
            apex_ips = [ip.strip() for ip in apex_res.stdout.split('\n') if ip.strip()]
            www_ips = [ip.strip() for ip in www_res.stdout.split('\n') if ip.strip()]
            
            for ip in apex_ips:
                if not self._is_known_cdn_ip(ip):
                    console.print(f"  [bold green]🚨 CRITICAL FIND: Apex domain resolves to non-CDN IP: {ip}[/bold green]")
                    if not any(c.get('ip') == ip for c in verified_candidates):
                        verified_candidates.append({'ip': ip, 'status': 200, 'title': 'Apex Domain Leak', 'tech': 'Split DNS', 'confidence': 'VERY HIGH', 'source': 'Apex Resolution'})
        except Exception:
            pass

        # 1. استخراج البصمات من الملف
        ssl_serial = None
        favicon_hash = None
        fingerprint_file = self.work_dir / "origin_fingerprints.txt"
        
        if fingerprint_file.exists():
            with open(fingerprint_file, 'r') as f:
                for line in f:
                    if "SSL Certificate Serial:" in line:
                        ssl_serial = line.split("Serial:")[1].strip()
                    elif "Favicon Hash:" in line:
                        import re
                        match = re.search(r'Favicon Hash: (-?\d+)', line)
                        if match:
                            favicon_hash = match.group(1)

        # 2. البحث عبر Censys API (الأفضل للأرقام التسلسلية)
        censys_id = self.api_manager.get_key('CENSYS_API_ID')
        censys_secret = self.api_manager.get_key('CENSYS_API_SECRET')
        
        if ssl_serial and censys_id and censys_secret:
            console.print(f"  [dim]Method 1: Querying Censys for SSL Serial: {ssl_serial}...[/]")
            try:
                query = f'services.tls.certificates.leaf_data.serial_number: "{ssl_serial}"'
                url = "https://search.censys.io/api/v2/hosts/search"
                params = {"q": query, "per_page": 50}
                
                response = requests.get(url, params=params, auth=(censys_id, censys_secret), timeout=15)
                if response.status_code == 200:
                    data = response.json()
                    hits = data.get('result', {}).get('hits', [])
                    console.print(f"  [dim]  -> Found {len(hits)} hosts in Censys. Filtering CDNs...[/]")
                    
                    for hit in hits:
                        ip = hit.get('ip', '')
                        if ip and not self._is_known_cdn_ip(ip):
                            verified_candidates.append({'ip': ip, 'source': 'Censys SSL Match'})
                elif response.status_code == 401:
                    console.print("  [yellow]⚠ Censys API credentials invalid.[/yellow]")
            except Exception as e:
                console.print(f"  [yellow]⚠ Censys query failed: {str(e)[:50]}...[/yellow]")

        # 3. البحث عبر Shodan API (لبصمة الأيقونة)
        shodan_key = self.api_manager.get_key('SHODAN_API_KEY')
        if favicon_hash and shodan_key:
            console.print(f"  [dim]Method 2: Querying Shodan for Favicon Hash: {favicon_hash}...[/]")
            try:
                url = f"https://api.shodan.io/shodan/host/search?key={shodan_key}&query=http.favicon.hash:{favicon_hash}"
                response = requests.get(url, timeout=15)
                if response.status_code == 200:
                    data = response.json()
                    matches = data.get('matches', [])
                    console.print(f"  [dim]  -> Found {len(matches)} hosts in Shodan. Filtering CDNs...[/]")
                    
                    for match in matches:
                        ip = match.get('ip_str', '')
                        if ip and not self._is_known_cdn_ip(ip):
                            if not any(c['ip'] == ip for c in verified_candidates):
                                verified_candidates.append({'ip': ip, 'source': 'Shodan Favicon Match'})
                elif response.status_code in [401, 403]:
                    console.print("  [yellow]⚠ Shodan API requires paid credits or is invalid. Skipping.[/yellow]")
            except Exception as e:
                console.print(f"  [yellow]⚠ Shodan query failed: {str(e)[:50]}...[/yellow]")

        # 4. VirusTotal & AlienVault Historical Resolutions
        vt_key = self.api_manager.get_key('VIRUSTOTAL_API_KEY')
        otx_key = self.api_manager.get_key('ALIENVAULT_API_KEY')
        
        if vt_key or otx_key:
            console.print("  [dim]Method 4: Querying VirusTotal & AlienVault for historical IPs...[/]")
            
            # VirusTotal Logic
            if vt_key:
                try:
                    vt_url = f"https://www.virustotal.com/api/v3/domains/{clean_target}/resolutions"
                    headers = {"x-apikey": vt_key}
                    vt_resp = requests.get(vt_url, headers=headers, timeout=10)
                    if vt_resp.status_code == 200:
                        vt_data = vt_resp.json().get('data', [])
                        for item in vt_data:
                            ip = item.get('attributes', {}).get('ip_address', '')
                            if ip and not self._is_known_cdn_ip(ip):
                                if not any(c.get('ip') == ip for c in verified_candidates):
                                    verified_candidates.append({'ip': ip, 'source': 'VirusTotal History'})
                except Exception: pass

            # AlienVault OTX Logic
            if otx_key:
                try:
                    otx_url = f"https://otx.alienvault.com/api/v1/indicators/hostname/{clean_target}/passive_dns"
                    headers = {"X-OTX-API-KEY": otx_key}
                    otx_resp = requests.get(otx_url, headers=headers, timeout=10)
                    if otx_resp.status_code == 200:
                        otx_data = otx_resp.json().get('passive_dns', [])
                        for item in otx_data:
                            ip = item.get('address', '')
                            if ip and not self._is_known_cdn_ip(ip):
                                if not any(c.get('ip') == ip for c in verified_candidates):
                                    verified_candidates.append({'ip': ip, 'source': 'AlienVault OTX'})
                except Exception: pass

        # 4b. Certificate Transparency (crt.sh) Historical Harvesting
        console.print("  [dim]Method 4b: Querying crt.sh for historical subdomains & IPs...[/]")
        try:
            import subprocess
            # البحث عن جميع النطاقات الفرعية في سجلات الشهادات
            crt_cmd = f"curl -s 'https://crt.sh/?q=%25.{clean_target}&output=json' | jq -r '.[].name_value' | sed 's/\\*\\.//g' | sort -u"
            crt_result = subprocess.run(crt_cmd, shell=True, capture_output=True, text=True, timeout=15)
            
            if crt_result.stdout:
                historical_subs = [sub.strip() for sub in crt_result.stdout.split('\n') if sub.strip() and clean_target in sub]
                console.print(f"  [dim]  -> Found {len(historical_subs)} historical subdomains via crt.sh. Resolving...[/]")
                
                # حفظ النطاقات التاريخية في ملف مؤقت وحلها
                hist_file = self.work_dir / "crtsh_historical_subs.txt"
                with open(hist_file, 'w') as f:
                    f.write('\n'.join(historical_subs) + '\n')
                
                hist_ips_file = self.work_dir / "crtsh_resolved_ips.txt"
                resolve_cmd = f"dnsx -l {hist_file} -a -resp-only -silent | sort -u > {hist_ips_file}"
                subprocess.run(resolve_cmd, shell=True, capture_output=True, text=True)
                
                if hist_ips_file.exists() and os.path.getsize(hist_ips_file) > 10:
                    with open(hist_ips_file, 'r') as f:
                        for line in f:
                            ip = line.strip()
                            if ip and not self._is_known_cdn_ip(ip):
                                if not any(c.get('ip') == ip for c in verified_candidates):
                                    verified_candidates.append({'ip': ip, 'source': 'crt.sh Historical'})
        except Exception:
            pass

        # 5. Fallback: Local Subdomain Probing (Host Header Injection)

        if not verified_candidates:
            console.print("  [dim]Method 3: Local Subdomain IP Probing (Host Header Injection)...[/]")
            subs_file = self.work_dir / "subdomains.txt"
            if subs_file.exists() and os.path.getsize(subs_file) > 10:
                ips_file = self.work_dir / "all_resolved_ips.txt"
                resolve_cmd = f"dnsx -l {subs_file} -a -resp-only -silent | sort -u > {ips_file}"
                subprocess.run(resolve_cmd, shell=True, capture_output=True, text=True)
                
                if ips_file.exists() and os.path.getsize(ips_file) > 10:
                    with open(ips_file, 'r') as f:
                        local_clean_ips = [line.strip() for line in f if line.strip() and not self._is_known_cdn_ip(line.strip())]
                    
                    if local_clean_ips:
                        console.print(f"  [dim]  -> Probing {len(local_clean_ips)} non-CDN IPs from our subdomains...[/]")
                        local_ips_file = self.work_dir / "local_clean_ips.txt"
                        with open(local_ips_file, 'w') as f:
                            f.write('\n'.join(local_clean_ips) + '\n')
                        
                        local_results = self.work_dir / "local_origin_probe.json"
                        probe_cmd = f"cat {local_ips_file} | httpx -silent -json -H 'Host: {clean_target}' -H 'X-Forwarded-Host: {clean_target}' -H 'X-Original-URL: /' -http-version 1.1 -timeout 5 -o {local_results} 2>/dev/null || true"
                        subprocess.run(probe_cmd, shell=True, capture_output=True, text=True)
                        
                        if local_results.exists() and os.path.getsize(local_results) > 10:
                            with open(local_results, 'r', encoding='utf-8') as rf:
                                for res_line in rf:
                                    try:
                                        data = json.loads(res_line)
                                        ip = data.get('host', '')
                                        status = data.get('status_code', 0)
                                        if status in [200, 301, 302, 403, 400, 502, 503, 521]:
                                            if not any(c['ip'] == ip for c in verified_candidates):
                                                verified_candidates.append({
                                                    'ip': ip, 'status': status, 'title': data.get('title', '')[:30], 
                                                    'tech': ", ".join(data.get('tech', [])[:2]), 'source': 'Local Probe'
                                                })
                                    except: pass

        # 6. اختبار العناوين المجمعة للتأكد من أنها تستجيب كـ Origin
        final_verified = []
        if verified_candidates:
            console.print(f"  [dim]Probing {len(verified_candidates)} candidate IPs with Host header spoofing...[/]")
            test_ips_file = self.work_dir / "test_candidate_ips.txt"
            with open(test_ips_file, 'w') as f:
                f.write('\n'.join([c['ip'] for c in verified_candidates]) + '\n')
            
            test_results = self.work_dir / "test_origin_probe.json"
            probe_cmd = f"cat {test_ips_file} | httpx -silent -json -H 'Host: {clean_target}' -H 'X-Forwarded-Host: {clean_target}' -H 'X-Original-URL: /' -http-version 1.1 -timeout 5 -o {test_results} 2>/dev/null || true"
            subprocess.run(probe_cmd, shell=True, capture_output=True, text=True)
            
            if test_results.exists() and os.path.getsize(test_results) > 10:
                with open(test_results, 'r', encoding='utf-8') as rf:
                    for res_line in rf:
                        try:
                            data = json.loads(res_line)
                            ip = data.get('host', '')
                            status = data.get('status_code', 0)
                            if status in [200, 301, 302, 403, 400, 502, 503, 521]:
                                confidence = "VERY HIGH" if status in [200, 301, 302] else "HIGH" if status == 403 else "MEDIUM"
                                final_verified.append({
                                    'ip': ip, 'status': status, 'title': data.get('title', '')[:30], 
                                    'tech': ", ".join(data.get('tech', [])[:2]), 'confidence': confidence
                                })
                        except: pass

        # 7. عرض النتائج
        if final_verified:
            from rich.table import Table
            table = Table(title="🎯 VERIFIED Origin IP Candidates", show_header=True, header_style="bold green", expand=True)
            table.add_column("Origin IP", style="bold yellow", width=18)
            table.add_column("Status", style="cyan", width=8)
            table.add_column("Page Title / Tech", style="white")
            table.add_column("Confidence", style="green")
            
            final_verified.sort(key=lambda x: 1 if x['status'] in [200, 301, 302] else 2 if x['status'] == 403 else 3)
            
            for cand in final_verified[:15]:
                table.add_row(cand['ip'], str(cand['status']), f"{cand['title']} | {cand['tech']}", f"[{'green' if cand['confidence']=='VERY HIGH' else 'yellow'}]{cand['confidence']}[/]")
            
            console.print(f"  [green]✓ Found {len(final_verified)} highly probable origin IPs![/green]")
            console.print(table)
            
            best_ip = final_verified[0]['ip']
            console.print(f"\n  [bold green]🎯 MOST LIKELY ORIGIN IP: {best_ip}[/bold green]")
            console.print(f"  [dim]💡 Bypass Command: echo '{best_ip} {clean_target}' | sudo tee -a /etc/hosts[/]")
            
            with open(self.work_dir / "final_verified_origins.json", 'w') as f:
                json.dump(final_verified, f, indent=2)
            
            self.state.update_phase("automated_origin_verify", "DONE", {"count": len(final_verified)})
        else:
            console.print("  [yellow]⚠ No credible origin IPs found via automated probing.[/yellow]")
            console.print("  [dim]💡 This indicates strong security: all subdomains are properly behind the CDN, or the origin strictly rejects unknown Host headers.[/]")
            self.state.update_phase("automated_origin_verify", "SKIPPED", {"reason": "No matches found"})


    def _run_cloudfail(self):
        console.print("[bold cyan]--- Ultimate Origin IP Check: CloudFail v2 ---[/bold cyan]")
        cf_dir = Path("tools/cloudfail")
        if not cf_dir.exists():
            console.print("[yellow]⚠ CloudFail not installed. Running auto-installation...[/yellow]")
            from core.tools import install_cloudfail
            if not install_cloudfail():
                self.state.update_phase("cloudfail_verification", "FAILED", {"reason": "Installation failed"})
                return

        output_file = self.work_dir / "cloudfail_results.json"
        console.print(f"  [dim]Running passive reconnaissance via CloudFail v2...[/]")
        
        # استخدام --passive-only للسرعة والأمان، و --confirm-scope مطلوب في v2
        cmd = f"{cf_dir}/venv/bin/python -m cloudfail -t {self.target} --passive-only --output json --output-file {output_file} --confirm-scope 2>/dev/null || true"
        
        start = time.time()
        subprocess.run(cmd, shell=True, capture_output=True, text=True)
        elapsed = time.time() - start
        
        verified_candidates = []
        if output_file.exists() and os.path.getsize(output_file) > 10:
            try:
                with open(output_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                
                non_cf_ips = data.get('non_cloudflare_ips', [])
                subdomain_hits = data.get('subdomain_hits', [])
                
                # دمج النتائج وتصفيتها
                seen_ips = set()
                for item in non_cf_ips:
                    ip = item.get('ip')
                    if ip and not self._is_known_cdn_ip(ip) and ip not in seen_ips:
                        seen_ips.add(ip)
                        verified_candidates.append({
                            'ip': ip,
                            'status': 'N/A',
                            'title': f"ASN: {item.get('asn', 'Unknown')}",
                            'tech': f"Confidence: {item.get('confidence', '0')}%",
                            'confidence': 'HIGH' if int(item.get('confidence', 0)) >= 80 else 'MEDIUM'
                        })
                
                for item in subdomain_hits:
                    if not item.get('behind_cloudflare', True):
                        ip = item.get('ip')
                        host = item.get('host', '')
                        if ip and not self._is_known_cdn_ip(ip) and ip not in seen_ips:
                            seen_ips.add(ip)
                            verified_candidates.append({
                                'ip': ip,
                                'status': 'N/A',
                                'title': f"Leaked via: {host}",
                                'tech': 'Unproxied Subdomain',
                                'confidence': 'VERY HIGH'
                            })
            except Exception as e:
                console.print(f"  [yellow]⚠ Could not parse CloudFail JSON output: {e}[/yellow]")

        if verified_candidates:
            from rich.table import Table
            table = Table(title="🎯 CloudFail v2: VERIFIED Origin IPs", show_header=True, header_style="bold red", expand=True)
            table.add_column("Origin IP", style="bold yellow", width=18)
            table.add_column("Source / ASN", style="cyan")
            table.add_column("Details", style="white")
            table.add_column("Confidence", style="green")
            
            verified_candidates.sort(key=lambda x: 1 if x['confidence'] == 'VERY HIGH' else 2 if x['confidence'] == 'HIGH' else 3)
            
            for cand in verified_candidates[:10]:
                table.add_row(cand['ip'], cand['title'], cand['tech'], f"[{'green' if cand['confidence'] in ['VERY HIGH', 'HIGH'] else 'yellow'}]{cand['confidence']}[/]")
            
            console.print(f"  [green]✓ CloudFail found {len(verified_candidates)} potential origin IPs in {elapsed:.1f}s.[/green]")
            console.print(table)
            
            best_ip = verified_candidates[0]['ip']
            clean_target = self.target.replace('https://', '').replace('http://', '').rstrip('/')
            console.print(f"\n  [bold green]🎯 MOST LIKELY ORIGIN IP: {best_ip}[/bold green]")
            console.print(f"  [dim]💡 Bypass Command: echo '{best_ip} {clean_target}' | sudo tee -a /etc/hosts[/]")
            
            with open(self.work_dir / "final_cloudfail_origins.json", 'w') as f:
                json.dump(verified_candidates, f, indent=2)
            
            self.state.update_phase("cloudfail_verification", "DONE", {"count": len(verified_candidates)})
        else:
            console.print("  [yellow]⚠ CloudFail found no unproxied origin IPs. Target is well-secured.[/yellow]")
            self.state.update_phase("cloudfail_verification", "SKIPPED", {"reason": "No results"})



    def _unified_js_deep_analysis(self):
        import os
        re = __import__("re")
        json = __import__("json")
        hashlib = __import__("hashlib")
        subprocess = __import__("subprocess")
        shutil = __import__("shutil")
        from pathlib import Path
        from urllib.parse import urlparse, urljoin

        console.print("[bold cyan]=== Unified Deep JavaScript Analysis + TruffleHog ===[/bold cyan]")

        all_urls_file = self.work_dir / "all_urls.txt"
        if not all_urls_file.exists() or os.path.getsize(all_urls_file) <= 10:
            console.print("  [yellow]⚠ SKIPPED: No URLs collected.[/yellow]")
            self.state.update_phase("unified_js_analysis", "SKIPPED", {"reason": "No URLs"})
            return

        with open(all_urls_file, "r", encoding="utf-8", errors="ignore") as f:
            all_urls = list(dict.fromkeys([x.strip() for x in f if x.strip()]))

        def is_js_url(u):
            try:
                p = urlparse(u)
                return p.scheme in ("http", "https") and p.path.lower().endswith((".js", ".mjs"))
            except Exception:
                return False

        root = str(self.target).replace("https://", "").replace("http://", "").split("/")[0].lower()
        if root.startswith("www."):
            root = root[4:]

        def in_scope_url(u):
            try:
                h = urlparse(u).hostname or ""
                h = h.lower()
                return h == root or h.endswith("." + root)
            except Exception:
                return False

        js_urls = set([u for u in all_urls if is_js_url(u)])

        # High-value JS paths from the articles, added only for in-scope hosts.
        target_domains = set()
        for u in all_urls:
            if in_scope_url(u):
                p = urlparse(u)
                if p.scheme and p.netloc:
                    target_domains.add(f"{p.scheme}://{p.netloc}")

        if not target_domains:
            target_domains.add(f"https://{root}")

        high_value_paths = [
            "/config.js",
            "/env.js",
            "/sw.js",
            "/service-worker.js",
            "/registerSW.js",
            "/__/firebase/init.js",
            "/main.chunk.js",
            "/vendor.js",
            "/app.js",
            "/bundle.js",
        ]

        for domain in sorted(target_domains):
            for path in high_value_paths:
                js_urls.add(domain.rstrip("/") + path)

        js_urls = sorted(js_urls)

        console.print(f"  [dim]Queued {len(js_urls)} JS/MJS candidates. Active files will be downloaded and analyzed; dead paths auto-skipped.[/]")

        js_dir = self.work_dir / "js_files"
        js_dir.mkdir(parents=True, exist_ok=True)
        hash_map_file = js_dir / "hash_map.txt"
        hash_map_file.write_text("# MD5_HASH -> ORIGINAL_URL\n", encoding="utf-8")

        tools_dir = Path("tools/js_tools")
        lf_dir = tools_dir / "LinkFinder"
        sf_dir = tools_dir / "SecretFinder"

        # Prefer global jshunter if present, otherwise local build.
        jshunter_cmd = shutil.which("jshunter")
        jshunter_dir = tools_dir / "JShunter"
        local_jshunter = jshunter_dir / "jshunter"

        if not jshunter_cmd and local_jshunter.exists():
            jshunter_cmd = str(local_jshunter)

        if not jshunter_cmd and jshunter_dir.exists() and shutil.which("go"):
            console.print("  [dim]Building JShunter Go binary...[/]")
            build = subprocess.run(
                ["go", "build", "-o", "jshunter", "./cmd/jshunter"],
                cwd=str(jshunter_dir),
                capture_output=True,
                text=True
            )
            if build.returncode == 0 and local_jshunter.exists():
                jshunter_cmd = str(local_jshunter)

        final_endpoints = set()
        final_secrets = set()
        final_params = set()
        source_maps_found = []
        active_js_urls = []
        trufflehog_findings = []

        def looks_like_html_file(path):
            try:
                head = path.read_bytes()[:300].lstrip().lower()
                return head.startswith(b"<!doctype html") or b"<html" in head[:200]
            except Exception:
                return False

        def add_endpoint(v):
            if not isinstance(v, str):
                return
            v = v.strip()
            if not v or len(v) < 2:
                return
            bad_ext = (".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2", ".ttf", ".ico", ".webp")
            if any(v.lower().split("?")[0].endswith(ext) for ext in bad_ext):
                return
            final_endpoints.add(v)

        for js_url in js_urls:
            try:
                url_hash = hashlib.md5(js_url.encode("utf-8")).hexdigest()
                local_file = js_dir / f"{url_hash}.js"

                # Active-only download: -f skips 404/403/500, -L follows redirects.
                dl = subprocess.run(
                    ["curl", "-skLf", "--compressed", "--max-time", "15", js_url, "-o", str(local_file)],
                    capture_output=True,
                    text=True
                )

                if dl.returncode != 0 or not local_file.exists() or local_file.stat().st_size < 80:
                    try:
                        local_file.unlink(missing_ok=True)
                    except Exception:
                        pass
                    continue

                if looks_like_html_file(local_file):
                    try:
                        local_file.unlink(missing_ok=True)
                    except Exception:
                        pass
                    continue

                active_js_urls.append(js_url)
                with open(hash_map_file, "a", encoding="utf-8") as hm:
                    hm.write(f"{url_hash} -> {js_url}\n")

                js_content = local_file.read_text(encoding="utf-8", errors="ignore")

                # Source maps discovery/download.
                if "sourceMappingURL=" in js_content:
                    m = re.search(r"sourceMappingURL=([^\s*]+)", js_content)
                    if m:
                        map_ref = m.group(1).strip().strip("'\"")
                        if map_ref and not map_ref.startswith("data:"):
                            map_url = urljoin(js_url, map_ref)
                            map_hash = hashlib.md5(map_url.encode("utf-8")).hexdigest()
                            local_map = js_dir / f"{map_hash}.map"
                            mp = subprocess.run(
                                ["curl", "-skLf", "--compressed", "--max-time", "15", map_url, "-o", str(local_map)],
                                capture_output=True,
                                text=True
                            )
                            if mp.returncode == 0 and local_map.exists() and local_map.stat().st_size > 80:
                                source_maps_found.append({"js": js_url, "map": map_url, "local": str(local_map)})
                                with open(hash_map_file, "a", encoding="utf-8") as hm:
                                    hm.write(f"{map_hash} (MAP) -> {map_url}\n")

                # JShunter deep analysis.
                if jshunter_cmd:
                    try:
                        res_js = subprocess.run(
                            [
                                jshunter_cmd,
                                "-u", js_url,
                                "-ep", "-s", "-x", "-P", "-PU", "-g", "-L",
                                "-m", "-d",
                                "-j", "-q", "--no-color", "-k",
                                "-t", "3",
                                "-T", "15"
                            ],
                            capture_output=True,
                            text=True,
                            timeout=45
                        )
                        if res_js.stdout.strip():
                            try:
                                data = json.loads(res_js.stdout)

                                for item in data.get("findings", []) if isinstance(data, dict) else []:
                                    val = item.get("value") or item.get("raw") or item.get("match") or ""
                                    cat = str(item.get("category", "")).lower()
                                    rule = str(item.get("rule_id", "")).lower()
                                    text = cat + " " + rule

                                    if val:
                                        if "secret" in text or "token" in text or "key" in text:
                                            final_secrets.add(str(val))
                                        elif "param" in text:
                                            final_params.add(str(val))
                                        elif "endpoint" in text or "url" in text or "link" in text:
                                            add_endpoint(str(val))

                                for key in ("endpoints", "urls", "links"):
                                    vals = data.get(key, []) if isinstance(data, dict) else []
                                    if isinstance(vals, list):
                                        for v in vals:
                                            add_endpoint(str(v))

                                for key in ("secrets", "tokens"):
                                    vals = data.get(key, []) if isinstance(data, dict) else []
                                    if isinstance(vals, list):
                                        for v in vals:
                                            final_secrets.add(str(v))

                                vals = data.get("params", []) if isinstance(data, dict) else []
                                if isinstance(vals, list):
                                    for v in vals:
                                        final_params.add(str(v))

                            except json.JSONDecodeError:
                                pass
                    except Exception:
                        pass

                # LinkFinder endpoint extraction.
                if (lf_dir / "linkfinder.py").exists():
                    try:
                        res_lf = subprocess.run(
                            ["python3", str(lf_dir / "linkfinder.py"), "-i", js_url, "-o", "cli"],
                            capture_output=True,
                            text=True,
                            timeout=30
                        )
                        for line in res_lf.stdout.splitlines():
                            line = line.strip()
                            if line.startswith("http") or line.startswith("/"):
                                add_endpoint(line)
                    except Exception:
                        pass

                # SecretFinder extraction.
                if (sf_dir / "secretfinder.py").exists():
                    try:
                        res_sf = subprocess.run(
                            ["python3", str(sf_dir / "secretfinder.py"), "-i", js_url, "-o", "cli"],
                            capture_output=True,
                            text=True,
                            timeout=30
                        )
                        for line in res_sf.stdout.splitlines():
                            line = line.strip()
                            if line and any(k in line.lower() for k in ["key", "token", "secret", "password", "auth", "api", "aws"]):
                                final_secrets.add(line)
                    except Exception:
                        pass

            except Exception:
                continue

        # TruffleHog integrated inside the same JS stage.
        console.print("[bold cyan]--- Running TruffleHog Entropy Scan on Local JS Files ---[/bold cyan]")
        if shutil.which("trufflehog") and active_js_urls:
            th_output = self.work_dir / "trufflehog_results.json"
            try:
                th_cmd = [
                    "trufflehog",
                    "--json",
                    "--no-verification",
                    "--filter-entropy=3.0",
                    "--concurrency=4",
                    "--no-color",
                    "--no-update",
                    "--force-skip-binaries",
                    "--force-skip-archives",
                    "filesystem",
                    str(js_dir)
                ]
                with open(th_output, "w", encoding="utf-8") as out:
                    subprocess.run(
                        th_cmd,
                        stdout=out,
                        stderr=subprocess.DEVNULL,
                        text=True,
                        timeout=180
                    )

                if th_output.exists() and th_output.stat().st_size > 0:
                    seen = set()
                    with open(th_output, "r", encoding="utf-8", errors="ignore") as f:
                        for line in f:
                            line = line.strip()
                            if not line:
                                continue
                            try:
                                data = json.loads(line)
                            except json.JSONDecodeError:
                                continue

                            raw = data.get("Raw", "")
                            if not raw or len(raw) < 8 or raw in seen:
                                continue
                            seen.add(raw)

                            fs = data.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {})
                            file_path = fs.get("file", "Unknown")
                            trufflehog_findings.append({
                                "detector": data.get("DetectorName", "Unknown"),
                                "secret_snippet": raw[:90] + "..." if len(raw) > 90 else raw,
                                "file": file_path,
                                "line": fs.get("line", "N/A"),
                                "verified": data.get("Verified", False)
                            })

                if trufflehog_findings:
                    from rich.table import Table
                    console.print(f"  [red]⚠ TruffleHog found {len(trufflehog_findings)} potential high-entropy findings.[/red]")
                    table = Table(title="🔑 TruffleHog Findings", show_header=True, header_style="bold red")
                    table.add_column("Detector", style="cyan", width=18)
                    table.add_column("Snippet", style="yellow")
                    table.add_column("File", style="white", width=22)
                    table.add_column("Line", style="dim", width=6)
                    for item in trufflehog_findings[:20]:
                        table.add_row(
                            str(item["detector"]),
                            str(item["secret_snippet"]),
                            Path(str(item["file"])).name,
                            str(item["line"])
                        )
                    console.print(table)
                    console.print("  [dim]💡 Match file hash with js_files/hash_map.txt to identify the original URL.[/]")
                else:
                    console.print("  [green]✓ TruffleHog: no high-entropy secrets detected.[/green]")

            except subprocess.TimeoutExpired:
                console.print("  [yellow]⚠ TruffleHog timed out; continuing with JS results.[/yellow]")
            except Exception as e:
                console.print(f"  [yellow]⚠ TruffleHog scan skipped: {str(e)[:80]}[/yellow]")
        elif not shutil.which("trufflehog"):
            console.print("  [yellow]⚠ TruffleHog not found in PATH; skipping entropy scan.[/yellow]")
        else:
            console.print("  [yellow]⚠ No active local JS files for TruffleHog scan.[/yellow]")

        # Save unified output.
        unified_results = {
            "summary": {
                "queued_js": len(js_urls),
                "active_files": len(active_js_urls),
                "endpoints": len(final_endpoints),
                "secrets": len(final_secrets),
                "params": len(final_params),
                "source_maps": len(source_maps_found),
                "trufflehog_findings": len(trufflehog_findings)
            },
            "active_js_urls": active_js_urls,
            "source_maps": source_maps_found,
            "endpoints": sorted(final_endpoints),
            "secrets": sorted(final_secrets),
            "params": sorted(final_params),
            "trufflehog_findings": trufflehog_findings
        }

        with open(self.work_dir / "unified_js_analysis.json", "w", encoding="utf-8") as f:
            json.dump(unified_results, f, indent=2)

        from rich.panel import Panel
        summary = (
            f"Queued: {len(js_urls)} JS | Active: {len(active_js_urls)} | "
            f"Endpoints: {len(final_endpoints)} | Secrets: {len(final_secrets)} | "
            f"Params: {len(final_params)} | Maps: {len(source_maps_found)} | "
            f"TruffleHog: {len(trufflehog_findings)}"
        )
        console.print(Panel.fit(f"[bold green]Unified JS Analysis Complete[/bold green]\n{summary}", border_style="green"))

        if final_endpoints:
            from rich.table import Table
            import subprocess

            console.print("  [dim]Validating endpoints and resolving relative paths...[/]")
            
            # 1. Resolve relative paths to absolute URLs using the main target
            main_target = f"https://{root}"
            resolved_endpoints = []
            temp_check_file = self.work_dir / "endpoints_to_check.txt"
            
            with open(temp_check_file, "w", encoding="utf-8") as f:
                for ep in final_endpoints:
                    if ep.startswith("http"):
                        resolved_endpoints.append({"url": ep, "original": ep})
                        f.write(ep + "\n")
                    elif ep.startswith("/"):
                        # Resolve relative path to main target
                        abs_url = f"{main_target.rstrip('/')}{ep}"
                        resolved_endpoints.append({"url": abs_url, "original": ep})
                        f.write(abs_url + "\n")
                    else:
                        resolved_endpoints.append({"url": ep, "original": ep})
                        f.write(ep + "\n")

            # 2. Run httpx to check HTTP status codes
            status_map = {}
            if temp_check_file.exists() and temp_check_file.stat().st_size > 0:
                status_file = self.work_dir / "endpoint_statuses.txt"
                httpx_cmd = f"httpx -l {temp_check_file} -silent -status-code -mc 200,401,403,404,500,502 -o {status_file} 2>/dev/null || true"
                subprocess.run(httpx_cmd, shell=True, capture_output=True, text=True)
                
                if status_file.exists():
                    with open(status_file, "r", encoding="utf-8", errors="ignore") as f:
                        for line in f:
                            # httpx output format: https://example.com/api [200]
                            match = re.search(r'(https?://[^\s]+)\s+\[(\d+)\]', line)
                            if match:
                                url = match.group(1)
                                status = match.group(2)
                                status_map[url] = status

            # 3. Display sorted and validated results
            def endpoint_rank(x):
                xl = x["url"].lower()
                score = 0
                if any(k in xl for k in ["payment", "wallet", "balance", "order", "checkout", "transaction", "cards", "pay"]):
                    score -= 10
                if root in xl:
                    score -= 3
                if any(k in xl for k in ["w3.org", "openstreetmap", "fonts.googleapis", "cdn.jsdelivr", "unpkg.com"]):
                    score += 5
                # Boost score if it's a valid, interesting status code
                status = status_map.get(x["url"], "000")
                if status in ["200", "401", "403", "500"]:
                    score -= 5
                elif status == "404":
                    score += 5
                return score

            table_ep = Table(title="🔗 Validated API Endpoints", show_header=True, header_style="bold blue")
            table_ep.add_column("Status", style="bold", width=8)
            table_ep.add_column("Resolved URL / Path", style="white")
            
            displayed_count = 0
            for item in sorted(resolved_endpoints, key=endpoint_rank):
                if displayed_count >= 40:
                    break
                
                url = item["url"]
                status = status_map.get(url, "N/A")
                
                # Colorize status code
                if status == "200":
                    status_str = "[green]200[/]"
                elif status in ["401", "403"]:
                    status_str = "[yellow]{}[/]".format(status)
                elif status == "404":
                    status_str = "[dim]404[/]"
                elif status == "500":
                    status_str = "[red]500[/]"
                else:
                    status_str = "[dim]{}[/]".format(status)
                
                table_ep.add_row(status_str, url[:120])
                displayed_count += 1
                
            console.print(table_ep)
            console.print("  [dim]💡 Tip: Focus on [yellow]401/403[/] (Access Control/IDOR) and [green]200[/] endpoints.[/dim]")

        console.print(f"  [dim]💾 Active JS saved locally in: {js_dir} (See hash_map.txt)[/]")
        self.state.update_phase(
            "unified_js_analysis",
            "DONE",
            {
                "queued_js": len(js_urls),
                "active_files": len(active_js_urls),
                "endpoints": len(final_endpoints),
                "secrets": len(final_secrets),
                "params": len(final_params),
                "maps": len(source_maps_found),
                "trufflehog_findings": len(trufflehog_findings)
            }
        )

    def _verify_trufflehog_secrets(self):
        import os, json, requests, re
        from rich.table import Table
        from rich.panel import Panel
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        console.print("[bold cyan]=== Secret Verification & Exploitation Reference ===[/bold cyan]")
        
        th_output = self.work_dir / "trufflehog_results.json"
        if not th_output.exists() or os.path.getsize(th_output) <= 10:
            console.print("  [green]✓ No TruffleHog findings to verify.[/green]")
            self.state.update_phase("secret_verification", "SKIPPED", {"reason": "No findings"})
            return

        console.print("  [dim]Analyzing and safely verifying detected secrets...[/]")
        
        verified_results = []
        
        # قواعد التعرف على المفاتيح وروابط الاستغلال المرجعية
        key_patterns = {
            "aws_access_key": {
                "regex": r"AKIA[0-9A-Z]{16}",
                "verify_url": "https://sts.amazonaws.com/", # Requires AWS CLI in real scenario, we'll flag it
                "risk": "CRITICAL",
                "exploit_ref": "https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Cloud%20-%20AWS%20Pentest.md"
            },
            "stripe_secret_key": {
                "regex": r"sk_live_[0-9a-zA-Z]{24,}",
                "verify_url": "https://api.stripe.com/v1/charges",
                "risk": "CRITICAL",
                "exploit_ref": "https://github.com/streaak/keyhacks#stripe"
            },
            "box_token": {
                "regex": r"^[a-zA-Z0-9]{32,}$", # Generic for Box or similar hex tokens
                "verify_url": "https://api.box.com/2.0/users/me",
                "risk": "HIGH",
                "exploit_ref": "https://github.com/streaak/keyhacks#box"
            },
            "generic_hex_hash": {
                "regex": r"^[a-f0-9]{32}$",
                "verify_url": None,
                "risk": "LOW (Likely False Positive)",
                "exploit_ref": "Likely a file revision hash (e.g., Webpack/Workbox) or MD5. Not a usable API key."
            }
        }

        with open(th_output, 'r', encoding='utf-8') as f:
            for line in f:
                if not line.strip(): continue
                try:
                    data = json.loads(line)
                    raw_secret = data.get("Raw", "").strip()
                    detector = data.get("DetectorName", "Unknown")
                    file_path = data.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {}).get("file", "Unknown").split("/")[-1]
                    
                    if not raw_secret or len(raw_secret) < 8:
                        continue

                    # تصنيف المفتاح
                    key_type = "Unknown"
                    risk = "UNKNOWN"
                    exploit_ref = "Manual analysis required."
                    is_valid = False
                    note = ""

                    for k_type, info in key_patterns.items():
                        if re.search(info["regex"], raw_secret, re.IGNORECASE):
                            key_type = k_type.replace("_", " ").title()
                            risk = info["risk"]
                            exploit_ref = info["exploit_ref"]
                            
                            # محاولة تحقق آمنة (Read-Only) للمفاتيح المعروفة
                            if k_type == "box_token" and info["verify_url"]:
                                try:
                                    # محاولة بسيطة للتحقق من توكن Box
                                    headers = {"Authorization": f"Bearer {raw_secret}", "User-Agent": "Mozilla/5.0"}
                                    r = requests.get(info["verify_url"], headers=headers, timeout=5, verify=False)
                                    if r.status_code == 200:
                                        is_valid = True
                                        note = "✅ Token is VALID and active!"
                                    elif r.status_code == 401:
                                        is_valid = False
                                        note = "❌ Token is invalid or expired (401 Unauthorized)."
                                    else:
                                        note = f"⚠️ Unexpected response: {r.status_code}"
                                except Exception:
                                    note = "⚠️ Verification request failed (Network/Timeout)."
                            
                            elif k_type == "generic_hex_hash":
                                is_valid = False
                                note = "ℹ️ Matches 32-char hex pattern. 99% chance this is a file hash (like the Workbox revision we saw), not an exploitable key."
                            
                            break # توقف عند أول تطابق

                    verified_results.append({
                        "detector": detector,
                        "secret_snippet": raw_secret[:40] + "..." if len(raw_secret) > 40 else raw_secret,
                        "file": file_path,
                        "key_type": key_type,
                        "is_valid": is_valid,
                        "risk": risk,
                        "note": note,
                        "exploit_ref": exploit_ref
                    })
                except json.JSONDecodeError:
                    continue

        # عرض النتائج
        if verified_results:
            table = Table(title="🔑 Secret Verification Report", show_header=True, header_style="bold magenta")
            table.add_column("Type", style="cyan", width=18)
            table.add_column("Snippet", style="yellow", width=35)
            table.add_column("Valid?", style="bold", width=8)
            table.add_column("Risk", style="bold", width=10)
            table.add_column("Note / Exploit Reference", style="dim")

            for res in verified_results:
                valid_str = "[green]YES[/]" if res["is_valid"] else "[red]NO[/]" if res["key_type"] != "Generic Hex Hash" else "[dim]N/A[/]"
                
                # تلوين الخطورة
                if "CRITICAL" in res["risk"]:
                    risk_str = "[bold red]CRITICAL[/]"
                elif "HIGH" in res["risk"]:
                    risk_str = "[red]HIGH[/]"
                elif "LOW" in res["risk"]:
                    risk_str = "[green]LOW[/]"
                else:
                    risk_str = "[yellow]UNKNOWN[/]"

                display_note = res["note"]
                if res["exploit_ref"].startswith("http"):
                    display_note += f"\n[dim]🔗 Ref: {res['exploit_ref']}[/]"
                else:
                    display_note += f"\n[dim]📌 {res['exploit_ref']}[/]"

                table.add_row(
                    res["key_type"],
                    res["secret_snippet"],
                    valid_str,
                    risk_str,
                    display_note
                )
            
            console.print(table)
            
            # ملخص نهائي
            valid_count = sum(1 for r in verified_results if r["is_valid"])
            if valid_count > 0:
                console.print(Panel.fit(
                    f"[bold red]⚠️ ACTION REQUIRED: {valid_count} valid secret(s) detected![/bold red]\n"
                    "Immediately test the provided exploitation references manually using Burp Suite or CLI.\n"
                    "Do NOT exploit destructively. Stick to read-only verification (e.g., listing S3 buckets, getting user info).",
                    border_style="red"
                ))
            else:
                console.print("  [green]✓ Verification Complete: No valid, exploitable secrets found. Findings are likely false positives (e.g., file hashes).[/green]")
        else:
            console.print("  [yellow]⚠ No secrets found to verify.[/yellow]")

        self.state.update_phase("secret_verification", "DONE", {"verified": len(verified_results)})


    def _subdomain_takeover_scan(self):
        import os, json, subprocess
        from urllib.parse import urlparse
        from rich.table import Table
        from rich.panel import Panel
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        console.print("[bold cyan]=== Subdomain Takeover Scanner (Nuclei + Built-in) ===[/bold cyan]")
        console.print("  [dim]Scanning for dangling CNAME records using Nuclei and advanced built-in detection...[/dim]")

        # 1. استخراج النطاقات الفرعية
        all_urls_file = self.work_dir / "all_urls.txt"
        if not all_urls_file.exists():
            console.print("  [yellow]⚠ SKIPPED: No URLs collected to extract subdomains from.[/yellow]")
            self.state.update_phase("takeover_scan", "SKIPPED", {"reason": "No URLs"})
            return

        with open(all_urls_file, 'r', encoding='utf-8', errors='ignore') as f:
            urls = [line.strip() for line in f if line.strip()]

        subdomains = set()
        for url in urls:
            try:
                parsed = urlparse(url)
                if parsed.netloc:
                    subdomains.add(parsed.netloc)
            except:
                pass
        
        subdomains = sorted(list(subdomains))
        console.print(f"  [dim]Extracted {len(subdomains)} unique subdomains for takeover analysis.[/dim]")

        subs_file = self.work_dir / "takeover_targets.txt"
        with open(subs_file, 'w') as f:
            f.write('\n'.join(subdomains) + '\n')

        findings = []
        tools_used = []

        # ============================================
        # المرحلة 1: فحص باستخدام Nuclei (الأكثر موثوقية)
        # ============================================
        console.print("  [dim]🔧 Phase 1: Running Nuclei takeover templates...[/dim]")
        if subprocess.run(["which", "nuclei"], capture_output=True).returncode == 0:
            try:
                # تحديث القوالب بصمت
                subprocess.run(["nuclei", "-update-templates"], capture_output=True, text=True, timeout=60)
                
                nuclei_output = self.work_dir / "nuclei_takeover_results.txt"
                res = subprocess.run(
                    ["nuclei", "-l", str(subs_file), "-tags", "takeover", "-silent", "-o", str(nuclei_output)],
                    capture_output=True, text=True, timeout=300
                )
                
                if nuclei_output.exists() and os.path.getsize(nuclei_output) > 0:
                    with open(nuclei_output, 'r', encoding='utf-8', errors='ignore') as f:
                        for line in f:
                            if "[takeover]" in line.lower():
                                parts = line.strip().split(" ")
                                if len(parts) >= 2:
                                    url = parts[0]
                                    service = "Unknown"
                                    for part in parts[1:]:
                                        if "[" in part and "]" in part:
                                            service = part.strip("[]")
                                            break
                                    
                                    if not any(f["subdomain"] == url for f in findings):
                                        findings.append({
                                            "subdomain": url,
                                            "service": service,
                                            "status": "VULNERABLE",
                                            "tool": "nuclei",
                                            "reference": "https://github.com/projectdiscovery/nuclei-templates"
                                        })
                    tools_used.append("nuclei")
                    console.print(f"  [green]✓ Nuclei scan complete. Found {len(findings)} potential takeovers.[/green]")
                else:
                    console.print("  [dim]ℹ Nuclei found no vulnerable subdomains.[/dim]")
            except Exception as e:
                console.print(f"  [yellow]⚠ Nuclei execution error: {str(e)[:80]}[/yellow]")
        else:
            console.print("  [yellow]⚠ Nuclei not found. Skipping to built-in fallback.[/yellow]")

        # ============================================
        # المرحلة 2: الفحص المدمج المتقدم (Fallback)
        # ============================================
        console.print("  [dim]🔄 Phase 2: Running advanced built-in takeover detection...[/dim]")
        
        takeover_fingerprints = {
            "github.io": {"fingerprint": "There isn't a GitHub Pages site here", "ref": "https://github.com/EdOverflow/can-i-take-over-xyz#github-pages"},
            "herokuapp.com": {"fingerprint": "No such app", "ref": "https://github.com/EdOverflow/can-i-take-over-xyz#heroku"},
            "s3.amazonaws.com": {"fingerprint": "NoSuchBucket", "ref": "https://github.com/EdOverflow/can-i-take-over-xyz#amazon-s3"},
            "azurewebsites.net": {"fingerprint": "404 Web Site not found", "ref": "https://github.com/EdOverflow/can-i-take-over-xyz#azure"},
            "vercel-dns.com": {"fingerprint": "404: NOT_FOUND", "ref": "https://github.com/EdOverflow/can-i-take-over-xyz#vercel"},
            "shopify.com": {"fingerprint": "Sorry, this shop is currently unavailable", "ref": "https://github.com/EdOverflow/can-i-take-over-xyz#shopify"},
            "firstpromoter.com": {"fingerprint": "The page you were looking for doesn't exist", "ref": "https://github.com/EdOverflow/can-i-take-over-xyz"},
            "pantheon.io": {"fingerprint": "The site you were looking for could not be found", "ref": "https://github.com/EdOverflow/can-i-take-over-xyz#pantheon"},
            "ghost.io": {"fingerprint": "The thing you were looking for is no longer here", "ref": "https://github.com/EdOverflow/can-i-take-over-xyz#ghost"},
        }

        import requests
        checked_subs = set(f["subdomain"] for f in findings)
        
        for sub in subdomains:
            if sub in checked_subs:
                continue
                
            try:
                dig_res = subprocess.run(["dig", sub, "CNAME", "+short"], capture_output=True, text=True, timeout=5)
                cname = dig_res.stdout.strip().rstrip('.')
                if not cname:
                    continue

                matched_service = None
                for service, info in takeover_fingerprints.items():
                    if service in cname.lower():
                        matched_service = service
                        break
                
                if not matched_service:
                    continue

                for scheme in ["http", "https"]:
                    try:
                        url_to_check = f"{scheme}://{sub}"
                        r = requests.get(url_to_check, timeout=5, verify=False, allow_redirects=True, headers={"User-Agent": "Mozilla/5.0"})
                        if takeover_fingerprints[matched_service]["fingerprint"].lower() in r.text.lower():
                            findings.append({
                                "subdomain": url_to_check,
                                "cname": cname,
                                "service": matched_service.replace(".com", "").replace(".net", "").title(),
                                "status": "VULNERABLE",
                                "tool": "built-in",
                                "reference": takeover_fingerprints[matched_service]["ref"]
                            })
                            break
                    except:
                        continue
            except:
                continue
        
        if len(findings) > len([f for f in findings if f["tool"] == "nuclei"]):
            tools_used.append("built-in")

        # ============================================
        # عرض النتائج
        # ============================================
        if findings:
            console.print(Panel.fit(
                f"[bold red]⚠️ Found {len(findings)} Potential Subdomain Takeover(s)![/bold red]\n"
                f"Tools used: {', '.join(tools_used)}",
                border_style="red"
            ))
            
            table = Table(title="🎯 Subdomain Takeover Findings", show_header=True, header_style="bold red")
            table.add_column("Subdomain", style="cyan", width=35)
            table.add_column("Service / CNAME", style="yellow", width=30)
            table.add_column("Tool", style="magenta", width=10)
            table.add_column("Reference", style="dim")

            for item in findings:
                table.add_row(
                    item["subdomain"],
                    item.get("service", item.get("cname", "Unknown")),
                    item["tool"],
                    item["reference"][:50]
                )
            
            console.print(table)
            console.print("  [dim]💡 Next Step: Attempt to register/claim the resource on the identified service to prove control.[/dim]")
        else:
            console.print("  [green]✓ Scan Complete: No dangling CNAMEs with known takeover fingerprints detected.[/green]")

        results_file = self.work_dir / "takeover_findings.json"
        with open(results_file, 'w', encoding='utf-8') as f:
            json.dump(findings, f, indent=2, ensure_ascii=False)
        
        console.print(f"  [dim]💾 Results saved to: {results_file}[/dim]")
        self.state.update_phase("takeover_scan", "DONE", {"findings": len(findings), "tools": tools_used})


    def _cloud_bucket_scan(self):
        import os, json, requests, re
        import urllib3
        from rich.table import Table
        from rich.panel import Panel
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        console.print("[bold cyan]=== Advanced Cloud Storage & Bucket Scanner ===[/bold cyan]")
        console.print("  [dim]Scanning for misconfigured AWS S3, GCS, Azure Blobs, Firebase, and leaked SAS tokens...[/dim]")

        target_str = str(self.target).strip().replace("https://", "").replace("http://", "").split("/")[0].lower()
        if target_str.startswith("www."):
            target_str = target_str[4:]
        
        findings = []
        session = requests.Session()
        session.headers.update({"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"})

        # ============================================
        # 1. توليد أسماء Buckets ذكية (Permutations)
        # ============================================
        console.print("  [dim]🔍 Generating smart bucket name permutations...[/dim]")
        base_name = target_str.replace(".", "-").replace("_", "-")
        base_clean = target_str.split(".")[0]
        
        prefixes = ["", "dev-", "prod-", "staging-", "test-", "backup-", "assets-", "data-", "logs-", "uploads-", "private-", "config-"]
        suffixes = ["", "-bucket", "-storage", "-files", "-data", "-assets", "-backup", "-logs", "-uploads", "-prod", "-dev", "-app", "-web"]
        
        bucket_candidates = set()
        for p in prefixes:
            for s in suffixes:
                bucket_candidates.add(f"{p}{base_name}{s}")
                bucket_candidates.add(f"{p}{base_clean}{s}")
        
        bucket_candidates.discard("")
        bucket_list = list(bucket_candidates)[:100] # حد أقصى للأداء
        console.print(f"  [dim]Generated {len(bucket_list)} candidate names.[/dim]")

        # ============================================
        # 2. فحص AWS S3 (محاكاة --no-sign-request)
        # ============================================
        console.print("  [dim]☁️ Scanning AWS S3 buckets...[/dim]")
        for bucket in bucket_list:
            try:
                url = f"https://{bucket}.s3.amazonaws.com/?list-type=2"
                r = session.get(url, timeout=5, verify=False)
                if r.status_code == 200 and "<ListBucketResult>" in r.text:
                    findings.append({
                        "provider": "AWS S3",
                        "resource": bucket,
                        "status": "PUBLIC LISTING",
                        "risk": "CRITICAL",
                        "note": "Bucket allows unauthenticated object listing."
                    })
                elif r.status_code == 200 and "AccessDenied" not in r.text:
                    findings.append({
                        "provider": "AWS S3",
                        "resource": bucket,
                        "status": "PUBLIC (200 OK)",
                        "risk": "HIGH",
                        "note": "Bucket exists and is publicly accessible."
                    })
            except Exception:
                continue

        # ============================================
        # 3. فحص Google Cloud Storage (GCS JSON API)
        # ============================================
        console.print("  [dim]☁️ Scanning Google Cloud Storage (GCS)...[/dim]")
        for bucket in bucket_list:
            try:
                url = f"https://storage.googleapis.com/storage/v1/b/{bucket}/o"
                r = session.get(url, timeout=5, verify=False)
                if r.status_code == 200 and "items" in r.text:
                    findings.append({
                        "provider": "Google Cloud Storage",
                        "resource": bucket,
                        "status": "PUBLIC LISTING (allUsers)",
                        "risk": "CRITICAL",
                        "note": "GCS bucket allows storage.objects.list to allUsers."
                    })
            except Exception:
                continue

        # ============================================
        # 4. فحص Azure Blob Storage (Container Listing)
        # ============================================
        console.print("  [dim]☁️ Scanning Azure Blob Storage containers...[/dim]")
        azure_accounts = [base_clean.replace("-", ""), f"{base_clean}prod", f"{base_clean}dev"]
        containers = ["assets", "images", "files", "documents", "backups", "logs", "uploads", "data", "config", "private", "public"]
        
        for account in azure_accounts:
            for container in containers:
                try:
                    url = f"https://{account}.blob.core.windows.net/{container}?restype=container&comp=list"
                    r = session.get(url, timeout=5, verify=False)
                    if r.status_code == 200 and "<?xml" in r.text and "<EnumerationResults>" in r.text:
                        findings.append({
                            "provider": "Azure Blob Storage",
                            "resource": f"{account}/{container}",
                            "status": "PUBLIC CONTAINER LISTING",
                            "risk": "CRITICAL",
                            "note": "Azure container allows anonymous blob listing."
                        })
                except Exception:
                    continue

        # ============================================
        # 5. فحص Firebase Realtime Databases
        # ============================================
        console.print("  [dim]🔥 Scanning Firebase Realtime Databases...[/dim]")
        fb_projects = [base_clean, base_name.replace("-", ""), f"{base_clean}-default-rtdb"]
        for proj in fb_projects:
            try:
                url = f"https://{proj}.firebaseio.com/.json?shallow=true"
                r = session.get(url, timeout=5, verify=False)
                if r.status_code == 200 and r.text not in ["null", '{"error":"Permission denied"}', '{"error": "Permission denied"}']:
                    findings.append({
                        "provider": "Firebase Realtime DB",
                        "resource": f"{proj}.firebaseio.com",
                        "status": "PUBLIC READ ACCESS",
                        "risk": "CRITICAL",
                        "note": "Database rules allow public read (shallow=true confirmed)."
                    })
            except Exception:
                continue

        # ============================================
        # 6. البحث عن SAS Tokens مسربة في ملفات JS المحلية
        # ============================================
        console.print("  [dim]🔍 Scanning local JS files for leaked Azure SAS Tokens...[/dim]")
        js_dir = self.work_dir / "js_files"
        if js_dir.exists():
            # نمط مطابقة لسلاسل SAS Token كما ورد في المقالات
            sas_pattern = re.compile(r'https?://[a-zA-Z0-9]+\.blob\.core\.windows\.net/[^\s"\'<>]+\?sv=[^\s"\'<>]+', re.IGNORECASE)
            
            for js_file in js_dir.glob("*.js"):
                try:
                    with open(js_file, 'r', encoding='utf-8', errors='ignore') as f:
                        content_js = f.read()
                    
                    matches = sas_pattern.findall(content_js)
                    for match in list(set(matches)): # إزالة التكرار
                        sp_match = re.search(r'sp=([a-z]+)', match)
                        perms = sp_match.group(1) if sp_match else "unknown"
                        
                        risk = "CRITICAL" if any(p in perms for p in ['w', 'd', 'l', 'c']) else "HIGH"
                        perm_desc = []
                        if 'r' in perms: perm_desc.append("Read")
                        if 'w' in perms: perm_desc.append("Write")
                        if 'd' in perms: perm_desc.append("Delete")
                        if 'l' in perms: perm_desc.append("List")
                        
                        findings.append({
                            "provider": "Azure SAS Token (Leaked in JS)",
                            "resource": match.split('?')[0].split('/')[-2] if '/' in match else "unknown",
                            "status": f"LEAKED (sp={perms})",
                            "risk": risk,
                            "note": f"Permissions: {', '.join(perm_desc) if perm_desc else perms}. Full URL saved in JSON."
                        })
                except Exception:
                    continue

        # ============================================
        # عرض النتائج
        # ============================================
        if findings:
            risk_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
            findings.sort(key=lambda x: risk_order.get(x["risk"], 99))
            
            critical = len([f for f in findings if f["risk"] == "CRITICAL"])
            high = len([f for f in findings if f["risk"] == "HIGH"])
            
            console.print(Panel.fit(
                f"[bold]📊 Cloud Storage Scan Summary[/bold]\n"
                f"[red]CRITICAL:[/] {critical} | [yellow]HIGH:[/] {high}",
                border_style="cyan"
            ))
            
            table = Table(title="☁️ Cloud Misconfiguration Findings", show_header=True, header_style="bold red")
            table.add_column("Provider", style="cyan", width=22)
            table.add_column("Resource / Bucket", style="white", width=30)
            table.add_column("Status", style="yellow", width=25)
            table.add_column("Risk", style="bold", width=10)
            table.add_column("Note", style="dim")
            
            for f in findings[:25]:
                risk_str = "[bold red]CRITICAL[/]" if f["risk"] == "CRITICAL" else "[red]HIGH[/]"
                table.add_row(f["provider"], f["resource"][:30], f["status"][:25], risk_str, f["note"][:50])
            
            console.print(table)
            
            if critical > 0:
                console.print(Panel.fit(
                    "[bold red]⚠️ CRITICAL Misconfigurations Found![/bold red]\n"
                    "• AWS: Verify with `aws s3 ls s3://<bucket> --no-sign-request`\n"
                    "• GCS: Verify with `curl https://storage.googleapis.com/storage/v1/b/<bucket>/o`\n"
                    "• Azure: Use leaked SAS tokens with `az storage blob list`\n"
                    "• Firebase: Visit the URL in browser to verify data exposure.",
                    border_style="red"
                ))
        else:
            console.print("  [green]✓ Cloud Storage Scan Complete: No exposed buckets or leaked tokens detected.[/green]")

        # حفظ النتائج
        results_file = self.work_dir / "cloud_bucket_findings.json"
        with open(results_file, 'w', encoding='utf-8') as f:
            json.dump(findings, f, indent=2, ensure_ascii=False)
        
        console.print(f"  [dim]💾 Results saved to: {results_file}[/dim]")
        self.state.update_phase("cloud_bucket_scan", "DONE", {"findings": len(findings)})


    def _collect_urls(self):
        console.print("[bold cyan]--- Collecting URLs (Optimized Passive Mode) ---[/bold cyan]")
        alive_file = self.work_dir / "alive.txt"
        if not alive_file.exists() or os.path.getsize(alive_file) <= 10:
            console.print("  [yellow]⚠ SKIPPED: No alive targets found.[/yellow]")
            return
        console.print("  [dim]Extracting and cleaning domains to prevent API rate-limiting...[/]")
        domains_file = self.work_dir / "domains_only.txt"
        extract_cmd = f"cat {alive_file} | sed 's/^[ \t]*//;s/[ \t]*$//' | grep -v '^$' | sort -u > {domains_file}"
        subprocess.run(extract_cmd, shell=True, check=False)
        
        gau_out = self.work_dir / "gau.txt"
        # الاعتماد على API Keys المضافة بدلاً من البروكسيات المجانية التي تسبب حظراً صامتاً
        cmd_gau = f"timeout 180s bash -c 'cat {domains_file} | gau --threads 3 --retries 1 --timeout 15 --blacklist png,jpg,gif,css,js,ico,svg,woff,woff2,ttf,eot > {gau_out} 2>/dev/null' || true"
        self._run_cmd(cmd_gau, str(gau_out), "url_collection (gau)")
        
        wb_out = self.work_dir / "wayback.txt"
        cmd_wb = f"cat {domains_file} | xargs -n 1 -P 2 -I {{}} sh -c 'timeout 15s waybackurls {{}}' > {wb_out} 2>/dev/null || true"
        self._run_cmd(cmd_wb, str(wb_out), "url_collection (waybackurls)")
        
        wm_out = self.work_dir / "waymore.txt"
        # waymore سيستخدم تلقائياً مفاتيح API (URLSCAN, VIRUSTOTAL) من config.yml
        cmd_wm = f"timeout 180s bash -c 'waymore -i {domains_file} -mode U -p 1 -lcc 3 --providers wayback,commoncrawl,urlscan -ow 2>/dev/null' || true"
        self._run_cmd(cmd_wm, str(wm_out), "url_collection (waymore)")
        
        merged_urls = self.work_dir / "urls.txt"
        clean_regex = r'\.(jpg|jpeg|png|gif|svg|ico|webp|bmp|mp4|avi|mov|wmv|flv|webm|mkv|mp3|wav|ogg|css|woff|woff2|ttf|eot|otf)(\?|$)'
        merge_cmd = f"cat {gau_out} {wb_out} {wm_out} 2>/dev/null | grep -ivE '{clean_regex}' | sort -u | uro > {merged_urls} 2>/dev/null || true"
        subprocess.run(merge_cmd, shell=True, check=False)
        if os.path.exists(merged_urls) and os.path.getsize(merged_urls) > 10:
            with open(merged_urls, 'r') as f: lines = len([line for line in f if line.strip()])
            console.print(f"\n  [green]✓ Total unique URLs collected (passive + uro): {lines}[/green]")
        else:
            console.print(f"\n  [yellow]⚠ Passive collection yielded 0 results.[/yellow]")

    def _crawl(self):
        console.print("[bold cyan]--- Deep Active Crawling ---[/bold cyan]")
        alive_file = self.work_dir / "alive.txt"
        if not alive_file.exists() or os.path.getsize(alive_file) <= 10:
            console.print("  [yellow]⚠ SKIPPED: No alive targets found.[/yellow]")
            return
        katana_out = self.work_dir / "katana.txt"
        delay_int = max(1, int(float((self.waf_profile or {}).get('delay', 0))))
        cmd = f"cat {alive_file} | katana -jc -d 3 -delay {delay_int} -silent > {katana_out} 2>/dev/null || true"
        self._run_cmd(cmd, str(katana_out), "katana_crawl")

    def _find_sensitive(self):
        urls_file = self.work_dir / "urls.txt"
        katana_file = self.work_dir / "katana.txt"
        output = self.work_dir / "sensitive.txt"
        all_urls = self.work_dir / "all_urls.txt"
        subprocess.run(f"cat {urls_file} {katana_file} 2>/dev/null | sort -u > {all_urls}", shell=True, check=False)
        if not all_urls.exists() or os.path.getsize(all_urls) <= 10:
            console.print("  [yellow]⚠ SKIPPED: No URLs found.[/yellow]")
            return
        sensitive_regex = r'\.(env|env\.local|env\.dev|env\.prod|bak|backup|old|sql|sqlite|db|dump|log|txt|csv|xml|json|yml|yaml|ini|cfg|config|key|pem|pub|rsa|sh|bash|git|gitignore|gitconfig|svn)(\?|$)'
        exclude_regex = r'(sitemap|robots|feed|rss|well-known|content/|news/|\.css$|\.js$|\.png$|\.jpg$|\.svg$|\.ico$)'
        cmd = f"grep -iE '{sensitive_regex}' {all_urls} | grep -ivE '{exclude_regex}' | sort -u > {output} || true"
        self._run_cmd(cmd, str(output), "sensitive_files (advanced passive)")
