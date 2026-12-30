import datetime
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
from rich.table import Table
import urllib.parse
import urllib.request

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
        """Helper function"""
        try:
            self._load_state()
            self._start_internet_monitor()
            self._wait_for_internet()

            if not self._should_skip("_enumerate_subdomains", " Enumerate Subdomains"):
                self._wait_for_internet()
                self._enumerate_subdomains()
                self._mark_phase_done("_enumerate_subdomains")
                self._save_state()
            if not self._should_skip("_early_waf_detect", " Early WAF Detect"):
                self._wait_for_internet()
                self._early_waf_detect()
                self._mark_phase_done("_early_waf_detect")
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

            if not self._should_skip("_generate_smart_wordlists", " Generate Smart Wordlists"):
                self._wait_for_internet()
                self._generate_smart_wordlists()
                self._mark_phase_done("_generate_smart_wordlists")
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

    def _run_cmd(self, cmd=None, output_file=None, phase_name=None):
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
                            # console.print(f"  [yellow]⚠ Completed in {elapsed:.1f}s, but found 0 items. (Empty file cleaned up)[/yellow]")  # Silenced noisy output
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
                        pass  # Silenced for concise output
                        # console.print(Panel(snippet, title=f"Preview: {phase_name}", border_style="green", expand=False))  # Silenced Preview box
                        self.state.update_phase(phase_name, "DONE", {"output": output_file, "count": lines_count})
                        return True
                    else:
                        # console.print(f"  [yellow]⚠ Completed in {elapsed:.1f}s, but found 0 items (No output file generated).[/yellow]")  # Silenced 0 items warning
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
            # console.print(f"  [dim]↳ waymore contributed {waymore_count} unique subdomains after filtering.[/]")  # Silenced for clean output
        if temp_files:
            merge_cmd = f"cat {' '.join(str(f) for f in temp_files)} 2>/dev/null | sort -u > {output}"
            subprocess.run(merge_cmd, shell=True, check=False)

        # Clean, unified summary for the entire stage
        if os.path.exists(output) and os.path.getsize(output) > 10:
            with open(output, 'r') as f:
                lines_count = len([line for line in f if line.strip()])
            pass  # Silenced for concise output
        else:
            console.print(f"\n⚠️ Subdomain Enumeration Stage Complete: [yellow]0[/yellow] unique subdomains found.\n")
            if not os.path.exists(output):
                Path(output).touch()

    def _classify_waf_severity(self) -> str:
        waf_profile = getattr(self, 'waf_profile', None) or {}
        waf_type = waf_profile.get('waf_type', 'unknown').lower()
        strict_keywords = ['cloudflare', 'akamai', 'imperva', 'incapsula', 'sucuri', 'aws waf', 'aws cloudfront', 'azure front door', 'fastly', 'stackpath', 'keycdn', 'cdn', 'ddos', 'bot']
        moderate_keywords = ['modsecurity', 'f5', 'big-ip', 'barracuda', 'fortiweb', 'sonicwall', 'denyall', 'comodo', 'waf', 'firewall', 'custom']
        if any(k in waf_type for k in strict_keywords): return 'strict'
        if any(k in waf_type for k in moderate_keywords): return 'moderate'
        if waf_type not in ['unknown', 'none', '']: return 'moderate'
        return 'fast'

    def _early_waf_detect(self):
        console.print("[bold cyan]--- Early WAF Detection ---[/bold cyan]")
        waf_file = self.work_dir / "waf_early.txt"
        console.print("  [dim]Scanning main target for WAF fingerprints...[/]")

        # Layer 1: wafw00f
        cmd_waf = f"wafw00f -a -r http://{self.target} -o {waf_file} 2>/dev/null || true"
        subprocess.run(cmd_waf, shell=True, capture_output=True, text=True, check=False)

        detected_waf = "none"
        confidence = "low"

        if os.path.exists(waf_file) and os.path.getsize(waf_file) > 10:
            with open(waf_file, 'r', encoding='utf-8', errors='ignore') as f:
                waf_text = f.read().lower()
                if 'cloudflare' in waf_text: detected_waf, confidence = "cloudflare", "high"
                elif 'akamai' in waf_text: detected_waf, confidence = "akamai", "high"
                elif 'sucuri' in waf_text: detected_waf, confidence = "sucuri", "high"
                elif 'imperva' in waf_text or 'incapsula' in waf_text: detected_waf, confidence = "imperva", "high"
                elif 'none' not in waf_text and 'generic' not in waf_text: detected_waf, confidence = "custom/unknown", "medium"

        # Layer 2: Header Fallback
        if detected_waf == "none":
            header_file = self.work_dir / "headers_early.txt"
            cmd_headers = f"httpx -silent -u http://{self.target} -include-response-header -json | grep -iE 'cf-ray|x-sucuri-id|x-amz-cf-id|server:.*cloudflare|akamai' > {header_file} 2>/dev/null || true"
            subprocess.run(cmd_headers, shell=True, capture_output=True, text=True, check=False)
            if os.path.exists(header_file) and os.path.getsize(header_file) > 10:
                with open(header_file, 'r', encoding='utf-8', errors='ignore') as f:
                    h_text = f.read().lower()
                    if 'cf-ray' in h_text or 'server: cloudflare' in h_text: detected_waf, confidence = "cloudflare", "high"
                    elif 'x-sucuri-id' in h_text: detected_waf, confidence = "sucuri", "high"
                    elif 'x-amz-cf-id' in h_text: detected_waf, confidence = "aws cloudfront", "high"
                    elif 'akamai' in h_text: detected_waf, confidence = "akamai", "high"

        self.waf_profile = {"waf_type": detected_waf, "confidence": confidence}
        if detected_waf != "none":
            console.print(f"  [bold red]🛡️ WAF/CDN Detected: {detected_waf.upper()} (Confidence: {confidence})[/bold red]")
        else:
            console.print(f"  [green]✓ No WAF/CDN detected on main target.[/green]")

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
        # Smart WAF-based probing configuration
        severity = self._classify_waf_severity()

        if severity == 'strict':
            rl, threads, ports, timeout = 10, 20, "80,443", 15
            extra_args = "-random-agent"
            console.print("  [yellow]⚠ Strict WAF/CDN detected. Switching to stealth mode...[/yellow]")
        elif severity == 'moderate':
            rl, threads, ports, timeout = 25, 35, "80,443,8080,8443", 10
            extra_args = ""
            console.print("  [cyan]ℹ Moderate WAF detected. Using balanced mode...[/cyan]")
        else:
            rl, threads, ports, timeout = 50, 50, "80,443,8080,8443,8000,8888", 5
            extra_args = ""
            console.print("  [green]✓ No WAF detected. Using fast mode...[/green]")

        cmd = f"cat {targets_file} | httpx -silent -rl {rl} -t {threads} -p {ports} {extra_args} -timeout {timeout} -o {raw_alive_file} 2>/dev/null || true"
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
            # console.print(Panel(snippet, title="Preview: alive_probe (cleaned)", border_style="green", expand=False))  # Silenced preview box

    def _permutation_and_vhost(self):
        console.print("[bold cyan]▶ permutation_and_vhost ---[/bold cyan]")
        
        import subprocess
        import json
        import re
        
        # 1. VHost Fuzzing
        vhost_wordlists = [
            "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
            "/usr/share/seclists/Discovery/DNS/subdomains-top1million-100000.txt",
            "/usr/share/wordlists/dirb/common.txt"
        ]
        vhost_wl = next((wl for wl in vhost_wordlists if Path(wl).exists()), None)
        
        if vhost_wl:
            console.print(f"  [dim]🔍 Running VHost Fuzzing using: {Path(vhost_wl).name}[/dim]")
            try:
                vhost_out = self.work_dir / "vhost_findings.json"
                cmd = [
                    "ffuf", "-w", vhost_wl, "-u", f"https://{self.target}",
                    "-H", f"Host: FUZZ.{self.target}", "-ac", 
                    "-t", "30", "-rate", "50", "-timeout", "10", 
                    "-o", str(vhost_out), "-of", "json", "-s"
                ]
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
                if vhost_out.exists() and vhost_out.stat().st_size > 0:
                    console.print("  [green]✓ VHost fuzzing completed. Results saved.[/green]")
                else:
                    console.print("  [dim]✓ VHost fuzzing completed. No new subdomains found.[/dim]")
            except Exception as e:
                console.print(f"  [yellow]⚠ VHost fuzzing error: {e}[/yellow]")
        
        # 2. Directory Fuzzing (مع الحماية المزدوجة)
        combined_wl = self.work_dir / "combined.txt"
        fallback_wl = "/usr/share/seclists/Discovery/Web-Content/common.txt"
        dir_wl = str(combined_wl) if combined_wl.exists() and combined_wl.stat().st_size > 0 else fallback_wl
        
        if Path(dir_wl).exists():
            console.print("  [dim]🔍 Aggressively filtering media files using advanced Regex...[/dim]")
            
            # ✅ Regex يتعرف على الامتدادات في نهاية السطر، ويتجاهل أي مسافات أو استعلامات مثل ?v=1
            media_regex = re.compile(r'\.(jpg|jpeg|png|gif|svg|webp|ico|bmp|tiff|mp4|webm|avi|mov|mkv|flv|wmv|woff|woff2|ttf|eot|otf|mp3|wav|ogg)(\?.*)?\s*$', re.IGNORECASE)
            
            filtered_wl = self.work_dir / "filtered_combined.txt"
            
            try:
                with open(dir_wl, 'r', encoding='utf-8', errors='ignore') as f_in, \
                     open(filtered_wl, 'w', encoding='utf-8') as f_out:
                    for line in f_in:
                        line = line.strip() # إزالة المسافات الزائدة
                        if not line:
                            continue
                        # إذا لم يطابق السطر نمط الوسائط، احتفظ به
                        if not media_regex.search(line):
                            f_out.write(line + '\n')
                
                wl_size = sum(1 for _ in open(filtered_wl))
                console.print(f"  [bold dim]🔍 Running Directory Fuzzing using dirsearch ({wl_size} clean entries)[/bold dim]")
                
                dir_out = self.work_dir / "dir_findings.json"
                
                # ✅ Regex للاستخدام داخل dirsearch كطبقة حماية نهائية لا يمكن اختراقها
                exclude_regex = r"\.(jpg|jpeg|png|gif|svg|webp|ico|bmp|tiff|mp4|webm|avi|mov|mkv|flv|wmv|woff|woff2|ttf|eot|otf|mp3|wav|ogg)(\?.*)?$"
                
                cmd = [
                    "dirsearch",
                    "-u", f"https://{self.target}/",
                    "-w", str(filtered_wl),
                    "-t", "30",
                    "--max-rate", "60",
                    "--timeout", "10",
                    "-i", "200,301,302",
                    "--full-url",
                    "--exclude-regex", exclude_regex,  # <-- الحماية النهائية
                    "-F",
                    "--random-agent",
                    "-o", str(dir_out),
                    "--format", "json"
                ]
                
                result = subprocess.run(cmd, timeout=7200)
                
                console.print()
                if dir_out.exists() and dir_out.stat().st_size > 0:
                    try:
                        with open(dir_out, 'r') as f:
                            data = json.load(f)
                            results = data.get('results', data) if isinstance(data, dict) else data
                            count = len(results) if isinstance(results, list) else 0
                            console.print(f"  [bold green]✓ Directory fuzzing completed. Found {count} valid paths.[/bold green]")
                    except:
                        console.print("  [green]✓ Directory fuzzing completed. Results saved.[/green]")
                else:
                    console.print("  [yellow]⚠ Directory fuzzing finished but no results file created.[/yellow]")
                    
            except subprocess.TimeoutExpired:
                console.print("  [yellow]⚠ Directory fuzzing timed out after 2 hours. Check partial results.[/yellow]")
            except Exception as e:
                console.print(f"  [yellow]⚠ Directory fuzzing error: {e}[/yellow]")

    def _detect_tech(self):
        console.print("[bold cyan]--- Technology Detection (Active Subdomains Only) ---[/bold cyan]")
        alive_file = self.work_dir / "alive.txt"
        if not alive_file.exists() or os.path.getsize(alive_file) <= 10:
            console.print("  [yellow]⚠ SKIPPED: No alive targets found.[/yellow]")
            return

        tech_file = self.work_dir / "tech_detect.json"

        console.print("  [dim]Scanning main target for WAF...[/]")
        waf_file = self.work_dir / "waf_early.txt"
        if waf_file.exists():
            with open(waf_file, 'r', encoding='utf-8', errors='ignore') as f:
                waf_text = f.read().lower()
                if 'cloudflare' in waf_text:
                    console.print("  [bold red]🛡️ WAF/CDN Detected: CLOUDFLARE (Confidence: high)[/bold red]")

        pass  # Silenced for concise output

        # استخدام httpx مع تحسينات
        cmd_httpx = f"cat {alive_file} | httpx -silent -tech-detect -fr -title -status-code -json -o {tech_file} -rl 5 -timeout 15 -random-agent -H 'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8' -H 'Accept-Language: en-US,en;q=0.5' 2>/dev/null || true"
        subprocess.run(cmd_httpx, shell=True, capture_output=True, text=True, check=False)

        # عرض النتائج
        try:
            from rich.table import Table
            table = Table(title="Detected Technologies", show_header=True, header_style="bold magenta")
            table.add_column("Domain", style="cyan")
            table.add_column("Technologies", style="green")

            detected_count = 0
            generic_techs = {'cloudflare', 'hsts', 'http/3', 'http/2', 'cloudflare bot management',
                           'akamai', 'sucuri', 'imperva', 'incapsula', 'aws cloudfront',
                           'azure front door', 'fastly', 'stackpath', 'keycdn', 'ddos'}

            if tech_file.exists() and tech_file.stat().st_size > 10:
                with open(tech_file, 'r', encoding='utf-8') as f:
                    for line in f:
                        try:
                            data = json.loads(line)
                            domain = data.get('input', 'Unknown')
                            techs = data.get('tech', [])

                            if techs:
                                meaningful_techs = [t for t in techs if t.lower() not in generic_techs]

                                if meaningful_techs:
                                    detected_count += 1
                                    tech_str = ', '.join(meaningful_techs)
                                    table.add_row(domain, f'[bold green]{tech_str}[/bold green]')
                        except json.JSONDecodeError:
                            continue

            if detected_count > 0:
                console.print(table)
                pass  # Silenced for concise output
            else:
                pass  # Silenced for concise output

        except Exception as e:
            console.print(f"  [red]✗ Error: {e}[/red]")

    def _deep_tech_detect(self):
        console.print("[bold cyan]--- Deep Technology Detection ---[/bold cyan]")
        alive_file = self.work_dir / "alive.txt"
        if not alive_file.exists() or os.path.getsize(alive_file) <= 10:
            console.print("  [yellow]⚠ SKIPPED: No alive targets found.[/yellow]")
            return

        tech_output_httpx = self.work_dir / "tech_httpx.json"
        tech_output_nuclei = self.work_dir / "tech_nuclei.json"

        severity = self._classify_waf_severity()

        # 1. HTTPX Tech Detect (Most reliable behind WAFs like Cloudflare)
        console.print("  [dim]Running httpx tech detection (WAF-resilient)...[/]")
        rl_httpx = "10" if severity == 'strict' else "50"
        cmd_httpx = f"cat {alive_file} | httpx -silent -tech-detect -json -o {tech_output_httpx} -rl {rl_httpx} -timeout 10 2>/dev/null || true"
        subprocess.run(cmd_httpx, shell=True, capture_output=True, text=True, check=False)

        # 2. Nuclei Deep Scan (Fallback for specific versions/plugins)
        console.print("  [dim]Running Nuclei deep fingerprinting...[/]")
        rl_nuclei = "-rl 10" if severity == 'strict' else "-rl 50"
        cmd_nuclei = f"nuclei -l {alive_file} -tags tech,cms,wappalyzer,fingerprinthub -fhr -json -o {tech_output_nuclei} {rl_nuclei} -silent -timeout 15 2>/dev/null || true"
        subprocess.run(cmd_nuclei, shell=True, capture_output=True, text=True, check=False)

        # Combine and Display Results
        try:
            from rich.table import Table
            table = Table(title="Detected Technologies", show_header=True, header_style="bold magenta")
            table.add_column("Target", style="cyan")
            table.add_column("Technologies", style="green")

            tech_map = {}

            # Parse HTTPX results
            if os.path.exists(tech_output_httpx) and os.path.getsize(tech_output_httpx) > 10:
                with open(tech_output_httpx, 'r', encoding='utf-8') as f:
                    for line in f:
                        try:
                            data = json.loads(line)
                            domain = data.get('input', 'Unknown').replace('https://', '').replace('http://', '').split(':')[0]
                            techs = data.get('tech', [])
                            if techs:
                                tech_map[domain] = techs
                        except json.JSONDecodeError:
                            continue

            # Parse Nuclei results
            if os.path.exists(tech_output_nuclei) and os.path.getsize(tech_output_nuclei) > 10:
                with open(tech_output_nuclei, 'r', encoding='utf-8') as f:
                    for line in f:
                        try:
                            data = json.loads(line)
                            domain = data.get('host', 'Unknown').replace('https://', '').replace('http://', '').split(':')[0]
                            tech_name = data.get('info', {}).get('name', '')
                            if tech_name and tech_name not in tech_map.get(domain, []):
                                if domain not in tech_map:
                                    tech_map[domain] = []
                                tech_map[domain].append(tech_name)
                        except json.JSONDecodeError:
                            continue

            # Display
            if tech_map:
                pass  # Silenced for concise output
                for domain, techs in sorted(tech_map.items()):
                    table.add_row(domain, ", ".join(techs))
                console.print(table)
            else:
                pass  # Silenced for concise output
                console.print("  [dim]💡 Tip: The WAF might be serving generic cached pages. Manual browser inspection recommended.[/dim]")

        except Exception as e:
            console.print(f"  [red]✗ Error parsing tech output: {e}[/red]")

    def _load_proxies(self):
        proxies = []
        proxy_sources = [
            "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=10000&country=all&ssl=all&anonymity=all",
            "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
        ]

        for source in proxy_sources:
            try:
                cmd = f"curl -s --max-time 10 '{source}' 2>/dev/null || true"
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True, check=False)
                if result.stdout:
                    for line in result.stdout.strip().split('\n'):
                        line = line.strip()
                        if line and ':' in line and not line.startswith('#'):
                            proxies.append(f"http://{line}")
            except Exception:
                continue

        proxies = list(set(proxies))
        return proxies[:50]

    def _make_request_with_proxy(self, url, proxies_list, proxy_index):
        max_retries = 3

        for attempt in range(max_retries):
            if not proxies_list:
                try:
                    req = urllib.request.Request(url, headers={
                        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                        'Accept': 'application/json'
                    })
                    with urllib.request.urlopen(req, timeout=10) as response:
                        return response.read().decode(), proxy_index
                except Exception:
                    return None, proxy_index

            proxy = proxies_list[proxy_index % len(proxies_list)]

            try:
                proxy_handler = urllib.request.ProxyHandler({
                    'http': proxy,
                    'https': proxy
                })
                opener = urllib.request.build_opener(proxy_handler)
                urllib.request.install_opener(opener)

                req = urllib.request.Request(url, headers={
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                    'Accept': 'application/json'
                })

                with urllib.request.urlopen(req, timeout=10) as response:
                    return response.read().decode(), proxy_index
            except Exception:
                proxy_index = (proxy_index + 1) % len(proxies_list)
                continue

        return None, proxy_index

    def _fetch_secLists_folder(self, folder_path, max_files=3):
        """جلب ملفات .txt من مجلد في SecLists ديناميكياً"""
        import urllib.request
        import urllib.error

        headers = {'User-Agent': 'Mozilla/5.0', 'Accept': 'application/vnd.github.v3+json'}
        api_url = f"https://api.github.com/repos/danielmiessler/SecLists/contents/{folder_path}"

        try:
            req = urllib.request.Request(api_url, headers=headers)
            with urllib.request.urlopen(req, timeout=10) as response:
                items = json.loads(response.read().decode())

            txt_files = []
            for item in items:
                if item.get('type') == 'file' and item['name'].endswith('.txt'):
                    txt_files.append({
                        'name': item['name'],
                        'url': item['download_url'],
                        'size': item.get('size', 0)
                    })

            # ترتيب حسب الحجم (الأكبر أولاً) وأخذ أول max_files
            txt_files.sort(key=lambda x: x['size'], reverse=True)
            return txt_files[:max_files]
        except Exception:
            return []

    def _build_wordlist_index(self):
        """بناء فهرس شامل باستخدام GitHub Trees API (يجلب كل الملفات دفعة واحدة)"""
        console.print("[bold cyan]--- Building Comprehensive Local Wordlist Index ---[/bold cyan]")

        index_file = Path.cwd() / "wordlist" / "wordlist_index.json"
        index_file.parent.mkdir(parents=True, exist_ok=True)

        # المستودعات الموثوقة
        repos = [
            "TheKingOfDuck/fuzzDicts",
            "six2dez/OneListForAll",
            "trickest/wordlists",
            "chrislockard/api_wordlist",
            "danielmiessler/SecLists",
            "danielmiessler/RobotsDisallowed"
        ]

        # كلمات مفتاحية ذكية للمطابقة التلقائية
        keyword_patterns = {
            'wordpress': ['wp-', 'wordpress', 'wp_', 'wp/'],
            'php': ['php', '.php'],
            'mysql': ['sql', 'mysql', 'backup', 'db', 'database'],
            'redis': ['redis', 'cache'],
            'nginx': ['nginx'],
            'apache': ['apache'],
            'iis': ['iis', 'asp', 'aspx', 'dotnet'],
            'java': ['java', 'jsp', 'servlet', 'tomcat'],
            'python': ['python', 'django', 'flask', '.py'],
            'ruby': ['ruby', 'rails', 'rack', '.rb'],
            'laravel': ['laravel'],
            'django': ['django'],
            'rails': ['rails'],
            'next.js': ['next', 'nextjs'],
            'node.js': ['node', 'nodejs'],
            'react': ['react'],
            'jenkins': ['jenkins'],
            'drupal': ['drupal'],
            'joomla': ['joomla'],
            'magento': ['magento'],
            'git': ['git', 'svn'],
            'api': ['api', 'endpoint', 'graphql'],
            'admin': ['admin', 'panel', 'dashboard', 'cpanel'],
            'backup': ['backup', 'bak', 'old', 'sql', 'dump'],
        }

        all_files = []
        headers = {'User-Agent': 'Mozilla/5.0', 'Accept': 'application/vnd.github.v3+json'}

        for repo in repos:
            console.print(f"  [dim]📂 Indexing {repo} (using Trees API for full coverage)...[/]")
            repo_files = []

            try:
                # استخدام Trees API مع recursive=true لجلب كل الملفات دفعة واحدة
                api_url = f"https://api.github.com/repos/{repo}/git/trees/master?recursive=1"
                req = urllib.request.Request(api_url, headers=headers)

                with urllib.request.urlopen(req, timeout=30) as response:
                    data = json.loads(response.read().decode())

                tree = data.get('tree', [])

                for item in tree:
                    # فلترة: ملفات .txt فقط
                    if item.get('type') == 'blob' and item['path'].endswith('.txt'):
                        size = item.get('size', 0)
                        # فلترة: بين 100 بايت و 5 ميجابايت
                        if 100 < size < 5000000:
                            # استخراج الكلمات المفتاحية المطابقة
                            matched_keywords = []
                            path_lower = item['path'].lower()
                            filename_lower = item['path'].split('/')[-1].lower()

                            for tech, patterns in keyword_patterns.items():
                                if any(p in filename_lower or p in path_lower for p in patterns):
                                    matched_keywords.append(tech)

                            # بناء رابط التحميل المباشر
                            raw_url = f"https://raw.githubusercontent.com/{repo}/master/{item['path']}"

                            repo_files.append({
                                'name': item['path'].split('/')[-1],
                                'path': item['path'],
                                'size': size,
                                'url': raw_url,
                                'repo': repo,
                                'keywords': matched_keywords
                            })

                all_files.extend(repo_files)
                console.print(f"  [green]  ✓ Indexed {len(repo_files)} files from {repo}[/green]")
            except Exception as e:
                console.print(f"  [red]  ⚠ Failed to index {repo}: {e}[/red]")

            import time
            time.sleep(1)  # تجنب Rate Limiting

        # حفظ الفهرس
        index_data = {
            'last_updated': str(datetime.datetime.now()),
            'total_files': len(all_files),
            'files': all_files
        }

        with open(index_file, 'w', encoding='utf-8') as f:
            json.dump(index_data, f, indent=2)

        console.print(f"  [bold green]✓ Comprehensive index built successfully![/bold green]")
        console.print(f"  [bold green]✓ Total files indexed: {len(all_files)}[/bold green]")
        console.print(f"  [bold green]✓ Saved to: {index_file}[/bold green]")

        return index_file

    def _generate_smart_wordlists(self):
        console.print("[bold cyan]--- Smart Wordlist Discovery ---[/bold cyan]")
        
        index_file = Path.cwd() / "wordlist" / "wordlist_index.json"
        if not index_file.exists():
            console.print("  [yellow]⚠ Wordlist index not found.[/yellow]")
            return

        import json, subprocess
        tech_file = self.work_dir / "tech_detect.json"
        detected_techs = set()

        # 1. قراءة التقنيات
        if tech_file.exists():
            try:
                with open(tech_file, 'r', encoding='utf-8') as f:
                    for line in f:
                        line = line.strip()
                        if not line: continue
                        try:
                            item = json.loads(line)
                            if isinstance(item, dict) and 'tech' in item:
                                techs = item['tech']
                                if isinstance(techs, list):
                                    detected_techs.update([t.lower() for t in techs])
                        except json.JSONDecodeError: pass
            except Exception: pass

        techs_str = ', '.join(sorted(list(detected_techs))) if detected_techs else 'None'
        console.print(f"  [dim]Detected: {techs_str}[/dim]")

        if not detected_techs:
            console.print("  [yellow]⚠ No technologies detected.[/yellow]")
            return

        # 2. تحميل الفهرس
        try:
            with open(index_file, 'r', encoding='utf-8') as f:
                index_data = json.load(f)
        except Exception as e:
            console.print(f"  [red]✗ Failed to load index: {e}[/red]")
            return

        files_list = index_data.get('files', [])
        combined_paths = set()
        lists_used = 0
        downloaded_count = 0

        # ✅ القائمة السوداء المطورة جداً:
        # 1. كلمات المرور والتسريبات
        # 2. تقنيات قديمة جداً
        # 3. كلمات تدل على أن القائمة تحتوي على "هجمات" أو "Payloads" وليست مجرد أسماء ملفات
        blocklist_keywords = [
            # Passwords & Leaks
            "password", "passw", "pwd", "leak", "breach", "credential", 
            "user", "username", "hash", "rockyou", "top-", "common-pass",
            "madison", "lizard", "nordvpn", "elitehacker", "fortinet", 
            "faithwriters", "bible", "carders", "hak5", "linkedin", "dropbox",
            # Legacy/Noise
            "php3", "php4", "php5", "php-nuke", "phpbb", "old", "legacy", 
            "backup", "test", "dev", "staging",
            # 🚫 Attack Payloads & Fuzzing (منع القوائم التي تحتوي على هجمات)
            "fuzz", "payload", "injection", "sqli", "xss", "lfi", "rfi", 
            "rce", "exploit", "backdoor", "shell", "command", "blind"
        ]

        # 3. المطابقة والتنزيل الذكي مع الفلترة المشددة
        for tech in detected_techs:
            keywords = [k for k in tech.replace(':', ' ').replace('-', ' ').split() if len(k) > 2]
            
            for entry in files_list:
                if not isinstance(entry, dict): continue
                
                filename = entry.get('name', '').lower()
                filepath_str = entry.get('path', '').lower()
                file_url = entry.get('url', '')
                file_keywords = entry.get('keywords', [])
                
                is_match = any(kw in filename for kw in keywords) or any(kw in file_keywords for kw in keywords)
                
                if is_match:
                    # 🚫 الفلترة المشددة: تخطي الملف إذا احتوى على أي كلمة من القائمة السوداء
                    if any(bad in filepath_str or bad in filename for bad in blocklist_keywords):
                        continue 

                    # البحث في المسارات المحلية أولاً
                    possible_paths = [
                        Path(entry.get('path', '')),
                        Path.cwd() / "wordlist" / entry.get('path', ''),
                        Path("wordlist") / entry.get('path', ''),
                        Path.cwd() / "wordlist" / filename,
                        Path("wordlist") / filename
                    ]
                    filepath = next((p for p in possible_paths if p.exists()), None)
                    
                    # 4. التنزيل التلقائي
                    if not filepath and file_url:
                        download_path = Path.cwd() / "wordlist" / filename
                        console.print(f"  [dim]  ↳ Downloading: {filename}...[/dim]")
                        try:
                            subprocess.run(f"curl -sL '{file_url}' -o '{download_path}'", shell=True, capture_output=True, timeout=30)
                            if download_path.exists() and download_path.stat().st_size > 0:
                                filepath = download_path
                                downloaded_count += 1
                        except Exception:
                            pass

                    # قراءة الملف
                    if filepath and filepath.exists():
                        try:
                            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                                for line in f:
                                    line = line.strip()
                                    if line and not line.startswith('#'):
                                        combined_paths.add(line)
                            lists_used += 1
                        except Exception:
                            pass

        # 5. الحفظ والنتيجة النهائية
        if combined_paths:
            combined_file = self.work_dir / "combined.txt"
            with open(combined_file, 'w', encoding='utf-8') as f:
                for path in sorted(combined_paths):
                    f.write(f"{path}\n")
            
            msg = f"✓ Generated {len(combined_paths)} unique paths from {lists_used} lists"
            if downloaded_count > 0:
                msg += f" ({downloaded_count} auto-downloaded)"
            console.print(f"  [green]{msg}.[/green]")
        else:
            console.print("  [yellow]⚠ No matching wordlists could be processed.[/yellow]")

    def _find_origin_ips(self):
        console.print("[bold cyan]--- Origin IP Discovery ---[/bold cyan]")
        console.print("  [dim]Resolving all subdomains...[/]")
        targets_file = self.work_dir / "targets.txt"
        if not targets_file.exists() or targets_file.stat().st_size < 10:
            console.print("  [yellow]⚠ No targets found[/yellow]")
            return
        origin_ips = set()
        try:
            import socket
            with open(targets_file, 'r', encoding='utf-8') as f:
                for line in f:
                    domain = line.strip()
                    if domain:
                        try:
                            ips = socket.getaddrinfo(domain, None)
                            for ip_info in ips:
                                ip = ip_info[4][0]
                                if ':' not in ip:
                                    origin_ips.add(ip)
                        except Exception:
                            continue
            origin_file = self.work_dir / "origin_ips.txt"
            with open(origin_file, 'w', encoding='utf-8') as f:
                for ip in sorted(origin_ips):
                    f.write(ip + '\n')
            pass  # Silenced for concise output
        except Exception as e:
            console.print(f"  [red]✗ Error: {e}[/red]")

    def _advanced_origin_search(self, *args, **kwargs):
        console.print("[bold cyan]--- Advanced Origin Search ---[/bold cyan]")
        console.print("  [yellow]⚠ Skipping (placeholder)[/yellow]")

    def _verify_origin_ips(self, *args, **kwargs):
        console.print("[bold cyan]--- Verify Origin IPs (Intelligent Deep Analysis) ---[/bold cyan]")
        origin_file = self.work_dir / "origin_ips.txt"
        verified_file = self.work_dir / "verified_origins.txt"
        
        if not origin_file.exists():
            console.print("  [yellow]⚠ No origin IPs file found to verify.[/yellow]")
            return
            
        total_ips = sum(1 for _ in open(origin_file))
        console.print(f"  [dim]🔍 Deep analyzing {total_ips} IPs (checking Reverse DNS & filtering Shared Hosting)...[/]")
        
        true_origins = []
        waf_blocks = []
        cdn_edges = []
        shared_hosting = []
        
        try:
            import subprocess
            with open(origin_file, 'r') as f:
                ips = [line.strip() for line in f if line.strip()]
            
            for ip in ips:
                clean_ip = ip.split('//')[-1].rstrip('/').split(':')[0]
                
                # 1. فحص الـ Reverse DNS
                ptr_cmd = f"dig +short -x {clean_ip} 2>/dev/null"
                ptr_result = subprocess.run(ptr_cmd, shell=True, capture_output=True, text=True)
                ptr_record = ptr_result.stdout.lower()
                
                shared_keywords = ['unifiedlayer', 'bluehost', 'hostgator', 'godaddy', 'parked', 'suspended', 'cgi-sys']
                if any(keyword in ptr_record for keyword in shared_keywords):
                    shared_hosting.append(ip)
                    continue
                
                url = ip if ip.startswith('http') else f"http://{ip}"
                
                # 2. فحص استجابة HTTP
                cmd = f"curl -s -i -m 5 -k -L --max-redirs 1 -A 'Mozilla/5.0' -H 'Host: {self.target}' '{url}'"
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
                output = result.stdout.lower()
                
                if any(keyword in output for keyword in shared_keywords):
                    shared_hosting.append(ip)
                    continue
                elif 'server: cloudflare' in output or 'cloudflare-nginx' in output or 'server: akamai' in output or 'server: fastly' in output:
                    cdn_edges.append(ip)
                elif 'server: cloudfront' in output or 'server: amazon' in output or '403 forbidden' in output or '403 error' in output:
                    waf_blocks.append(ip)
                elif 'server: apache' in output or 'server: nginx' in output or 'server: openresty' in output or '200 ok' in output:
                    true_origins.append(ip)
            
            console.print()
            
            # ✅ الإصلاح الجذري: حفظ الـ True Origins في الملف للمراحل التالية
            if true_origins:
                with open(verified_file, 'w') as f:
                    for ip in true_origins:
                        f.write(f"{ip}\n")
                
                console.print("  [bold green]💎 POTENTIAL TRUE ORIGINS (Bypassed!):[/bold green]")
                for origin in true_origins:
                    url_fmt = origin if origin.startswith('http') else f"http://{origin}"
                    console.print(f"    [green]✓[/green] {origin}")
                    console.print(f"    [dim]  → curl -k -L -H 'Host: {self.target}' {url_fmt}[/dim]")
            else:
                console.print("  [yellow]⚠️  No definitive True Origins found after strict filtering.[/yellow]")
            
            if shared_hosting:
                console.print(f"\n  [bold dim]🚫 SHARED HOSTING FALSE POSITIVES ({len(shared_hosting)} IPs):[/bold dim]")
                console.print("  [dim]  (Filtered out via Reverse DNS: These are generic hosting servers)[/dim]")
                for sh in shared_hosting[:3]:
                    console.print(f"    [dim]• {sh}[/dim]")
                if len(shared_hosting) > 3:
                    console.print(f"    [dim]  ... and {len(shared_hosting) - 3} more[/dim]")

            if waf_blocks:
                console.print(f"\n  [bold yellow]⚠️  WAF/CDN BLOCKS ({len(waf_blocks)} IPs):[/bold yellow]")
                console.print("  [dim]  (Alive, but returning 403/404 via CloudFront/AWS)[/dim]")
                for block in waf_blocks[:3]:
                    console.print(f"    [yellow]•[/yellow] {block}")
                if len(waf_blocks) > 3:
                    console.print(f"    [dim]  ... and {len(waf_blocks) - 3} more[/dim]")

            if cdn_edges:
                console.print(f"\n  [bold dim]☁️  CLOUDFLARE/CDN EDGE IPS ({len(cdn_edges)} IPs):[/bold dim]")
                console.print("  [dim]  (Ignored: These are just proxy nodes)[/dim]")

            console.print(f"\n  [bold magenta]💡 Tip: If no True Origins are found, the real IP is well-hidden.[/bold magenta]")
                    
        except Exception as e:
            console.print(f"  [red]✗ Error during deep IP analysis: {e}[/red]")

    def _advanced_origin_fingerprinting(self, *args, **kwargs):
        console.print("[bold cyan]--- Advanced Origin Fingerprinting ---[/bold cyan]")
        verified_file = self.work_dir / "verified_origins.txt"
        
        if not verified_file.exists() or verified_file.stat().st_size == 0:
            console.print("  [yellow]⚠ No verified origin IPs to fingerprint. Skipping.[/yellow]")
            return
            
        try:
            import subprocess
            out_file = self.work_dir / "origin_fingerprints.txt"
            ip_count = sum(1 for _ in open(verified_file))
            console.print(f"  [dim]🔍 Running Nuclei tech detection on {ip_count} IPs...[/dim]")
            subprocess.run(f"nuclei -l {verified_file} -t technologies/ -silent -o {out_file}", shell=True, capture_output=True)
            
            if out_file.exists() and out_file.stat().st_size > 0:
                console.print("  [bold green]✓ Fingerprinting completed. Potential matches saved.[/bold green]")
            else:
                console.print("  [dim]✓ Fingerprinting completed. No specific tech signatures found.[/dim]")
        except Exception as e:
            console.print(f"  [red]✗ Error: {e}[/red]")

    def _run_cloudfail(self, *args, **kwargs):
        console.print("[bold cyan]--- Run Cloudfail ---[/bold cyan]")
        
        # التحقق الذكي: هل الهدف يستخدم Cloudflare؟
        waf_info = getattr(self, 'waf_profile', {})
        waf_detected = False
        is_cloudflare = False
        
        if isinstance(waf_info, dict):
            waf_detected = waf_info.get('detected', False)
            waf_name = waf_info.get('name', '').upper()
            is_cloudflare = 'CLOUDFLARE' in waf_name or 'CF' in waf_name
        elif isinstance(waf_info, str):
            waf_detected = True
            is_cloudflare = 'CLOUDFLARE' in waf_info.upper()
        
        # إذا لم يتم اكتشاف Cloudflare، تخطي المرحلة فوراً
        if not is_cloudflare:
            if waf_detected:
                console.print(f"  [dim]⏭ Skipping: Target does not use Cloudflare (WAF: {waf_info}).[/dim]")
            else:
                console.print("  [dim]⏭ Skipping: No WAF/CDN detected on target. Cloudfail is not needed.[/dim]")
            return
        
        console.print("  [dim]Cloudflare detected. Attempting to bypass using cloudfail (passive mode)...[/dim]")
        try:
            import subprocess
            out_file = self.work_dir / "cloudfail_results.txt"
            
            cloudfail_dir = Path.cwd() / "tools" / "cloudfail"
            
            if not cloudfail_dir.exists():
                console.print("  [yellow]⚠ Cloudfail directory not found in tools/.[/yellow]")
                return

            # ضبط PYTHONPATH لتجنب تعارض الأسماء
            env = os.environ.copy()
            env["PYTHONPATH"] = str(cloudfail_dir)

            # الأمر الصحيح تماماً
            cmd = [
                "python3", "-m", "cloudfail",
                "-t", self.target,
                "--confirm-scope",
                "--output-file", str(out_file),
                "--passive-only"
            ]
            
            result = subprocess.run(
                cmd, 
                cwd=str(cloudfail_dir),
                env=env,
                capture_output=True, 
                text=True,
                timeout=180
            )
            
            if result.returncode == 0 and out_file.exists() and out_file.stat().st_size > 0:
                console.print("  [bold green]✓ Cloudfail execution completed. Results saved.[/bold green]")
            elif result.stderr:
                console.print(f"  [yellow]⚠ Cloudfail finished with warnings/errors:[/yellow]")
                console.print(f"  [dim]{result.stderr.strip()}[/dim]")
            else:
                console.print("  [yellow]⚠ Cloudfail finished, but no origin IPs were discovered.[/yellow]")
                
        except subprocess.TimeoutExpired:
            console.print("  [yellow]⚠ Cloudfail timed out after 180 seconds.[/yellow]")
        except Exception as e:
            console.print(f"  [yellow]⚠ Cloudfail execution skipped: {e}[/yellow]")

    def _automated_favicon_origin_verify(self, *args, **kwargs):
        verified_file = self.work_dir / "verified_origins.txt"
        favicon_results = self.work_dir / "favicon_results.txt"
        
        # 1. صمت تام إذا لم تكن هناك IPs لفحصها
        if not verified_file.exists() or verified_file.stat().st_size == 0:
            return
            
        try:
            import urllib.request
            
            original_hash = ""
            try:
                req = urllib.request.Request(f"https://{self.target}/favicon.ico", headers={'User-Agent': 'Mozilla/5.0'})
                with urllib.request.urlopen(req, timeout=5) as response:
                    original_hash = hashlib.md5(response.read()).hexdigest()
            except Exception:
                # 2. صمت تام إذا لم نستطع جلب الأيقونة الأصلية
                return 

            matches_found = 0
            with open(verified_file, 'r') as f:
                ips = [line.strip() for line in f if line.strip()]
            
            for ip in ips:
                url = ip if ip.startswith('http') else f"http://{ip}"
                try:
                    req = urllib.request.Request(f"{url}/favicon.ico", headers={'User-Agent': 'Mozilla/5.0', 'Host': self.target})
                    with urllib.request.urlopen(req, timeout=5) as response:
                        ip_hash = hashlib.md5(response.read()).hexdigest()
                        if ip_hash == original_hash:
                            # 3. ✅ الطباعة تحدث هنا فقط: عند أول تطابق ناجح
                            if matches_found == 0:
                                console.print("[bold cyan]--- Automated Favicon Origin Verify ---[/bold cyan]")
                            
                            console.print(f"  [bold green]💎 MATCH FOUND: {ip} (Favicon hash matches!)[/bold green]")
                            with open(favicon_results, 'a') as res_file:
                                res_file.write(f"{ip}\n")
                            matches_found += 1
                except Exception:
                    pass # تجاهل الأخطاء بصمت
            
            # 4. طباعة رسالة النجاح النهائية فقط إذا وجدنا شيئاً
            if matches_found > 0:
                console.print(f"  [bold green]✓ SUCCESS: Found {matches_found} IPs with matching favicons![/bold green]")
                
        except Exception:
            pass # تجاهل أي أخطاء غير متوقعة بصمت تام

    def _check_common_ports(self, *args, **kwargs):
        console.print("[bold cyan]--- Check Common Alternative Ports (Live Test) ---[/bold cyan]")
        targets_file = self.work_dir / "targets.txt"
        alt_ports_file = self.work_dir / "alt_ports_live.txt"

        if not targets_file.exists():
            return

        console.print("  [dim]🔍 Probing ports 8080, 8443, 8000, 8888, 80, 443...[/]")
        try:
            import subprocess
            # ✅ التحقق الفعلي: فحص المنافذ وحفظ النتائج التي تعطي استجابة HTTP فعلية
            cmd = f"cat {targets_file} | httpx -silent -p 8080,8443,8000,8888,80,443 -status-code -o {alt_ports_file}"
            subprocess.run(cmd, shell=True, capture_output=True)

            if alt_ports_file.exists():
                with open(alt_ports_file, 'r') as f:
                    count = sum(1 for _ in f)
                if count > 0:
                    pass  # Silenced for concise output
                    console.print(f"  [dim]Saved to: {alt_ports_file}[/dim]")
                else:
                    console.print("  [dim]✓ No alternative ports responded.[/dim]")
        except Exception as e:
            console.print(f"  [red]✗ Error checking ports: {e}[/red]")

    def _cloud_bucket_scan(self):
        console.print("[bold cyan]--- Cloud Bucket Scan ---[/bold cyan]")
        alive_file = self.work_dir / "alive.txt"
        if alive_file.exists():
            console.print("  [dim]Running nuclei to detect exposed S3/Blob storage...[/]")
            try:
                import subprocess
                out_file = self.work_dir / "cloud_buckets.txt"
                subprocess.run(f"nuclei -l {alive_file} -t exposures/ -tags s3,bucket,storage -silent -o {out_file}", shell=True, capture_output=True)

                if out_file.exists():
                    with open(out_file, 'r') as f:
                        count = sum(1 for _ in f)
                    if count > 0:
                        pass  # Silenced for concise output
                    else:
                        console.print("  [green]✓ No exposed cloud buckets detected.[/green]")
            except Exception as e:
                console.print(f"  [red]✗ Error: {e}[/red]")
    def _collect_urls(self):
        console.print("[bold cyan]--- Collecting URLs (GAU + Waybackurls) ---[/bold cyan]")
        alive_file = self.work_dir / "alive.txt"
        if not alive_file.exists():
            console.print("  [yellow]⚠ No alive targets to collect URLs from.[/yellow]")
            return

        urls_file = self.work_dir / "collected_urls.txt"
        console.print("  [dim]Running gau and waybackurls...[/]")

        try:
            import subprocess
            subprocess.run(f"gau -f {alive_file} > {self.work_dir}/gau.txt", shell=True, capture_output=True)
            subprocess.run(f"cat {alive_file} | waybackurls > {self.work_dir}/wayback.txt", shell=True, capture_output=True)
            subprocess.run(f"cat {self.work_dir}/gau.txt {self.work_dir}/wayback.txt | sort -u > {urls_file}", shell=True, capture_output=True)

            with open(urls_file, 'r') as f:
                count = sum(1 for _ in f)
            console.print(f"  [green]✓ Successfully collected {count} unique URLs.[/green]")
        except Exception as e:
            console.print(f"  [red]✗ Error collecting URLs: {e}[/red]")

    def _crawl(self):
        console.print("[bold cyan]--- Active Crawling (Katana) ---[/bold cyan]")
        alive_file = self.work_dir / "alive.txt"
        if not alive_file.exists():
            return

        crawl_file = self.work_dir / "crawled_urls.txt"
        console.print("  [dim]Running katana for active crawling (depth 2)...[/]")
        try:
            import subprocess
            subprocess.run(f"katana -list {alive_file} -d 2 -silent -o {crawl_file}", shell=True, capture_output=True)

            urls_file = self.work_dir / "collected_urls.txt"
            subprocess.run(f"cat {crawl_file} >> {urls_file} && sort -u {urls_file} -o {urls_file}", shell=True, capture_output=True)
            console.print("  [green]✓ Active crawling completed and merged.[/green]")
        except Exception as e:
            console.print(f"  [red]✗ Error during crawling: {e}[/red]")

    def _find_sensitive(self):
        console.print("[bold cyan]--- Find Sensitive Files ---[/bold cyan]")
        alive_file = self.work_dir / "alive.txt"
        if alive_file.exists():
            console.print("  [dim]Probing for .env, config, and backup files...[/]")
            try:
                import subprocess
                out_file = self.work_dir / "sensitive_files.txt"
                subprocess.run(f"nuclei -l {alive_file} -t exposures/ -tags config,env,backup -silent -o {out_file}", shell=True, capture_output=True)

                if out_file.exists():
                    with open(out_file, 'r') as f:
                        count = sum(1 for _ in f)
                    if count > 0:
                        pass  # Silenced for concise output
                    else:
                        console.print("  [green]✓ No sensitive files exposed.[/green]")
            except Exception as e:
                console.print(f"  [red]✗ Error: {e}[/red]")
    def _is_cloudflare_ip(self, *args, **kwargs):
        pass  # Handled by advanced origin search
    def _is_known_cdn_ip(self, *args, **kwargs):
        pass  # Handled by advanced origin search
    def _probe_ip_http(self):
        console.print("[bold cyan]--- Probe Origin IPs (HTTP) ---[/bold cyan]")
        origin_file = self.work_dir / "origin_ips.txt"
        if origin_file.exists():
            console.print("  [dim]Testing discovered Origin IPs via HTTP...[/]")
            try:
                import subprocess
                out_file = self.work_dir / "origin_http_results.txt"
                subprocess.run(f"cat {origin_file} | httpx -silent -no-color -o {out_file}", shell=True, capture_output=True)
                console.print("  [green]✓ Origin IP HTTP probing completed.[/green]")
            except Exception as e:
                console.print(f"  [red]✗ Error: {e}[/red]")
    def _probe_ip_ssl(self):
        console.print("[bold cyan]--- Probe Origin IPs (SSL) ---[/bold cyan]")
        origin_file = self.work_dir / "origin_ips.txt"
        if origin_file.exists():
            console.print("  [dim]Testing discovered Origin IPs via HTTPS...[/]")
            try:
                import subprocess
                out_file = self.work_dir / "origin_ssl_results.txt"
                subprocess.run(f"cat {origin_file} | httpx -silent -no-color -scheme https -o {out_file}", shell=True, capture_output=True)
                console.print("  [green]✓ Origin IP SSL probing completed.[/green]")
            except Exception as e:
                console.print(f"  [red]✗ Error: {e}[/red]")
    def _subdomain_takeover_scan(self):
        console.print("[bold cyan]--- Subdomain Takeover Scan ---[/bold cyan]")
        subs_file = self.work_dir / "subdomains.txt"
        if not subs_file.exists():
            return

        console.print("  [dim]Running nuclei with takeover templates...[/]")
        try:
            import subprocess
            takeover_file = self.work_dir / "takeover_vulns.txt"
            subprocess.run(f"nuclei -l {subs_file} -t takeovers/ -silent -o {takeover_file}", shell=True, capture_output=True)

            with open(takeover_file, 'r') as f:
                count = sum(1 for _ in f)

            if count > 0:
                pass  # Silenced for concise output
                console.print(f"  [dim]Check: {takeover_file}[/dim]")
            else:
                console.print("  [green]✓ No subdomain takeover vulnerabilities detected.[/green]")
        except Exception as e:
            console.print(f"  [red]✗ Error during takeover scan: {e}[/red]")

    def _unified_js_deep_analysis(self, *args, **kwargs):
        console.print("[bold cyan]--- Unified JS Deep Analysis (Content-Based) ---[/bold cyan]")
        urls_file = self.work_dir / "collected_urls.txt"
        js_files_list = self.work_dir / "js_files.txt"
        js_content_file = self.work_dir / "js_content.txt"
        js_secrets_file = self.work_dir / "js_secrets.txt"
        validated_secrets_file = self.work_dir / "validated_js_secrets.txt"

        if not urls_file.exists():
            console.print("  [yellow]⚠ No collected URLs to analyze.[/yellow]")
            return

        try:
            import subprocess

            # 1. استخراج روابط ملفات JS (استخدام [.] بدلاً من \. لتجنب أخطاء الهروب)
            subprocess.run(f"grep -iE '[.]js$' {urls_file} | sort -u > {js_files_list}", shell=True, capture_output=True)

            if not js_files_list.exists() or js_files_list.stat().st_size == 0:
                console.print("  [dim]✓ No JavaScript files found to analyze.[/dim]")
                return

            js_count = sum(1 for _ in open(js_files_list))
            pass  # Silenced for concise output

            # 2. جلب المحتوى الفعلي لكل ملف JS
            subprocess.run(f"cat {js_files_list} | xargs -P 10 -I {{}} curl -s -m 10 -k -A 'Mozilla/5.0' '{{}}' 2>/dev/null > {js_content_file}", shell=True, capture_output=True)

            if not js_content_file.exists() or js_content_file.stat().st_size == 0:
                console.print("  [yellow]⚠ Could not fetch any JS content (network issues or blocked).[/yellow]")
                return

            console.print("  [dim]✓ Fetched JS content. Searching for secrets in actual code...[/]")

            # 3. البحث عن الأنماط في المحتوى الفعلي
            secret_patterns = r'(?:api[_-]?key|api[_-]?secret|private[_-]?key|auth[_-]?token|access[_-]?token)["\s:=]+["\'][A-Za-z0-9_\-\.]{20,}["\']'
            cmd = f"grep -iEo '{secret_patterns}' {js_content_file} 2>/dev/null | sort -u > {js_secrets_file} || true"
            subprocess.run(cmd, shell=True, capture_output=True)

            # 4. استبعاد المفاتيح العامة المعروفة
            public_keys_filter = "AIzaSy|UA-|G-|GTM-|pub-|ca-pub-"
            subprocess.run(f"grep -vE '{public_keys_filter}' {js_secrets_file} > {js_secrets_file}.tmp 2>/dev/null && mv {js_secrets_file}.tmp {js_secrets_file} || true", shell=True, capture_output=True)

            if js_secrets_file.exists() and js_secrets_file.stat().st_size > 0:
                with open(js_secrets_file, 'r') as f:
                    secrets_count = sum(1 for _ in f)
                pass  # Silenced for concise output

                # 5. التحقق الحي من الروابط المستخرجة
                subprocess.run(f"grep -oE 'https?://[^ \"\\']+' {js_secrets_file} | sort -u > {self.work_dir}/secret_urls.txt 2>/dev/null || true", shell=True, capture_output=True)
                secret_urls = self.work_dir / "secret_urls.txt"

                if secret_urls.exists() and secret_urls.stat().st_size > 0:
                    console.print("  [dim]🔍 Actively validating discovered secret endpoints...[/]")
                    subprocess.run(f"cat {secret_urls} | httpx -silent -mc 200,401,403,500 -timeout 5 -o {validated_secrets_file}", shell=True, capture_output=True)

                    if validated_secrets_file.exists() and validated_secrets_file.stat().st_size > 0:
                        with open(validated_secrets_file, 'r') as f:
                            validated_count = sum(1 for _ in f)
                        console.print(f"  [bold green]✓ SUCCESS: {validated_count} LIVE secret endpoints confirmed![/bold green]")
                        console.print(f"  [dim]Saved to: {validated_secrets_file}[/dim]")
            else:
                console.print("  [green]✓ No significant secrets found in JS content (after filtering public keys).[/green]")

        except Exception as e:
            console.print(f"  [red]✗ Error in JS analysis: {e}[/red]")

    def _get_api_key(self, key_name: str) -> str:
        """قراءة مفتاح API من ملف api_keys.yml بشكل آمن"""
        yaml_path = Path.cwd() / "config" / "api_keys.yml"
        if yaml_path.exists():
            with open(yaml_path, 'r', encoding='utf-8') as f:
                for line in f:
                    if line.strip().startswith(f"{key_name}:"):
                        val = line.split(":", 1)[1].strip().strip('"').strip("'")
                        return val if val and val != '""' else ""
        return ""

    def _advanced_origin_search(self):
        import base64
        import ipaddress
        import urllib.request
        import urllib.error
# تحميل الإعدادات ديناميكياً
        config_file = Path.cwd() / "config.json"
        api_keys = {}
        if config_file.exists():
            try:
                import json
                with open(config_file, 'r', encoding='utf-8') as f:
                    config_data = json.load(f)
                    api_keys = config_data.get('api_keys', {})
            except Exception:
                pass

        # استخراج المفاتيح مع قيم افتراضية فارغة
        st_key = api_keys.get('securitytrails', '')
        shodan_key = api_keys.get('shodan', '')
        otx_key = api_keys.get('alienvault', '')
        fofa_email = api_keys.get('fofa_email', '')
        fofa_key = api_keys.get('fofa_key', '')
        leakix_key = api_keys.get('leakix', '')
# تحميل الإعدادات ديناميكياً
        config_file = Path.cwd() / "config.json"
        api_keys = {}
        if config_file.exists():
            try:
                import json
                with open(config_file, 'r', encoding='utf-8') as f:
                    config_data = json.load(f)
                    api_keys = config_data.get('api_keys', {})
            except Exception:
                pass

        # استخراج المفاتيح مع قيم افتراضية فارغة
        st_key = api_keys.get('securitytrails', '')
        shodan_key = api_keys.get('shodan', '')
        otx_key = api_keys.get('alienvault', '')
        fofa_email = api_keys.get('fofa_email', '')
        fofa_key = api_keys.get('fofa_key', '')
        leakix_key = api_keys.get('leakix', '')
        import json

        console.print("[bold cyan]--- Advanced Origin IP Search (Multi-Source) ---[/bold cyan]")

        target = self.target
        origin_file = self.work_dir / "origin_ips.txt"

        existing_ips = set()
        if origin_file.exists():
            with open(origin_file, 'r', encoding='utf-8') as f:
                existing_ips = set(line.strip() for line in f if line.strip())

        new_ips = set()
        headers = {'User-Agent': 'Mozilla/5.0', 'Accept': 'application/json'}

        cloudflare_cidrs = [
            "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
            "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
            "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
            "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22"
        ]
        cf_networks = [ipaddress.ip_network(cidr) for cidr in cloudflare_cidrs]

        def is_cloudflare_ip(ip_str):
            try:
                ip = ipaddress.ip_address(ip_str)
                return any(ip in network for network in cf_networks)
            except ValueError:
                return True

        # 1. SecurityTrails
        pass  # Silenced for concise output
        try:
            st_key = self._get_api_key("SECURITYTRAILS_API_KEY")
            url = f"https://api.securitytrails.com/v1/domain/{target}/history/dns"
            req = urllib.request.Request(url, headers={**headers, 'APIKEY': st_key})
            with urllib.request.urlopen(req, timeout=15) as response:
                data = json.loads(response.read().decode())

            st_found = 0
            for record in data.get('records', []):
                if record.get('type') == 'A':
                    for val in record.get('values', []):
                        ip = val.get('ip', '')
                        if ip and not is_cloudflare_ip(ip) and ip not in existing_ips:
                            new_ips.add(ip)
                            st_found += 1
            pass  # Silenced for concise output
        except Exception as e:
            console.print(f"  [yellow]  ⚠ SecurityTrails failed: {e}[/yellow]")

        # 2. Shodan
        pass  # Silenced for concise output
        try:
            shodan_key = self._get_api_key("SHODAN_API_KEY")
            url = f"https://api.shodan.io/shodan/host/search?key={shodan_key}&query=hostname:{target}"
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=15) as response:
                data = json.loads(response.read().decode())

            shodan_found = 0
            for match in data.get('matches', []):
                ip = match.get('ip_str', '')
                if ip and not is_cloudflare_ip(ip) and ip not in existing_ips:
                    new_ips.add(ip)
                    shodan_found += 1
            pass  # Silenced for concise output
        except Exception as e:
            console.print(f"  [yellow]  ⚠ Shodan failed: {e}[/yellow]")

        # 3. AlienVault OTX
        pass  # Silenced for concise output
        try:
            otx_key = self._get_api_key("ALIENVAULT_API_KEY")
            url = f"https://otx.alienvault.com/api/v1/indicators/domain/{target}/passive_dns"
            req = urllib.request.Request(url, headers={**headers, 'X-OTX-API-KEY': otx_key})
            with urllib.request.urlopen(req, timeout=15) as response:
                data = json.loads(response.read().decode())

            otx_found = 0
            for record in data.get('passive_dns', []):
                ip = record.get('address', '')
                if ip and not is_cloudflare_ip(ip) and ip not in existing_ips:
                    new_ips.add(ip)
                    otx_found += 1
            pass  # Silenced for concise output
        except Exception as e:
            console.print(f"  [yellow]  ⚠ AlienVault OTX failed: {e}[/yellow]")

        # 4. LeakIX
        pass  # Silenced for concise output
        try:
            url = f"https://leakix.net/api/subdomains/{target}"
            leakix_headers = headers.copy()
            if leakix_key:
                leakix_headers['api-key'] = leakix_key
            req = urllib.request.Request(url, headers=leakix_headers)
            with urllib.request.urlopen(req, timeout=15) as response:
                data = json.loads(response.read().decode())

            leakix_found = 0
            for item in data:
                ip = item.get('ip', '')
                if ip and not is_cloudflare_ip(ip) and ip not in existing_ips:
                    new_ips.add(ip)
                    leakix_found += 1
            pass  # Silenced for concise output
        except Exception as e:
            console.print(f"  [yellow]  ⚠ LeakIX failed: {e}[/yellow]")

        # حفظ النتائج
        if new_ips:
            with open(origin_file, 'a', encoding='utf-8') as f:
                for ip in sorted(new_ips):
                    f.write(ip + '\n')
            console.print(f"  [bold green]✓ Successfully added {len(new_ips)} new real origin IPs![/bold green]")
            console.print(f"  [bold green]✓ IPs: {', '.join(sorted(new_ips))}[/bold green]")
        else:
            console.print("  [dim]✓ No new origin IPs found beyond initial DNS resolution.[/dim]")

    def _verify_trufflehog_secrets(self):
        console.print("[bold cyan]--- Verify Secrets (Deep Scan) ---[/bold cyan]")
        js_file = self.work_dir / "js_files.txt"
        urls_file = self.work_dir / "collected_urls.txt"
        secrets_out = self.work_dir / "deep_secrets.txt"

        if js_file.exists() or urls_file.exists():
            console.print("  [dim]Scanning for high-entropy strings, API keys, and tokens...[/]")
            try:
                import subprocess
                # استخدام Raw String r"" لتجنب مشاكل الهروب في بايثون
                pattern = r"(api[_-]?key|secret|password|token|auth)[\s]*[=:][\s]*['\"][A-Za-z0-9_\-\.]+['\"]"
                cmd = f"grep -iEo '{pattern}' {js_file} {urls_file} 2>/dev/null | sort -u > {secrets_out} || true"
                subprocess.run(cmd, shell=True, capture_output=True)

                if secrets_out.exists():
                    with open(secrets_out, 'r') as f:
                        count = sum(1 for _ in f)
                    if count > 0:
                        pass  # Silenced for concise output
                    else:
                        console.print("  [dim]✓ No obvious hardcoded secrets found.[/dim]")
            except Exception as e:
                console.print(f"  [red]✗ Error: {e}[/red]")