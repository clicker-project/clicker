import subprocess
import re
from rich.console import Console

console = Console()

WAF_SIGNATURES = {
    "cloudflare": ["cloudflare", "cf-ray", "__cfduid", "cf-cache-status"],
    "akamai": ["akamai", "akamaighost", "x-akamai-transformed"],
    "sucuri": ["sucuri", "x-sucuri-id", "x-sucuri-cache"],
    "imperva": ["imperva", "incapsula", "visid_incap", "incap_ses", "x-iinfo"],
    "aws": ["awselb", "cloudfront", "x-amz-cf-pop"],
    "f5_bigip": ["bigipserver", "ts=", "f5_st"],
    "fortiweb": ["fortiwafsid=", "fortiweb", "x-fw-"],
    "barracuda": ["barra_counter_session", "barracuda_"],
    "fastly": ["fastly", "x-fastly-request-id", "surrogate-key"],
    "ddos_guard": ["ddos-guard", "__ddg1", "__ddg2"]
}

def detect_waf(target: str) -> str:
    console.print(f"[*] Scanning WAF for target: {target}")
    
    waf_from_tool = _detect_with_wafw00f(target)
    
    # إذا اكتشف wafw00f اسماً محدداً (ليس none ولا unknown)، نستخدمه وننتهي
    if waf_from_tool and waf_from_tool not in ["none", "unknown"]:
        return waf_from_tool
        
    # إذا قال none أو unknown أو فشل، ننتقل فوراً للفحص المتقدم (Curl) للتأكد
    console.print(f"[bold yellow]🔍 DEBUG: wafw00f returned '{waf_from_tool}'. Forcing advanced DNS & curl-based analysis...[/bold yellow]")
    
    advanced_result = _detect_with_advanced_analysis(target)
    
    # إذا نجح الفحص المتقدم في العثور على شيء، نثق به أكثر
    if advanced_result and advanced_result != "unknown":
        return advanced_result
        
    # وإلا نعود بنتيجة wafw00f (والتي غالباً ستكون none أو unknown)
    return waf_from_tool if waf_from_tool else "unknown"

def _detect_with_wafw00f(target: str) -> str:
    try:
        target_url = target if target.startswith("http") else f"https://{target}"
        console.print(f"  [dim]Running wafw00f on {target_url}...[/dim]")
        result = subprocess.run(["wafw00f", target_url, "-a"], capture_output=True, text=True, timeout=20)
        
        if result.returncode != 0 or not result.stdout.strip():
            return None
        
        output_lower = result.stdout.lower()
        if "no waf detected" in output_lower or "none" in output_lower:
            return "none"
        
        match = re.search(r'behind (.+?) waf', output_lower)
        if match: return match.group(1).strip().replace(" ", "_")
        
        match2 = re.search(r'waf detected: (.+)', output_lower)
        if match2: return match2.group(1).strip().replace(" ", "_")
        
        return "unknown"
    except Exception:
        return None

def _detect_with_advanced_analysis(target: str) -> str:
    clean_target = target.replace("https://", "").replace("http://", "").split("/")[0]
    
    # 1. فحص DNS
    try:
        console.print(f"  [dim]Checking DNS Nameservers for {clean_target}...[/dim]")
        dns_result = subprocess.run(["dig", "+short", "NS", clean_target], capture_output=True, text=True, timeout=10)
        if dns_result.returncode == 0 and dns_result.stdout.strip():
            ns_records = dns_result.stdout.lower()
            if "cloudflare" in ns_records: return "cloudflare"
            if "akamai" in ns_records: return "akamai"
            if "sucuri" in ns_records: return "sucuri"
            if "incapsula" in ns_records: return "imperva"
            if "cloudfront" in ns_records: return "aws"
            if "fastly" in ns_records: return "fastly"
    except Exception:
        pass

    # 2. فحص Curl مع تفعيل الـ Verbose (-v)
    urls_to_try = [f"https://{clean_target}", f"http://{clean_target}"]
    user_agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    
    for url in urls_to_try:
        try:
            console.print(f"  [bold cyan]🔍 Probing {url} with curl (Verbose mode)...[/bold cyan]")
            cmd = [
                "curl", "-s", "-I", "-L", "-v", 
                "-A", user_agent,
                "--connect-timeout", "10",
                "--max-time", "15",
                url
            ]
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            raw_output = result.stdout + result.stderr
            console.print(f"  [bold yellow]--- Curl Raw Diagnostic Output (First 800 chars) ---[/bold yellow]")
            console.print(f"  [white]{raw_output[:800]}[/white]")
            console.print(f"  [bold yellow]--- End Curl Output (Return code: {result.returncode}) ---[/bold yellow]")
            
            if result.returncode == 0:
                output_lower = raw_output.lower()
                for waf_name, indicators in WAF_SIGNATURES.items():
                    if any(ind in output_lower for ind in indicators):
                        console.print(f"[green]✓ Advanced Analysis: Detected {waf_name.upper()} via curl response[/green]")
                        return waf_name
                console.print(f"  [yellow]⚠ Curl succeeded, but NO known WAF signatures found in the output above.[/yellow]")
            else:
                console.print(f"  [yellow]⚠ Curl failed with return code {result.returncode}[/yellow]")
        except Exception as e:
            console.print(f"  [red]✗ Curl exception on {url}: {e}[/red]")
            continue

    console.print("[yellow]⚠ Advanced Analysis: Defaulting to UNKNOWN.[/yellow]")
    return "unknown"

def get_waf_profile(waf_type: str) -> dict:
    profiles = {
        "cloudflare": {"rate_limit": 5, "delay": 1.5, "threads": 10, "evasion": True},
        "akamai": {"rate_limit": 3, "delay": 2.0, "threads": 5, "evasion": True},
        "sucuri": {"rate_limit": 8, "delay": 1.0, "threads": 15, "evasion": True},
        "imperva": {"rate_limit": 4, "delay": 1.8, "threads": 8, "evasion": True},
        "aws": {"rate_limit": 10, "delay": 0.8, "threads": 20, "evasion": False},
        "none": {"rate_limit": 50, "delay": 0.1, "threads": 50, "evasion": False},
        "unknown": {"rate_limit": 10, "delay": 1.0, "threads": 20, "evasion": True}
    }
    return profiles.get(waf_type, profiles["unknown"])
