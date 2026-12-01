# هذا الكود يستبدل دالة _collect_urls_by_waf في ملف modules/recon.py
    def _collect_urls_by_waf(self):
        console.print("[bold cyan]--- Collecting URLs per WAF Category ---[/bold cyan]")
        merged_urls = self.work_dir / "urls.txt"
        open(merged_urls, 'w').close()
        
        for waf_type in ["none", "cloudflare", "akamai", "sucuri", "imperva", "aws", "unknown"]:
            alive_file = self.work_dir / f"alive_{waf_type}.txt"
            if not alive_file.exists() or os.path.getsize(alive_file) <= 10: continue
            
            profile = get_waf_profile(waf_type)
            console.print(f"\n  [dim]Collecting URLs for {waf_type.upper()} targets...[/dim]")
            
            # 1. gau مع القائمة السوداء المحددة في منهجيتك
            gau_out = self.work_dir / f"gau_{waf_type}.txt"
            cmd_gau = f"cat {alive_file} | gau --subs --threads 5 --blacklist png,jpg,gif,css,js,ico,svg,woff,woff2,ttf,eot > {gau_out} 2>/dev/null || true"
            self._run_cmd(cmd_gau, str(gau_out), f"url_collection (gau - {waf_type})")
            
            # 2. waybackurls
            wb_out = self.work_dir / f"wayback_{waf_type}.txt"
            self._run_cmd(f"cat {alive_file} | waybackurls > {wb_out} 2>/dev/null || true", str(wb_out), f"url_collection (waybackurls - {waf_type})")
            
            # 3. waymore مع مزودي الخدمة المحددين في منهجيتك
            wm_out = self.work_dir / f"waymore_{waf_type}.txt"
            cmd_wm = f"waymore -i {alive_file} -mode U -p 3 -oU {wm_out} --providers wayback,commoncrawl,otx,urlscan -ow 2>/dev/null || true"
            self._run_cmd(cmd_wm, str(wm_out), f"url_collection (waymore - {waf_type})")
            
            # 4. الدمج، التنظيف، وإزالة التكرار بـ uro (كما في منهجيتك الأصلية)
            category_urls = self.work_dir / f"urls_{waf_type}.txt"
            clean_regex = r'\.(jpg|jpeg|png|gif|svg|ico|webp|bmp|mp4|avi|mov|wmv|flv|webm|mkv|mp3|wav|ogg|css|woff|woff2|ttf|eot|otf)(\?|$)'
            
            # دمج كل الملفات، إزالة الروابط التي تحتوي على امتدادات الوسائط، ثم تمريرها لـ uro
            merge_cmd = f"cat {gau_out} {wb_out} {wm_out} 2>/dev/null | grep -ivE '{clean_regex}' | sort -u | uro > {category_urls} 2>/dev/null || true"
            subprocess.run(merge_cmd, shell=True, check=False)
            
            if os.path.exists(category_urls) and os.path.getsize(category_urls) > 10:
                subprocess.run(f"cat {category_urls} >> {merged_urls}", shell=True, check=False)
        
        if os.path.exists(merged_urls) and os.path.getsize(merged_urls) > 10:
            subprocess.run(f"sort -u {merged_urls} -o {merged_urls}", shell=True, check=False)
            with open(merged_urls, 'r') as f:
                lines = len([line for line in f if line.strip()])
            console.print(f"\n  [green]✓ Total unique URLs collected (cleaned by uro): {lines}[/green]")
