import tldextract
from typing import List, Optional

class ScopeGuard:
    def __init__(self, primary_target: str, allowed_subdomains: Optional[List[str]] = None):
        self.primary_target = primary_target
        self.allowed_subdomains = allowed_subdomains or []
        self.base_domain = tldextract.extract(primary_target).registered_domain

    def is_allowed(self, target_url_or_domain: str) -> bool:
        extracted = tldextract.extract(target_url_or_domain)
        target_domain = extracted.registered_domain
        target_sub = extracted.subdomain

        if target_domain != self.base_domain:
            return False
        if not self.allowed_subdomains:
            return True

        full_domain = f"{target_sub}.{target_domain}" if target_sub else target_domain
        return full_domain in self.allowed_subdomains or target_domain in self.allowed_subdomains
