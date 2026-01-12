
import argparse
import json
from pathlib import Path
from src.core.compliance import AuthorizationGuard
from src.core.crawler import Crawler
from src.core.parser import Parser
from src.core.attack_mapper import AttackMapper
from src.core.storage import Storage
from src.core.models import ScanSummary
from src.integrations.zap_client import ZapClient
from src.integrations.burp_proxy import BurpProxy
from src.integrations.metasploit_client import MetasploitClient
from src.core.config import load_config

def main():
    parser = argparse.ArgumentParser(description="Authorized Pentest Web Recon Tool")
    parser.add_argument("--config", required=True, help="Path to YAML config")
    parser.add_argument("--target", required=True, help="Root target URL")
    parser.add_argument("--dry-run", action="store_true", help="Do not execute network requests")
    args = parser.parse_args()

    cfg = load_config(args.config)
    guard = AuthorizationGuard(cfg)
    guard.enforce_window()
    guard.enforce_target(args.target)

    storage = Storage(cfg)
    storage.init()

    # Integrations
    zap = ZapClient(cfg) if cfg["integrations"]["zap"]["enabled"] else None
    burp = BurpProxy(cfg) if cfg["integrations"]["burp"]["enabled"] else None
    msf = MetasploitClient(cfg) if cfg["integrations"]["metasploit"]["enabled"] else None

    crawler = Crawler(cfg, burp=burp, dry_run=args.dry_run)
    parser_mod = Parser(cfg)
    mapper = AttackMapper(cfg)

    pages = crawler.crawl_root(args.target)
    for page in pages:
        extracted = parser_mod.extract(page)
        storage.store_page(page)
        storage.store_endpoints(extracted.endpoints)
        storage.store_forms(extracted.forms)
        storage.store_headers(extracted.headers)
        storage.store_scripts(extracted.scripts)

    # Attack vector mapping
    vectors = mapper.map(storage)
    storage.store_attack_vectors(vectors)

    # Optional: trigger ZAP scan (authorized use only)
    if zap:
        zap.submit_target(args.target)
        zap.start_spider(args.target)
        zap.start_active_scan(args.target)
        zap_findings = zap.collect_findings(args.target)
        storage.store_findings(zap_findings)

    # Optional: log Metasploit workspace wiring (no modules executed here)
    if msf:
        msf.prepare_workspace(args.target)

    summary = ScanSummary.from_storage(storage)
    Path("scan_summary.json").write_text(json.dumps(summary.to_dict(), indent=2))
    print("Scan complete. Summary written to scan_summary.json")
import yaml

def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    # minimal validation
    if not cfg.get("authorization", {}).get("authorized", False):
        raise RuntimeError("Authorization flag must be true to proceed.")
    return cfg
from datetime import datetime, timezone
import re

class AuthorizationGuard:
    def __init__(self, cfg: dict):
        self.cfg = cfg

    def enforce_window(self):
        win = self.cfg["authorization"]["window"]
        now = datetime.now(timezone.utc)
        start = datetime.fromisoformat(win["start"]).astimezone(timezone.utc)
        end = datetime.fromisoformat(win["end"]).astimezone(timezone.utc)
        if not (start <= now <= end):
            raise RuntimeError("Current time is outside authorized testing window.")

    def enforce_target(self, target_url: str):
        includes = self.cfg["scope"]["include_patterns"]
        excludes = self.cfg["scope"]["exclude_patterns"]
        if not any(re.search(p, target_url) for p in includes):
            raise RuntimeError("Target URL is not within authorized scope.")
        if any(re.search(p, target_url) for p in excludes):
            raise RuntimeError("Target URL matches excluded pattern.")
from dataclasses import dataclass, field
from typing import List, Dict, Optional

@dataclass
class Page:
    url: str
    status: int
    depth: int
    content_type: str
    html: Optional[str] = None

@dataclass
class Endpoint:
    method: str
    url: str
    params: Dict[str, str] = field(default_factory=dict)

@dataclass
class Form:
    action: str
    method: str
    inputs: List[Dict[str, str]]

@dataclass
class Script:
    url: str
    inline: bool

@dataclass
class Headers:
    url: str
    headers: Dict[str, str]

@dataclass
class AttackVector:
    type: str  # e.g., "input_injection", "auth_bypass_surface", "file_upload_surface"
    evidence: Dict[str, str]

@dataclass
class Finding:
    source: str  # e.g., "ZAP"
    title: str
    severity: str
    cwe: Optional[str]
    url: Optional[str]
    evidence: Dict[str, str]

@dataclass
class ScanSummary:
    pages_count: int
    endpoints_count: int
    forms_count: int
    attack_vectors_count: int
    findings_count: int

    @staticmethod
    def from_storage(storage) -> "ScanSummary":
        return ScanSummary(
            pages_count=storage.count_pages(),
            endpoints_count=storage.count_endpoints(),
            forms_count=storage.count_forms(),
            attack_vectors_count=storage.count_attack_vectors(),
            findings_count=storage.count_findings(),
        )

    def to_dict(self):
        return {
            "pages": self.pages_count,
            "endpoints": self.endpoints_count,
            "forms": self.forms_count,
            "attack_vectors": self.attack_vectors_count,
            "findings": self.findings_count,
        }
import sqlite3
from typing import List
from .models import Page, Endpoint, Form, Headers, Script, AttackVector, Finding

class Storage:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        dsn = cfg["storage"]["dsn"]
        self.conn = sqlite3.connect(dsn)

    def init(self):
        cur = self.conn.cursor()
        cur.executescript("""
        CREATE TABLE IF NOT EXISTS pages (
          url TEXT PRIMARY KEY, status INTEGER, depth INTEGER, content_type TEXT
        );
        CREATE TABLE IF NOT EXISTS endpoints (
          id INTEGER PRIMARY KEY AUTOINCREMENT, method TEXT, url TEXT, params TEXT
        );
        CREATE TABLE IF NOT EXISTS forms (
          id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT, method TEXT, inputs TEXT
        );
        CREATE TABLE IF NOT EXISTS headers (
          url TEXT PRIMARY KEY, headers TEXT
        );
        CREATE TABLE IF NOT EXISTS scripts (
          id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT, inline INTEGER
        );
        CREATE TABLE IF NOT EXISTS attack_vectors (
          id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT, evidence TEXT
        );
        CREATE TABLE IF NOT EXISTS findings (
          id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT, title TEXT, severity TEXT, cwe TEXT, url TEXT, evidence TEXT
        );
        """)
        self.conn.commit()

    def store_page(self, page: Page):
        self.conn.execute("INSERT OR REPLACE INTO pages(url, status, depth, content_type) VALUES(?,?,?,?)",
                          (page.url, page.status, page.depth, page.content_type))
        self.conn.commit()

    def store_endpoints(self, endpoints: List[Endpoint]):
        for e in endpoints:
            self.conn.execute("INSERT INTO endpoints(method, url, params) VALUES(?,?,?)",
                              (e.method, e.url, json_dumps(e.params)))
        self.conn.commit()

    def store_forms(self, forms: List[Form]):
        for f in forms:
            self.conn.execute("INSERT INTO forms(action, method, inputs) VALUES(?,?,?)",
                              (f.action, f.method, json_dumps(f.inputs)))
        self.conn.commit()

    def store_headers(self, headers: Headers):
        self.conn.execute("INSERT OR REPLACE INTO headers(url, headers) VALUES(?,?)",
                          (headers.url, json_dumps(headers.headers)))
        self.conn.commit()

    def store_scripts(self, scripts: List[Script]):
        for s in scripts:
            self.conn.execute("INSERT INTO scripts(url, inline) VALUES(?,?)",
                              (s.url, int(s.inline)))
        self.conn.commit()

    def store_attack_vectors(self, vectors: List[AttackVector]):
        for v in vectors:
            self.conn.execute("INSERT INTO attack_vectors(type, evidence) VALUES(?,?)",
                              (v.type, json_dumps(v.evidence)))
        self.conn.commit()

    def store_findings(self, findings: List[Finding]):
        for f in findings:
            self.conn.execute("INSERT INTO findings(source, title, severity, cwe, url, evidence) VALUES(?,?,?,?,?,?)",
                              (f.source, f.title, f.severity, f.cwe, f.url, json_dumps(f.evidence)))
        self.conn.commit()

    def count_pages(self) -> int:
        return self._count("pages")

    def count_endpoints(self) -> int:
        return self._count("endpoints")

    def count_forms(self) -> int:
        return self._count("forms")

    def count_attack_vectors(self) -> int:
        return self._count("attack_vectors")

    def count_findings(self) -> int:
        return self._count("findings")

    def _count(self, table: str) -> int:
        cur = self.conn.execute(f"SELECT COUNT(*) FROM {table}")
        return cur.fetchone()[0]

def json_dumps(obj) -> str:
    import json
    return json.dumps(obj, separators=(",", ":"))
import asyncio
import re
from urllib.parse import urljoin, urlparse
import aiohttp
from .models import Page
from .compliance import AuthorizationGuard

class Crawler:
    def __init__(self, cfg: dict, burp=None, dry_run=False):
        self.cfg = cfg
        self.max_depth = cfg["crawler"]["max_depth"]
        self.request_budget = cfg["crawler"]["request_budget"]
        self.user_agent = cfg["crawler"]["user_agent"]
        self.include_patterns = [re.compile(p) for p in cfg["scope"]["include_patterns"]]
        self.exclude_patterns = [re.compile(p) for p in cfg["scope"]["exclude_patterns"]]
        self.concurrency = cfg["crawler"]["max_concurrency"]
        self.rate_limit = cfg["crawler"]["rate_limit_per_host"]
        self.burp = burp
        self.dry_run = dry_run

    def crawl_root(self, root_url: str):
        # synchronous wrapper for asyncio run
        return asyncio.run(self._crawl(root_url))

    async def _crawl(self, root_url: str):
        queue = asyncio.Queue()
        await queue.put((root_url, 0))
        visited = set()
        results = []

        timeout = aiohttp.ClientTimeout(total=30)
        connector = aiohttp.TCPConnector(limit_per_host=self.concurrency)
        proxy = self.burp.proxy if self.burp else None

        headers = {"User-Agent": self.user_agent}

        async with aiohttp.ClientSession(timeout=timeout, connector=connector) as session:
            sem = asyncio.Semaphore(self.concurrency)
            tasks = []
            while not queue.empty() and len(visited) < self.request_budget:
                url, depth = await queue.get()
                if url in visited or depth > self.max_depth:
                    continue
                if not self._in_scope(url):
                    continue
                visited.add(url)
                tasks.append(asyncio.create_task(self._fetch(session, url, depth, headers, proxy, results, queue)))
            await asyncio.gather(*tasks)
        return results

    async def _fetch(self, session, url, depth, headers, proxy, results, queue):
        try:
            if self.dry_run:
                results.append(Page(url=url, status=0, depth=depth, content_type="dry-run"))
                return
            async with session.get(url, headers=headers, proxy=proxy) as resp:
                ct = resp.headers.get("Content-Type", "")
                html = await resp.text(errors="ignore") if "text/html" in ct else None
                results.append(Page(url=url, status=resp.status, depth=depth, content_type=ct, html=html))
                if html and depth < self.max_depth:
                    for link in self._extract_links(url, html):
                        await queue.put((link, depth + 1))
        except Exception:
            # keep minimal logging here; expand in production
            return

    def _extract_links(self, base_url: str, html: str):
        # Minimal link extraction; replace with robust parser as needed
        import re
        links = set()
        for m in re.finditer(r'href=["\']([^"\']+)["\']', html, re.IGNORECASE):
            link = urljoin(base_url, m.group(1))
            if self._in_scope(link):
                links.add(link)
        return links

    def _in_scope(self, url: str) -> bool:
        if any(p.search(url) for p in self.exclude_patterns):
            return False
        return any(p.search(url) for p in self.include_patterns)
from typing import List
from .models import Page, Endpoint, Form, Script, Headers

class Extracted:
    def __init__(self):
        self.endpoints: List[Endpoint] = []
        self.forms: List[Form] = []
        self.headers: Headers = None
        self.scripts: List[Script] = []

class Parser:
    def __init__(self, cfg: dict):
        self.cfg = cfg

    def extract(self, page: Page) -> Extracted:
        ext = Extracted()
        if page.html:
            ext.endpoints.extend(self._extract_endpoints(page))
            ext.forms.extend(self._extract_forms(page))
            ext.scripts.extend(self._extract_scripts(page))
        ext.headers = Headers(url=page.url, headers={})  # Populate with real headers if available
        return ext

    def _extract_endpoints(self, page: Page) -> List[Endpoint]:
        # rudimentary endpoint extraction from JS fetch/xhr patterns
        import re
        endpoints = []
        for m in re.finditer(r'(fetch|xhr|axios)\(["\']([^"\']+)["\']', page.html, re.IGNORECASE):
            endpoints.append(Endpoint(method="GET", url=m.group(2), params={}))
        return endpoints

    def _extract_forms(self, page: Page) -> List[Form]:
        import re
        forms = []
        for fm in re.finditer(r"<form[^>]*>(.*?)</form>", page.html, re.IGNORECASE | re.DOTALL):
            method_m = re.search(r'method=["\'](\w+)["\']', fm.group(0), re.IGNORECASE)
            action_m = re.search(r'action=["\']([^"\']+)["\']', fm.group(0), re.IGNORECASE)
            inputs = []
            for im in re.finditer(r'<input[^>]*name=["\']([^"\']+)["\'][^>]*>', fm.group(1), re.IGNORECASE):
                inputs.append({"name": im.group(1)})
            forms.append(Form(action=action_m.group(1) if action_m else page.url,
                              method=(method_m.group(1) if method_m else "GET").upper(),
                              inputs=inputs))
        return forms

    def _extract_scripts(self, page: Page) -> List[Script]:
        import re
        scripts = []
        for sm in re.finditer(r'<script[^>]*src=["\']([^"\']+)["\']', page.html, re.IGNORECASE):
            scripts.append(Script(url=sm.group(1), inline=False))
        for sm in re.finditer(r'<script[^>]*>(.*?)</script>', page.html, re.IGNORECASE | re.DOTALL):
            scripts.append(Script(url=page.url + "#inline", inline=True))
        return scripts
from typing import List
from .models import AttackVector
from .storage import Storage

class AttackMapper:
    def __init__(self, cfg: dict):
        self.cfg = cfg

    def map(self, storage: Storage) -> List[AttackVector]:
        # Example heuristics: forms -> input_injection, file inputs -> file_upload_surface
        vectors: List[AttackVector] = []
        cur = storage.conn.execute("SELECT action, method, inputs FROM forms")
        for row in cur.fetchall():
            action, method, inputs_json = row
            import json
            inputs = json.loads(inputs_json)
            if inputs:
                vectors.append(AttackVector(
                    type="input_injection",
                    evidence={"action": action, "method": method, "inputs": ",".join(i.get("name","") for i in inputs)}
                ))
            # file input detection heuristic
            if any("file" in i.get("type", "") for i in inputs):
                vectors.append(AttackVector(
                    type="file_upload_surface",
                    evidence={"action": action}
                ))
        # Additional heuristics can include authentication flows, session cookies, etc.
        return vectors
import time
from typing import List
from src.core.models import Finding

class ZapClient:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.api_key = cfg["integrations"]["zap"]["api_key"]
        self.api_base = cfg["integrations"]["zap"]["api_base"]
        self.proxy = cfg["integrations"]["zap"].get("proxy")

    def submit_target(self, target: str):
        # No-op: ZAP spider can take a URL directly
        pass

    def start_spider(self, target: str):
        # Example REST call via requests (avoid detailed exploitation logic)
        import requests
        params = {"apikey": self.api_key, "url": target, "maxChildren": 10}
        requests.get(f"{self.api_base}/JSON/spider/action/scan", params=params, proxies=self._proxies())

    def start_active_scan(self, target: str):
        import requests
        params = {"apikey": self.api_key, "url": target}
        requests.get(f"{self.api_base}/JSON/ascan/action/scan", params=params, proxies=self._proxies())

    def collect_findings(self, target: str) -> List[Finding]:
        import requests
        params = {"apikey": self.api_key}
        alerts = requests.get(f"{self.api_base}/JSON/alert/view/alerts", params=params, proxies=self._proxies()).json().get("alerts", [])
        findings: List[Finding] = []
        for a in alerts:
            findings.append(Finding(
                source="ZAP",
                title=a.get("alert", ""),
                severity=a.get("risk", ""),
                cwe=a.get("cweid"),
                url=a.get("url"),
                evidence={"param": a.get("param", ""), "evidence": a.get("evidence", "")}
            ))
        return findings

    def _proxies(self):
        return {"http": self.proxy, "https": self.proxy} if self.proxy else None
class BurpProxy:
    """
    Minimal integration: route crawler traffic through Burp proxy for manual analysis.
    Burp Suite does not expose a general REST API for Community/Professional scans; deeper integration requires a Burp Extender (Java).
    """
    def __init__(self, cfg: dict):
        self.proxy = cfg["integrations"]["burp"]["proxy"]
class MetasploitClient:
    """
    Metasploit integration via MSFRPC using pymetasploit3 can manage workspaces and modules.
    This stub does not execute any modules; it prepares a workspace and tags targets for later authorized use.
    """
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.enabled = cfg["integrations"]["metasploit"]["enabled"]
        self.host = cfg["integrations"]["metasploit"]["host"]
        self.port = cfg["integrations"]["metasploit"]["port"]
        self.user = cfg["integrations"]["metasploit"]["user"]
        self.password = cfg["integrations"]["metasploit"]["password"]

    def prepare_workspace(self, target: str):
        # Placeholder: in a real implementation, connect to MSFRPC and create/select workspace
        # from metasploit.msfrpc import MsfRpcClient
        # client = MsfRpcClient(self.password, username=self.user, port=self.port, server=self.host)
        # client.workspaces.add("authorized_pentest")
        # client.db.hosts.create(target)
        return True

if __name__ == "__main__":
    main()