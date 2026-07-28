#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tfrecon.py  —  ThreatFox tabanlı CTI Recon Aracı
=================================================

Bilinen kötü amaçlı (C2) altyapıyı, abuse.ch ThreatFox savunma beslemesinden
IOC olarak çekip karakterize etmek için tasarlanmış bir mavi-takım / threat-intel
aracı.

MODLAR
------
  1) API'den IOC'leri çeker, her ip:port endpoint'inin ekran görüntüsünü alır.
  2) IOC'lerden IP'leri ayıklar + uniq'ler, nmap -sV -Pn -n çalıştırır,
     tespit edilen HTTP portlarının ekran görüntüsünü alır.
  3) IP'lere nmap (+ vulners scripti) çalıştırır, tespit edilen ürün
     versiyonları için public CVE var mı bakar (KIRMIZI), sonra
     nuclei-templates deposunda o CVE'ye ait şablon var mı arar (YEŞİL).

BELLEK / CACHE
--------------
Tüm veriler SQLite'ta (data/recon.db) saklanır:
  - Aynı sorgu (malware+limit) için IOC'ler tekrar çekilmez.
  - Bir IP için yapılan nmap taraması tekrar edilmez (modlar arası paylaşılır).
  - Alınan ekran görüntüleri tekrar alınmaz.
--refresh ile önbellek atlanır ve her şey yeniden yapılır.

!!! GÜVENLİK UYARISI !!!
Bu araç KÖTÜ AMAÇLI sunuculara bağlanır (tarayıcı + tarama). Mutlaka
izole / tek kullanımlık bir sanal makinede (VM) ve ayrı bir ağda çalıştırın.

KURULUM
-------
  sudo apt install nmap git
  pip install requests playwright colorama
  playwright install chromium
  # (mode 3 CVE tespiti için nmap'in 'vulners' scripti gerekir; genelde
  #  nmap ile gelir, gelmezse: https://github.com/vulnersCom/nmap-vulners )

KULLANIM
--------
  export THREATFOX_AUTH_KEY="xxxxxxx"
  python tfrecon.py --mode 1 --malware "Cobalt Strike" --limit 10
  python tfrecon.py --mode 2 --malware "Cobalt Strike" --limit 10
  python tfrecon.py --mode 3 --malware "Cobalt Strike" --limit 10 --refresh
"""

import argparse
import hashlib
import ipaddress
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

# ---- Renkler (colorama) -----------------------------------------------------
try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init()
    RED = Fore.RED + Style.BRIGHT
    GREEN = Fore.GREEN + Style.BRIGHT
    YELLOW = Fore.YELLOW
    CYAN = Fore.CYAN
    RESET = Style.RESET_ALL
except Exception:  # colorama yoksa düz ANSI'ye düş
    RED, GREEN, YELLOW, CYAN, RESET = "\033[91m", "\033[92m", "\033[93m", "\033[96m", "\033[0m"

API_URL = "https://threatfox-api.abuse.ch/api/v1/"
NUCLEI_REPO = "https://github.com/projectdiscovery/nuclei-templates"

# =============================================================================
# Logging / Debug
# =============================================================================
def setup_logger(log_dir: Path, verbose: bool = True) -> logging.Logger:
    log_dir.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("tfrecon")
    logger.setLevel(logging.DEBUG)
    logger.handlers.clear()

    fmt = logging.Formatter(
        fmt="%(asctime)s [%(levelname)-5s] %(message)s",
        datefmt="%H:%M:%S",
    )

    sh = logging.StreamHandler(sys.stdout)
    sh.setLevel(logging.DEBUG if verbose else logging.INFO)
    sh.setFormatter(fmt)
    logger.addHandler(sh)

    fh = logging.FileHandler(log_dir / f"tfrecon_{datetime.now():%Y%m%d_%H%M%S}.log", encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(fmt)
    logger.addHandler(fh)
    return logger


def banner(log: logging.Logger, text: str):
    line = "=" * 70
    log.info("%s", line)
    log.info("  %s", text)
    log.info("%s", line)


# =============================================================================
# Depolama / Bellek (SQLite)
# =============================================================================
class Store:
    """IOC, tarama ve bulguların kalıcı olarak saklandığı SQLite katmanı."""

    def __init__(self, db_path: Path, log: logging.Logger):
        self.log = log
        self.db_path = db_path
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.log.debug("[DB] Veritabanı açılıyor: %s", db_path)
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self):
        c = self.conn.cursor()
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS iocs (
                ioc_id      TEXT,
                query_sig   TEXT,
                ioc         TEXT,
                ip          TEXT,
                port        INTEGER,
                ioc_type    TEXT,
                malware     TEXT,
                threat_type TEXT,
                confidence  INTEGER,
                first_seen  TEXT,
                fetched_at  TEXT,
                PRIMARY KEY (ioc_id, query_sig)
            );
            CREATE TABLE IF NOT EXISTS scans (
                ip         TEXT,
                profile    TEXT,          -- 'basic' | 'vuln'
                scanned_at TEXT,
                raw_xml    TEXT,
                PRIMARY KEY (ip, profile)
            );
            CREATE TABLE IF NOT EXISTS screenshots (
                target     TEXT,          -- ip:port
                mode       INTEGER,
                url        TEXT,
                path       TEXT,
                taken_at   TEXT,
                PRIMARY KEY (target, mode)
            );
            CREATE TABLE IF NOT EXISTS cve_findings (
                ip             TEXT,
                port           INTEGER,
                product        TEXT,
                version        TEXT,
                cve            TEXT,
                cvss           TEXT,
                template_paths TEXT,
                found_at       TEXT,
                PRIMARY KEY (ip, port, cve)
            );
            CREATE TABLE IF NOT EXISTS mode1_runs (
                query_sig  TEXT PRIMARY KEY,
                ran_at     TEXT
            );
            """
        )
        self.conn.commit()

    # ---- IOC ----
    def get_iocs(self, query_sig: str):
        rows = self.conn.execute(
            "SELECT * FROM iocs WHERE query_sig=? ORDER BY first_seen DESC", (query_sig,)
        ).fetchall()
        return [dict(r) for r in rows]

    def save_iocs(self, query_sig: str, iocs: list):
        now = datetime.now(timezone.utc).isoformat()
        for it in iocs:
            self.conn.execute(
                """INSERT OR REPLACE INTO iocs
                   (ioc_id, query_sig, ioc, ip, port, ioc_type, malware,
                    threat_type, confidence, first_seen, fetched_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (it["ioc_id"], query_sig, it["ioc"], it["ip"], it["port"],
                 it["ioc_type"], it["malware"], it["threat_type"],
                 it["confidence"], it["first_seen"], now),
            )
        self.conn.commit()

    # ---- Tarama ----
    def get_scan(self, ip: str):
        # Tek tarama profili ('full', vulners dahil) -> her iki mod da paylaşır.
        row = self.conn.execute(
            "SELECT * FROM scans WHERE ip=? ORDER BY scanned_at DESC LIMIT 1", (ip,)
        ).fetchone()
        return dict(row) if row else None

    def save_scan(self, ip: str, raw_xml: str):
        self.conn.execute(
            "INSERT OR REPLACE INTO scans (ip, profile, scanned_at, raw_xml) VALUES (?,?,?,?)",
            (ip, "full", datetime.now(timezone.utc).isoformat(), raw_xml),
        )
        self.conn.commit()

    # ---- Ekran görüntüsü ----
    def get_screenshot(self, target: str, mode: int):
        row = self.conn.execute(
            "SELECT * FROM screenshots WHERE target=? AND mode=?", (target, mode)
        ).fetchone()
        return dict(row) if row else None

    def get_screenshot_any(self, target: str):
        """ip:port için HERHANGİ bir modda alınmış ss varsa döndürür."""
        row = self.conn.execute(
            "SELECT * FROM screenshots WHERE target=? ORDER BY taken_at DESC LIMIT 1", (target,)
        ).fetchone()
        return dict(row) if row else None

    def save_screenshot(self, target: str, mode: int, url: str, path: str):
        self.conn.execute(
            "INSERT OR REPLACE INTO screenshots (target, mode, url, path, taken_at) VALUES (?,?,?,?,?)",
            (target, mode, url, path, datetime.now(timezone.utc).isoformat()),
        )
        self.conn.commit()

    # ---- Mod 1 oturum işareti ----
    def mark_mode1_run(self, query_sig: str):
        self.conn.execute(
            "INSERT OR REPLACE INTO mode1_runs (query_sig, ran_at) VALUES (?,?)",
            (query_sig, datetime.now(timezone.utc).isoformat()),
        )
        self.conn.commit()

    def has_mode1_run(self, query_sig: str) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM mode1_runs WHERE query_sig=?", (query_sig,)
        ).fetchone()
        return row is not None

    def flush_mode1_runs(self, query_sig: str = None):
        if query_sig:
            self.conn.execute("DELETE FROM mode1_runs WHERE query_sig=?", (query_sig,))
        else:
            self.conn.execute("DELETE FROM mode1_runs")
        self.conn.commit()

    def get_mode1_ips(self) -> set:
        """Mod 1'de ekran görüntüsü BAŞARIYLA alınan IP'ler (target=ip:port)."""
        rows = self.conn.execute(
            "SELECT DISTINCT target FROM screenshots WHERE mode=1"
        ).fetchall()
        ips = set()
        for r in rows:
            ip = r["target"].rpartition(":")[0]
            if ip:
                ips.add(ip)
        return ips

    # ---- CVE bulgusu ----
    def save_finding(self, ip, port, product, version, cve, cvss, template_paths):
        self.conn.execute(
            """INSERT OR REPLACE INTO cve_findings
               (ip, port, product, version, cve, cvss, template_paths, found_at)
               VALUES (?,?,?,?,?,?,?,?)""",
            (ip, port, product, version, cve, cvss, json.dumps(template_paths),
             datetime.now(timezone.utc).isoformat()),
        )
        self.conn.commit()


def query_sig(malware: str, limit: int) -> str:
    raw = f"{malware.strip().lower()}|{limit}"
    return hashlib.sha1(raw.encode()).hexdigest()[:12]


# =============================================================================
# ThreatFox API istemcisi
# =============================================================================
def fetch_iocs(store: Store, log: logging.Logger, api_key: str,
               malware: str, limit: int, data_dir: Path, refresh: bool):
    sig = query_sig(malware, limit)
    log.debug("[SIG] Sorgu imzası: %s  (malware='%s', limit=%d)", sig, malware, limit)

    if not refresh:
        cached = store.get_iocs(sig)
        if cached:
            log.info("%s[CACHE HIT] '%s' için %d IOC bellekten getirildi (API çağrısı yok).%s",
                     CYAN, malware, len(cached), RESET)
            return cached
        log.debug("[CACHE MISS] Bu sorgu için bellekte kayıt yok, API'ye gidilecek.")
    else:
        log.debug("[REFRESH] --refresh aktif, önbellek atlanıyor.")

    import requests  # geç import: sadece gerektiğinde
    log.info("[API] ThreatFox'a POST atılıyor -> %s", API_URL)
    payload = {"query": "malwareinfo", "malware": malware, "limit": limit}
    try:
        resp = requests.post(API_URL, headers={"Auth-Key": api_key},
                             json=payload, timeout=30)
    except Exception as e:
        log.error("[API] İstek başarısız: %s", e)
        return []

    log.debug("[API] HTTP %s, %d bayt yanıt alındı.", resp.status_code, len(resp.content))
    try:
        data = resp.json()
    except Exception as e:
        log.error("[API] JSON çözümlenemedi: %s -- ham yanıt: %.200s", e, resp.text)
        return []

    if data.get("query_status") != "ok":
        log.error("[API] Sorgu durumu 'ok' değil: %s", data.get("query_status"))
        return []

    info = data.get("query_info", {})
    log.debug("[API] Kapsam=%s, sonuç=%s/%s",
              info.get("search_scope"), info.get("result_count"), info.get("result_max"))

    parsed = []
    for item in data.get("data", []):
        ioc = item.get("ioc", "")
        ip, port = _split_ip_port(item.get("ioc_type", ""), ioc)
        parsed.append({
            "ioc_id": item.get("id"),
            "ioc": ioc,
            "ip": ip,
            "port": port,
            "ioc_type": item.get("ioc_type"),
            "malware": item.get("malware_printable"),
            "threat_type": item.get("threat_type"),
            "confidence": item.get("confidence_level"),
            "first_seen": item.get("first_seen"),
        })

    log.info("[API] %d IOC ayrıştırıldı ve belleğe yazılıyor.", len(parsed))
    store.save_iocs(sig, parsed)

    # Kolay yeniden kullanım için JSON dökümü de bırak
    dump = data_dir / f"iocs_{sig}_{datetime.now():%Y%m%d_%H%M%S}.json"
    dump.write_text(json.dumps(parsed, indent=2, ensure_ascii=False), encoding="utf-8")
    log.debug("[DUMP] IOC'ler JSON olarak da kaydedildi: %s", dump)
    return parsed


def _split_ip_port(ioc_type: str, ioc: str):
    """ip:port tipindeki IOC'den (ip, port) döndürür; değilse (None, None)."""
    if ioc_type != "ip:port" or ":" not in ioc:
        return None, None
    host, _, port = ioc.rpartition(":")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return None, None
    try:
        return host, int(port)
    except ValueError:
        return host, None


def unique_ips(iocs: list, log: logging.Logger):
    ips = sorted({i["ip"] for i in iocs if i.get("ip")})
    log.info("[UNIQ] %d IOC içinden %d benzersiz IP ayıklandı.", len(iocs), len(ips))
    for ip in ips:
        log.debug("    -> %s", ip)
    return ips


def select_scan_ips(store, log, iocs, sig, flush):
    """Mod 2/3 için taranacak IP listesini belirler.

    - Bu sorgu için Mod 1 çalıştırılmışsa (oturum var): yalnızca ekran
      görüntüsü BAŞARIYLA alınan IP'ler taranır.
    - Mod 1 hiç çalıştırılmamışsa ya da --flush-sessions verilmişse:
      TÜM benzersiz IP'ler taranır.
    """
    all_ips = unique_ips(iocs, log)

    if flush:
        log.info("%s[SESSION] --flush-sessions aktif: oturum filtresi yok, TÜM %d IP işlenecek.%s",
                 YELLOW, len(all_ips), RESET)
        return all_ips

    if not store.has_mode1_run(sig):
        log.info("%s[SESSION] Bu sorgu için Mod 1 oturumu YOK: TÜM %d IP işlenecek.%s",
                 YELLOW, len(all_ips), RESET)
        return all_ips

    ss_ips = store.get_mode1_ips()
    selected = [ip for ip in all_ips if ip in ss_ips]
    skipped = [ip for ip in all_ips if ip not in ss_ips]
    log.info("%s[SESSION] Mod 1 oturumu bulundu: yalnızca ss'i ALINABİLEN %d/%d IP işlenecek.%s",
             CYAN, len(selected), len(all_ips), RESET)
    for ip in skipped:
        log.debug("    [atlanıyor] %s (Mod 1'de ekran görüntüsü alınamamıştı)", ip)
    if not selected:
        log.warning("[SESSION] Mod 1'de hiçbir IP'nin ss'i alınamamış; işlenecek IP yok. "
                    "Tümünü taramak için --flush-sessions kullan.")
    return selected


# =============================================================================
# Ekran görüntüsü (Playwright)
# =============================================================================
class Screenshotter:
    def __init__(self, log: logging.Logger, timeout_ms: int = 15000):
        self.log = log
        self.timeout = timeout_ms
        self._pw = None
        self._browser = None
        self._ctx = None

    def __enter__(self):
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self.log.error("[SS] playwright kurulu değil. -> pip install playwright && playwright install chromium")
            raise
        self.log.debug("[SS] Headless Chromium başlatılıyor...")
        self._pw = sync_playwright().start()
        self._browser = self._pw.chromium.launch(headless=True)
        # Kötü amaçlı hostlar için: hataları yut, kimlik doğrulamasız TLS kabul et
        self._ctx = self._browser.new_context(
            ignore_https_errors=True,
            viewport={"width": 1280, "height": 800},
        )
        self._ctx.set_default_navigation_timeout(self.timeout)
        return self

    def __exit__(self, *exc):
        self.log.debug("[SS] Tarayıcı kapatılıyor.")
        try:
            if self._ctx: self._ctx.close()
            if self._browser: self._browser.close()
            if self._pw: self._pw.stop()
        except Exception:
            pass

    def capture(self, host: str, port: int, out_path: Path, prefer_https=None):
        """Şemaları dener, ilk başarılı olanı çeker.

        prefer_https:
          True  -> önce https (443/8443 gibi TLS portları, ya da nmap 'ssl'/https dedi)
          False -> önce http
          None  -> port sezgisi (443/4443/8443/9443/10443 -> önce https)
        """
        if prefer_https is None:
            prefer_https = port in (443, 4443, 8443, 9443, 10443)
        schemes = ("https", "http") if prefer_https else ("http", "https")
        self.log.debug("[SS] %s:%d için şema sırası: %s", host, port, schemes)
        for scheme in schemes:
            url = f"{scheme}://{host}:{port}"
            self.log.debug("[SS] Deneniyor: %s", url)
            page = self._ctx.new_page()
            try:
                page.goto(url, wait_until="domcontentloaded")
                out_path.parent.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(out_path), full_page=True)
                self.log.info("%s[SS OK]%s %s -> %s", GREEN, RESET, url, out_path.name)
                return True, url
            except Exception as e:
                self.log.debug("[SS] %s başarısız: %s", url, str(e).splitlines()[0][:120])
            finally:
                page.close()
        self.log.warning("[SS] %s:%s için ekran görüntüsü alınamadı.", host, port)
        return False, None


# =============================================================================
# Nmap
# =============================================================================
def ensure_nmap(log: logging.Logger) -> bool:
    if shutil.which("nmap") is None:
        log.error("[NMAP] nmap bulunamadı. -> sudo apt install nmap")
        return False
    return True


def run_nmap(store: Store, log: logging.Logger, ip: str, refresh: bool):
    # Tek tarama: -sV -Pn -n + vulners. Sonuç IP başına cache'lenir ve
    # hem Mod 2 (http portu) hem Mod 3 (CVE) tarafından PAYLAŞILIR.
    if not refresh:
        cached = store.get_scan(ip)
        if cached:
            log.info("%s[SCAN CACHE HIT]%s %s daha önce taranmış (%s), tekrar taranmıyor.",
                     CYAN, RESET, ip, cached["scanned_at"][:19])
            return cached["raw_xml"]

    cmd = ["nmap", "-sV", "-Pn", "-n", "--script", "vulners", "-oX", "-", ip]
    log.info("[NMAP] Çalıştırılıyor: %s", " ".join(cmd))
    t0 = time.time()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
    except subprocess.TimeoutExpired:
        log.error("[NMAP] %s taraması zaman aşımına uğradı.", ip)
        return None
    log.debug("[NMAP] %s tamamlandı (%.1f sn, çıkış=%d).", ip, time.time() - t0, proc.returncode)
    if proc.returncode != 0 and not proc.stdout:
        log.error("[NMAP] Hata: %s", proc.stderr.strip()[:300])
        return None

    store.save_scan(ip, proc.stdout)
    log.debug("[NMAP] %s sonucu belleğe yazıldı (Mod 2 ve Mod 3 paylaşacak).", ip)
    return proc.stdout


def parse_nmap_xml(xml_text: str, log: logging.Logger):
    """[{port, proto, state, service, product, version, is_http, cves:[(cve,cvss)]}] döndürür."""
    results = []
    if not xml_text:
        return results
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        log.error("[PARSE] nmap XML çözümlenemedi: %s", e)
        return results

    for host in root.iter("host"):
        for port in host.iter("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            name = svc.get("name", "") if svc is not None else ""
            product = svc.get("product", "") if svc is not None else ""
            version = svc.get("version", "") if svc is not None else ""
            tunnel = svc.get("tunnel", "") if svc is not None else ""

            is_http = (
                "http" in name.lower()
                or "http" in product.lower()
                or name.lower() in {"http", "https", "http-proxy", "http-alt", "https-alt"}
            )

            cves = []
            for script in port.findall("script"):
                if script.get("id") == "vulners":
                    cves.extend(_parse_vulners(script.get("output", "")))

            results.append({
                "port": int(port.get("portid")),
                "proto": port.get("protocol"),
                "state": "open",
                "service": name,
                "product": product,
                "version": version,
                "tunnel": tunnel,
                "is_http": is_http,
                "cves": cves,
            })
    return results


_CVE_RE = re.compile(r"(CVE-\d{4}-\d{4,7})")
_CVSS_RE = re.compile(r"(\d{1,2}\.\d)")

def _parse_vulners(output: str):
    """vulners script çıktısından (CVE, CVSS) çiftleri çıkarır."""
    found = {}
    for line in output.splitlines():
        m = _CVE_RE.search(line)
        if not m:
            continue
        cve = m.group(1)
        cvss_m = _CVSS_RE.search(line)
        cvss = cvss_m.group(1) if cvss_m else "?"
        # aynı CVE için en yüksek/ilk skoru tut
        if cve not in found:
            found[cve] = cvss
    return list(found.items())


# =============================================================================
# nuclei-templates ile CVE eşleştirme
# =============================================================================
def ensure_nuclei_templates(data_dir: Path, log: logging.Logger, update: bool = False):
    repo = data_dir / "nuclei-templates"
    if repo.exists():
        log.debug("[NUCLEI] Yerel şablon deposu mevcut: %s", repo)
        if update:
            log.info("[NUCLEI] Depo güncelleniyor (git pull)...")
            subprocess.run(["git", "-C", str(repo), "pull", "--depth", "1"],
                           capture_output=True, text=True)
        return repo

    if shutil.which("git") is None:
        log.error("[NUCLEI] git yok, depo klonlanamıyor.")
        return None
    log.info("[NUCLEI] Şablon deposu klonlanıyor (ilk sefer, biraz sürebilir)...")
    r = subprocess.run(
        ["git", "clone", "--depth", "1", NUCLEI_REPO, str(repo)],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        log.error("[NUCLEI] Klonlama başarısız: %s", r.stderr.strip()[:200])
        return None
    log.info("[NUCLEI] Depo hazır: %s", repo)
    return repo


def find_templates_for_cve(repo: Path, cve: str, log: logging.Logger):
    """nuclei-templates dosya adları CVE-XXXX-YYYY.yaml şeklindedir."""
    if repo is None:
        return []
    matches = [str(p.relative_to(repo)) for p in repo.rglob(f"{cve}.yaml")]
    if not matches:
        matches = [str(p.relative_to(repo)) for p in repo.rglob(f"*{cve}*.yaml")]
    log.debug("[NUCLEI] %s için %d şablon bulundu.", cve, len(matches))
    return matches


# =============================================================================
# MODLAR
# =============================================================================
def mode1(store, log, iocs, screenshots_dir, refresh, sig, refresh_shots=False):
    banner(log, "MOD 1: IOC endpoint ekran görüntüleri")
    targets = [i for i in iocs if i.get("ip") and i.get("port")]
    log.info("[MOD1] %d adet ip:port endpoint işlenecek.", len(targets))
    out_dir = screenshots_dir / "mode1_endpoints"

    to_do = []
    for t in targets:
        tgt = f"{t['ip']}:{t['port']}"
        if not refresh and not refresh_shots:
            prev = store.get_screenshot_any(tgt)
            if prev:
                log.debug("[MOD1] %s daha önce çekilmiş (mod %s), atlanıyor: %s",
                          tgt, prev["mode"], prev["path"])
                continue
        to_do.append(t)

    if not to_do:
        log.info("[MOD1] Yapılacak yeni ekran görüntüsü yok (hepsi bellekte).")
        return

    with Screenshotter(log) as ss:
        for t in to_do:
            tgt = f"{t['ip']}:{t['port']}"
            out = out_dir / f"{t['ip']}_{t['port']}.png"
            ok, url = ss.capture(t["ip"], t["port"], out)
            if ok:
                store.save_screenshot(tgt, 1, url, str(out))
    store.mark_mode1_run(sig)
    log.debug("[MOD1] Oturum işaretlendi (sig=%s). Sonraki Mod 2/3 yalnızca ss'i alınan IP'leri işleyecek.", sig)
    log.info("[MOD1] Tamamlandı. Çıktı klasörü: %s", out_dir)


def mode2(store, log, iocs, screenshots_dir, refresh, sig, flush, refresh_shots=False):
    banner(log, "MOD 2: nmap + HTTP portlarının ekran görüntüsü")
    if not ensure_nmap(log):
        return
    ips = select_scan_ips(store, log, iocs, sig, flush)
    if not ips:
        log.info("[MOD2] İşlenecek IP yok, çıkılıyor.")
        return
    out_dir = screenshots_dir / "mode2_http"

    http_targets = []  # (ip, port, prefer_https)
    for ip in ips:
        xml = run_nmap(store, log, ip, refresh=refresh)
        ports = parse_nmap_xml(xml, log)
        log.info("[MOD2] %s -> %d açık port.", ip, len(ports))
        for p in ports:
            tag = f"{p['service']}/{p['product']} {p['version']}".strip()
            log.debug("    %s:%d  %s  %s", ip, p["port"], p["proto"], tag)
            if p["is_http"]:
                # nmap 'ssl' tüneli veya https servisi -> otomatik SSL
                prefer_https = (
                    p.get("tunnel") == "ssl"
                    or "https" in p["service"].lower()
                    or "ssl" in p["service"].lower()
                    or p["port"] in (443, 4443, 8443, 9443, 10443)
                )
                http_targets.append((ip, p["port"], prefer_https))
                scheme = "https" if prefer_https else "http"
                log.info("%s[MOD2] HTTP tespit: %s:%d (%s) -> %s%s",
                         YELLOW, ip, p["port"], tag, scheme, RESET)

    if not http_targets:
        log.info("[MOD2] Hiç HTTP portu bulunamadı.")
        return

    log.info("[MOD2] Toplam %d HTTP endpoint için görüntü kontrol edilecek.", len(http_targets))
    with Screenshotter(log) as ss:
        for ip, port, prefer_https in http_targets:
            tgt = f"{ip}:{port}"
            if not refresh and not refresh_shots:
                prev = store.get_screenshot_any(tgt)
                if prev:
                    log.debug("[MOD2] %s daha önce çekilmiş (mod %s), atlanıyor: %s",
                              tgt, prev["mode"], prev["path"])
                    continue
            out = out_dir / f"{ip}_{port}.png"
            ok, url = ss.capture(ip, port, out, prefer_https=prefer_https)
            if ok:
                store.save_screenshot(tgt, 2, url, str(out))
    log.info("[MOD2] Tamamlandı. Çıktı klasörü: %s", out_dir)


def mode3(store, log, iocs, data_dir, refresh, update_templates, sig, flush):
    banner(log, "MOD 3: nmap + CVE tespiti + nuclei-templates eşleştirme")
    if not ensure_nmap(log):
        return
    ips = select_scan_ips(store, log, iocs, sig, flush)
    if not ips:
        log.info("[MOD3] İşlenecek IP yok, çıkılıyor.")
        return
    repo = ensure_nuclei_templates(data_dir, log, update=update_templates)

    total_cves = 0
    for ip in ips:
        xml = run_nmap(store, log, ip, refresh=refresh)
        ports = parse_nmap_xml(xml, log)
        log.info("[MOD3] %s -> %d açık port incelendi.", ip, len(ports))

        for p in ports:
            if not p["cves"]:
                continue
            svc = f"{p['product']} {p['version']}".strip() or p["service"]
            print(f"\n{RED}[!] {ip}:{p['port']}  ({svc})  -- {len(p['cves'])} public CVE{RESET}")
            for cve, cvss in p["cves"]:
                total_cves += 1
                # Zafiyet -> KIRMIZI
                print(f"    {RED}{cve}  (CVSS: {cvss}){RESET}")
                # nuclei şablonu -> YEŞİL
                templates = find_templates_for_cve(repo, cve, log) if repo else []
                if templates:
                    for tmpl in templates:
                        print(f"        {GREEN}nuclei template: {tmpl}{RESET}")
                else:
                    print(f"        {YELLOW}nuclei template bulunamadı{RESET}")
                store.save_finding(ip, p["port"], p["product"], p["version"],
                                   cve, cvss, templates)

    print()
    log.info("[MOD3] Tamamlandı. Toplam %d CVE bulgusu belleğe kaydedildi (cve_findings tablosu).", total_cves)


# =============================================================================
# main
# =============================================================================
def main():
    ap = argparse.ArgumentParser(
        description="ThreatFox tabanlı CTI recon aracı (3 modlu, bellekli).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--mode", type=int, choices=[1, 2, 3], required=True,
                    help="1: endpoint ss | 2: nmap+http ss | 3: nmap+CVE+nuclei")
    ap.add_argument("--malware", required=True, help="Örn: 'Cobalt Strike'")
    ap.add_argument("--limit", type=int, default=10, help="Çekilecek IOC sayısı")
    ap.add_argument("--api-key", default=os.environ.get("THREATFOX_AUTH_KEY"),
                    help="ThreatFox Auth-Key (veya THREATFOX_AUTH_KEY ortam değişkeni)")
    ap.add_argument("--data-dir", default="./tfrecon_data", help="Veri/bellek klasörü")
    ap.add_argument("--refresh", action="store_true",
                    help="Önbelleği atla; IOC/tarama/ekran görüntülerini yeniden yap")
    ap.add_argument("--refresh-shots", action="store_true",
                    help="Sadece ekran görüntülerini yeniden al (nmap ve IOC cache'i korunur)")
    ap.add_argument("--flush-sessions", action="store_true",
                    help="Mod 1 oturum filtresini yok say: Mod 2/3 TÜM IP'leri işler")
    ap.add_argument("--update-templates", action="store_true",
                    help="Mod 3: nuclei-templates deposunu git pull ile güncelle")
    ap.add_argument("--quiet", action="store_true", help="Debug çıktısını azalt")
    args = ap.parse_args()

    if not args.api_key:
        print("HATA: API anahtarı yok. --api-key ver ya da THREATFOX_AUTH_KEY ayarla.", file=sys.stderr)
        sys.exit(1)

    data_dir = Path(args.data_dir)
    screenshots_dir = data_dir / "screenshots"
    log = setup_logger(data_dir / "logs", verbose=not args.quiet)

    banner(log, f"tfrecon başlatıldı | mod={args.mode} malware='{args.malware}' limit={args.limit}")
    log.warning("%s[UYARI] Kötü amaçlı altyapıya bağlanılacak. İZOLE bir VM'de çalıştırın!%s", YELLOW, RESET)

    store = Store(data_dir / "recon.db", log)
    sig = query_sig(args.malware, args.limit)

    if args.flush_sessions:
        store.flush_mode1_runs(sig)
        log.info("%s[SESSION] --flush-sessions: bu sorgunun Mod 1 oturumu temizlendi.%s", YELLOW, RESET)

    iocs = fetch_iocs(store, log, args.api_key, args.malware, args.limit, data_dir, args.refresh)
    if not iocs:
        log.error("Hiç IOC alınamadı, çıkılıyor.")
        sys.exit(2)

    if args.mode == 1:
        mode1(store, log, iocs, screenshots_dir, args.refresh, sig, args.refresh_shots)
    elif args.mode == 2:
        mode2(store, log, iocs, screenshots_dir, args.refresh, sig, args.flush_sessions, args.refresh_shots)
    elif args.mode == 3:
        mode3(store, log, iocs, data_dir, args.refresh, args.update_templates, sig, args.flush_sessions)

    log.info("Bitti. Tüm veriler burada: %s", data_dir.resolve())


if __name__ == "__main__":
    main()
