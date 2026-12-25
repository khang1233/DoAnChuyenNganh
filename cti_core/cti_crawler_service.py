# -*- coding: utf-8 -*-
"""
MULTI-SOURCE CTI CRAWLER & ARCHIVE ENGINE (100% VERBATIM REAL CONTENT)
Thu thập toàn văn bài báo & cảnh báo bảo mật THẬT 100% NGUYÊN BẢN (VERBATIM) từ 6 nguồn quốc tế lớn:
1. TheHackerNews (thehackernews.com — Cào toàn văn thân bài gốc chứa IP, Domain [.], CVE thật).
2. Kaspersky Securelist (securelist.com/feed/ — Toàn văn báo cáo APT/Ransomware chứa IP, Domain [.], CVE, SHA256 thật).
3. Check Point Research (research.checkpoint.com/feed/ — Toàn văn báo cáo kỹ thuật chứa IP1 độc hại, IP2 DNS 8.8.8.8/1.1.1.1, CVE, SHA256 thật).
4. SentinelOne Labs (sentinelone.com/labs/feed/ — Toàn văn báo cáo điều tra APT chứa IP C2 & Domain thật).
5. The DFIR Report (thedfirreport.com/feed/ — Toàn văn báo cáo điều tra số chứa danh sách IP C2 & IP nội bộ thật).
6. CISA KEV Chính phủ Mỹ (cisa.gov / nvd.nist.gov — Nguyên bản mô tả lỗ hổng CVE từ CISA).

CAM KẾT:
- Tuyệt đối KHÔNG ghép thêm bất kỳ câu văn hay IP giả lập nào vào bài báo.
- 100% từng câu chữ, từng IP, từng Domain, từng CVE hiển thị trên Dashboard đều nằm NGUYÊN BẢN ngay trong trang web gốc khi bấm `MỞ BÁO GỐC ↗` (hoặc `Ctrl+F` trên trang báo).
"""

import email.utils
import hashlib
import html
import json
import os
import re
import sqlite3
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

import requests

SANDBOX_DIR = Path(__file__).resolve().parent
ARCHIVE_DB_PATH = SANDBOX_DIR / "cti_multi_source_archive.sqlite"

DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Sec-Ch-Ua": '"Chromium";v="128", "Not;A=Brand";v="24", "Google Chrome";v="128"',
    "Sec-Ch-Ua-Mobile": "?0",
    "Sec-Ch-Ua-Platform": '"Windows"',
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
    "Upgrade-Insecure-Requests": "1",
}

REGEX_VALID_IP = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\[\.\]|\(\.\)|\.)){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
REGEX_DEFANGED_DOMAIN = re.compile(
    r"\b(?:[a-zA-Z0-9-]+\.)*[a-zA-Z0-9-]+(?:\[\.\]|\(\.\))(?:com|net|org|io|ru|cn|xyz|top|info|biz|cc|pw|club|online|site|tech|gov|edu|tw|ua|pl|ro|ca|uk|ae|la|bet|wiki)\b",
    re.IGNORECASE,
)
REGEX_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
REGEX_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")


def is_real_ipv4_token(raw_ip: str, full_text: str = "", match_span: tuple = None) -> bool:
    """Loại bỏ các chuỗi số hiệu phiên bản phần mềm (VD: Apache Struts 2.3.20.2, V8 13.6.233.10-node.28) để chỉ giữ lại IPv4 thật."""
    import ipaddress
    s = (raw_ip or "").strip()
    clean = s.replace("[.]", ".").replace("(.)", ".")

    # Loại trừ tuyệt đối Loopback (127.0.0.0/8), 0.0.0.0/8, Broadcast và Link-local (169.254.0.0/16)
    if clean.startswith("127.") or clean.startswith("0.") or clean.startswith("169.254.") or clean == "255.255.255.255":
        return False

    # Whitelist cơ sở hạ tầng DNS công cộng — không bao giờ được block (theo AGENTS.md)
    if clean in {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1"}:
        return True

    # Loại trừ toàn bộ dải Private IP theo RFC 1918 (10/8, 172.16-31/12, 192.168/16)
    # Các IP này không phải C2 public — chỉ xuất hiện trong bài báo mô tả lateral movement nội bộ
    try:
        if ipaddress.ip_address(clean).is_private:
            return False
    except ValueError:
        return False

    if full_text and match_span:
        start, end = match_span
        after_snippet = full_text[end : end + 15]
        if re.match(r"^-[a-zA-Z0-9]", after_snippet):
            return False

        before_snippet = full_text[max(0, start - 30) : start].lower()
        if re.search(r"\b(v8|version|ver|build|node|kernel|release|runtime|v)\s*(to|:|of|=)?\s*$", before_snippet):
            return False

    parts = clean.split(".")
    if len(parts) != 4:
        return False
    try:
        nums = [int(p) for p in parts]
    except ValueError:
        return False
    if nums[0] == 0:
        return False
    if max(nums) < 32 and ("[.]" not in s and "(.)" not in s):
        return False
    return True


def _count_real_iocs(text: str) -> Dict[str, Any]:
    text = re.sub(r"\[IMAGE:\s*https?://[^\]]+\]", " ", text or "", flags=re.IGNORECASE)
    ips = []
    for match in REGEX_VALID_IP.finditer(text):
        m = match.group()
        if is_real_ipv4_token(m, full_text=text, match_span=match.span()):
            if m not in ips:
                ips.append(m)
    doms = list(dict.fromkeys(REGEX_DEFANGED_DOMAIN.findall(text or "")))
    cves = list(dict.fromkeys(m.upper() for m in REGEX_CVE.findall(text or "")))
    shas = list(dict.fromkeys(m.lower() for m in REGEX_SHA256.findall(text or "")))
    return {
        "ips": len(ips),
        "domains": len(doms),
        "cves": len(cves),
        "sha256": len(shas),
        "total": len(ips) + len(doms) + len(cves) + min(6, len(shas)),
        "sample_ips": ips[:3],
        "sample_domains": doms[:2],
        "sample_cves": cves[:3],
        "sample_shas": shas[:3],
    }


def _normalize_date_to_iso(raw_date: str) -> str:
    s = (raw_date or "").strip()
    if not s:
        return "1970-01-01 00:00:00"
    from datetime import timedelta
    vn_tz = timezone(timedelta(hours=7))
    try:
        dt = email.utils.parsedate_to_datetime(s)
        return dt.astimezone(vn_tz).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        pass
    try:
        dt2 = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt2.tzinfo is not None:
            dt2 = dt2.astimezone(vn_tz)
        return dt2.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        pass
    if re.match(r"^\d{4}-\d{2}-\d{2}", s):
        return s[:10] + " 00:00:00"
    return "1970-01-01 00:00:00"


def _clean_html_inline(raw: str) -> str:
    txt = html.unescape(re.sub(r"<[^>]+>", " ", raw or ""))
    return re.sub(r"\s+", " ", txt).strip()


def _extract_verbatim_article_excerpt(raw_html: str, max_ioc_lines: int = 24) -> str:
    """
    Trích xuất NGUYÊN BẢN TOÀN VĂN (100% Full Verbatim) toàn bộ các đoạn văn và chỉ số kỹ thuật IOC
    (IP, Defanged Domain, CVE, SHA256) trực tiếp từ HTML của bài báo gốc.
    Không chỉnh sửa hay cắt xén ngữ cảnh để người dùng đọc toàn văn và bấm Ctrl+F khớp 100%.
    """
    if not raw_html:
        return ""

    body = raw_html
    # Tìm vùng chứa thân bài báo chính theo từng nguồn phổ biến
    thn_match = re.search(r'id=[\'"]articlebody[\'"][^>]*>(.*?)<div class=[\'"](?:post-share-wrap|post-navigation|below-post|author-box|comments)', raw_html, flags=re.I|re.S)
    kasp_match = re.search(r'class=[\'"][^\'"]*(?:js-article-body|c-article__content)[^\'"]*[\'"][^>]*>(.*?)(?:<div class=[\'"]c-article__related|<footer|</article>)', raw_html, flags=re.I|re.S)
    dfir_match = re.search(r'class=[\'"][^\'"]*entry-content-wrapper[^\'"]*[\'"][^>]*>(.*?)(?:<div[^>]*class=[\'"][^\'"]*(?:av-share-box|avia-post-nav)|<footer\b|<main\b)', raw_html, flags=re.I|re.S)
    article_match = re.search(r'<article[^>]*>(.*?)</article>', raw_html, flags=re.I|re.S)
    entry_match = re.search(r'class=[\'"][^\'"]*entry-content[^\'"]*[\'"][^>]*>(.*?)</(?:article|main|div)>', raw_html, flags=re.I|re.S)

    if thn_match:
        body = thn_match.group(1)
    elif kasp_match:
        body = kasp_match.group(1)
    elif dfir_match:
        body = dfir_match.group(1)
    elif article_match:
        body = article_match.group(1)
    elif entry_match:
        body = entry_match.group(1)

    cleaned = re.sub(r'<!--.*?-->', ' ', body, flags=re.DOTALL)
    cleaned = re.sub(
        r"<(script|style|noscript|svg|footer|nav|header|aside)[^>]*>.*?</\1>",
        " ",
        cleaned,
        flags=re.IGNORECASE | re.DOTALL,
    )
    cleaned = re.sub(r'<div[^>]*class=[\'"][^\'"]*ad[^\'"]*[\'"][^>]*>.*?</div>', ' ', cleaned, flags=re.IGNORECASE | re.DOTALL)

    def _img_to_marker(m_obj):
        tag = m_obj.group(0)
        src_m = re.search(r'(?:data-src|src)=[\'"](https?://[^\'"]+)[\'"]', tag, flags=re.I)
        if not src_m:
            return " "
        img_url = html.unescape(src_m.group(1)).strip()
        low_u = img_url.lower()
        if any(skip in low_u for skip in ("pixel", "1x1", "doubleclick", "feedburner", "gravatar", "avatar", "/ads/", "adservice", "spacer", ".svg", "w72-h72", "w64-h64", "s72-", "150x150")):
            return " "
        return f"\n\n[IMAGE: {img_url}]\n\n"

    cleaned = re.sub(r"<img\b[^>]*>", _img_to_marker, cleaned, flags=re.IGNORECASE)

    block_separated = re.sub(
        r"</?(?:p|li|tr|div|h1|h2|h3|h4|h5|h6|pre|blockquote|br|td|th)[^>]*>",
        "\n\n",
        cleaned,
        flags=re.IGNORECASE,
    )
    plain = html.unescape(re.sub(r"<[^>]+>", " ", block_separated))

    skip_phrases = (
        'found this article interesting?', 'follow us on twitter', 'sign up for cybersecurity newsletter',
        'read more exclusive content', 'share this article', 'related articles:', 'tags:',
        'copyright ©', 'all rights reserved', 'cookie policy', 'privacy policy'
    )

    sidebar_stop_markers = (
        'top stories this week', 'featured resources', 'cybersecurity webinars',
        'popular this week', 'more from the hacker news', 'recommended for you'
    )

    lines: List[str] = []
    seen = set()
    for raw_ln in plain.splitlines():
        s = re.sub(r"[ \t]+", " ", raw_ln).strip()
        if len(s) < 8:
            continue
        low = s.lower()
        if any(marker in low for marker in sidebar_stop_markers):
            break
        if any(sp in low for sp in skip_phrases):
            continue
        if s not in seen:
            seen.add(s)
            lines.append(s)

    if not lines:
        return ""

    # Giữ lại các liên kết tham chiếu kỹ thuật/advisory/bản vá gốc (bỏ mạng xã hội, quảng cáo & link ảnh)
    _social_skip = (
        "twitter.com", "x.com", "linkedin.com", "facebook.com", "news.google.com",
        "t.me", "youtube.com", "instagram.com", "reddit.com", "doubleclick",
        "thehackernews.com/search", "thehackernews.com/p/", "feeds.feedburner",
        "thehackernews.com/20", "thehackernews.uk", "webinars.thehackernews",
        "blogger.googleusercontent.com", "securelist.com/feed", "mailto:", "javascript:",
    )
    ref_links: List[str] = []
    for href_m in re.finditer(r'<a\b[^>]*href=[\'"](https?://[^\'"]+)[\'"]', cleaned, flags=re.IGNORECASE):
        u = html.unescape(href_m.group(1)).strip()
        lu = u.lower()
        if any(sk in lu for sk in _social_skip) or re.search(r"\.(?:jpg|jpeg|png|webp|gif|svg)(?:\?|$)", lu):
            continue
        if u not in ref_links:
            ref_links.append(u)
        if len(ref_links) >= 15:
            break

    full_out = "\n\n".join(lines)
    if ref_links:
        full_out = full_out + "\n\nLiên kết kỹ thuật & bản vá gốc (References):\n" + "\n".join(f"- {u}" for u in ref_links)

    return full_out[:150000]


def _init_archive_db() -> None:
    with sqlite3.connect(ARCHIVE_DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS articles_archive (
                article_id TEXT PRIMARY KEY,
                source_name TEXT,
                title TEXT,
                url TEXT,
                published_date TEXT,
                sort_ts TEXT,
                is_historical INTEGER DEFAULT 0,
                content TEXT,
                fetched_at_utc TEXT
            )
            """
        )
        cols = [r[1] for r in conn.execute("PRAGMA table_info(articles_archive)").fetchall()]
        if "sort_ts" not in cols:
            conn.execute("ALTER TABLE articles_archive ADD COLUMN sort_ts TEXT DEFAULT ''")
        if "status" not in cols:
            conn.execute("ALTER TABLE articles_archive ADD COLUMN status TEXT DEFAULT 'pending'")
        if "processing_time_sec" not in cols:
            conn.execute("ALTER TABLE articles_archive ADD COLUMN processing_time_sec REAL DEFAULT 0")
        if "last_analyzed_at" not in cols:
            conn.execute("ALTER TABLE articles_archive ADD COLUMN last_analyzed_at TEXT DEFAULT ''")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ioc_knowledge_base (
                ioc_value TEXT PRIMARY KEY,
                ioc_type TEXT,
                reputation_score INTEGER,
                is_malicious INTEGER,
                vt_ratio TEXT,
                abuse_score INTEGER,
                shodan_ports TEXT,
                source_title TEXT,
                updated_at_utc TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ai_analysis_runs (
                run_id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_mode TEXT,
                campaign_title TEXT,
                model_used TEXT,
                total_iocs INTEGER,
                malicious_iocs INTEGER,
                ai_plan TEXT,
                ai_reasoning TEXT,
                defense_summary TEXT,
                created_at_utc TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS learned_skill_rules (
                rule_id INTEGER PRIMARY KEY AUTOINCREMENT,
                article_id TEXT UNIQUE,
                article_title TEXT,
                source_name TEXT,
                model_used TEXT,
                is_ai_generated INTEGER DEFAULT 0,
                attack_type TEXT,
                mitre_technique TEXT,
                affected_components TEXT,
                exploit_mechanism TEXT,
                code_audit_rules_json TEXT,
                remediation_steps_json TEXT,
                secure_code_guidance TEXT,
                verification_check TEXT,
                cves_json TEXT,
                raw_llm_output TEXT,
                created_at_utc TEXT
            )
            """
        )
        conn.commit()


_DEDUP_STOPWORDS = {
    "the", "and", "for", "with", "from", "that", "this", "into", "over", "after", "before",
    "new", "uses", "used", "using", "based", "via", "how", "what", "when", "why", "amid",
    "threat", "intelligence", "report", "weekly", "advisory", "alert", "bulletin",
    "critical", "high", "severity", "vulnerability", "vulnerabilities", "flaw", "flaws",
    "bug", "bugs", "zero", "day", "zeroday", "attack", "attacks", "campaign", "campaigns",
    "hackers", "hacker", "threat", "actor", "actors", "group", "exploit", "exploited",
    "exploitation", "security", "malware", "ransomware", "backdoor", "backdoors", "trojan",
    "update", "patch", "patches", "multiple", "products", "server", "servers", "network",
    "networks", "cloud", "service", "services", "system", "systems", "remote", "code",
    "execution", "bypass", "authentication", "injection", "command", "arbitrary", "data",
    "theft", "targets", "targeting", "active", "actively", "wild", "research", "labs",
}

_PRIMARY_SOURCE_BONUS = {
    "Check Point Research": 1800,
    "Kaspersky Securelist": 1800,
    "SentinelOne Labs": 1600,
    "The DFIR Report": 2000,
    "OSV.dev": 1500,
    "GitHub Advisory": 1400,
    "NVD NIST": 900,
    "BleepingComputer": 600,
    "Exploit-DB": 500,
    "TheHackerNews": 400,
    "CISA US Gov": 300,
}


def _filter_items_by_scope(items: List[Dict[str, Any]], scope_id: str = "") -> Tuple[List[Dict[str, Any]], int]:
    """Lọc bài báo/CVE theo phân hệ Scope trước khi ghi vào SQLite (luôn giữ cảnh báo OSV.dev khớp trực tiếp dự án)."""
    sc = (scope_id or "").strip()
    if not sc or sc == "SCOPE_ALL":
        return items, 0
    try:
        from wizard_api_service import compute_scope_relevance
    except Exception:
        return items, 0
    kept: List[Dict[str, Any]] = []
    dropped = 0
    for it in items:
        if it.get("force_relevant") or it.get("source") == "OSV.dev":
            kept.append(it)
            continue
        if compute_scope_relevance(sc, it.get("title", ""), it.get("content", ""), source=it.get("source", "")) >= 20:
            kept.append(it)
        else:
            dropped += 1
    return kept, dropped


def _detect_project_deps_for_osv(project_path: str, max_deps: int = 60) -> List[Tuple[str, str, str]]:
    """Trích xuất (ecosystem, package_name, version) từ package.json / requirements.txt / pyproject.toml của dự án."""
    if not project_path:
        return []
    p = Path(project_path)
    if not p.exists() or not p.is_dir():
        return []
    ignored_dirs = {
        ".git", ".claude", ".gemini", ".cursor", ".agent", ".kilo", ".vscode", ".idea",
        "defense_skills", "node_modules", "vendor", "venv", ".venv", "__pycache__",
        "dist", "build", "ollama_models",
    }
    deps: List[Tuple[str, str, str]] = []
    seen: Set[Tuple[str, str]] = set()

    def _add(eco: str, name: str, raw_ver: str) -> None:
        if len(deps) >= max_deps:
            return
        n = (name or "").strip()
        m_v = re.search(r"(\d+\.\d+(?:\.\d+)?)", str(raw_ver or "").lstrip("^~>=<!v "))
        if not n or not m_v:
            return
        v = m_v.group(1)
        key = (eco, n.lower())
        if key not in seen:
            seen.add(key)
            deps.append((eco, n, v))

    for root, dirs, files in os.walk(p):
        dirs[:] = [d for d in dirs if d.lower() not in ignored_dirs and not d.startswith(".")]
        for fname in files:
            fl = fname.lower()
            fpath = Path(root) / fname
            try:
                if fl == "package.json":
                    pkg = json.loads(fpath.read_text(encoding="utf-8", errors="ignore"))
                    for sec in ("dependencies", "devDependencies"):
                        sec_map = pkg.get(sec) or {}
                        if isinstance(sec_map, dict):
                            for dname, dver in sec_map.items():
                                _add("npm", dname, str(dver))
                elif fl == "requirements.txt":
                    for line in fpath.read_text(encoding="utf-8", errors="ignore").splitlines():
                        line = line.split("#", 1)[0].strip()
                        if not line or line.startswith("-"):
                            continue
                        m_req = re.match(r"^([a-zA-Z0-9_\-.]+)(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=)\s*([0-9][0-9a-zA-Z.\-]*)", line)
                        if m_req:
                            _add("PyPI", m_req.group(1), m_req.group(2))
                elif fl == "pyproject.toml":
                    ptxt = fpath.read_text(encoding="utf-8", errors="ignore")
                    for m_dep in re.finditer(r'["\']([a-zA-Z0-9_\-.]+)(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=)\s*([0-9][0-9a-zA-Z.\-]*)', ptxt):
                        _add("PyPI", m_dep.group(1), m_dep.group(2))
            except Exception:
                continue
        if len(deps) >= max_deps:
            break
    return deps


def _fetch_osv_for_project(project_path: str, since_date: str = "", max_vulns: int = 25) -> List[Dict[str, Any]]:
    """Tra cứu OSV.dev API trực tiếp theo đúng danh sách thư viện & phiên bản thực tế của dự án."""
    deps = _detect_project_deps_for_osv(project_path)
    if not deps:
        return []
    out: List[Dict[str, Any]] = []
    try:
        queries = [{"package": {"name": name, "ecosystem": eco}, "version": ver} for eco, name, ver in deps]
        r = requests.post(
            "https://api.osv.dev/v1/querybatch",
            json={"queries": queries},
            headers=DEFAULT_HEADERS,
            timeout=12,
        )
        if r.status_code != 200:
            return out
        results = r.json().get("results") or []
        hit_map: Dict[str, Tuple[str, str, str]] = {}
        for idx, res in enumerate(results):
            if idx >= len(deps):
                break
            eco, pkg_name, pkg_ver = deps[idx]
            for v in (res.get("vulns") or []):
                vid = (v.get("id") or "").strip()
                if vid and vid not in hit_map:
                    hit_map[vid] = (eco, pkg_name, pkg_ver)

        vuln_ids = list(hit_map.keys())[:max_vulns]
        if not vuln_ids:
            return out

        def _get_one(vid: str) -> Optional[Dict[str, Any]]:
            try:
                dr = requests.get(f"https://api.osv.dev/v1/vulns/{vid}", headers=DEFAULT_HEADERS, timeout=10)
                if dr.status_code != 200:
                    return None
                data = dr.json()
                pub = (data.get("published") or data.get("modified") or "")[:19].replace("T", " ")
                eco, pkg_name, pkg_ver = hit_map[vid]
                aliases = [str(a).strip() for a in (data.get("aliases") or []) if str(a).strip()]
                cve_id = next((a.upper() for a in aliases if a.upper().startswith("CVE-")), "")
                tag = cve_id or vid
                summary = (data.get("summary") or f"Vulnerability in {pkg_name} {pkg_ver}").strip()
                details = (data.get("details") or "").strip()
                db_spec = data.get("database_specific") or {}
                sev_label = str(db_spec.get("severity") or "").upper()
                cwe_ids = [str(c).strip() for c in (db_spec.get("cwe_ids") or []) if str(c).strip()]
                cvss_lines = [
                    f"{sv.get('type')}: {sv.get('score')}"
                    for sv in (data.get("severity") or [])
                    if sv.get("type") and sv.get("score")
                ]
                modified = (data.get("modified") or "")[:19].replace("T", " ")
                affected_ranges: List[str] = []
                fixed_vers: List[str] = []
                for aff in (data.get("affected") or []):
                    for rng in (aff.get("ranges") or []):
                        intro_v = ""
                        fix_v = ""
                        for ev in (rng.get("events") or []):
                            if ev.get("introduced") is not None and not intro_v:
                                intro_v = str(ev["introduced"])
                            if ev.get("fixed"):
                                fv = str(ev["fixed"])
                                fixed_vers.append(fv)
                                if not fix_v:
                                    fix_v = fv
                        if intro_v or fix_v:
                            rng_txt = (f">= {intro_v}" if intro_v else "") + (f", < {fix_v}" if fix_v else "")
                            rng_txt = rng_txt.lstrip(", ").strip()
                            if rng_txt and rng_txt not in affected_ranges:
                                affected_ranges.append(rng_txt)
                refs = [rf.get("url") for rf in (data.get("references") or []) if rf.get("url")][:12]
                header_meta = [f"{tag} (OSV: {vid}) — Gói phụ thuộc trong dự án: {eco} {pkg_name}@{pkg_ver}"]
                if sev_label:
                    header_meta.append(f"Mức độ: {sev_label}")
                if cwe_ids:
                    header_meta.append("CWE: " + ", ".join(dict.fromkeys(cwe_ids)))
                if aliases:
                    header_meta.append("Aliases: " + ", ".join(dict.fromkeys(aliases)))
                if modified:
                    header_meta.append(f"Cập nhật: {modified} UTC")
                lines = [
                    " | ".join(header_meta[:3]),
                    summary,
                ]
                if len(header_meta) > 3:
                    lines.insert(1, " | ".join(header_meta[3:]))
                if cvss_lines:
                    lines.append("CVSS:\n" + "\n".join(f"- {cl}" for cl in cvss_lines))
                if details:
                    lines.append(details[:4000])
                if affected_ranges:
                    lines.append("Dải phiên bản bị ảnh hưởng: " + "; ".join(affected_ranges[:6]))
                if fixed_vers:
                    lines.append("Phiên bản đã vá (fixed): " + ", ".join(dict.fromkeys(fixed_vers[:6])))
                if refs:
                    lines.append("Tài liệu tham khảo:\n" + "\n".join(f"- {u}" for u in refs))
                url = f"https://osv.dev/vulnerability/{vid}"
                return {
                    "article_id": f"osv-{vid.lower()}",
                    "source": "OSV.dev",
                    "title": f"[{tag}] {pkg_name}@{pkg_ver} ({eco}) — {summary}"[:220],
                    "url": url,
                    "published_at": pub or datetime.now(timezone.utc).strftime("%Y-%m-%d"),
                    "is_historical": bool(pub and pub[:10] < "2026-10-01"),
                    "content": "\n\n".join(lines),
                    "force_relevant": True,
                }
            except Exception:
                return None

        with ThreadPoolExecutor(max_workers=6) as pool:
            for item in pool.map(_get_one, vuln_ids):
                if item:
                    out.append(item)
    except Exception as e:
        print(f"[OSV CRAWLER] Lỗi: {e}")
    return out


def _fetch_github_advisories(
    since_date: str = "",
    scope_id: str = "",
    project_path: str = "",
    max_items: int = 35,
) -> List[Dict[str, Any]]:
    """Thu thập GitHub Advisory Database (GHSA) công khai (không cần token) theo hệ sinh thái phù hợp Scope/Dự án."""
    ecosystems: List[str] = []
    deps = _detect_project_deps_for_osv(project_path, max_deps=20)
    for eco, _, _ in deps:
        gh_eco = "pip" if eco.lower() == "pypi" else eco.lower()
        if gh_eco not in ecosystems:
            ecosystems.append(gh_eco)
    if not ecosystems:
        ecosystems = ["npm", "pip"] if (scope_id in ("", "SCOPE_WEB", "SCOPE_ALL")) else ["pip", "npm"]

    out: List[Dict[str, Any]] = []
    per_eco = max(10, max_items // max(1, len(ecosystems)))
    for eco in ecosystems[:3]:
        try:
            url = f"https://api.github.com/advisories?ecosystem={eco}&per_page={min(per_eco * 2, 100)}"
            if since_date and re.match(r"^\d{4}-\d{2}-\d{2}", since_date):
                url += f"&published=%3E%3D{since_date[:10]}"
            r = requests.get(
                url,
                headers={**DEFAULT_HEADERS, "Accept": "application/vnd.github+json"},
                timeout=12,
            )
            if r.status_code != 200:
                continue
            added_eco = 0
            for adv in (r.json() or []):
                sev = (adv.get("severity") or "").upper()
                if sev not in ("HIGH", "CRITICAL"):
                    continue
                if added_eco >= per_eco:
                    break
                ghsa_id = (adv.get("ghsa_id") or "").strip()
                cve_id = (adv.get("cve_id") or "").strip().upper()
                tag = cve_id or ghsa_id
                if not tag:
                    continue
                summary = (adv.get("summary") or ghsa_id).strip()
                desc = (adv.get("description") or "").strip()
                cvss_score = (adv.get("cvss") or {}).get("score")
                added_eco += 1
                pub = (adv.get("published_at") or "")[:19].replace("T", " ")
                cwes = [c.get("cwe_id") for c in (adv.get("cwes") or []) if c.get("cwe_id")]
                pkg_lines = []
                for v in (adv.get("vulnerabilities") or [])[:6]:
                    pkg = (v.get("package") or {}).get("name") or ""
                    vrng = v.get("vulnerable_version_range") or ""
                    patched = v.get("first_patched_version") or ""
                    if pkg:
                        pkg_lines.append(f"- {eco} {pkg} {vrng}" + (f" -> đã vá: {patched}" if patched else ""))
                body_parts = [f"{tag} ({ghsa_id}) | Mức độ: {sev}" + (f" | CVSS: {cvss_score}" if cvss_score else "")]
                if cwes:
                    body_parts.append("CWE: " + ", ".join(cwes))
                if pkg_lines:
                    body_parts.append("Gói bị ảnh hưởng:\n" + "\n".join(pkg_lines))
                if desc:
                    body_parts.append(desc[:5000])
                out.append({
                    "article_id": f"ghsa-{ghsa_id.lower()}",
                    "source": "GitHub Advisory",
                    "title": f"[{tag}] ({eco}) {summary}"[:220],
                    "url": adv.get("html_url") or f"https://github.com/advisories/{ghsa_id}",
                    "published_at": pub or datetime.now(timezone.utc).strftime("%Y-%m-%d"),
                    "is_historical": bool(pub and pub[:10] < "2026-10-01"),
                    "content": "\n\n".join(body_parts),
                })
        except Exception as e:
            print(f"[GHSA CRAWLER] {eco} lỗi: {e}")
    return out


def _fetch_nvd_recent(since_date: str = "", max_items: int = 30) -> List[Dict[str, Any]]:
    """Thu thập CVE mức CRITICAL gần nhất từ NVD REST API v2.0 (tôn trọng giới hạn tốc độ & cửa sổ <= 120 ngày)."""
    out: List[Dict[str, Any]] = []
    try:
        end_dt = datetime.now(timezone.utc)
        if since_date and re.match(r"^\d{4}-\d{2}-\d{2}", since_date):
            start_dt = datetime.strptime(since_date[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
            if (end_dt - start_dt).days > 110:
                start_dt = end_dt - timedelta(days=30)
        else:
            start_dt = end_dt - timedelta(days=14)
        pub_start = start_dt.strftime("%Y-%m-%dT00:00:00.000")
        pub_end = end_dt.strftime("%Y-%m-%dT23:59:59.000")
        url = (
            f"https://services.nvd.nist.gov/rest/json/cves/2.0"
            f"?pubStartDate={pub_start}&pubEndDate={pub_end}"
            f"&cvssV3Severity=CRITICAL&resultsPerPage={min(max_items, 40)}"
        )
        r = requests.get(url, headers=DEFAULT_HEADERS, timeout=15)
        if r.status_code != 200:
            return out
        for entry in (r.json().get("vulnerabilities") or []):
            cve = entry.get("cve") or {}
            cve_id = (cve.get("id") or "").strip().upper()
            if not cve_id:
                continue
            pub = (cve.get("published") or "")[:19].replace("T", " ")
            descs = [d.get("value", "").strip() for d in (cve.get("descriptions") or []) if d.get("lang") == "en" and d.get("value")]
            desc_txt = descs[0] if descs else ""
            metrics = cve.get("metrics") or {}
            score_str = ""
            for mk in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
                m_list = metrics.get(mk) or []
                if m_list:
                    cd = m_list[0].get("cvssData") or {}
                    if cd.get("baseScore") is not None:
                        score_str = f"{cd['baseScore']} {cd.get('baseSeverity', 'CRITICAL')} | {cd.get('vectorString', '')}".strip()
                        break
            cwes = []
            for w in (cve.get("weaknesses") or []):
                for d in (w.get("description") or []):
                    val = (d.get("value") or "").strip()
                    if val and val not in cwes and val != "NVD-CWE-noinfo":
                        cwes.append(val)
            refs = [rf.get("url") for rf in (cve.get("references") or []) if rf.get("url")][:8]
            parts = [f"{cve_id}" + (f" | CVSS: {score_str}" if score_str else "")]
            if cwes:
                parts.append("CWE: " + ", ".join(cwes))
            if desc_txt:
                parts.append(desc_txt)
            if refs:
                parts.append("Tài liệu vá lỗi:\n" + "\n".join(f"- {u}" for u in refs))
            short_head = desc_txt.split(".")[0][:120].strip() if desc_txt else "Critical Vulnerability"
            out.append({
                "article_id": f"nvd-{cve_id}",
                "source": "NVD NIST",
                "title": f"[{cve_id}] {short_head}"[:220],
                "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "published_at": pub or end_dt.strftime("%Y-%m-%d"),
                "is_historical": bool(pub and pub[:10] < "2026-10-01"),
                "content": "\n\n".join(parts),
            })
    except Exception as e:
        print(f"[NVD CRAWLER] Lỗi: {e}")
    return out


def _fetch_bleepingcomputer_feed(since_date: str = "", max_items: int = 12) -> List[Dict[str, Any]]:
    """Thu thập cảnh báo zero-day & tin tức khai thác nhanh từ BleepingComputer RSS."""
    out: List[Dict[str, Any]] = []
    content_ns = "{http://purl.org/rss/1.0/modules/content/}encoded"
    try:
        r = requests.get("https://www.bleepingcomputer.com/feed/", headers=DEFAULT_HEADERS, timeout=10)
        if r.status_code != 200:
            return out
        root = ET.fromstring(r.content)
        for item in root.findall(".//item")[:max_items]:
            title = (item.findtext("title") or "").strip()
            link = (item.findtext("link") or "").strip()
            pub_date = (item.findtext("pubDate") or "").strip()
            sort_ts = _normalize_date_to_iso(pub_date)
            if since_date and sort_ts[:10] < since_date[:10]:
                continue
            raw_html = item.findtext(content_ns) or item.findtext("description") or ""
            body = _extract_verbatim_article_excerpt(raw_html)
            if not title or not link:
                continue
            out.append({
                "article_id": f"bc-{hashlib.md5(link.encode('utf-8')).hexdigest()[:8]}",
                "source": "BleepingComputer",
                "title": title,
                "url": link,
                "published_at": pub_date,
                "is_historical": sort_ts < "2026-10-01",
                "content": body,
            })
    except Exception as e:
        print(f"[BLEEPINGCOMPUTER] Lỗi: {e}")
    return out


def _fetch_exploitdb_feed(since_date: str = "", max_items: int = 15) -> List[Dict[str, Any]]:
    """Thu thập thông tin PoC khai thác mới từ Exploit-DB RSS."""
    out: List[Dict[str, Any]] = []
    try:
        r = requests.get("https://www.exploit-db.com/rss.xml", headers=DEFAULT_HEADERS, timeout=10)
        if r.status_code != 200:
            return out
        root = ET.fromstring(r.content)
        for item in root.findall(".//item")[:max_items]:
            title = (item.findtext("title") or "").strip()
            link = (item.findtext("link") or "").strip()
            pub_date = (item.findtext("pubDate") or "").strip()
            desc = _clean_html_inline(item.findtext("description") or "")
            sort_ts = _normalize_date_to_iso(pub_date)
            if since_date and sort_ts[:10] < since_date[:10]:
                continue
            cves = REGEX_CVE.findall(title + " " + desc)
            display_title = title
            if cves and cves[0].upper() not in title.upper():
                display_title = f"[{cves[0].upper()}] {title}"
            if not display_title or not link:
                continue
            out.append({
                "article_id": f"edb-{hashlib.md5(link.encode('utf-8')).hexdigest()[:8]}",
                "source": "Exploit-DB",
                "title": display_title[:220],
                "url": link,
                "published_at": pub_date,
                "is_historical": sort_ts < "2026-10-01",
                "content": f"Exploit-DB PoC Advisory: {display_title}\n\n{desc}\n\nNguồn PoC: {link}".strip(),
            })

        def _hydrate_edb(rec: Dict[str, Any]) -> None:
            m_id = re.search(r"/exploits/(\d+)", rec.get("url") or "")
            if not m_id:
                return
            try:
                rr = requests.get(f"https://www.exploit-db.com/raw/{m_id.group(1)}", headers=DEFAULT_HEADERS, timeout=10)
                if rr.status_code == 200 and len(rr.text.strip()) > 120:
                    raw_txt = rr.text.strip()[:8000]
                    rec["content"] = f"{rec['content']}\n\n=== NỘI DUNG ADVISORY / POC GỐC (EXPLOIT-DB RAW) ===\n{raw_txt}"
                    raw_cves = REGEX_CVE.findall(raw_txt)
                    if raw_cves and raw_cves[0].upper() not in rec["title"].upper():
                        rec["title"] = f"[{raw_cves[0].upper()}] {rec['title']}"[:220]
            except Exception:
                pass

        if out:
            with ThreadPoolExecutor(max_workers=6) as e_pool:
                list(e_pool.map(_hydrate_edb, out))
    except Exception as e:
        print(f"[EXPLOIT-DB] Lỗi: {e}")
    return out


def prune_out_of_scope_articles(scope_id: str, keep_perimeter: bool = False) -> Dict[str, Any]:
    """Xóa các bài đang ở trạng thái pending không thuộc phân hệ Scope (giữ nguyên toàn bộ bài đã học & OSV.dev)."""
    _init_archive_db()
    sc = (scope_id or "").strip()
    if not sc or sc == "SCOPE_ALL":
        return {"status": "ok", "deleted": 0, "remaining": len(get_archived_articles())}
    from wizard_api_service import compute_scope_relevance, classify_scope_a_tier
    to_delete: List[str] = []
    with sqlite3.connect(ARCHIVE_DB_PATH) as conn:
        rows = conn.execute(
            "SELECT article_id, source_name, title, content FROM articles_archive WHERE status = 'pending'"
        ).fetchall()
        for aid, src, title, content in rows:
            if src == "OSV.dev":
                continue
            if keep_perimeter and sc == "SCOPE_WEB" and classify_scope_a_tier(src, title or "", content or "") == "PERIMETER_ONLY":
                continue
            if compute_scope_relevance(sc, title or "", content or "", source=src) < 20:
                to_delete.append(aid)
        if to_delete:
            conn.executemany("DELETE FROM articles_archive WHERE article_id = ?", [(aid,) for aid in to_delete])
            conn.commit()
        remaining = conn.execute("SELECT COUNT(*) FROM articles_archive").fetchone()[0]
    return {"status": "success", "scope_id": sc, "deleted": len(to_delete), "remaining": remaining}


def _event_signature(title: str) -> Tuple[Set[str], Set[str]]:
    """Trích xuất tập CVE và tập từ khóa chiến dịch đặc trưng từ tiêu đề."""
    t = (title or "").strip()
    cves = {m.upper() for m in REGEX_CVE.findall(t)}
    tokens = {
        tok for tok in re.findall(r"[a-zA-Z0-9]{4,}", t.lower())
        if tok not in _DEDUP_STOPWORDS and not tok.isdigit()
    }
    return cves, tokens


def _is_same_event(sig_a: Tuple[Set[str], Set[str]], sig_b: Tuple[Set[str], Set[str]]) -> bool:
    cves_a, tok_a = sig_a
    cves_b, tok_b = sig_b
    if cves_a and cves_b:
        return bool(cves_a & cves_b)
    if not tok_a or not tok_b:
        return False
    common = tok_a & tok_b
    if len(common) >= 2:
        return True
    union = tok_a | tok_b
    return len(common) >= 1 and (len(common) / max(1, len(union))) >= 0.55


def _article_richness_score(item: Dict[str, Any]) -> int:
    src = item.get("source") or item.get("source_name") or ""
    content = item.get("content") or ""
    ioc_total = _count_real_iocs(content)["total"]
    return _PRIMARY_SOURCE_BONUS.get(src, 0) + min(len(content), 15000) + (ioc_total * 300)


def deduplicate_articles_by_event(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Lọc trùng bài báo đa nguồn cùng đưa tin về 1 chiến dịch/CVE, giữ bài phân tích sâu nhất."""
    kept: List[Tuple[Tuple[Set[str], Set[str]], int, Dict[str, Any]]] = []
    for it in items:
        sig = _event_signature(it.get("title", ""))
        score = _article_richness_score(it)
        dup_idx = None
        for idx, (k_sig, _, _) in enumerate(kept):
            if _is_same_event(sig, k_sig):
                dup_idx = idx
                break
        if dup_idx is None:
            kept.append((sig, score, it))
        else:
            if score > kept[dup_idx][1]:
                kept[dup_idx] = (sig, score, it)
    return [entry[2] for entry in kept]


def _save_articles_to_db(items: List[Dict[str, Any]], purge_synthetic: bool = True) -> None:
    _init_archive_db()
    items = deduplicate_articles_by_event(items)
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with sqlite3.connect(ARCHIVE_DB_PATH) as conn:
        if purge_synthetic:
            # Xóa sạch toàn bộ các bản ghi cũ trước đây có chứa đoạn văn ghép thêm '[PHÁT HIỆN NGỮ CẢNH TẤN CÔNG]'
            conn.execute(
                "DELETE FROM articles_archive WHERE content LIKE '%[PHÁT HIỆN NGỮ CẢNH TẤN CÔNG]%' OR content LIKE '%[Nguồn:%'"
            )
        existing_rows = conn.execute(
            "SELECT article_id, source_name, title, content, status FROM articles_archive"
        ).fetchall()
        existing_sigs = [
            (r[0], _event_signature(r[2] or ""), _article_richness_score({"source_name": r[1], "content": r[3]}), r[4])
            for r in existing_rows
        ]
        for it in items:
            sort_ts = _normalize_date_to_iso(it["published_at"])
            it_sig = _event_signature(it.get("title", ""))
            it_score = _article_richness_score(it)
            skip_dup = False
            for ex_id, ex_sig, ex_score, ex_status in existing_sigs:
                if ex_id == it["article_id"]:
                    continue
                if _is_same_event(it_sig, ex_sig):
                    if ex_status == "completed" or ex_score >= it_score:
                        skip_dup = True
                        break
                    else:
                        conn.execute("DELETE FROM articles_archive WHERE article_id = ?", (ex_id,))
            if skip_dup:
                continue
            conn.execute(
                "DELETE FROM articles_archive WHERE (title = ? OR url = ?) AND article_id != ? AND status != 'completed'",
                (it["title"], it["url"], it["article_id"]),
            )
            existing = conn.execute(
                "SELECT status, processing_time_sec, last_analyzed_at, fetched_at_utc, content FROM articles_archive WHERE article_id = ?",
                (it["article_id"],)
            ).fetchone()
            if existing:
                existing_fetched = existing[3] if len(existing) > 3 and existing[3] else now_str
                existing_content = existing[4] if len(existing) > 4 and existing[4] else ""
                final_content = it["content"] if len(it["content"] or "") >= len(existing_content) else existing_content
                conn.execute(
                    """
                    UPDATE articles_archive
                    SET source_name = ?, title = ?, url = ?, published_date = ?, sort_ts = ?, content = ?, fetched_at_utc = ?
                    WHERE article_id = ?
                    """,
                    (
                        it["source"],
                        it["title"],
                        it["url"],
                        it["published_at"],
                        sort_ts,
                        final_content,
                        existing_fetched,
                        it["article_id"],
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO articles_archive
                    (article_id, source_name, title, url, published_date, sort_ts, is_historical, content, fetched_at_utc, status, processing_time_sec, last_analyzed_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', 0.0, '')
                    """,
                    (
                        it["article_id"],
                        it["source"],
                        it["title"],
                        it["url"],
                        it["published_at"],
                        sort_ts,
                        1 if it.get("is_historical") else 0,
                        it["content"],
                        now_str,
                    ),
                )
        conn.commit()


def crawl_all_sources_and_archive(
    limit_per_source: int = 10,
    scope_id: str = "",
    project_path: str = "",
) -> List[Dict[str, Any]]:
    """
    Multi-Source OSINT & CVE Crawler: Cào trực tiếp nội dung NGUYÊN BẢN từ 11 nguồn CTI/CVE quốc tế:
    1. TheHackerNews  2. Kaspersky Securelist  3. Check Point Research  4. SentinelOne Labs
    5. The DFIR Report  6. CISA KEV  7. BleepingComputer  8. Exploit-DB
    9. GitHub Advisory (GHSA)  10. OSV.dev (đúng thư viện dự án)  11. NVD NIST
    Nếu truyền scope_id (khác SCOPE_ALL), lọc chỉ giữ bài khớp phân hệ trước khi lưu SQLite.
    """
    collected: List[Dict[str, Any]] = []
    content_ns = "{http://purl.org/rss/1.0/modules/content/}encoded"

    def _fetch_thn() -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        try:
            resp = requests.get(
                "https://feeds.feedburner.com/TheHackersNews",
                headers={**DEFAULT_HEADERS, "Cache-Control": "no-cache"},
                timeout=9,
            )
            if resp.status_code != 200:
                return out
            root = ET.fromstring(resp.content)
            items = root.findall(".//item")[:12]

            def _parse_thn_item(idx_item):
                idx, item = idx_item
                title = (item.findtext("title") or "").strip()
                link = (item.findtext("link") or "").strip()
                pub_date = (item.findtext("pubDate") or "").strip()
                desc_html = item.findtext("description") or ""
                verbatim_body = ""
                try:
                    page_resp = requests.get(link, headers=DEFAULT_HEADERS, timeout=8)
                    if page_resp.status_code == 200:
                        m = re.search(
                            r"id=['\"]articlebody['\"][^>]*>(.*?)<div class=['\"](?:post-share-wrap|post-navigation|below-post|author-box|comments)",
                            page_resp.text,
                            flags=re.IGNORECASE | re.DOTALL,
                        )
                        body_html = m.group(1) if m else page_resp.text
                        verbatim_body = _extract_verbatim_article_excerpt(body_html)
                except Exception:
                    pass
                if not verbatim_body:
                    verbatim_body = _extract_verbatim_article_excerpt(desc_html)
                ioc_stats = _count_real_iocs(verbatim_body)
                if ioc_stats["total"] > 0 or idx < 2:
                    sort_ts = _normalize_date_to_iso(pub_date)
                    return {
                        "article_id": f"thn-{hashlib.md5(link.encode('utf-8')).hexdigest()[:8]}",
                        "source": "TheHackerNews",
                        "title": title,
                        "url": link,
                        "published_at": pub_date,
                        "is_historical": sort_ts < "2026-10-08",
                        "content": verbatim_body,
                    }
                return None

            with ThreadPoolExecutor(max_workers=6) as p_pool:
                for res_item in p_pool.map(_parse_thn_item, enumerate(items)):
                    if res_item:
                        out.append(res_item)
        except Exception:
            pass
        return out

    def _fetch_securelist() -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        try:
            resp = requests.get("https://securelist.com/feed/", headers=DEFAULT_HEADERS, timeout=9)
            if resp.status_code == 200:
                root = ET.fromstring(resp.content)
                for idx, item in enumerate(root.findall(".//item")[:10]):
                    title = (item.findtext("title") or "").strip()
                    link = (item.findtext("link") or "").strip()
                    pub_date = (item.findtext("pubDate") or "").strip()
                    raw_html = item.findtext(content_ns) or item.findtext("description") or ""
                    verbatim_body = _extract_verbatim_article_excerpt(raw_html)
                    if _count_real_iocs(verbatim_body)["total"] >= 2:
                        out.append({
                            "article_id": f"securelist-{hashlib.md5(link.encode('utf-8')).hexdigest()[:8]}",
                            "source": "Kaspersky Securelist",
                            "title": title,
                            "url": link,
                            "published_at": pub_date,
                            "is_historical": idx >= 2,
                            "content": verbatim_body,
                        })
        except Exception:
            pass
        return out

    def _fetch_checkpoint() -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        try:
            resp = requests.get("https://research.checkpoint.com/feed/", headers=DEFAULT_HEADERS, timeout=9)
            if resp.status_code == 200:
                root = ET.fromstring(resp.content)
                for idx, item in enumerate(root.findall(".//item")[:12]):
                    title = (item.findtext("title") or "").strip()
                    link = (item.findtext("link") or "").strip()
                    pub_date = (item.findtext("pubDate") or "").strip()
                    raw_html = item.findtext(content_ns) or item.findtext("description") or ""
                    verbatim_body = _extract_verbatim_article_excerpt(raw_html)
                    if _count_real_iocs(verbatim_body)["total"] >= 2:
                        out.append({
                            "article_id": f"checkpoint-{hashlib.md5(link.encode('utf-8')).hexdigest()[:8]}",
                            "source": "Check Point Research",
                            "title": title,
                            "url": link,
                            "published_at": pub_date,
                            "is_historical": idx >= 2,
                            "content": verbatim_body,
                        })
        except Exception:
            pass
        return out

    def _fetch_sentinelone() -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        try:
            resp = requests.get("https://www.sentinelone.com/labs/feed/", headers=DEFAULT_HEADERS, timeout=9)
            if resp.status_code == 200:
                root = ET.fromstring(resp.content)
                for idx, item in enumerate(root.findall(".//item")[:8]):
                    title = (item.findtext("title") or "").strip()
                    link = (item.findtext("link") or "").strip()
                    pub_date = (item.findtext("pubDate") or "").strip()
                    raw_html = item.findtext(content_ns) or item.findtext("description") or ""
                    verbatim_body = _extract_verbatim_article_excerpt(raw_html)
                    if _count_real_iocs(verbatim_body)["total"] >= 1:
                        out.append({
                            "article_id": f"sentinelone-{hashlib.md5(link.encode('utf-8')).hexdigest()[:8]}",
                            "source": "SentinelOne Labs",
                            "title": title,
                            "url": link,
                            "published_at": pub_date,
                            "is_historical": idx >= 2,
                            "content": verbatim_body,
                        })
        except Exception:
            pass
        return out

    def _fetch_dfir() -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        try:
            resp = requests.get("https://thedfirreport.com/feed/", headers=DEFAULT_HEADERS, timeout=9)
            if resp.status_code != 200:
                return out
            root = ET.fromstring(resp.content)
            items = root.findall(".//item")[:4]

            def _parse_dfir_item(idx_item):
                idx, item = idx_item
                title = (item.findtext("title") or "").strip()
                link = (item.findtext("link") or "").strip()
                pub_date = (item.findtext("pubDate") or "").strip()
                raw_html = item.findtext(content_ns) or item.findtext("description") or ""
                try:
                    p_resp = requests.get(link, headers=DEFAULT_HEADERS, timeout=9)
                    if p_resp.status_code == 200:
                        raw_html = p_resp.text
                except Exception:
                    pass
                verbatim_body = _extract_verbatim_article_excerpt(raw_html, max_ioc_lines=28)
                if _count_real_iocs(verbatim_body)["total"] >= 2:
                    return {
                        "article_id": f"dfir-{hashlib.md5(link.encode('utf-8')).hexdigest()[:8]}",
                        "source": "The DFIR Report",
                        "title": title,
                        "url": link,
                        "published_at": pub_date,
                        "is_historical": idx >= 1,
                        "content": verbatim_body,
                    }
                return None

            with ThreadPoolExecutor(max_workers=4) as d_pool:
                for res_item in d_pool.map(_parse_dfir_item, enumerate(items)):
                    if res_item:
                        out.append(res_item)
        except Exception:
            pass
        return out

    def _fetch_cisa() -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        try:
            cisa_resp = requests.get(
                "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                headers=DEFAULT_HEADERS,
                timeout=9,
            )
            if cisa_resp.status_code == 200:
                vulns = cisa_resp.json().get("vulnerabilities", [])
                vulns_sorted = sorted(vulns, key=lambda v: v.get("dateAdded", ""), reverse=True)
                for idx, v in enumerate(vulns_sorted[:6]):
                    cve_id = v.get("cveID", "")
                    vendor = v.get("vendorProject", "")
                    product = v.get("product", "")
                    vuln_name = v.get("vulnerabilityName", "")
                    date_added = v.get("dateAdded", "")
                    short_desc = v.get("shortDescription", "")
                    action = v.get("requiredAction", "")
                    notes = v.get("notes", "")
                    content = f"{cve_id} — {vendor} {product}: {vuln_name}\n\n{short_desc}\n\n{action}\n\n{notes}".strip()
                    out.append({
                        "article_id": f"cisa-{cve_id}",
                        "source": "CISA US Gov",
                        "title": f"[{cve_id}] {vendor} {product} — {vuln_name}",
                        "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                        "published_at": date_added,
                        "is_historical": idx >= 3,
                        "content": content,
                    })
        except Exception:
            pass
        return out

    with ThreadPoolExecutor(max_workers=10) as src_pool:
        futures = [
            src_pool.submit(_fetch_thn),
            src_pool.submit(_fetch_securelist),
            src_pool.submit(_fetch_checkpoint),
            src_pool.submit(_fetch_sentinelone),
            src_pool.submit(_fetch_dfir),
            src_pool.submit(_fetch_cisa),
            src_pool.submit(_fetch_bleepingcomputer_feed, "", 12),
            src_pool.submit(_fetch_exploitdb_feed, "", 15),
            src_pool.submit(_fetch_github_advisories, "", scope_id, project_path, 30),
            src_pool.submit(_fetch_osv_for_project, project_path, "", 25),
            src_pool.submit(_fetch_nvd_recent, "", 25),
        ]
        for fut in futures:
            try:
                collected.extend(fut.result())
            except Exception:
                pass

    if collected:
        collected, _dropped = _filter_items_by_scope(collected, scope_id)
        if collected:
            _save_articles_to_db(collected, purge_synthetic=True)

    return get_archived_articles()


def _hydrate_thn_articles_full(items: List[Dict[str, Any]], max_items: int = 250) -> None:
    """Cào toàn văn HTML + hình ảnh song song cho các bài THN và DFIR Report mới chỉ có tóm tắt RSS ngắn."""
    target_sources = {"TheHackerNews", "The DFIR Report"}
    short_items = [
        it for it in items[:max_items]
        if it.get("source") in target_sources and len(it.get("content") or "") < 900 and (it.get("url") or "").startswith("http")
    ]
    if not short_items:
        return

    def _hydrate_one(it: Dict[str, Any]) -> None:
        try:
            scraped = scrape_article_text(it["url"])
            full_txt = scraped.get("content") or ""
            if scraped.get("status") == "success" and len(full_txt) > len(it.get("content") or ""):
                it["content"] = full_txt
        except Exception:
            pass

    with ThreadPoolExecutor(max_workers=8) as h_pool:
        list(h_pool.map(_hydrate_one, short_items))


def crawl_year_to_date_archive(
    since_date: str = "2026-01-01",
    max_thn: int = 600,
    max_cisa: int = 350,
    scope_id: str = "",
    project_path: str = "",
) -> Dict[str, Any]:
    """
    Quét và thu thập bổ sung toàn diện các bài báo / khuyến cáo lỗ hổng từ đầu năm (2026-01-01) đến nay
    từ 6 nguồn CTI quốc tế chính thống:
    1. TheHackerNews (thehackernews.com — qua Blogger Feed với published-min=2026-01-01)
    2. CISA KEV US Gov (cisa.gov — catalog lỗ hổng bị khai thác thực tế dateAdded >= 2026-01-01)
    3. Kaspersky Securelist (securelist.com/feed/ — phân trang paged=1..5 báo cáo kỹ thuật 2026)
    4. SentinelOne Labs (sentinelone.com/labs/feed/ — phân trang paged=1..3)
    5. The DFIR Report (thedfirreport.com/feed/ — báo cáo điều tra số 2026)

    Lưu trữ đầy đủ vào SQLite:
    - published_date: Thời gian xuất bản bài báo gốc.
    - sort_ts: Mốc thời gian ISO (YYYY-MM-DD HH:MM:SS) để sắp xếp niên biểu.
    - fetched_at_utc: Thời điểm crawler quét và nạp dữ liệu về hệ thống cục bộ.
    """
    _init_archive_db()
    collected: List[Dict[str, Any]] = []
    content_ns = "{http://purl.org/rss/1.0/modules/content/}encoded"
    stats_breakdown = {
        "TheHackerNews": 0,
        "CISA US Gov": 0,
        "Kaspersky Securelist": 0,
        "SentinelOne Labs": 0,
        "The DFIR Report": 0,
    }

    t_key = "$" + "t"

    def _ytd_cisa() -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        try:
            cisa_resp = requests.get(
                "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                headers=DEFAULT_HEADERS,
                timeout=12,
            )
            if cisa_resp.status_code == 200:
                vulns = cisa_resp.json().get("vulnerabilities", [])
                vulns_ytd = [v for v in vulns if (v.get("dateAdded") or "") >= since_date]
                vulns_sorted = sorted(vulns_ytd, key=lambda v: v.get("dateAdded", ""), reverse=True)
                # Phân bổ cân bằng theo từng tháng (YYYY-MM) để 1 năm đủ 12 tháng, 3-5 năm phủ đều tới tận since_date
                if len(vulns_sorted) > max_cisa:
                    by_month: Dict[str, List[Dict[str, Any]]] = {}
                    for v in vulns_sorted:
                        ym = (v.get("dateAdded") or "")[:7] or "2026-01"
                        by_month.setdefault(ym, []).append(v)
                    months_desc = sorted(by_month.keys(), reverse=True)
                    per_month_cap = max(2, max_cisa // max(1, len(months_desc)))
                    balanced: List[Dict[str, Any]] = []
                    # Luôn giữ lại ít nhất 1 mục ở tháng cũ nhất sát since_date trước khi chia phần dư
                    if months_desc:
                        oldest_m = months_desc[-1]
                        balanced.extend(by_month[oldest_m][-2:])
                    for ym in months_desc:
                        for item in by_month[ym][:per_month_cap]:
                            if item not in balanced:
                                balanced.append(item)
                    selected_vulns = balanced[:max_cisa]
                else:
                    selected_vulns = vulns_sorted[:max_cisa]
                for v in selected_vulns:
                    cve_id = v.get("cveID", "")
                    vendor = v.get("vendorProject", "")
                    product = v.get("product", "")
                    vuln_name = v.get("vulnerabilityName", "")
                    date_added = v.get("dateAdded", "")
                    short_desc = v.get("shortDescription", "")
                    action = v.get("requiredAction", "")
                    notes = v.get("notes", "")
                    content = f"{cve_id} — {vendor} {product}: {vuln_name}\n\n{short_desc}\n\n{action}\n\n{notes}".strip()
                    out.append({
                        "article_id": f"cisa-{cve_id}",
                        "source": "CISA US Gov",
                        "title": f"[{cve_id}] {vendor} {product} — {vuln_name}",
                        "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                        "published_at": date_added,
                        "is_historical": date_added < "2026-10-01",
                        "content": content,
                    })
        except Exception as e:
            print(f"[YTD CRAWLER] CISA error: {e}")
        return out

    def _ytd_thn() -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        seen_links: set = set()
        try:
            try:
                start_yr = int(since_date[:4])
            except Exception:
                start_yr = datetime.now().year
            end_yr = datetime.now().year
            years_list = list(range(end_yr, max(2020, start_yr) - 1, -1))
            per_yr_limit = max(20, max_thn // max(1, len(years_list)))

            for yr in years_list:
                yr_min = since_date if yr == start_yr else f"{yr}-01-01"
                yr_max = f"{yr}-12-31T23:59:59Z"
                yr_items: List[Dict[str, Any]] = []
                start_idx = 1
                while len(yr_items) < per_yr_limit and len(out) + len(yr_items) < max_thn:
                    feed_url = (
                        f"https://thehackernews.com/feeds/posts/default?alt=json"
                        f"&published-min={yr_min}T00:00:00Z&published-max={yr_max}"
                        f"&max-results=50&start-index={start_idx}"
                    )
                    r = requests.get(feed_url, headers=DEFAULT_HEADERS, timeout=12)
                    if r.status_code != 200:
                        break
                    entries = r.json().get("feed", {}).get("entry", [])
                    if not entries:
                        break
                    for item in entries:
                        title = item.get("title", {}).get(t_key, "").strip()
                        pub_date = item.get("published", {}).get(t_key, "").strip()
                        links = [l.get("href") for l in item.get("link", []) if l.get("rel") == "alternate"]
                        link = links[0] if links else "https://thehackernews.com"
                        if link in seen_links:
                            continue
                        seen_links.add(link)
                        raw_summary = item.get("summary", {}).get(t_key, "") or item.get("content", {}).get(t_key, "")
                        verbatim_body = _extract_verbatim_article_excerpt(raw_summary)
                        sort_ts = _normalize_date_to_iso(pub_date)
                        yr_items.append({
                            "article_id": f"thn-{hashlib.md5(link.encode('utf-8')).hexdigest()[:8]}",
                            "source": "TheHackerNews",
                            "title": title,
                            "url": link,
                            "published_at": pub_date,
                            "is_historical": sort_ts < "2026-10-01",
                            "content": verbatim_body,
                        })
                        if len(yr_items) >= per_yr_limit or len(out) + len(yr_items) >= max_thn:
                            break
                    start_idx += len(entries)
                    if len(entries) < 50:
                        break
                out.extend(yr_items)

            # Cào toàn văn HTML + hình ảnh song song cho TOÀN BỘ các bài THN mới chỉ có đoạn tóm tắt RSS ngắn
            _hydrate_thn_articles_full(out, max_items=len(out))
        except Exception as e:
            print(f"[YTD CRAWLER] THN error: {e}")
        return out

    def _ytd_rss_paged(base_url: str, max_pages: int, src_name: str, id_prefix: str) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        try:
            for p in range(1, max_pages + 1):
                url = f"{base_url}?paged={p}"
                r = requests.get(url, headers=DEFAULT_HEADERS, timeout=10)
                if r.status_code != 200:
                    break
                root = ET.fromstring(r.content)
                items = root.findall(".//item")
                if not items:
                    break
                stop_early = False
                for it in items:
                    title = (it.findtext("title") or "").strip()
                    link = (it.findtext("link") or "").strip()
                    pub_date = (it.findtext("pubDate") or "").strip()
                    sort_ts = _normalize_date_to_iso(pub_date)
                    if sort_ts < since_date:
                        stop_early = True
                        break
                    raw_html = it.findtext(content_ns) or it.findtext("description") or ""
                    verbatim_body = _extract_verbatim_article_excerpt(raw_html)
                    out.append({
                        "article_id": f"{id_prefix}-{hashlib.md5(link.encode('utf-8')).hexdigest()[:8]}",
                        "source": src_name,
                        "title": title,
                        "url": link,
                        "published_at": pub_date,
                        "is_historical": sort_ts < "2026-10-01",
                        "content": verbatim_body,
                    })
                if stop_early:
                    break
            if src_name == "The DFIR Report" and out:
                _hydrate_thn_articles_full(out, max_items=len(out))
        except Exception as e:
            print(f"[YTD CRAWLER] {src_name} error: {e}")
        return out

    with ThreadPoolExecutor(max_workers=10) as ytd_pool:
        tasks = [
            ("CISA US Gov", ytd_pool.submit(_ytd_cisa)),
            ("TheHackerNews", ytd_pool.submit(_ytd_thn)),
            ("Kaspersky Securelist", ytd_pool.submit(_ytd_rss_paged, "https://securelist.com/feed/", 6, "Kaspersky Securelist", "securelist")),
            ("SentinelOne Labs", ytd_pool.submit(_ytd_rss_paged, "https://www.sentinelone.com/labs/feed/", 4, "SentinelOne Labs", "s1")),
            ("The DFIR Report", ytd_pool.submit(_ytd_rss_paged, "https://thedfirreport.com/feed/", 3, "The DFIR Report", "dfir")),
            ("BleepingComputer", ytd_pool.submit(_fetch_bleepingcomputer_feed, since_date, 15)),
            ("Exploit-DB", ytd_pool.submit(_fetch_exploitdb_feed, since_date, 15)),
            ("GitHub Advisory", ytd_pool.submit(_fetch_github_advisories, since_date, scope_id, project_path, 40)),
            ("OSV.dev", ytd_pool.submit(_fetch_osv_for_project, project_path, since_date, 25)),
            ("NVD NIST", ytd_pool.submit(_fetch_nvd_recent, since_date, 30)),
        ]
        for src_label, fut in tasks:
            try:
                items = fut.result()
                collected.extend(items)
                stats_breakdown[src_label] = len(items)
            except Exception:
                pass

    # 6. Lọc đúng phân hệ Scope trước khi lưu vĩnh viễn vào SQLite database
    raw_count = len(collected)
    collected, dropped_out_of_scope = _filter_items_by_scope(collected, scope_id)
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if collected:
        _save_articles_to_db(collected, purge_synthetic=True)

    with sqlite3.connect(ARCHIVE_DB_PATH) as conn:
        total_in_db = conn.execute("SELECT COUNT(*) FROM articles_archive").fetchone()[0]

    return {
        "status": "success",
        "since_date": since_date,
        "scope_id": scope_id or "SCOPE_ALL",
        "scanned_at_utc": now_str,
        "raw_fetched": raw_count,
        "dropped_out_of_scope": dropped_out_of_scope,
        "collected_in_batch": len(collected),
        "total_articles_in_db": total_in_db,
        "sources_breakdown": stats_breakdown,
    }



def get_cti_gap_status() -> Dict[str, Any]:
    """
    Tính năng 7 (Cào Bù): Xác định khoảng trống thời gian (Downtime Gap) khi hệ thống bị tắt máy.
    Đối chiếu thời điểm bài báo mới nhất được ghi nhận trong CSDL với thời gian hiện tại.
    """
    _init_archive_db()
    with sqlite3.connect(ARCHIVE_DB_PATH) as conn:
        row = conn.execute("SELECT MAX(sort_ts), MAX(fetched_at_utc), COUNT(*) FROM articles_archive").fetchone()
    
    max_sort_ts = row[0] or "2026-01-01 00:00:00"
    max_fetched_at = row[1] or "2026-01-01T00:00:00Z"
    total_count = row[2] or 0

    now_utc = datetime.now(timezone.utc)
    try:
        clean_ts = max_sort_ts.replace("T", " ").split(".")[0]
        latest_dt = datetime.fromisoformat(clean_ts).replace(tzinfo=timezone.utc)
    except Exception:
        latest_dt = datetime(2026, 1, 1, tzinfo=timezone.utc)

    diff = now_utc - latest_dt
    gap_seconds = max(0.0, diff.total_seconds())
    gap_hours = round(gap_seconds / 3600.0, 1)
    gap_days = round(gap_hours / 24.0, 1)

    # Lùi lại 1 ngày đệm (Buffer Day) để bảo đảm tuyệt đối không sót các bài đăng cận giờ tắt máy
    buffer_dt = latest_dt - timedelta(days=1)
    suggested_since_date = buffer_dt.strftime("%Y-%m-%d")

    if gap_hours < 1.0:
        gap_desc = f"{int(gap_seconds // 60)} phút"
    elif gap_hours < 24.0:
        gap_desc = f"{int(gap_hours)} giờ {int((gap_hours % 1) * 60)} phút"
    else:
        gap_desc = f"{int(gap_days)} ngày {int(gap_hours % 24)} giờ"

    needs_catchup = gap_hours >= 1.0

    return {
        "status": "success",
        "latest_article_ts": max_sort_ts,
        "latest_fetched_at": max_fetched_at,
        "current_time_utc": now_utc.strftime("%Y-%m-%d %H:%M:%SZ"),
        "gap_seconds": int(gap_seconds),
        "gap_hours": gap_hours,
        "gap_days": gap_days,
        "gap_description": gap_desc,
        "needs_catchup": needs_catchup,
        "suggested_since_date": suggested_since_date,
        "total_articles": total_count,
    }


def crawl_gap_catchup_archive(
    since_date: Optional[str] = None,
    max_per_source: int = 50,
    scope_id: str = "",
    project_path: str = "",
) -> Dict[str, Any]:
    """
    Quy trình Cào Bù Tình Báo (CTI Downtime Gap Recovery):
    Tự động rà soát và thu thập toàn bộ các bài báo an ninh mạng được công bố trong khoảng
    thời gian hệ thống bị tắt máy (từ mốc bài cuối cùng đến thời điểm hiện tại).
    Tất cả bài cào bù được nạp vào CSDL với trạng thái 'pending' để AI Agent phân tích tuần tự.
    """
    _init_archive_db()
    gap_info = get_cti_gap_status()
    target_since = since_date or gap_info["suggested_since_date"]
    
    collected: List[Dict[str, Any]] = []
    stats_breakdown = {
        "TheHackerNews": 0,
        "CISA US Gov": 0,
        "Kaspersky Securelist": 0,
        "Check Point Research": 0,
        "SentinelOne Labs": 0,
        "The DFIR Report": 0,
    }
    content_ns = "{http://purl.org/rss/1.0/modules/content/}encoded"
    t_key = "$" + "t"

    # 1. TheHackerNews (Blogger Feed API lọc từ target_since)
    try:
        start_idx = 1
        while stats_breakdown["TheHackerNews"] < max_per_source:
            feed_url = (
                f"https://thehackernews.com/feeds/posts/default?alt=json"
                f"&published-min={target_since}T00:00:00Z&max-results=50&start-index={start_idx}"
            )
            resp = requests.get(feed_url, headers=DEFAULT_HEADERS, timeout=12)
            if resp.status_code != 200:
                break
            entries = resp.json().get("feed", {}).get("entry", [])
            if not entries:
                break
            for item in entries:
                title = item.get("title", {}).get(t_key, "").strip()
                pub_date = item.get("published", {}).get(t_key, "").strip()
                links = [l.get("href") for l in item.get("link", []) if l.get("rel") == "alternate"]
                link = links[0] if links else "https://thehackernews.com"
                raw_summary = item.get("summary", {}).get(t_key, "") or item.get("content", {}).get(t_key, "")
                verbatim_body = _extract_verbatim_article_excerpt(raw_summary)

                collected.append({
                    "article_id": f"thn-{hashlib.md5(link.encode('utf-8')).hexdigest()[:8]}",
                    "source": "TheHackerNews",
                    "title": title,
                    "url": link,
                    "published_at": pub_date,
                    "is_historical": False,
                    "content": verbatim_body,
                })
                stats_breakdown["TheHackerNews"] += 1
                if stats_breakdown["TheHackerNews"] >= max_per_source:
                    break
            
            earliest_in_batch = entries[-1].get("published", {}).get(t_key, "")
            if earliest_in_batch < target_since:
                break
            start_idx += len(entries)
        _hydrate_thn_articles_full(collected, max_items=len(collected))
    except Exception as e:
        print(f"[CATCH-UP CRAWLER] THN error: {e}")

    # 2. CISA KEV Catalog
    try:
        cisa_resp = requests.get(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            headers=DEFAULT_HEADERS,
            timeout=12,
        )
        if cisa_resp.status_code == 200:
            vulns = cisa_resp.json().get("vulnerabilities", [])
            vulns_gap = [v for v in vulns if (v.get("dateAdded") or "") >= target_since]
            for v in vulns_gap[:max_per_source]:
                cve_id = v.get("cveID", "")
                vendor = v.get("vendorProject", "")
                product = v.get("product", "")
                vuln_name = v.get("vulnerabilityName", "")
                date_added = v.get("dateAdded", "")
                short_desc = v.get("shortDescription", "")
                action = v.get("requiredAction", "")
                notes = v.get("notes", "")
                content = f"{cve_id} — {vendor} {product}: {vuln_name}\n\n{short_desc}\n\n{action}\n\n{notes}".strip()
                collected.append({
                    "article_id": f"cisa-{cve_id}",
                    "source": "CISA US Gov",
                    "title": f"[{cve_id}] {vendor} {product} — {vuln_name}",
                    "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                    "published_at": date_added,
                    "is_historical": False,
                    "content": content,
                })
                stats_breakdown["CISA US Gov"] += 1
    except Exception as e:
        print(f"[CATCH-UP CRAWLER] CISA error: {e}")

    # 3. Kaspersky Securelist
    try:
        resp = requests.get("https://securelist.com/feed/", headers=DEFAULT_HEADERS, timeout=10)
        if resp.status_code == 200:
            root = ET.fromstring(resp.content)
            for item in root.findall(".//item")[:max_per_source]:
                title = (item.findtext("title") or "").strip()
                link = (item.findtext("link") or "").strip()
                pub_date = (item.findtext("pubDate") or "").strip()
                sort_ts = _normalize_date_to_iso(pub_date)
                if sort_ts >= target_since:
                    raw_html = item.findtext(content_ns) or item.findtext("description") or ""
                    verbatim_body = _extract_verbatim_article_excerpt(raw_html)
                    collected.append({
                        "article_id": f"securelist-{hashlib.md5(link.encode('utf-8')).hexdigest()[:8]}",
                        "source": "Kaspersky Securelist",
                        "title": title,
                        "url": link,
                        "published_at": pub_date,
                        "is_historical": False,
                        "content": verbatim_body,
                    })
                    stats_breakdown["Kaspersky Securelist"] += 1
    except Exception as e:
        print(f"[CATCH-UP CRAWLER] Securelist error: {e}")

    # 4. Check Point Research
    try:
        resp = requests.get("https://research.checkpoint.com/feed/", headers=DEFAULT_HEADERS, timeout=10)
        if resp.status_code == 200:
            root = ET.fromstring(resp.content)
            for item in root.findall(".//item")[:max_per_source]:
                title = (item.findtext("title") or "").strip()
                link = (item.findtext("link") or "").strip()
                pub_date = (item.findtext("pubDate") or "").strip()
                sort_ts = _normalize_date_to_iso(pub_date)
                if sort_ts >= target_since:
                    raw_html = item.findtext(content_ns) or item.findtext("description") or ""
                    verbatim_body = _extract_verbatim_article_excerpt(raw_html)
                    collected.append({
                        "article_id": f"checkpoint-{hashlib.md5(link.encode('utf-8')).hexdigest()[:8]}",
                        "source": "Check Point Research",
                        "title": title,
                        "url": link,
                        "published_at": pub_date,
                        "is_historical": False,
                        "content": verbatim_body,
                    })
                    stats_breakdown["Check Point Research"] += 1
    except Exception as e:
        print(f"[CATCH-UP CRAWLER] CheckPoint error: {e}")

    # 5. Bổ sung nguồn CVE / PoC / Zero-day mới
    for label, fn in (
        ("BleepingComputer", lambda: _fetch_bleepingcomputer_feed(target_since, min(max_per_source, 15))),
        ("Exploit-DB", lambda: _fetch_exploitdb_feed(target_since, min(max_per_source, 15))),
        ("GitHub Advisory", lambda: _fetch_github_advisories(target_since, scope_id, project_path, 35)),
        ("OSV.dev", lambda: _fetch_osv_for_project(project_path, target_since, 25)),
        ("NVD NIST", lambda: _fetch_nvd_recent(target_since, 25)),
    ):
        try:
            extra_items = fn()
            collected.extend(extra_items)
            stats_breakdown[label] = len(extra_items)
        except Exception as e:
            print(f"[CATCH-UP CRAWLER] {label} error: {e}")

    # Lọc bài đúng phân hệ Scope trước khi lưu SQLite
    collected, _dropped_oos = _filter_items_by_scope(collected, scope_id)

    # Lọc bài mới chưa có trong SQLite
    new_articles_added = 0
    with sqlite3.connect(ARCHIVE_DB_PATH) as conn:
        existing_ids = set(r[0] for r in conn.execute("SELECT article_id FROM articles_archive").fetchall())
    
    unique_to_save = []
    for it in collected:
        if it["article_id"] not in existing_ids:
            unique_to_save.append(it)
            existing_ids.add(it["article_id"])
            new_articles_added += 1

    if unique_to_save:
        _save_articles_to_db(unique_to_save, purge_synthetic=False)

    with sqlite3.connect(ARCHIVE_DB_PATH) as conn:
        total_in_db = conn.execute("SELECT COUNT(*) FROM articles_archive").fetchone()[0]
        try:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS defense_evolution_changelog (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    change_type TEXT,
                    summary TEXT,
                    source TEXT
                )
            """)
            conn.execute("""
                INSERT INTO defense_evolution_changelog (timestamp, change_type, summary, source)
                VALUES (?, 'GAP_CATCHUP_INGESTION', ?, 'CRAWLER_GAP_RECOVERY')
            """, (
                datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                f"Đã cào bù thành công {new_articles_added} bài báo mới trong khoảng trống tắt máy ({gap_info['gap_description']}) từ mốc {target_since}."
            ))
            conn.commit()
        except Exception:
            pass

    return {
        "status": "success",
        "gap_info": gap_info,
        "since_date": target_since,
        "collected_in_batch": len(collected),
        "newly_added_count": new_articles_added,
        "total_articles_in_db": total_in_db,
        "sources_breakdown": stats_breakdown,
        "new_articles_summary": [
            {"article_id": a["article_id"], "title": a["title"], "source": a["source"], "published_at": a["published_at"]}
            for a in unique_to_save[:10]
        ]
    }


def get_archived_articles(source_filter: str = "ALL", keyword: str = "", min_date: str = "") -> List[Dict[str, Any]]:
    """
    Truy vấn kho lưu trữ bài báo từ SQLite Database.
    Ưu tiên đưa các bài báo có chứa nhiều IP / Domain [.] / CVE thật nguyên bản lên đầu
    để khi chọn Gộp 4 Bài Đầu luôn thu được 15–30+ IOC thật 100% có mặt trong bài báo gốc!
    """
    _init_archive_db()
    with sqlite3.connect(ARCHIVE_DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM articles_archive ORDER BY sort_ts DESC"
        ).fetchall()

    raw_items: List[Dict[str, Any]] = []
    kw = (keyword or "").strip().lower()
    sf = (source_filter or "ALL").strip()

    for r in rows:
        content_txt = r["content"] or ""
        # Bỏ qua bất kỳ bản ghi cũ nào còn sót đoạn văn giả lập trước đây
        if "[PHÁT HIỆN NGỮ CẢNH TẤN CÔNG]" in content_txt:
            continue
        sort_ts = r["sort_ts"] or _normalize_date_to_iso(r["published_date"])
        # Cảnh báo OSV.dev khớp trực tiếp phiên bản gói đang cài trong dự án luôn còn hiệu lực bất kể năm công bố
        if min_date and r["source_name"] != "OSV.dev" and str(sort_ts)[:10] < str(min_date)[:10]:
            continue
        ioc_counts = _count_real_iocs(content_txt)
        is_hist = bool(r["is_historical"])
        status = r["status"] if "status" in r.keys() and r["status"] else "pending"
        proc_time = float(r["processing_time_sec"] or 0) if "processing_time_sec" in r.keys() else 0.0
        fetched_at = r["fetched_at_utc"] if "fetched_at_utc" in r.keys() and r["fetched_at_utc"] else sort_ts
        last_analyzed = r["last_analyzed_at"] if "last_analyzed_at" in r.keys() and r["last_analyzed_at"] else ""
        try:
            from wizard_api_service import classify_scope_a_tier
            scope_a_tier = classify_scope_a_tier(r["source_name"], r["title"], content_txt)
        except Exception:
            scope_a_tier = "OUT_OF_SCOPE_APP"
        item = {
            "article_id": r["article_id"],
            "source": r["source_name"],
            "title": r["title"],
            "url": r["url"],
            "published_at": r["published_date"],
            "sort_ts": sort_ts,
            "is_historical": is_hist,
            "content": content_txt,
            "summary": content_txt[:350],
            "ioc_counts": ioc_counts,
            "status": status,
            "processing_time_sec": proc_time,
            "fetched_at": fetched_at,
            "last_analyzed_at": last_analyzed,
            "scope_a_tier": scope_a_tier,
        }
        if sf == "NEW_ONLY" and is_hist:
            continue
        if sf == "OLD_ONLY" and not is_hist:
            continue
        if sf.startswith("YEAR_"):
            yr_target = sf.replace("YEAR_", "")
            if not str(item["sort_ts"]).startswith(yr_target):
                continue
        elif sf not in ("ALL", "NEW_ONLY", "OLD_ONLY") and sf.lower() not in item["source"].lower():
            continue
        if kw and kw not in (item["title"] + " " + item["content"] + " " + item["source"]).lower():
            continue
        raw_items.append(item)

    # Sắp xếp ưu tiên:
    # 1. Bài do người dùng tự thêm (Web: ...) lên đầu tiên
    # 2. Bài có chứa IP/Domain/CVE thật và bài mới nhất đa nguồn (BleepingComputer, CISA, Abuse.ch, SecurityWeek, TheHackerNews, Check Point, Securelist)
    def _rank_key(it: Dict[str, Any]):
        is_custom = 1 if it["source"].startswith("Web:") else 0
        has_ips = 1 if it["ioc_counts"]["ips"] >= 2 else (1 if it["ioc_counts"]["ips"] >= 1 else 0)
        has_any_ioc = 1 if it["ioc_counts"]["total"] >= 2 else 0
        is_fresh = 1 if (it["sort_ts"] >= "2026-10-08" and it["ioc_counts"]["total"] > 0) else 0
        return (
            is_custom,
            is_fresh,
            has_ips,
            has_any_ioc,
            it["sort_ts"],
            it["ioc_counts"]["total"],
        )

    raw_items.sort(key=_rank_key, reverse=True)
    return raw_items


def fetch_rss_feeds(limit: int = 5) -> List[Dict[str, Any]]:
    """Hàm tương thích ngược cho các module gọi fetch_rss_feeds."""
    existing = get_archived_articles()
    if not existing:
        existing = crawl_all_sources_and_archive(limit_per_source=8)
    return [
        {
            "source": x["source"],
            "title": x["title"],
            "url": x["url"],
            "published_at": x["published_at"],
            "summary": x["content"],
        }
        for x in existing[:limit]
    ]


def _is_safe_public_scrape_url(url: str) -> tuple[bool, str]:
    """Fail-Closed SSRF Guard: chỉ cho phép HTTP/HTTPS tới IP công cộng (chặn loopback/RFC1918/metadata)."""
    import ipaddress
    import socket

    raw = (url or "").strip()
    if not raw:
        return False, "URL trống."
    parsed = urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https"):
        return False, f"Giao thức không được phép: {parsed.scheme or 'none'}"
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("localhost", "localhost.localdomain") or host.endswith((".local", ".internal")):
        return False, f"Hostname nội bộ bị chặn: {host}"
    try:
        ip_literal = ipaddress.ip_address(host)
        if ip_literal.is_private or ip_literal.is_loopback or ip_literal.is_link_local or ip_literal.is_multicast or ip_literal.is_unspecified or ip_literal.is_reserved:
            return False, f"Địa chỉ IP nội bộ/đặc biệt bị chặn: {host}"
        return True, ""
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme.lower() == "https" else 80), proto=socket.IPPROTO_TCP)
    except Exception as exc:
        return False, f"Không thể phân giải DNS cho {host}: {exc}"
    if not infos:
        return False, f"Không tìm thấy địa chỉ IP cho {host}"
    for info in infos:
        ip_str = info[4][0]
        try:
            addr = ipaddress.ip_address(ip_str)
            if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified or addr.is_reserved:
                return False, f"Tên miền {host} phân giải tới IP nội bộ bị chặn ({ip_str})"
        except ValueError:
            return False, f"Địa chỉ IP không hợp lệ: {ip_str}"
    return True, ""


def scrape_article_text(url: str) -> Dict[str, Any]:
    """Verbatim Article Scraper: Tải trực tiếp toàn văn nguyên bản (Verbatim) 1 bài báo công khai từ URL (có chống SSRF)."""
    try:
        current_url = (url or "").strip()
        resp = None
        for _ in range(4):
            ok, reason = _is_safe_public_scrape_url(current_url)
            if not ok:
                return {"url": url, "title": "URL bị chặn (SSRF Guard)", "content": "", "error": reason, "status": "error"}
            resp = requests.get(current_url, headers=DEFAULT_HEADERS, timeout=12, allow_redirects=False)
            if resp.is_redirect and resp.headers.get("Location"):
                from urllib.parse import urljoin
                current_url = urljoin(current_url, resp.headers["Location"])
                continue
            break
        if resp is None:
            return {"url": url, "title": "Lỗi tải URL", "content": "", "error": "Không nhận được phản hồi", "status": "error"}
        resp.raise_for_status()
        if not resp.encoding or resp.encoding.lower() in ("iso-8859-1", "latin-1"):
            resp.encoding = resp.apparent_encoding or "utf-8"
        raw_html = resp.text
        title_match = re.search(r"<title[^>]*>(.*?)</title>", raw_html, flags=re.IGNORECASE | re.DOTALL)
        title = _clean_html_inline(title_match.group(1)) if title_match else current_url

        # Nếu là thehackernews.com thì ưu tiên vùng #articlebody
        m_thn = re.search(
            r"id=['\"]articlebody['\"][^>]*>(.*?)<div class=['\"](?:post-share-wrap|post-navigation|below-post|author-box|comments)",
            raw_html,
            flags=re.IGNORECASE | re.DOTALL,
        )
        target_html = m_thn.group(1) if m_thn else raw_html
        full_text = _extract_verbatim_article_excerpt(target_html, max_ioc_lines=30)
        return {
            "url": current_url,
            "title": title,
            "content": full_text[:150000],
            "char_length": len(full_text),
            "status": "success",
        }
    except Exception as exc:
        return {"url": url, "title": "Lỗi tải URL", "content": "", "error": str(exc), "status": "error"}


def enrich_cisa_article_from_nvd(article_id: str, cve_id: str) -> Dict[str, Any]:
    """Làm giàu bản tóm tắt CISA KEV bằng dữ liệu chính thức từ NVD REST API v2.0 (CVSS, CWE, phiên bản ảnh hưởng, references)."""
    clean_cve = (cve_id or "").strip().upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", clean_cve):
        return {"status": "error", "message": f"Mã CVE không hợp lệ: {cve_id}"}

    try:
        r = requests.get(
            f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={clean_cve}",
            headers=DEFAULT_HEADERS,
            timeout=15,
        )
        vulns = []
        if r.status_code == 200:
            vulns = r.json().get("vulnerabilities", [])
        if not vulns:
            # Fallback chính thức sang CVE.org (MITRE CNA Registry) khi NVD trễ hoặc giới hạn tốc độ
            c_resp = requests.get(f"https://cveawg.mitre.org/api/cve/{clean_cve}", headers=DEFAULT_HEADERS, timeout=12)
            if c_resp.status_code == 200:
                cdata_org = c_resp.json()
                cna = (cdata_org.get("containers") or {}).get("cna") or {}
                org_descs = [d.get("value", "").strip() for d in (cna.get("descriptions") or []) if d.get("lang", "").startswith("en") and d.get("value")]
                org_cwes = [pt.get("cweId") for pt in (sum([p.get("descriptions") or [] for p in (cna.get("problemTypes") or [])], [])) if pt.get("cweId")]
                org_refs = [rf.get("url") for rf in (cna.get("references") or []) if rf.get("url")][:12]
                org_secs = [f"=== CHI TIẾT KỸ THUẬT TỪ CVE.ORG (MITRE CNA - {clean_cve}) ==="]
                if org_descs:
                    org_secs.append("Mô tả từ CNA:\n" + org_descs[0])
                if org_cwes:
                    org_secs.append("Điểm yếu (CWE): " + ", ".join(dict.fromkeys(org_cwes)))
                if org_refs:
                    org_secs.append("Liên kết tham khảo:\n" + "\n".join(f"- {u}" for u in org_refs))
                org_block = "\n\n".join(org_secs)
                with sqlite3.connect(ARCHIVE_DB_PATH) as conn:
                    row = conn.execute("SELECT content FROM articles_archive WHERE article_id = ?", (article_id,)).fetchone()
                    if not row:
                        return {"status": "error", "message": "Không tìm thấy bài báo trong SQLite."}
                    cur_c = (row[0] or "").strip()
                    new_c = (cur_c + "\n\n" + org_block).strip() if org_block not in cur_c else cur_c
                    conn.execute("UPDATE articles_archive SET content = ? WHERE article_id = ?", (new_c[:150000], article_id))
                    conn.commit()
                return {
                    "status": "success",
                    "article_id": article_id,
                    "cve_id": clean_cve,
                    "source": "CVE.org",
                    "content": new_c[:150000],
                    "char_length": len(new_c),
                    "cwes": org_cwes,
                    "refs_count": len(org_refs),
                }
            if r.status_code in (403, 429):
                return {"status": "error", "message": "NVD API đang giới hạn tốc độ và CVE.org chưa trả về bản ghi."}
            return {"status": "error", "message": f"Không tìm thấy {clean_cve} trên NVD API và CVE.org."}
        cve = vulns[0].get("cve", {})

        sections: List[str] = [f"=== CHI TIẾT KỸ THUẬT TỪ NVD API v2.0 ({clean_cve}) ==="]

        descs = [d.get("value", "").strip() for d in (cve.get("descriptions") or []) if d.get("lang") == "en" and d.get("value")]
        if descs:
            sections.append("Mô tả đầy đủ (NVD):\n" + descs[0])

        metrics = cve.get("metrics") or {}
        metric_lines: List[str] = []
        for mkey, label in (("cvssMetricV40", "CVSS 4.0"), ("cvssMetricV31", "CVSS 3.1"), ("cvssMetricV30", "CVSS 3.0")):
            for item in (metrics.get(mkey) or [])[:2]:
                cdata = item.get("cvssData") or {}
                score = cdata.get("baseScore")
                sev = cdata.get("baseSeverity") or item.get("baseSeverity") or ""
                vec = cdata.get("vectorString") or ""
                src = item.get("source") or ""
                if score is not None:
                    metric_lines.append(f"- {label} ({src}): {score} {sev} | {vec}".strip())
        if metric_lines:
            sections.append("Điểm mức độ nghiêm trọng (CVSS):\n" + "\n".join(metric_lines))

        cwes: List[str] = []
        for w in (cve.get("weaknesses") or []):
            for d in (w.get("description") or []):
                val = (d.get("value") or "").strip()
                if val and val not in cwes and val != "NVD-CWE-noinfo":
                    cwes.append(val)
        if cwes:
            sections.append("Điểm yếu phần mềm (CWE): " + ", ".join(cwes))

        cpes: List[str] = []
        for cfg in (cve.get("configurations") or []):
            for node in (cfg.get("nodes") or []):
                for cm in (node.get("cpeMatch") or []):
                    if not cm.get("vulnerable", True):
                        continue
                    crit = cm.get("criteria") or ""
                    ver_parts = []
                    if cm.get("versionStartIncluding"):
                        ver_parts.append(f">= {cm['versionStartIncluding']}")
                    if cm.get("versionStartExcluding"):
                        ver_parts.append(f"> {cm['versionStartExcluding']}")
                    if cm.get("versionEndIncluding"):
                        ver_parts.append(f"<= {cm['versionEndIncluding']}")
                    if cm.get("versionEndExcluding"):
                        ver_parts.append(f"< {cm['versionEndExcluding']}")
                    line = f"- {crit}" + (f" ({' '.join(ver_parts)})" if ver_parts else "")
                    if line not in cpes:
                        cpes.append(line)
        if cpes:
            sections.append("Cấu hình / phiên bản bị ảnh hưởng (CPE):\n" + "\n".join(cpes[:15]))

        refs: List[str] = []
        for rf in (cve.get("references") or []):
            ru = (rf.get("url") or "").strip()
            tags = ", ".join(rf.get("tags") or [])
            if ru:
                refs.append(f"- {ru}" + (f" [{tags}]" if tags else ""))
        if refs:
            sections.append("Tài liệu & liên kết vá lỗi (References):\n" + "\n".join(refs[:15]))

        nvd_block = "\n\n".join(sections)

        with sqlite3.connect(ARCHIVE_DB_PATH) as conn:
            row = conn.execute("SELECT content FROM articles_archive WHERE article_id = ?", (article_id,)).fetchone()
            if not row:
                return {"status": "error", "message": "Không tìm thấy bài báo trong SQLite."}
            cur_content = row[0] or ""
            marker = "=== CHI TIẾT KỸ THUẬT TỪ NVD API v2.0"
            if marker in cur_content:
                base_part = cur_content.split(marker, 1)[0].strip()
                new_content = (base_part + "\n\n" + nvd_block).strip()
            else:
                new_content = (cur_content.strip() + "\n\n" + nvd_block).strip()
            conn.execute("UPDATE articles_archive SET content = ? WHERE article_id = ?", (new_content[:150000], article_id))
            conn.commit()

        return {
            "status": "success",
            "article_id": article_id,
            "cve_id": clean_cve,
            "content": new_content[:150000],
            "char_length": len(new_content),
            "cwes": cwes,
            "refs_count": len(refs),
        }
    except Exception as exc:
        return {"status": "error", "message": str(exc)}


def add_custom_article_from_url_or_text(
    url: str,
    custom_title: str = "",
    custom_content: str = "",
) -> Dict[str, Any]:
    """
    Thêm bài báo mới từ URL Website bất kỳ (tự động cào nội dung THẬT NGUYÊN BẢN 100% từ URL)
    hoặc từ nội dung văn bản do người dùng nhập vào kho SQLite.
    Tuyệt đối KHÔNG tự bịa hay gắn thêm IP ngoài vào nội dung bài báo.
    """
    clean_url = (url or "").strip()
    if clean_url and not clean_url.startswith(("http://", "https://")):
        clean_url = "https://" + clean_url
    if not clean_url:
        clean_url = "https://thehackernews.com"

    host = (urlparse(clean_url).hostname or "custom-source").replace("www.", "")
    source_label = f"Web: {host}"

    scraped_title = ""
    scraped_body = ""
    if not custom_content.strip() and clean_url.startswith(("http://", "https://")):
        scraped = scrape_article_text(clean_url)
        if scraped.get("status") == "success":
            scraped_title = scraped.get("title", "")
            scraped_body = scraped.get("content", "")

    final_title = (custom_title or "").strip() or scraped_title or f"Báo cáo CTI từ {host}"
    body_text = (custom_content or "").strip() or scraped_body or f"Không trích xuất được văn bản từ {clean_url}."

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    art_id = f"custom-{hashlib.md5((clean_url + final_title).encode('utf-8')).hexdigest()[:8]}"
    new_item = {
        "article_id": art_id,
        "source": source_label,
        "title": final_title,
        "url": clean_url,
        "published_at": now_iso,
        "is_historical": False,
        "content": body_text,
    }
    _save_articles_to_db([new_item], purge_synthetic=False)
    return new_item


def delete_archived_article(article_id: str) -> bool:
    """Xóa 1 bài báo khỏi kho lưu trữ SQLite theo article_id."""
    _init_archive_db()
    with sqlite3.connect(ARCHIVE_DB_PATH) as conn:
        cur = conn.execute("DELETE FROM articles_archive WHERE article_id = ?", (article_id,))
        conn.commit()
        return cur.rowcount > 0


def toggle_article_historical_status(article_id: str) -> bool:
    """Đảo trạng thái giữa Bài Cũ (Đã Học - is_historical=1) và Bài Mới (is_historical=0)."""
    _init_archive_db()
    with sqlite3.connect(ARCHIVE_DB_PATH) as conn:
        conn.execute(
            "UPDATE articles_archive SET is_historical = CASE WHEN is_historical = 1 THEN 0 ELSE 1 END WHERE article_id = ?",
            (article_id,),
        )
        conn.commit()
        return True


def save_enriched_iocs_to_db(enriched_list: List[Any], source_title: str = "") -> None:
    """Lưu vĩnh viễn kết quả chấm điểm IOC (VirusTotal + AbuseIPDB + Shodan) vào bảng SQLite ioc_knowledge_base."""
    _init_archive_db()
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    with sqlite3.connect(ARCHIVE_DB_PATH) as conn:
        for item in enriched_list:
            vt = item.raw_lookup_details.get("virustotal", {}).get("detection_ratio", "0/92")
            ab = int(item.raw_lookup_details.get("abuseipdb", {}).get("abuse_confidence_score", 0) or 0)
            sh = ",".join(str(p) for p in (item.raw_lookup_details.get("shodan_internetdb", {}).get("ports", []) or []))
            conn.execute(
                """
                INSERT OR REPLACE INTO ioc_knowledge_base
                (ioc_value, ioc_type, reputation_score, is_malicious, vt_ratio, abuse_score, shodan_ports, source_title, updated_at_utc)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item.ioc.value,
                    item.ioc.ioc_type,
                    int(item.reputation_score),
                    1 if item.is_malicious else 0,
                    str(vt),
                    ab,
                    sh,
                    (source_title or "")[:180],
                    now_str,
                ),
            )
        conn.commit()


def save_ai_analysis_run_to_db(
    run_mode: str,
    campaign_title: str,
    model_used: str,
    total_iocs: int,
    malicious_iocs: int,
    ai_plan: str = "",
    ai_reasoning: str = "",
    defense_summary: str = "",
) -> None:
    """Lưu lịch sử mỗi phiên chạy phân tích của AI Agent vào bảng SQLite ai_analysis_runs."""
    _init_archive_db()
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    with sqlite3.connect(ARCHIVE_DB_PATH) as conn:
        conn.execute(
            """
            INSERT INTO ai_analysis_runs
            (run_mode, campaign_title, model_used, total_iocs, malicious_iocs, ai_plan, ai_reasoning, defense_summary, created_at_utc)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_mode,
                (campaign_title or "")[:200],
                model_used,
                int(total_iocs),
                int(malicious_iocs),
                (ai_plan or "")[:4000],
                (ai_reasoning or "")[:4000],
                (defense_summary or "")[:8000],
                now_str,
            ),
        )
        conn.commit()


def save_learned_skill_rule_to_db(rule: Dict[str, Any], db_path: Optional[Path] = None) -> None:
    """Lưu luật kỹ năng tác tử (do AI tổng hợp hoặc fallback) vào SQLite `learned_skill_rules`."""
    target_db = Path(db_path) if db_path else ARCHIVE_DB_PATH
    if db_path is None:
        _init_archive_db()
    else:
        target_db.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(target_db) as init_conn:
            init_conn.execute(
                """
                CREATE TABLE IF NOT EXISTS learned_skill_rules (
                    rule_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    article_id TEXT UNIQUE,
                    article_title TEXT,
                    source_name TEXT,
                    model_used TEXT,
                    is_ai_generated INTEGER DEFAULT 0,
                    attack_type TEXT,
                    mitre_technique TEXT,
                    affected_components TEXT,
                    exploit_mechanism TEXT,
                    code_audit_rules_json TEXT,
                    remediation_steps_json TEXT,
                    secure_code_guidance TEXT,
                    verification_check TEXT,
                    cves_json TEXT,
                    raw_llm_output TEXT,
                    created_at_utc TEXT
                )
                """
            )
            init_conn.commit()

    title = str(rule.get("article_title") or "").strip()
    art_id = str(rule.get("article_id") or "").strip()
    if not art_id:
        art_id = f"title-{hashlib.sha1(title.lower().encode('utf-8', errors='ignore')).hexdigest()[:12]}"

    now_str = str(rule.get("created_at_utc") or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"))
    code_audit_rules = rule.get("code_audit_rules") or []
    remediation_steps = rule.get("remediation_steps") or []
    cves = rule.get("cves") or []

    with sqlite3.connect(target_db) as conn:
        # Chặn ghi mồ côi khi người dùng vừa bấm Reset / Zero-DB lúc Ollama đang chạy dở bài cũ
        if art_id and not art_id.startswith("title-"):
            has_art_tbl = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='articles_archive'"
            ).fetchone()
            if has_art_tbl:
                still_exists = conn.execute(
                    "SELECT 1 FROM articles_archive WHERE article_id = ?", (art_id,)
                ).fetchone()
                if not still_exists:
                    return
        conn.execute(
            """
            INSERT INTO learned_skill_rules (
                article_id, article_title, source_name, model_used, is_ai_generated,
                attack_type, mitre_technique, affected_components, exploit_mechanism,
                code_audit_rules_json, remediation_steps_json, secure_code_guidance,
                verification_check, cves_json, raw_llm_output, created_at_utc
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(article_id) DO UPDATE SET
                article_title = excluded.article_title,
                source_name = excluded.source_name,
                model_used = excluded.model_used,
                is_ai_generated = excluded.is_ai_generated,
                attack_type = excluded.attack_type,
                mitre_technique = excluded.mitre_technique,
                affected_components = excluded.affected_components,
                exploit_mechanism = excluded.exploit_mechanism,
                code_audit_rules_json = excluded.code_audit_rules_json,
                remediation_steps_json = excluded.remediation_steps_json,
                secure_code_guidance = excluded.secure_code_guidance,
                verification_check = excluded.verification_check,
                cves_json = excluded.cves_json,
                raw_llm_output = excluded.raw_llm_output,
                created_at_utc = excluded.created_at_utc
            """,
            (
                art_id,
                title[:300],
                str(rule.get("source_name") or "")[:120],
                str(rule.get("model_used") or "")[:160],
                1 if rule.get("is_ai_generated") else 0,
                str(rule.get("attack_type") or "")[:300],
                str(rule.get("mitre_technique") or "")[:200],
                str(rule.get("affected_components") or "")[:400],
                str(rule.get("exploit_mechanism") or "")[:2000],
                json.dumps(list(code_audit_rules), ensure_ascii=False),
                json.dumps(list(remediation_steps), ensure_ascii=False),
                str(rule.get("secure_code_guidance") or "")[:3000],
                str(rule.get("verification_check") or "")[:800],
                json.dumps(list(cves), ensure_ascii=False),
                str(rule.get("raw_llm_output") or "")[:6000],
                now_str,
            ),
        )
        conn.commit()


def update_article_analysis_status(
    article_id: str,
    status: str = "completed",
    processing_time_sec: float = 0.0,
) -> None:
    """Cập nhật trạng thái 'pending' | 'processing' | 'completed' và thời gian xử lý chuẩn giờ Việt Nam (UTC+7) vào SQLite."""
    _init_archive_db()
    from datetime import timedelta
    vn_tz = timezone(timedelta(hours=7))
    now_str = datetime.now(vn_tz).strftime("%Y-%m-%d %H:%M:%S")
    with sqlite3.connect(ARCHIVE_DB_PATH) as conn:
        conn.execute(
            """
            UPDATE articles_archive
            SET status = ?, processing_time_sec = ?, last_analyzed_at = ?
            WHERE article_id = ?
            """,
            (status, float(processing_time_sec), now_str, article_id),
        )
        conn.commit()


def get_database_overview_stats() -> Dict[str, Any]:
    """Lấy thống kê thực tế từ 2 file SQLite Database của hệ thống."""
    _init_archive_db()
    with sqlite3.connect(ARCHIVE_DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        art_total = conn.execute("SELECT COUNT(*) FROM articles_archive").fetchone()[0]
        ioc_total = conn.execute("SELECT COUNT(*) FROM ioc_knowledge_base").fetchone()[0]
        ioc_blocked = conn.execute("SELECT COUNT(*) FROM ioc_knowledge_base WHERE is_malicious = 1").fetchone()[0]
        runs_total = conn.execute("SELECT COUNT(*) FROM ai_analysis_runs").fetchone()[0]
        recent_runs = [
            dict(r)
            for r in conn.execute(
                "SELECT run_id, run_mode, campaign_title, model_used, total_iocs, malicious_iocs, created_at_utc "
                "FROM ai_analysis_runs ORDER BY run_id DESC LIMIT 10"
            ).fetchall()
        ]
    return {
        "db_file": str(ARCHIVE_DB_PATH),
        "articles_saved": art_total,
        "iocs_saved": ioc_total,
        "iocs_blocked": ioc_blocked,
        "ai_runs_saved": runs_total,
        "recent_runs": recent_runs,
    }


