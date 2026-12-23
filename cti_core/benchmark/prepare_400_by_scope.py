# -*- coding: utf-8 -*-
"""
prepare_400_by_scope.py
Quét trực tiếp từ 11 nguồn CTI & CVE quốc tế (KHÔNG chạm DB live),
gom đủ 100 bài MỚI NHẤT cho MỖI phân hệ Scope (tổng 400 bài duy nhất):
  - SCOPE_WEB:      100 bài
  - SCOPE_NETWORK:  100 bài
  - SCOPE_ENDPOINT: 100 bài
  - SCOPE_HARDWARE: 100 bài

Đầu ra:
  - cti_core/benchmark/articles_400_4scopes_2026.json
  - cti_core/benchmark/ground_truth_400_template.json
  - cti_core/benchmark/DANH_SACH_400_BAI_4_SCOPE.md
"""

import hashlib
import json
import sys
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

import requests

BENCH_DIR = Path(__file__).resolve().parent
CORE_DIR = BENCH_DIR.parent
ROOT_DIR = CORE_DIR.parent

sys.path.insert(0, str(CORE_DIR))
import cti_crawler_service as cs
import wizard_api_service as ws

TARGET_PROJECT = str(ROOT_DIR / "target_projects" / "My_Website")
OUT_ARTICLES = BENCH_DIR / "articles_400_4scopes_2026.json"
OUT_GT_TMPL = BENCH_DIR / "ground_truth_400_template.json"
OUT_MD = BENCH_DIR / "DANH_SACH_400_BAI_4_SCOPE.md"

SCOPES = ("SCOPE_WEB", "SCOPE_NETWORK", "SCOPE_ENDPOINT", "SCOPE_HARDWARE")
PER_SCOPE = 100

EXTRA_HW_TERMS = (
    "firmware", "uefi", "bios", "bmc", "ipmi", "ics", "scada", "plc",
    "modbus", "ot", "hardware", "chipset", "intel", "amd", "qualcomm",
    "broadcom", "mediatek", "arm", "embedded", "iot", "camera", "dvr",
    "nvr", "modem", "industrial", "siemens", "schneider", "rockwell",
    "mikrotik", "netgear", "zyxel", "tp-link", "d-link", "qnap", "synology",
    "nas", "printer", "medical device", "automotive", "edimax", "prosoft",
    "heos", "altera", "tecomat", "rtos", "bootloader", "fpga", "zigbee", "bluetooth",
)


def _fetch_thn_recent(max_items: int = 350) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    t_key = "$" + "t"
    start_idx = 1
    while len(out) < max_items:
        try:
            url = f"https://thehackernews.com/feeds/posts/default?alt=json&max-results=50&start-index={start_idx}"
            r = requests.get(url, headers=cs.DEFAULT_HEADERS, timeout=14)
            if r.status_code != 200:
                break
            entries = r.json().get("feed", {}).get("entry", [])
            if not entries:
                break
            for item in entries:
                title = (item.get("title", {}).get(t_key, "") or "").strip()
                pub = (item.get("published", {}).get(t_key, "") or "").strip()
                links = [l.get("href") for l in (item.get("link") or []) if l.get("rel") == "alternate"]
                link = links[0] if links else ""
                raw = item.get("summary", {}).get(t_key, "") or item.get("content", {}).get(t_key, "")
                body = cs._extract_verbatim_article_excerpt(raw)
                if title and link:
                    out.append({
                        "article_id": f"thn-{hashlib.md5(link.encode('utf-8')).hexdigest()[:8]}",
                        "source": "TheHackerNews",
                        "title": title,
                        "url": link,
                        "published_at": pub,
                        "sort_ts": cs._normalize_date_to_iso(pub),
                        "content": body,
                    })
                if len(out) >= max_items:
                    break
            start_idx += len(entries)
        except Exception as e:
            print(f"[THN] {e}")
            break
    return out


def _fetch_cisa_recent(max_items: int = 450) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        r = requests.get(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            headers=cs.DEFAULT_HEADERS,
            timeout=15,
        )
        if r.status_code == 200:
            vulns = sorted(
                r.json().get("vulnerabilities", []),
                key=lambda v: v.get("dateAdded", ""),
                reverse=True,
            )[:max_items]
            for v in vulns:
                cve = (v.get("cveID") or "").strip()
                vendor = (v.get("vendorProject") or "").strip()
                prod = (v.get("product") or "").strip()
                vname = (v.get("vulnerabilityName") or "").strip()
                dadd = (v.get("dateAdded") or "").strip()
                content = f"{cve} — {vendor} {prod}: {vname}\n\n{v.get('shortDescription','')}\n\n{v.get('requiredAction','')}\n\n{v.get('notes','')}".strip()
                out.append({
                    "article_id": f"cisa-{cve}",
                    "source": "CISA US Gov",
                    "title": f"[{cve}] {vendor} {prod} — {vname}",
                    "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
                    "published_at": dadd,
                    "sort_ts": cs._normalize_date_to_iso(dadd),
                    "content": content,
                })
    except Exception as e:
        print(f"[CISA] {e}")
    return out


def _fetch_rss_paged(feed_url: str, pages: int, src_name: str, prefix: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    content_ns = "{http://purl.org/rss/1.0/modules/content/}encoded"
    for pg in range(1, pages + 1):
        u = feed_url if pg == 1 else f"{feed_url.rstrip('/')}/?paged={pg}"
        try:
            r = requests.get(u, headers=cs.DEFAULT_HEADERS, timeout=12)
            if r.status_code != 200:
                break
            root = ET.fromstring(r.content)
            items = root.findall(".//item")
            if not items:
                break
            new_in_pg = 0
            for it in items:
                title = (it.findtext("title") or "").strip()
                link = (it.findtext("link") or "").strip()
                pub = (it.findtext("pubDate") or "").strip()
                if not link or link in seen:
                    continue
                seen.add(link)
                new_in_pg += 1
                raw = it.findtext(content_ns) or it.findtext("description") or ""
                out.append({
                    "article_id": f"{prefix}-{hashlib.md5(link.encode('utf-8')).hexdigest()[:8]}",
                    "source": src_name,
                    "title": title,
                    "url": link,
                    "published_at": pub,
                    "sort_ts": cs._normalize_date_to_iso(pub),
                    "content": cs._extract_verbatim_article_excerpt(raw),
                })
            if new_in_pg == 0:
                break
        except Exception:
            break
    return out


def _fetch_ghsa_wide(per_eco: int = 60) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for eco in ("npm", "pip"):
        try:
            r = requests.get(
                f"https://api.github.com/advisories?ecosystem={eco}&per_page=100",
                headers={**cs.DEFAULT_HEADERS, "Accept": "application/vnd.github+json"},
                timeout=14,
            )
            if r.status_code != 200:
                continue
            added = 0
            for adv in (r.json() or []):
                sev = (adv.get("severity") or "").upper()
                if sev not in ("HIGH", "CRITICAL"):
                    continue
                ghsa_id = (adv.get("ghsa_id") or "").strip()
                cve_id = (adv.get("cve_id") or "").strip().upper()
                tag = cve_id or ghsa_id
                if not tag:
                    continue
                summary = (adv.get("summary") or ghsa_id).strip()
                desc = (adv.get("description") or "").strip()
                pub = (adv.get("published_at") or "")[:19].replace("T", " ")
                cwes = [c.get("cwe_id") for c in (adv.get("cwes") or []) if c.get("cwe_id")]
                cvss_score = (adv.get("cvss") or {}).get("score")
                pkg_lines = []
                for v in (adv.get("vulnerabilities") or [])[:6]:
                    pkg = (v.get("package") or {}).get("name") or ""
                    vrng = v.get("vulnerable_version_range") or ""
                    patched = v.get("first_patched_version") or ""
                    if pkg:
                        pkg_lines.append(f"- {eco} {pkg} {vrng}" + (f" -> đã vá: {patched}" if patched else ""))
                parts = [f"{tag} ({ghsa_id}) | Mức độ: {sev}" + (f" | CVSS: {cvss_score}" if cvss_score else "")]
                if cwes:
                    parts.append("CWE: " + ", ".join(cwes))
                if pkg_lines:
                    parts.append("Gói bị ảnh hưởng:\n" + "\n".join(pkg_lines))
                if desc:
                    parts.append(desc[:4000])
                out.append({
                    "article_id": f"ghsa-{ghsa_id.lower()}",
                    "source": "GitHub Advisory",
                    "title": f"[{tag}] ({eco}) {summary}"[:220],
                    "url": adv.get("html_url") or f"https://github.com/advisories/{ghsa_id}",
                    "published_at": pub,
                    "sort_ts": cs._normalize_date_to_iso(pub),
                    "content": "\n\n".join(parts),
                })
                added += 1
                if added >= per_eco:
                    break
        except Exception as e:
            print(f"[GHSA {eco}] {e}")
    return out


def _fetch_nvd_multi_scope() -> List[Dict[str, Any]]:
    """Thu thập CVE từ NVD v2 (có nghỉ nhẹ 0.7s tránh HTTP 429) cho đủ 4 phân hệ đặc biệt là HARDWARE & ENDPOINT."""
    out: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    end_dt = datetime.now(timezone.utc)
    start_110 = end_dt - timedelta(days=110)
    pub_s = start_110.strftime("%Y-%m-%dT00:00:00.000")
    pub_e = end_dt.strftime("%Y-%m-%dT23:59:59.000")

    queries = [
        ("CRITICAL", None, 40),
        (None, "firmware", 35),
        (None, "SCADA", 25),
        (None, "PLC", 25),
        (None, "UEFI", 20),
        (None, "IoT", 25),
        (None, "BIOS", 20),
        (None, "Qualcomm", 20),
        (None, "router", 25),
        (None, "ransomware", 20),
        (None, "privilege escalation", 25),
    ]

    for sev, kw, limit in queries:
        try:
            url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate={pub_s}&pubEndDate={pub_e}&resultsPerPage={limit}"
            if sev:
                url += f"&cvssV3Severity={sev}"
            if kw:
                url += f"&keywordSearch={requests.utils.quote(kw)}"
            r = requests.get(url, headers=cs.DEFAULT_HEADERS, timeout=18)
            if r.status_code == 200:
                for entry in (r.json().get("vulnerabilities") or []):
                    cve = entry.get("cve") or {}
                    cve_id = (cve.get("id") or "").strip().upper()
                    if not cve_id or cve_id in seen:
                        continue
                    seen.add(cve_id)
                    pub = (cve.get("published") or "")[:19].replace("T", " ")
                    descs = [d.get("value", "").strip() for d in (cve.get("descriptions") or []) if d.get("lang") == "en" and d.get("value")]
                    desc_txt = descs[0] if descs else ""
                    cwes = [d.get("value", "").strip() for w in (cve.get("weaknesses") or []) for d in (w.get("description") or []) if d.get("value") and d.get("value") != "NVD-CWE-noinfo"]
                    refs = [rf.get("url") for rf in (cve.get("references") or []) if rf.get("url")][:8]
                    parts = [f"{cve_id}" + (f" | Keyword: {kw}" if kw else " | CVSS: CRITICAL")]
                    if cwes:
                        parts.append("CWE: " + ", ".join(dict.fromkeys(cwes)))
                    if desc_txt:
                        parts.append(desc_txt)
                    if refs:
                        parts.append("Tài liệu vá lỗi:\n" + "\n".join(f"- {u}" for u in refs))
                    short_h = desc_txt.split(".")[0][:120].strip() if desc_txt else f"{kw or 'Critical'} Vulnerability"
                    out.append({
                        "article_id": f"nvd-{cve_id}",
                        "source": "NVD NIST",
                        "title": f"[{cve_id}] {short_h}"[:220],
                        "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                        "published_at": pub,
                        "sort_ts": cs._normalize_date_to_iso(pub),
                        "content": "\n\n".join(parts),
                    })
            else:
                print(f"[NVD {sev or kw}] HTTP {r.status_code}")
        except Exception as e:
            print(f"[NVD {sev or kw}] {e}")
        time.sleep(0.75)
    return out


def _score_all_scopes(it: Dict[str, Any]) -> Tuple[str, Dict[str, int]]:
    src = it.get("source", "")
    title = it.get("title", "")
    content = it.get("content", "")
    scores = {
        sc: ws.compute_scope_relevance(sc, title, content, source=src)
        for sc in SCOPES
    }
    tl = title.lower()
    if any(ws._has_term(tl, kw) for kw in EXTRA_HW_TERMS):
        scores["SCOPE_HARDWARE"] = max(scores["SCOPE_HARDWARE"], 42)
    if ws.classify_scope_a_tier(src, title, content) == "PERIMETER_ONLY":
        scores["SCOPE_NETWORK"] = max(scores["SCOPE_NETWORK"], 40)
    if src in ("OSV.dev", "GitHub Advisory"):
        best = "SCOPE_WEB"
    else:
        best = max(SCOPES, key=lambda sc: scores[sc])
    return best, scores


def main() -> None:
    print("[1/4] Đang quét rộng từ 11 nguồn CTI & CVE quốc tế (KHÔNG chạm DB live)...")
    since_120d = (datetime.now(timezone.utc) - timedelta(days=120)).strftime("%Y-%m-%d")
    raw_items: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=10) as pool:
        futs = {
            "TheHackerNews": pool.submit(_fetch_thn_recent, 350),
            "CISA US Gov": pool.submit(_fetch_cisa_recent, 450),
            "Kaspersky Securelist": pool.submit(_fetch_rss_paged, "https://securelist.com/feed/", 10, "Kaspersky Securelist", "securelist"),
            "Check Point Research": pool.submit(_fetch_rss_paged, "https://research.checkpoint.com/feed/", 10, "Check Point Research", "checkpoint"),
            "SentinelOne Labs": pool.submit(_fetch_rss_paged, "https://www.sentinelone.com/labs/feed/", 6, "SentinelOne Labs", "s1"),
            "The DFIR Report": pool.submit(_fetch_rss_paged, "https://thedfirreport.com/feed/", 8, "The DFIR Report", "dfir"),
            "BleepingComputer": pool.submit(cs._fetch_bleepingcomputer_feed, since_120d, 30),
            "Exploit-DB": pool.submit(cs._fetch_exploitdb_feed, "", 30),
            "GitHub Advisory": pool.submit(_fetch_ghsa_wide, 60),
            "OSV.dev": pool.submit(cs._fetch_osv_for_project, TARGET_PROJECT, "", 30),
            "NVD NIST": pool.submit(_fetch_nvd_multi_scope),
        }
        for name, fut in futs.items():
            try:
                res = fut.result()
                print(f"  + {name:22s}: {len(res)} raw")
                raw_items.extend(res)
            except Exception as e:
                print(f"  ! {name:22s}: error {e}")

    for it in raw_items:
        if not it.get("sort_ts"):
            it["sort_ts"] = cs._normalize_date_to_iso(it.get("published_at", ""))

    print(f"[2/4] Lọc chống trùng chéo nguồn trên {len(raw_items)} mục...")
    deduped = cs.deduplicate_articles_by_event(raw_items)
    print(f"  -> Sau chống trùng: {len(deduped)} mục duy nhất")

    # Phân bucket; 1 bài khớp >= 20 điểm vào bucket mạnh nhất
    buckets: Dict[str, List[Dict[str, Any]]] = {sc: [] for sc in SCOPES}
    for it in deduped:
        best_sc, scores = _score_all_scopes(it)
        if scores[best_sc] < 20:
            continue
        it["scope_id"] = best_sc
        it["scope_a_tier"] = ws.classify_scope_a_tier(it.get("source", ""), it.get("title", ""), it.get("content", ""))
        it["scope_scores"] = scores
        buckets[best_sc].append(it)

    for sc in SCOPES:
        buckets[sc].sort(key=lambda x: (x.get("sort_ts") or ""), reverse=True)
        print(f"  Bucket {sc:15s}: {len(buckets[sc])} bài đạt chuẩn")

    selected: List[Dict[str, Any]] = []
    seen_ids: Set[str] = set()
    for sc in SCOPES:
        picked = 0
        # Ưu tiên đa dạng nguồn lượt 1 (mỗi nguồn tối đa 30 bài/scope, riêng OSV.dev 15 để đủ đa dạng)
        src_used: Dict[str, int] = {}
        for it in buckets[sc]:
            if picked >= PER_SCOPE:
                break
            src = it.get("source", "")
            cap = 15 if (sc == "SCOPE_WEB" and src == "OSV.dev") else 35
            if src_used.get(src, 0) >= cap or it["article_id"] in seen_ids:
                continue
            seen_ids.add(it["article_id"])
            src_used[src] = src_used.get(src, 0) + 1
            selected.append(it)
            picked += 1
        # Lượt 2: nếu thiếu 100 thì bù bài mới nhất còn lại trong bucket
        if picked < PER_SCOPE:
            for it in buckets[sc]:
                if picked >= PER_SCOPE:
                    break
                if it["article_id"] in seen_ids:
                    continue
                seen_ids.add(it["article_id"])
                selected.append(it)
                picked += 1

    selected.sort(key=lambda x: (SCOPES.index(x["scope_id"]), -(int((x.get("sort_ts") or "0")[:10].replace("-", "") or "0"))))

    print(f"[3/4] Đang cào toàn văn các bài THN/DFIR còn ngắn trong {len(selected)} bài...")
    cs._hydrate_thn_articles_full(selected, max_items=len(selected))

    articles_out = []
    gt_out = []
    by_sc: Dict[str, List[Dict[str, Any]]] = {sc: [] for sc in SCOPES}
    for idx, it in enumerate(selected, start=1):
        pub_day = (it.get("sort_ts") or it.get("published_at") or "")[:10]
        rec = {
            "index": idx,
            "article_id": it["article_id"],
            "title": it["title"],
            "source_name": it.get("source", ""),
            "url": it.get("url", ""),
            "published_date": pub_day,
            "sort_ts": it.get("sort_ts", ""),
            "scope_id": it["scope_id"],
            "scope_a_tier": it.get("scope_a_tier", ""),
            "scope_scores": it.get("scope_scores", {}),
            "content": it.get("content", ""),
        }
        articles_out.append(rec)
        by_sc[it["scope_id"]].append(rec)
        gt_out.append({
            "index": idx,
            "article_id": it["article_id"],
            "title": it["title"],
            "source_name": it.get("source", ""),
            "url": it.get("url", ""),
            "published_date": pub_day,
            "scope_id": it["scope_id"],
            "scope_a_tier": it.get("scope_a_tier", ""),
            "annotation_status": "pending",
            "ground_truth": {
                "ips": [],
                "domains": [],
                "urls": [],
                "md5": [],
                "sha256": [],
                "cves": [],
                "attack_behaviors": [],
            },
            "scope_verified": "",
            "annotator_notes": "",
        })

    OUT_ARTICLES.write_text(json.dumps(articles_out, ensure_ascii=False, indent=2), encoding="utf-8")
    OUT_GT_TMPL.write_text(json.dumps(gt_out, ensure_ascii=False, indent=2), encoding="utf-8")

    scope_labels = {
        "SCOPE_WEB": "SCOPE_WEB — Web, API & App Stack",
        "SCOPE_NETWORK": "SCOPE_NETWORK — Mạng, Tầng biên & C2",
        "SCOPE_ENDPOINT": "SCOPE_ENDPOINT — Máy trạm, Mã độc & EDR",
        "SCOPE_HARDWARE": "SCOPE_HARDWARE — Phần cứng, Firmware, IoT & OT/ICS",
    }
    md_lines = [
        "# DANH SÁCH 400 BÀI CTI & CVE MỚI NHẤT (100 BÀI / SCOPE) ĐỂ CHẤM TAY",
        "",
        f"- **Ngày quét:** {datetime.now().strftime('%Y-%m-%d %H:%M')} (GMT+7)",
        f"- **Tổng số bài:** **{len(articles_out)}** bài (chống trùng từ `{len(raw_items)}` bản ghi thô → `{len(deduped)}` duy nhất trên 11 nguồn)",
        "- **Tệp dữ liệu gốc:** `cti_core/benchmark/articles_400_4scopes_2026.json`",
        "- **Tệp mẫu điền đáp án:** `cti_core/benchmark/ground_truth_400_template.json`",
        "",
        "## Tổng hợp phân bổ theo Scope",
        "",
        "| Phân hệ Scope | Số bài | Các nguồn chính |",
        "| :--- | :---: | :--- |",
    ]
    for sc in SCOPES:
        sc_rows = by_sc[sc]
        src_counts: Dict[str, int] = {}
        for r in sc_rows:
            src_counts[r["source_name"]] = src_counts.get(r["source_name"], 0) + 1
        src_txt = ", ".join(f"{k} ({v})" for k, v in sorted(src_counts.items(), key=lambda x: -x[1]))
        md_lines.append(f"| `{sc}` | **{len(sc_rows)}** | {src_txt} |")

    md_lines.extend([
        "",
        "## 8 trường cần trả lời khi chấm tay cho từng bài (khớp `evaluate_50_articles.py`)",
        "",
        "1. **`scope_verified`**: Ghi `TRUE` nếu phân hệ đúng, hoặc ghi lại Scope đúng (`SCOPE_WEB` / `SCOPE_NETWORK` / `SCOPE_ENDPOINT` / `SCOPE_HARDWARE`).",
        "2. **`ips`**: Chỉ điền IP độc hại / C2 thật (không tính `8.8.8.8`, `1.1.1.1`, `192.168.x.x`, số version `25.1.4.434`).",
        "3. **`domains`**: Chỉ điền tên miền độc hại / C2 / phishing thật (không tính `github.com`, `microsoft.com`, `images.contentstack.io`, CDN sạch).",
        "4. **`urls`**: URL chứa mã độc, gate C2 hoặc PoC độc hại (nếu bài có nêu).",
        "5. **`md5` / `sha256`**: Mã băm mẫu mã độc nguyên văn trong bài.",
        "6. **`cves`**: Mã `CVE-YYYY-NNNN` trọng tâm của bài.",
        "7. **`attack_behaviors`**: 2–4 hành vi tấn công / cơ chế lỗi chính (ví dụ: `SQL Injection`, `SSRF`, `Base64 multipart bypass client_max_size`, `Command Injection`, `C2 Beaconing`, `Credential Dumping`).",
        "8. **`annotator_notes`**: Ghi chú bẫy báo động giả (FP) hoặc phiên bản đã vá.",
        "",
    ])

    for sc in SCOPES:
        md_lines.append(f"## {scope_labels[sc]} ({len(by_sc[sc])} bài)")
        md_lines.append("")
        md_lines.append("| STT | Ngày | Nguồn | Tiêu đề bài báo / Khuyến cáo | Link gốc |")
        md_lines.append("| :---: | :---: | :--- | :--- | :--- |")
        for r in by_sc[sc]:
            safe_t = r["title"].replace("|", "\\|")
            md_lines.append(f"| {r['index']} | {r['published_date']} | {r['source_name']} | {safe_t} | [Mở]({r['url']}) |")
        md_lines.append("")

    OUT_MD.write_text("\n".join(md_lines), encoding="utf-8")
    print(f"[4/4] HOÀN TẤT!")
    print(f"  - {OUT_ARTICLES} ({len(articles_out)} bài)")
    print(f"  - {OUT_GT_TMPL}")
    print(f"  - {OUT_MD}")
    for sc in SCOPES:
        print(f"    * {sc:15s}: {len(by_sc[sc])} bài")


if __name__ == "__main__":
    main()
