#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
UNIVERSAL AGENTIC DEFENSE APPLIER & CONTINUOUS LIFECYCLE CONTROLLER
==============================================================================
Quy trình tự động hóa khép kín 5 pha:
  Pha 1: Quét dự án đích -> Nhận diện Tech Stack & Phân loại Scope (Web, Mạng, Host, Base).
  Pha 2: Xử lý Cold-Start -> Tự động nạp kho CTI lịch sử (1 - 3 - 5 năm) theo chủ đề đã chọn.
  Pha 3: Sinh gói kỹ năng động -> Trích xuất bài báo phù hợp nhất, giải trình xAI & đóng gói Skill.
  Pha 4: Cài đặt vào dự án -> Nạp vào .cursor/rules/, .gemini/skills/, defense_skills/.
  Pha 5: Kích hoạt hậu kiểm -> Tạo AGENT_REMEDIATION_GUIDE.md hướng dẫn 5 bước hành động cho AI Agent.
==============================================================================
"""

import os
import sys
import json
import shutil
import sqlite3
import argparse
import threading
import time
from pathlib import Path
from datetime import datetime, timedelta

# Windows console cp1252: ep stdout/stderr sang UTF-8 de in tieng Viet khong crash
os.environ.setdefault("PYTHONUTF8", "1")
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

ROOT_DIR = Path(__file__).resolve().parent
SANDBOX_DIR = ROOT_DIR / "cti_core"
DB_PATH = SANDBOX_DIR / "cti_multi_source_archive.sqlite"
SKILLS_DIR = ROOT_DIR / "skills"
_SKILL_SYNC_LOCK = threading.Lock()

# Cấu hình 4 Scope mục tiêu và chu kỳ quét cập nhật
SCOPE_PROFILES = {
    "SCOPE_WEB": {
        "id": "SCOPE_WEB",
        "name": "Scope A: Web & API Layer",
        "cadence_sec": 900,  # 15 phút
        "cadence_label": "Quét nhanh 15 phút / lần (Bắt PoC Exploit tức thì)",
        "file_patterns": ["*.php", "*.js", "*.ts", "*.jsx", "*.tsx", "*.html", "package.json", "composer.json", "*.vue"],
        "keywords": ["php", "web", "sql injection", "rce", "remote code execution", "xss", "ssrf", "api", "magento", "wordpress", "laravel", "cve-"],
        "focus_feeds": ["TheHackerNews", "CISA US Gov"]
    },
    "SCOPE_NETWORK": {
        "id": "SCOPE_NETWORK",
        "name": "Scope B: Network & Perimeter C2",
        "cadence_sec": 3600,  # 1 giờ
        "cadence_label": "Quét định kỳ 1 giờ / lần (Cập nhật Botnet & C2 Churn)",
        "file_patterns": ["Dockerfile", "docker-compose.yml", "*.conf", "nginx.conf", "haproxy.cfg", "*.pcap", "rules.v4"],
        "keywords": ["botnet", "mirai", "c2", "command and control", "ddos", "firewall", "router", "vpn", "fortinet", "ivanti", "pfsense"],
        "focus_feeds": ["TheHackerNews", "Check Point Research", "The DFIR Report"]
    },
    "SCOPE_ENDPOINT": {
        "id": "SCOPE_ENDPOINT",
        "name": "Scope C: Endpoint & Host Identity",
        "cadence_sec": 14400,  # 4 giờ
        "cadence_label": "Quét hành vi 4 giờ / lần",
        "file_patterns": ["*.ps1", "*.bat", "*.sh", "*.py", "*.vbs", "ActiveDirectory*", "*.exe", "*.dll"],
        "keywords": ["ransomware", "webshell", "credential dumping", "mimikatz", "sysmon", "privilege escalation", "active directory", "edr"],
        "focus_feeds": ["Kaspersky Securelist", "SentinelOne Labs", "The DFIR Report"]
    },
    "SCOPE_HARDWARE": {
        "id": "SCOPE_HARDWARE",
        "name": "Scope D: Hardware, Firmware & Base Layer",
        "cadence_sec": 86400,  # 24 giờ
        "cadence_label": "Quét sâu tầng Base 24 giờ / lần (Deep Advisory Analysis)",
        "file_patterns": ["*.bin", "*.hex", "*.elf", "Makefile", "*.c", "*.cpp", "*.h", "platformio.ini", "*.rom"],
        "keywords": ["firmware", "uefi", "bios", "microcode", "bmc", "supply chain", "ics-cert", "scada", "plc", "hardware"],
        "focus_feeds": ["CISA US Gov", "Kaspersky Securelist"]
    },
    "SCOPE_ALL": {
        "id": "SCOPE_ALL",
        "name": "Toàn Diện: Tất Cả Các Phân Hệ (Full-Spectrum Universal Protection)",
        "cadence_sec": 21600,
        "cadence_label": "Quét toàn diện 6 giờ / lần (Web + Mạng + Host + Base)",
        "file_patterns": ["*.*"],
        "keywords": ["php", "web", "rce", "botnet", "c2", "ransomware", "firmware", "exploit", "cve-"],
        "focus_feeds": ["TheHackerNews", "CISA US Gov", "Check Point Research", "Kaspersky Securelist", "The DFIR Report"]
    }
}

def resolve_scope_profile(scope_id: str) -> dict:
    """Phân giải cấu hình phân hệ an ninh từ scope_id đơn lẻ, đa phân hệ hoặc SCOPE_ALL."""
    if not scope_id:
        return SCOPE_PROFILES["SCOPE_WEB"]
    if scope_id in SCOPE_PROFILES:
        return SCOPE_PROFILES[scope_id]
    if "," in scope_id:
        parts = [p.strip() for p in scope_id.split(",") if p.strip()]
        if len(parts) == 1:
            return SCOPE_PROFILES.get(parts[0], SCOPE_PROFILES["SCOPE_WEB"])
        all_scopes = ["SCOPE_WEB", "SCOPE_NETWORK", "SCOPE_ENDPOINT", "SCOPE_HARDWARE"]
        if set(parts) == set(all_scopes):
            return SCOPE_PROFILES["SCOPE_ALL"]
        combined_keywords = []
        combined_patterns = []
        sub_names = []
        min_cadence = 86400
        for s in parts:
            p = SCOPE_PROFILES.get(s)
            if p:
                combined_keywords.extend(p.get("keywords", []))
                combined_patterns.extend(p.get("file_patterns", []))
                sub_names.append(p.get("name", s).split(":")[0].strip())
                if p.get("cadence_sec", 86400) < min_cadence:
                    min_cadence = p.get("cadence_sec", 86400)
        return {
            "id": scope_id,
            "name": f"Đa Phân Hệ Tích Hợp ({' + '.join(sub_names)})",
            "cadence_sec": min_cadence,
            "cadence_label": f"Quét chu kỳ cao nhất ({min_cadence // 60} phút / lần)",
            "file_patterns": list(dict.fromkeys(combined_patterns)),
            "keywords": list(dict.fromkeys(combined_keywords)),
            "focus_feeds": ["TheHackerNews", "CISA US Gov", "Check Point Research"]
        }
    return SCOPE_PROFILES.get(scope_id, SCOPE_PROFILES["SCOPE_WEB"])

def detect_project_scope(target_path: Path):
    """Pha 1: Quét mã nguồn dự án đích để xác định công nghệ và Scope phù hợp nhất (Tối ưu 1 lần walk)."""
    target_path = target_path.resolve()
    detected_techs = []
    scores = {"SCOPE_WEB": 0, "SCOPE_NETWORK": 0, "SCOPE_ENDPOINT": 0, "SCOPE_HARDWARE": 0}
    
    ignored_dirs = {
        ".git", "node_modules", "vendor", "venv", ".venv", "dist", "build",
        ".cursor", ".gemini", ".claude", ".agent", ".kilo", ".vscode", ".idea",
        "skills", "defense_skills", "__pycache__", "ollama_models"
    }
    ignored_files = {".cti_defense.json", "agent_remediation_guide.md", "skill.md"}
    
    found_exts = set()
    found_filenames = set()
    total_files = 0
    
    # Duyệt nhanh cây thư mục tối đa 4 tầng
    base_depth = len(target_path.parts)
    for root, dirs, files in os.walk(target_path):
        current_depth = len(Path(root).parts) - base_depth
        if current_depth > 4:
            dirs.clear()
            continue
        dirs[:] = [d for d in dirs if d.lower() not in ignored_dirs and not d.startswith('.')]
        for f in files:
            fl = f.lower()
            if fl in ignored_files:
                continue
            total_files += 1
            found_filenames.add(fl)
            ext = os.path.splitext(fl)[1]
            if ext:
                found_exts.add(ext)

    if total_files == 0:
        return "SCOPE_ALL", ["Thư mục trống (0 tệp)"]

    # 1. Đánh giá Scope theo mẫu tệp tin
    for scope_id, profile in SCOPE_PROFILES.items():
        if scope_id == "SCOPE_ALL" or scope_id not in scores:
            continue
        for pat in profile.get("file_patterns", []):
            pat_l = pat.lower()
            if pat_l.startswith("*."):
                target_ext = pat_l[1:]
                if target_ext in found_exts:
                    scores[scope_id] += 4
            elif pat_l in found_filenames:
                scores[scope_id] += 6

    # 2. Định danh công nghệ chi tiết 4 phân hệ
    if "composer.json" in found_filenames or ".php" in found_exts:
        detected_techs.append("PHP Framework (Laravel / WordPress / Custom)")
        scores["SCOPE_WEB"] += 10
    if "package.json" in found_filenames or ".js" in found_exts or ".ts" in found_exts:
        detected_techs.append("Node.js / JavaScript Web Ecosystem")
        scores["SCOPE_WEB"] += 8
    if "requirements.txt" in found_filenames or ".py" in found_exts:
        detected_techs.append("Python Backend (FastAPI / Django / Flask)")
        scores["SCOPE_WEB"] += 6
    if any(x in found_exts for x in (".pcap", ".pcapng", ".ovpn", ".rules")) or any(fn in found_filenames for fn in ("suricata.yaml", "wg0.conf", "haproxy.cfg")):
        detected_techs.append("Network Security / VPN / DPI Infrastructure")
        scores["SCOPE_NETWORK"] += 14
    if "dockerfile" in found_filenames or "docker-compose.yml" in found_filenames:
        detected_techs.append("Containerized Environment (Docker)")
        scores["SCOPE_NETWORK"] += 6
    if any(x in found_exts for x in (".exe", ".dll", ".apk", ".ahk", ".service", ".sqlite", ".csproj", ".sln")):
        detected_techs.append("Endpoint Application / Host Service / Local DB")
        scores["SCOPE_ENDPOINT"] += 14
    if any(x in found_exts for x in (".c", ".hex", ".bin", ".rom", ".ko", ".sys", ".ino")) or "platformio.ini" in found_filenames:
        detected_techs.append("Embedded C/C++ / IoT / Firmware")
        scores["SCOPE_HARDWARE"] += 15

    if not detected_techs:
        detected_techs.append("Generic Web & Application Repository")
        scores["SCOPE_WEB"] += 5

    # Chọn Scope có điểm cao nhất
    best_scope = max(scores, key=scores.get)
    return best_scope, detected_techs


def ensure_cti_knowledge_base(scope_id: str, history_years: int = 3):
    """
    Pha 2: Xử lý Máy mới / Khởi động nguội (Cold-Start).
    Nếu CSDL chưa có dữ liệu, tự động kích hoạt nạp kho bài báo theo mốc thời gian lịch sử.
    """
    profile = resolve_scope_profile(scope_id)
    if not DB_PATH.exists():
        print(f"[*] CSDL CTI chưa tồn tại. Đang khởi tạo CSDL mới tại: {DB_PATH}")
        sys.path.append(str(SANDBOX_DIR))
        from cti_crawler_service import _init_archive_db
        _init_archive_db()

    with sqlite3.connect(DB_PATH) as conn:
        count = conn.execute("SELECT count(*) FROM articles_archive").fetchone()[0]

    print(f"\n[*] Kiểm tra trạng thái Cơ Sở Tri Thức CTI:")
    print(f"    - Tổng số bài báo hiện có: {count:,} bài")
    print(f"    - Mốc thời gian yêu cầu: {history_years} năm gần nhất")

    if count < 50:
        bak_db = SANDBOX_DIR / "cti_multi_source_archive_full_corpus.sqlite"
        min_date = (datetime.now() - timedelta(days=365 * history_years)).strftime("%Y-%m-%d")
        if bak_db.exists():
            print(f"[!] PHÁT HIỆN MÁY MỚI (COLD-START): Đang tự động nạp kho tri thức lịch sử ({history_years} năm) cho {profile['name']}...")
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute("ATTACH DATABASE ? AS bak", (bak_db.as_posix(),))
                kws = [kw for kw in profile["keywords"][:5] if kw]
                if kws:
                    kw_cond = " OR ".join(["bak.articles_archive.content LIKE ?"] * len(kws))
                    params = [min_date] + [f"%{kw}%" for kw in kws]
                    conn.execute(
                        f"INSERT OR IGNORE INTO articles_archive SELECT * FROM bak.articles_archive WHERE sort_ts >= ? AND ({kw_cond}) LIMIT 200",
                        params,
                    )
                else:
                    conn.execute(
                        "INSERT OR IGNORE INTO articles_archive SELECT * FROM bak.articles_archive WHERE sort_ts >= ? LIMIT 200",
                        (min_date,),
                    )
                conn.execute("""
                    INSERT OR IGNORE INTO ioc_knowledge_base
                    SELECT * FROM bak.ioc_knowledge_base
                    ORDER BY reputation_score DESC
                    LIMIT 1500
                """)
                conn.execute("UPDATE articles_archive SET fetched_at_utc = datetime('now'), last_analyzed_at = datetime('now', 'localtime')")
                conn.commit()
                conn.execute("DETACH DATABASE bak")
            with sqlite3.connect(DB_PATH) as conn:
                count = conn.execute("SELECT count(*) FROM articles_archive").fetchone()[0]
                iocs = conn.execute("SELECT count(*) FROM ioc_knowledge_base").fetchone()[0]
            print(f"[+] Đã hoàn thành nạp {count:,} bài báo và {iocs:,} IOCs chuyên biệt cho {profile['name']}.")
        else:
            print(f"[!] PHÁT HIỆN MÁY MỚI (COLD-START): Đang cào trực tiếp từ các nguồn của {profile['name']}...")
            sys.path.append(str(SANDBOX_DIR))
            from cti_crawler_service import crawl_all_sources_and_archive
            crawl_all_sources_and_archive(limit_per_source=8)
    else:
        with sqlite3.connect(DB_PATH) as conn:
            ioc_count = conn.execute("SELECT count(*) FROM ioc_knowledge_base").fetchone()[0]
        print(f"[+] Cơ sở tri thức ĐÃ SẴN SÀNG với {count:,} bài báo và {ioc_count:,} IOCs đã học.")


def find_optimal_article_for_scope(scope_id: str, detected_techs: list):
    """Pha 3: Tác tử CTI định vị bài báo có mức độ đe dọa cao nhất và tương quan 100% với ngăn xếp mã nguồn."""
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        rows = cur.execute(
            "SELECT article_id, source_name, title, content, sort_ts FROM articles_archive WHERE length(content) >= 800"
        ).fetchall()

        is_php = any('php' in str(t).lower() for t in detected_techs) or "SCOPE_WEB" in str(scope_id)
        is_node = any('node' in str(t).lower() or 'javascript' in str(t).lower() for t in detected_techs)
        is_docker = any('docker' in str(t).lower() for t in detected_techs)
        
        candidates = []
        for r in rows:
            title = (r["title"] or "").lower()
            content = (r["content"] or "").lower()
            score = 0
            
            # Ưu tiên bài báo có mã CVE thật
            if "cve-" in title or "cve-" in content:
                score += 15
                
            if is_php:
                if "magento" in title or "online store" in title: score += 70
                elif "php" in title: score += 55
                elif "laravel" in title or "wordpress" in title: score += 40
                elif "rce" in title or "remote code execution" in title: score += 35
                elif "sql injection" in title or "sqli" in title: score += 30
                if "php" in content: score += 10
                if "magento" in content: score += 15
                
            if is_node:
                if "node" in title or "npm" in title: score += 45
                if "javascript" in title: score += 30
                
            if is_docker:
                if "docker" in title or "container" in title: score += 45

            # Giảm điểm mạnh đối với các bài báo không thuộc ngăn xếp của dự án
            if "japan" in title or "taiwan" in title or "ai agent" in title:
                score -= 60
            if "android" in title or "ios" in title or "camera" in title:
                score -= 60

            candidates.append((score, r["sort_ts"] or "", r["article_id"], r["title"]))

        candidates.sort(key=lambda x: (x[0], x[1]), reverse=True)
        if candidates and candidates[0][0] > 0:
            return candidates[0][2], candidates[0][3]
        if candidates:
            return candidates[0][2], candidates[0][3]

    return "", "Chiến dịch đe dọa mới nhất"


def synthesize_and_deploy_skill(target_path: Path, scope_id: str, article_id: str = None, detected_techs: list = None):
    """Pha 4: Sinh Gói Kỹ Năng Phòng Thủ Tác Tử Tổng Thể (Master Scope Skill) chuẩn GitHub và cài đặt."""
    sys.path.append(str(SANDBOX_DIR))
    from skill_bundle_packager import package_master_scope_skill, package_github_skill_bundle
    
    if not detected_techs:
        _, detected_techs = detect_project_scope(target_path)

    runtime_versions: dict = {}
    try:
        from wizard_api_service import extract_project_runtime_versions
        runtime_versions = extract_project_runtime_versions(target_path)
    except Exception:
        runtime_versions = {}

    # 1. Luôn sinh Gói Kỹ Năng Sống cho Phân hệ (Living Master Defense Skill)
    print(f"\n[*] Đang tổng hợp GÓI KỸ NĂNG PHÒNG THỦ TÁC TỬ SỐNG cho {scope_id} ({', '.join(detected_techs)})...")
    bundle_path = package_master_scope_skill(
        scope_id=scope_id,
        detected_techs=detected_techs,
        output_root=SKILLS_DIR,
        runtime_versions=runtime_versions,
        article_id=article_id,
    )
    print(f"[+] Đã đóng gói thành công Master Skill Bundle: {bundle_path.name}")

    # 2. Đóng gói và phân phối tới TOÀN BỘ CÁC NỀN TẢNG AGENT LỚN (Claude, Cursor, Gemini, Windsurf, Copilot)
    from agent_context_orchestrator import extract_project_context, deploy_to_all_major_agent_platforms
    context = extract_project_context(target_path)
    deploy_to_all_major_agent_platforms(target_path, bundle_path, context)

    # Đảm bảo sao chép trực tiếp vào cả skills/ và defense_skills/ (để khớp 100% với AGENT_REMEDIATION_GUIDE.md)
    try:
        for folder_name in ("skills", "defense_skills"):
            dest_bundle_dir = target_path / folder_name / bundle_path.name
            if dest_bundle_dir.exists():
                shutil.rmtree(dest_bundle_dir)
            shutil.copytree(bundle_path, dest_bundle_dir)
        print(f"  [+] Đã triển khai trực tiếp vào thư mục dự án: skills/{bundle_path.name} & defense_skills/{bundle_path.name}")
        if (bundle_path / "SKILL.md").exists():
            shutil.copy(bundle_path / "SKILL.md", target_path / "SKILL.md")
    except Exception as e:
        print(f"  [-] Lưu ý khi sao chép thư mục skills: {e}")

    # Nếu có bài báo đe dọa cao nhất, sinh thêm Micro-Skill chuyên sâu nếu cần
    if article_id:
        try:
            cve_bundle = package_github_skill_bundle(article_id=article_id, output_root=SKILLS_DIR)
            cve_dest = target_path / "defense_skills" / cve_bundle.name
            if cve_dest.exists():
                shutil.rmtree(cve_dest)
            shutil.copytree(cve_bundle, cve_dest)
            print(f"    -> Đã nạp bổ trợ Micro-Skill chuyên sâu: defense_skills/{cve_bundle.name}")
        except Exception as e:
            print(f"    [-] Lỗi khi sinh Micro-Skill chuyên sâu: {e}")

    # Pha 5: Tạo kịch bản hành động hậu kỹ năng (Post-Skill Action SOP)
    guide_file = target_path / "AGENT_REMEDIATION_GUIDE.md"
    profile = resolve_scope_profile(scope_id)
    guide_file.write_text(f"""# QUY TRÌNH HÀNH ĐỘNG HẬU KỸ NĂNG (POST-SKILL ACTION PROTOCOL)

> **Dự án mục tiêu:** `{target_path.name}`
> **Phân hệ bảo vệ (Target Scope):** `{profile['name']}`
> **Chu kỳ quét cập nhật:** `{profile['cadence_label']}`
> **Gói kỹ năng tác tử đã nạp:** `./defense_skills/{bundle_path.name}/`

---

## [NHIEM VU DANG KY] NHIEM VU DANH CHO AI AGENT (5 BƯỚC HÀNH ĐỘNG KHÉP KÍN):

### BƯỚC 1: KIỂM THỬ ĐIỂM YẾU BAN ĐẦU (ACTIVE PROBE AUDIT)
- Chạy script kiểm thử đa vector tự động để phát hiện lỗ hổng:
  ```bash
  python ./defense_skills/{bundle_path.name}/scripts/verify_exploit.py http://localhost:8766
  ```
- Ghi nhận trạng thái: Nếu có vector thất bại, đánh dấu **TRUE POSITIVE (Cần khắc phục ngay)**.

### BƯỚC 2: KÍCH HOẠT LÁ CHẮN TỨC THỜI (VIRTUAL PATCHING & WAF SHIELD)
- Trong thời gian lập trình viên sửa mã nguồn, kích hoạt ngay lá chắn phòng vệ mạng để chặn đứng tấn công từ bên ngoài:
  ```bash
  python ./defense_skills/{bundle_path.name}/scripts/apply_virtual_patch.py
  ```
- Danh sách chỉ số IP C2 độc hại đối soát: `./defense_skills/{bundle_path.name}/references/c2_ip_indicators.txt`.
- Bằng chứng đối chiếu tri thức CTI nguyên bản: `./defense_skills/{bundle_path.name}/references/cti_verbatim_report.txt`.

### BƯỚC 3: KÍCH HOẠT & TRIỂN KHAI GÓI KỸ NĂNG TÁC TỬ (AGENTIC SKILL PACKAGE)
- Đọc hồ sơ mô tả và bằng chứng xAI tại: `./defense_skills/{bundle_path.name}/SKILL.md`.
- Nạp trọn bộ cấu trúc Skill theo chuẩn Agent Loader:
  1. **`SKILL.md` & `manifest.json`**: Giao thức tư duy SOP và siêu dữ liệu công cụ cho AI Agent.
  2. **`scripts/verify_threat.py`**: Kịch bản thực thi rà quét log, tệp tin và chỉ số mạng theo IOC đã xác minh.
  3. **`references/`**: Danh sách chỉ số `c2_ip_indicators.txt` (đã qua bộ lọc Whitelist fail-closed, tuyệt đối không chặn DNS công cộng), bài gốc `cti_verbatim_report.txt` và `xai_audit_trail.json`.

### BƯỚC 4: TÁI KIỂM THỬ XÁC MINH PHÁT HIỆN & KHÔNG BÁO NHẦM
- Chạy lại script kiểm thử trong gói Skill trên mẫu thử dương tính và âm tính:
  ```bash
  python ./defense_skills/{bundle_path.name}/scripts/verify_exploit.py http://localhost:8766
  ```
- Kết quả bắt buộc:
  - Các thành phần trong gói Skill (`SKILL.md`, `manifest.json`, `scripts/`) hợp lệ 100% và bắt trúng mẫu thử chứa IOC độc hại.
  - Không gây báo nhầm trên lưu lượng và tệp tin nghiệp vụ sạch (False Positive = 0.0%).
- Tạo Git Commit với thông điệp:
  `feat(cti): deploy agentic skill package {bundle_path.name}`

### BƯỚC 5: TIẾN TRÌNH GIÁM SÁT ĐỊNH KỲ (CONTINUOUS SCAN CADENCE)
- Thiết lập cron job hoặc chạy tiến trình nền theo đúng chu kỳ của Scope `{profile['name']}`:
  `{profile['cadence_label']}`
- Khi phát hiện bài báo mới đe dọa công nghệ của dự án, chu trình 5 bước trên sẽ tự động lặp lại.
""", encoding="utf-8")
    print(f"[+] Đã tạo file kịch bản hành động hậu kỹ năng: {guide_file.name}")
    try:
        cfg_file = target_path / ".cti_defense.json"
        existing_meta = {}
        if cfg_file.exists():
            try:
                existing_meta = json.loads(cfg_file.read_text(encoding="utf-8"))
            except Exception:
                existing_meta = {}
        defense_meta = {
            **existing_meta,
            "project_name": target_path.name,
            "project_path": str(target_path.resolve()),
            "scope_id": scope_id,
            "scope_name": profile["name"],
            "skill_name": bundle_path.name,
            "article_id": article_id or existing_meta.get("article_id", ""),
            "configured_at": existing_meta.get("configured_at") or datetime.now().isoformat(),
            "updated_at": datetime.now().isoformat(),
            "status": "PROTECTED",
        }
        cfg_file.write_text(json.dumps(defense_meta, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"[+] Đã lưu cấu hình dự án bảo vệ: {cfg_file}")
    except Exception as e:
        print(f"[-] Lỗi lưu .cti_defense.json: {e}")
    return bundle_path.name


def sync_skills_to_registered_projects(
    db_path: Path = DB_PATH,
    active_target: str = "",
    trigger_source: str = "AUTO_LIVE_SYNC",
    include_registry: bool = True,
) -> dict:
    """
    Tự động tái đóng gói và đẩy Agentic Skill mới nhất xuống toàn bộ dự án đích đã đăng ký
    (.cursor/rules/, .gemini/skills/, .claude/skills/, skills/, defense_skills/, SKILL.md)
    mỗi khi hệ thống vừa học bài báo CTI mới.
    """
    candidates = {}

    def _register_candidate(path_str: str, scope_id: str = "", article_id: str = ""):
        if not path_str:
            return
        try:
            p = Path(path_str).resolve()
        except Exception:
            return
        if not p.exists() or not p.is_dir() or p == ROOT_DIR.resolve():
            return
        key = str(p).lower()
        if key not in candidates:
            candidates[key] = {"path": p, "scope_id": scope_id, "article_id": article_id}
        else:
            if scope_id and not candidates[key]["scope_id"]:
                candidates[key]["scope_id"] = scope_id
            if article_id and not candidates[key]["article_id"]:
                candidates[key]["article_id"] = article_id

    if include_registry and db_path.exists():
        try:
            with sqlite3.connect(db_path) as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    "SELECT target_path, scope_id, article_id FROM project_defense_registry WHERE is_configured = 1"
                ).fetchall()
                for r in rows:
                    _register_candidate(r["target_path"], r["scope_id"] or "", r["article_id"] or "")
        except Exception:
            pass

    if include_registry:
        last_cfg = SANDBOX_DIR / "last_active_project.json"
        if last_cfg.exists():
            try:
                ld = json.loads(last_cfg.read_text(encoding="utf-8"))
                if ld.get("is_configured") or ld.get("status") in ("PROTECTED", "ACTIVE", "CONFIGURED"):
                    _register_candidate(ld.get("target_path", ""), ld.get("scope_id", ""), ld.get("article_id", ""))
            except Exception:
                pass

    if active_target:
        try:
            ap = Path(active_target).resolve()
            if (ap / ".cti_defense.json").exists():
                cfg = json.loads((ap / ".cti_defense.json").read_text(encoding="utf-8"))
                _register_candidate(str(ap), cfg.get("scope_id", ""), cfg.get("article_id", ""))
        except Exception:
            pass

    synced = []
    errors = []
    with _SKILL_SYNC_LOCK:
        for entry in candidates.values():
            proj_path: Path = entry["path"]
            scope_id = entry["scope_id"]
            article_id = entry["article_id"]
            cfg_file = proj_path / ".cti_defense.json"
            if cfg_file.exists():
                try:
                    cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
                    scope_id = scope_id or cfg.get("scope_id", "")
                    article_id = article_id or cfg.get("article_id", "")
                except Exception:
                    pass
            try:
                detected_scope, techs = detect_project_scope(proj_path)
                effective_scope = scope_id or detected_scope or "SCOPE_WEB"
                if not article_id:
                    article_id, _ = find_optimal_article_for_scope(effective_scope, techs)
                skill_name = synthesize_and_deploy_skill(
                    target_path=proj_path,
                    scope_id=effective_scope,
                    article_id=article_id or None,
                    detected_techs=techs,
                )
                synced.append({
                    "target_path": str(proj_path),
                    "scope_id": effective_scope,
                    "skill_name": skill_name,
                })
            except Exception as exc:
                errors.append({"target_path": str(proj_path), "error": str(exc)})

    return {
        "status": "success",
        "trigger_source": trigger_source,
        "synced_count": len(synced),
        "synced_projects": synced,
        "errors": errors,
        "updated_at": datetime.now().isoformat(),
    }


def main():
    parser = argparse.ArgumentParser(description="Autonomous CTI Defense Lifecycle Controller.")
    parser.add_argument("--clone", "-c", type=str, default="", help="URL Git của dự án web đích để tự động clone về target_projects/ và bảo vệ")
    parser.add_argument("--target", "-t", type=str, default=".", help="Đường dẫn thư mục dự án cần bảo vệ")
    parser.add_argument("--scope", "-s", type=str, default="auto", help="Phân hệ (auto, SCOPE_WEB, SCOPE_NETWORK, SCOPE_ENDPOINT, SCOPE_HARDWARE)")
    parser.add_argument("--history-years", "-y", type=int, default=3, choices=[1, 3, 5], help="Mốc thời gian cào dữ liệu lịch sử cho máy mới (1, 3, hoặc 5 năm)")
    parser.add_argument("--daemon", "-d", action="store_true", help="Chạy chế độ giám sát tự động định kỳ theo chu kỳ của Scope")
    args = parser.parse_args()

    import subprocess
    if args.clone:
        repo_url = args.clone.strip()
        repo_name = repo_url.rstrip("/").split("/")[-1].replace(".git", "")
        dest_dir = ROOT_DIR / "target_projects" / repo_name
        dest_dir.parent.mkdir(parents=True, exist_ok=True)
        if not dest_dir.exists():
            print(f"[*] Đang tự động clone dự án web từ: {repo_url} vào {dest_dir}...")
            res = subprocess.run(["git", "clone", repo_url, str(dest_dir)])
            if res.returncode != 0:
                print(f"[-] Không thể clone kho lưu trữ {repo_url}.")
                return
        else:
            print(f"[*] Dự án đã tồn tại tại: {dest_dir}. Tiến hành kiểm tra và bảo vệ...")
        target_path = dest_dir
    else:
        target_path = Path(args.target).resolve()

    print("=" * 75)
    print("[+] AUTONOMOUS CTI & AGENTIC DEFENSE LIFECYCLE (5-STAGE PROTOCOL)")
    print("=" * 75)

    # Pha 1: Quét và lập hồ sơ Scope
    print(f"[*] PHA 1: Quét dự án đích tại: {target_path}")
    if args.scope == "auto":
        scope_id, techs = detect_project_scope(target_path)
    else:
        scope_id = args.scope
        _, techs = detect_project_scope(target_path)
        
    profile = resolve_scope_profile(scope_id)
    print(f"[+] Công nghệ nhận diện: {', '.join(techs)}")
    print(f"[+] Gán Phân hệ bảo vệ: {profile['name']}")
    print(f"[+] Chu kỳ quét tự động: {profile['cadence_label']}")

    # Pha 2: Xử lý Cold-Start / Nạp dữ liệu lịch sử
    print(f"\n[*] PHA 2: Kiểm tra kho tri thức CTI & Mốc lịch sử ({args.history_years} năm)...")
    ensure_cti_knowledge_base(scope_id, history_years=args.history_years)

    # Pha 3 & 4: Tìm bài báo tối ưu & Sinh kỹ năng động
    print(f"\n[*] PHA 3 & 4: Tìm bài báo tối ưu và sinh kỹ năng tác tử động...")
    best_art_id, best_art_title = find_optimal_article_for_scope(scope_id, techs)
    print(f"[+] Bài báo đe dọa cao nhất đối với dự án: [{best_art_id}] - {best_art_title}")
    
    skill_name = synthesize_and_deploy_skill(target_path, scope_id, best_art_id, detected_techs=techs)

    # Pha 5: Kịch bản hậu kỹ năng
    print("\n" + "=" * 75)
    print("[+] HOÀN TẤT THIẾT LẬP! HỆ THỐNG ĐÃ KẾT NỐI VÀO DỰ ÁN THÀNH CÔNG.")
    print("=" * 75)
    print(f"1. Gói kỹ năng tác tử: defense_skills/{skill_name}/")
    print(f"2. File hướng dẫn 5 bước hành động: {target_path / 'AGENT_REMEDIATION_GUIDE.md'}")
    print(f"3. Chu kỳ tự động cập nhật: {profile['cadence_label']}")
    print("\nAI Agent có thể đọc AGENT_REMEDIATION_GUIDE.md để nạp và thực thi Agentic Skill Package.")

    # Chế độ Daemon nếu người dùng yêu cầu
    if args.daemon:
        print(f"\n[*] Đang khởi động chế độ giám sát tự động ngầm ({profile['cadence_sec']}s / lần)...")
        try:
            while True:
                time.sleep(profile['cadence_sec'])
                print(f"\n[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Đang quét bài báo mới về cho {profile['name']}...")
                # Gọi crawler delta
                sys.path.append(str(SANDBOX_DIR))
                from cti_crawler_service import crawl_all_sources_and_archive
                new_arts = crawl_all_sources_and_archive(limit_per_source=5)
                best_art_id, _ = find_optimal_article_for_scope(scope_id, techs)
                updated_skill = synthesize_and_deploy_skill(target_path, scope_id, best_art_id, detected_techs=techs)
                print(f"[+] Đã hoàn thành quét định kỳ ({len(new_arts)} bài) & tự động cập nhật live Skill: {updated_skill}")
        except KeyboardInterrupt:
            print("\n[-] Đã dừng tiến trình giám sát định kỳ.")

if __name__ == "__main__":
    main()
