"""
Dynamic Living Knowledge Engine for Agentic Defense Skills.

Thay vì đóng gói một khuôn SKILL.md cố định chỉ nhồi IP/Domain/Hash, mô-đun này
tổng hợp tri thức sống từ toàn bộ bài báo CTI đã học (`articles_archive`) và kết quả
suy luận AI (`ai_analysis_runs`):
  1. Phân loại động các kỹ thuật tấn công thực tế (Dynamic Attack Taxonomy) chỉ sinh
     luật kiểm toán mã nguồn cho những kỹ thuật thực sự xuất hiện trong tri thức đã học.
  2. Xây dựng Playbook từng chiến dịch / lỗ hổng CVE trọng yếu (cơ chế khai thác,
     mức ảnh hưởng tới phiên bản dự án, hành động rà soát & vá code cho AI Coding Agent).
  3. Lọc ví dụ mã nguồn đúng theo ngôn ngữ thực tế của dự án (bỏ các ngôn ngữ không dùng).
"""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


ATTACK_PATTERN_CATALOG: List[Dict[str, Any]] = [
    {
        "id": "orm_validation_template_rce",
        "name": "Framework / ORM Validation Bypass & Template Injection (SSTI / GeoDjango / OGNL)",
        "mitre": "T1190 (Exploit Public-Facing Application)",
        "keywords": [
            "django", "geodjango", "django4shell", "form validation", "template injection",
            "ssti", "jinja", "jinja2", "twig", "blade", "ognl", "spel", "struts", "roller",
            "orm", "expression language", "freemarker", "velocity", "el injection",
        ],
        "sinks_by_lang": {
            "python": [
                "Kiểm tra phiên bản Django/GeoDjango, Jinja2, Mako; rà soát `.extra()`, `RawSQL`, `Template(user_input)`, `render_template_string()`",
                "Rà soát các form validator nhận dữ liệu hình học/chuỗi thô chưa lọc kiểu dữ liệu chặt",
            ],
            "javascript": [
                "Rà soát template engine (EJS, Pug, Handlebars, Nunjucks) truyền trực tiếp `req.body`/`req.query` vào `render()` hoặc `compile()`",
            ],
            "php": [
                "Rà soát Twig/Blade `createTemplate($input)` hoặc truyền chuỗi thô vào `DB::raw()`",
            ],
            "java": [
                "Rà soát Spring SpEL `parseExpression(userInput)` và Apache Struts/OGNL evaluation",
            ],
        },
        "remediation": (
            "Nâng cấp framework/ORM lên bản vá mới nhất; cấm tuyệt đối biên dịch template từ chuỗi người dùng nhập; "
            "áp dụng schema validation nghiêm ngặt (Pydantic/Zod/Django Form clean_* với allowlist kiểu dữ liệu)."
        ),
    },
    {
        "id": "rce_command_webshell",
        "name": "Remote Code Execution (RCE), OS Command Injection & WebShell",
        "mitre": "T1059 (Command and Scripting Interpreter) / T1505.003 (Web Shell)",
        "keywords": [
            "remote code execution", "rce", "command injection", "os command", "webshell",
            "web shell", "php2shell", "shell_exec", "code execution", "arbitrary code",
            "reverse shell", "eval(", "exec(",
        ],
        "sinks_by_lang": {
            "python": [
                "Grep ngay: `os.system(`, `os.popen(`, `subprocess.*shell=True`, `eval(`, `exec(`, `__import__(`",
            ],
            "javascript": [
                "Grep ngay: `child_process.exec(`, `execSync(`, `eval(`, `new Function(`, `vm.runInNewContext(`",
            ],
            "php": [
                "Grep ngay: `shell_exec(`, `system(`, `passthru(`, `proc_open(`, `popen(`, `eval(`, `assert(`",
            ],
            "java": [
                "Grep ngay: `Runtime.getRuntime().exec(`, `ProcessBuilder` ghép chuỗi từ request",
            ],
            "golang": [
                "Grep ngay: `exec.Command(\"sh\", \"-c\", ...)` hoặc nối tham số vào shell",
            ],
            "csharp": [
                "Grep ngay: `Process.Start` với `UseShellExecute = true` hoặc `cmd.exe /c`",
            ],
        },
        "remediation": (
            "Thay thế gọi shell trung gian bằng danh sách tham số cố định (`subprocess.run([...], shell=False)`, `execFile`); "
            "chỉ chấp nhận lệnh/đối số nằm trong danh sách trắng (enum allowlist) và khóa quyền ghi thư mục webroot."
        ),
    },
    {
        "id": "deserialization_object_injection",
        "name": "Insecure Deserialization & Object Injection",
        "mitre": "T1059 / T1190 (Deserialization of Untrusted Data)",
        "keywords": [
            "deserialization", "deserialize", "unserialize", "pickle", "yaml.load",
            "object injection", "gadget chain", "json.net", "binaryformatter", "viewstate",
            "java deserialization", "marshal",
        ],
        "sinks_by_lang": {
            "python": [
                "Grep ngay: `pickle.loads(`, `pickle.load(`, `yaml.load(` không có `SafeLoader`, `marshal.loads(`, `shelve.open(`",
            ],
            "javascript": [
                "Grep ngay: `node-serialize`, `serialize-javascript` unserialize dữ liệu untrusted, `js-yaml` legacy `load`",
            ],
            "php": [
                "Grep ngay: `unserialize(` thiếu `['allowed_classes' => false]`, `phar://` stream wrapper",
            ],
            "java": [
                "Grep ngay: `ObjectInputStream.readObject(`, `XMLDecoder`, Jackson `enableDefaultTyping()`",
            ],
            "csharp": [
                "Grep ngay: `BinaryFormatter`, `SoapFormatter`, `TypeNameHandling.All` trong Newtonsoft.Json",
            ],
        },
        "remediation": (
            "Chuyển hoàn toàn sang định dạng trao đổi dữ liệu thuần (JSON) kèm kiểm tra lược đồ (schema validation); "
            "dùng `yaml.safe_load()` thay cho `yaml.load()` và cấm `pickle`/`unserialize` trên dữ liệu từ mạng."
        ),
    },
    {
        "id": "sqli_nosql_injection",
        "name": "SQL Injection & NoSQL Query Injection",
        "mitre": "T1190 (Exploit Public-Facing Application)",
        "keywords": [
            "sql injection", "sqli", "nosql injection", "union select", "database rce",
            "blind sql", "postgres", "mysql", "sqlite", "mongodb", "query injection",
        ],
        "sinks_by_lang": {
            "python": [
                "Grep ngay: `execute(f\"`, `execute(\"...\" %`, `execute(\"...\" +`, `.raw(`, `text(f\"` trong SQLAlchemy/Django/SQLite",
            ],
            "javascript": [
                r"Grep ngay: `db.query(\`...${`, `sequelize.query(`, `$where`, `$regex` nhận trực tiếp `req.body`/`req.query`",
            ],
            "php": [
                "Grep ngay: `mysqli_query(`, `->query(` có nối biến `$` thay vì `prepare()` + `bind_param()`",
            ],
            "java": [
                "Grep ngay: `Statement.executeQuery(` nối chuỗi `+` thay vì `PreparedStatement`",
            ],
            "golang": [
                "Grep ngay: `db.Query(fmt.Sprintf(` thay vì placeholder `$1` / `?`",
            ],
            "csharp": [
                "Grep ngay: `SqlCommand` ghép chuỗi hoặc `FromSqlRaw($\"...\"`",
            ],
        },
        "remediation": (
            "Bắt buộc dùng Parameterized Query / Prepared Statement cho 100% truy vấn CSDL; "
            "áp dụng nguyên tắc tối thiểu đặc quyền cho tài khoản DB (không dùng `sa`/`root`/`SUPERUSER`)."
        ),
    },
    {
        "id": "auth_session_access_bypass",
        "name": "Authentication Bypass, Broken Access Control & Privilege Escalation",
        "mitre": "T1078 (Valid Accounts) / T1068 (Privilege Escalation)",
        "keywords": [
            "authentication bypass", "auth bypass", "unauthenticated", "privilege escalation",
            "access control", "broken access", "jwt", "oauth", "sso", "saml", "session hijack",
            "idor", "missing authentication", "admin bypass", "hardcoded credential", "default password",
        ],
        "sinks_by_lang": {
            "python": [
                "Rà soát toàn bộ route FastAPI/Flask/Django thiếu decorator/dependency xác thực (`Depends(get_current_user)`, `@login_required`) và kiểm tra phân quyền vai trò (RBAC)",
                "Kiểm tra cấu hình JWT: cấm `verify_signature=False`, cấm thuật toán `none`, không hardcode `SECRET_KEY` trong mã nguồn",
            ],
            "javascript": [
                "Rà soát Express/Next.js middleware xác thực trên mọi route `/api/admin/*`, `/api/internal/*`; kiểm tra `jwt.verify` bắt buộc chỉ định `algorithms: ['HS256'/'RS256']`",
            ],
            "php": [
                "Rà soát session fixation (`session_regenerate_id(true)`), so sánh lỏng lẻo `==` thay vì `hash_equals()` khi kiểm tra token",
            ],
            "java": [
                "Rà soát Spring Security `permitAll()` quá rộng và lỗ hổng path matching bypass (`;`, `..;`)",
            ],
        },
        "remediation": (
            "Áp dụng cơ chế Fail-Closed mặc định từ chối (Deny-by-Default) cho mọi endpoint; kiểm tra quyền sở hữu tài nguyên (chống IDOR) "
            "ở tầng server cho từng request và nạp bí mật xác thực từ biến môi trường / secret manager."
        ),
    },
    {
        "id": "path_traversal_file_upload",
        "name": "Path Traversal, Arbitrary File Read/Write & Unrestricted File Upload",
        "mitre": "T1190 / T1005 (Data from Local System)",
        "keywords": [
            "path traversal", "directory traversal", "arbitrary file", "file upload",
            "local file inclusion", "lfi", "zip slip", "tarfile", "symlink", "file read",
            "file write", "unrestricted upload",
        ],
        "sinks_by_lang": {
            "python": [
                "Grep ngay: `open(os.path.join(`, `send_file(`, `FileResponse(`, `tarfile.extractall(`, `zipfile.extractall(` với đường dẫn chưa chuẩn hóa",
            ],
            "javascript": [
                "Grep ngay: `fs.readFile(path.join(`, `res.sendFile(`, `multer` lưu nguyên `originalname` không đổi tên ngẫu nhiên",
            ],
            "php": [
                "Grep ngay: `include(`, `require(`, `file_get_contents(`, `move_uploaded_file(` nhận biến từ `$_GET`/`$_FILES`",
            ],
        },
        "remediation": (
            "Chuẩn hóa đường dẫn bằng `Path.resolve()` và kiểm tra bắt buộc `resolved.is_relative_to(BASE_DIR)`; "
            "với tải tệp lên, đổi tên sang UUID, kiểm tra magic bytes + giới hạn dung lượng và lưu ngoài thư mục thực thi."
        ),
    },
    {
        "id": "ssrf_proxy_pivot",
        "name": "Server-Side Request Forgery (SSRF) & Internal Gateway Pivot",
        "mitre": "T1090 (Proxy) / T1190",
        "keywords": [
            "ssrf", "server-side request forgery", "metadata", "169.254.169.254",
            "gateway", "reverse proxy", "open redirect", "webhook", "fetch url", "internal network",
        ],
        "sinks_by_lang": {
            "python": [
                "Grep ngay: `requests.get(`, `httpx.get(`, `urllib.request.urlopen(` truyền URL từ tham số người dùng hoặc webhook chưa lọc IP đích",
            ],
            "javascript": [
                "Grep ngay: `fetch(`, `axios.get(`, `http.request(` nhận URL do client truyền lên mà không chặn dải RFC1918/loopback/metadata",
            ],
            "php": [
                "Grep ngay: `curl_exec(`, `file_get_contents($url)` không kiểm tra DNS resolution ra IP nội bộ",
            ],
        },
        "remediation": (
            "Chỉ cho phép scheme `https://` và tên miền trong allowlist; phân giải DNS trước khi kết nối và từ chối tuyệt đối "
            "các dải `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.169.254` (Fail-Closed)."
        ),
    },
    {
        "id": "xss_prototype_pollution",
        "name": "Cross-Site Scripting (XSS), DOM Injection & Prototype Pollution",
        "mitre": "T1189 (Drive-by Compromise) / T1059.007 (JavaScript)",
        "keywords": [
            "xss", "cross-site scripting", "prototype pollution", "dom injection",
            "innerhtml", "dangerouslysetinnerhtml", "csrf", "clickjacking", "react", "next.js", "vue",
        ],
        "sinks_by_lang": {
            "javascript": [
                "Grep ngay: `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `document.write(`, `v-html`, `Object.assign` / deep-merge không chặn `__proto__`, `constructor`, `prototype`",
            ],
            "python": [
                "Grep ngay: `|safe` trong Jinja2/Django template, `mark_safe(`, `Markup(` trên dữ liệu người dùng",
            ],
            "php": [
                "Grep ngay: `echo $_GET` / `echo $_POST` thiếu `htmlspecialchars(..., ENT_QUOTES, 'UTF-8')`",
            ],
        },
        "remediation": (
            "Bật auto-escaping mặc định; dùng DOMPurify nếu bắt buộc render HTML; thiết lập Content-Security-Policy (CSP) "
            "chặt và gắn cờ `HttpOnly`, `Secure`, `SameSite=Lax/Strict` cho cookie phiên."
        ),
    },
    {
        "id": "supply_chain_dependencies",
        "name": "Software Supply-Chain Attack, Malicious Packages & Compromised Extensions",
        "mitre": "T1195 (Supply Chain Compromise)",
        "keywords": [
            "supply chain", "supply-chain", "npm", "pypi", "malicious package", "typosquatting",
            "browser extension", "chrome extension", "vs code extension", "dependency confusion",
            "compromised package", "postinstall", "open-source", "github action", "ci/cd",
        ],
        "sinks_by_lang": {
            "javascript": [
                "Kiểm toán `package.json` & `package-lock.json`: rà soát script `preinstall`/`postinstall`, kiểm tra gói lạ hoặc tên dễ nhầm lẫn (typosquatting) và khóa cứng phiên bản bằng lockfile",
            ],
            "python": [
                "Kiểm toán `requirements.txt` & `pyproject.toml`: ghim phiên bản chính xác (`==`), đối chiếu CVE bằng `pip-audit` / `safety` và rà soát `setup.py` độc hại",
            ],
            "php": [
                "Kiểm toán `composer.json` & `composer.lock`, chạy `composer audit` kiểm tra CVE phụ thuộc",
            ],
        },
        "remediation": (
            "Ghim phiên bản phụ thuộc bằng lockfile có hash toàn vẹn; chạy `npm audit` / `pip-audit` trong CI; "
            "tắt thực thi tự động lifecycle scripts (`npm ci --ignore-scripts`) khi cài đặt gói bên thứ ba."
        ),
    },
    {
        "id": "ai_llm_agent_abuse",
        "name": "AI / LLM Prompt Injection, Model Exploitation & Agent Tool Hijacking",
        "mitre": "T1059 / OWASP LLM01 (Prompt Injection) & LLM07 (Insecure Plugin Design)",
        "keywords": [
            "prompt injection", "llm", "ai attack", "ai-assisted", "mcp", "ai agent",
            "jailbreak", "indirect injection", "langchain", "ollama", "rag", "model poisoning",
        ],
        "sinks_by_lang": {
            "python": [
                "Rà soát mọi điểm nối dữ liệu ngoại lai (web/email/file/DB) trực tiếp vào system prompt hoặc truyền output của LLM vào `eval`/`exec`/SQL/shell tool không qua validator",
            ],
            "javascript": [
                "Rà soát các luồng gọi LLM API / MCP tool thiếu danh sách trắng tham số hoặc render trực tiếp Markdown/HTML từ output LLM không qua sanitizer",
            ],
        },
        "remediation": (
            "Tách biệt hoàn toàn System Instruction với dữ liệu người dùng/tài liệu ngoài; áp dụng cơ chế Fail-Closed và "
            "schema validation trước khi thực thi bất kỳ tool-call nào do LLM đề xuất."
        ),
    },
    {
        "id": "container_cloud_misconfig",
        "name": "Container Escape, Docker/Kubernetes Exposure & Cloud Credential Leak",
        "mitre": "T1611 (Escape to Host) / T1552 (Unsecured Credentials)",
        "keywords": [
            "docker", "kubernetes", "k8s", "container", "cloud", "aws", "azure", "gcp",
            "s3 bucket", "iam", "env file", ".env", "secret leak", "api key", "privileged",
        ],
        "sinks_by_lang": {
            "python": [
                "Rà soát `Dockerfile` / `docker-compose.yml` (cấm chạy container dưới `root`, cấm mount `/var/run/docker.sock`, cấm `privileged: true`); kiểm tra không lộ API key/token trong mã nguồn hoặc repo",
            ],
            "javascript": [
                "Kiểm tra không để lộ secret server-side trong biến môi trường frontend (`VITE_*`, `NEXT_PUBLIC_*`, `REACT_APP_*`) và không commit `.env` lên Git",
            ],
        },
        "remediation": (
            "Chạy container bằng user không đặc quyền (`USER nonroot`), ghim digest base image, đọc toàn bộ secret từ "
            "vault/environment và chặn `.env` trong `.gitignore` lẫn cấu hình web server."
        ),
    },
    {
        "id": "infostealer_backdoor_c2",
        "name": "Infostealer, Backdoor Persistence & Command-and-Control (C2) Beaconing",
        "mitre": "T1071 (Application Layer Protocol) / T1555 (Credentials from Password Stores)",
        "keywords": [
            "infostealer", "stealer", "backdoor", "trojan", "rat", "c2", "command and control",
            "beacon", "loader", "botnet", "espionage", "apt", "persistence", "exfiltration",
        ],
        "sinks_by_lang": {
            "python": [
                "Rà soát các lời gọi HTTP/Socket outbound ẩn tới IP trần hoặc tên miền lạ trong mã nguồn/script khởi động; đối chiếu bằng `scripts/verify_threat.py`",
            ],
            "javascript": [
                "Rà soát mã obfuscated (`atob`, `Buffer.from(..., 'base64')`, `eval`) hoặc `fetch`/`WebSocket` gửi dữ liệu ra endpoint ngoài whitelist",
            ],
        },
        "remediation": (
            "Kiểm soát egress outbound theo allowlist tên miền hợp lệ; chạy `scripts/verify_threat.py` trên log ứng dụng "
            "và mã nguồn để phát hiện dấu hiệu C2/exfiltration (đảm bảo 0% báo nhầm hạ tầng công cộng)."
        ),
    },
]


def detect_project_language_keys(
    detected_techs: Optional[Sequence[str]],
    runtime_versions: Optional[Dict[str, str]] = None,
) -> List[str]:
    """Ánh xạ công nghệ dự án sang các khóa ngôn ngữ chuẩn (javascript, python, java, php, golang, csharp)."""
    hay_parts = [str(t).lower() for t in (detected_techs or [])]
    if runtime_versions:
        hay_parts.extend(str(k).lower() for k in runtime_versions.keys())
    hay = " ".join(hay_parts)

    mapping = [
        ("python", ["python", "django", "fastapi", "flask", "uvicorn", "pip", "pytest"]),
        ("javascript", ["javascript", "typescript", "node.js", "nodejs", "express", "react", "next.js", "vue", "vite", "npm"]),
        ("php", ["php", "laravel", "wordpress", "magento", "symfony", "composer"]),
        ("java", ["java", "spring", "struts", "maven", "gradle", "jpa"]),
        ("golang", ["golang", "go (", " go ", "gin", "fiber"]),
        ("csharp", ["c#", ".net", "asp.net", "dotnet", "csharp"]),
    ]
    found: List[str] = []
    for key, tokens in mapping:
        if any(tok in hay for tok in tokens):
            found.append(key)
    return found


def classify_attack_patterns(title: str, content: str, ai_summary: str = "") -> List[Dict[str, Any]]:
    """Phân loại bài báo CTI vào các kỹ thuật tấn công thực tế dựa trên tiêu đề, nội dung và phân tích AI."""
    t_low = (title or "").lower()
    body_low = ((content or "")[:5000] + " " + (ai_summary or "")).lower()
    matched: List[Tuple[int, Dict[str, Any]]] = []

    for pat in ATTACK_PATTERN_CATALOG:
        score = 0
        for kw in pat["keywords"]:
            if kw in t_low:
                score += 4
            elif kw in body_low:
                score += 1
        if score >= 2:
            matched.append((score, pat))

    matched.sort(key=lambda x: x[0], reverse=True)
    return [m[1] for m in matched[:3]]


def _clean_ai_summary(raw_summary: str) -> str:
    """Làm sạch khung trang trí cũ trong ai_analysis_runs.defense_summary để giữ phần phân tích cô đọng."""
    if not raw_summary:
        return ""
    lines = []
    for raw_line in raw_summary.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if set(line) <= {"=", "-", "*", "#"}:
            continue
        if line.startswith("PHÂN TÍCH VÀ PHƯƠNG ÁN PHÒNG THỦ TỪ AI AGENT"):
            continue
        if line.startswith("(Model:"):
            continue
        line = re.sub(r"^•\s*", "", line)
        lines.append(line)
    cleaned = " ".join(lines)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:420]


def extract_article_exploit_brief(title: str, content: str, ai_summary: str = "") -> str:
    """Trích xuất tóm tắt cơ chế lỗ hổng / kỹ thuật tấn công thực tế từ phân tích AI hoặc bài báo gốc."""
    cleaned_ai = _clean_ai_summary(ai_summary)
    if len(cleaned_ai) >= 60 and "Connection aborted" not in cleaned_ai and "ConnectionReset" not in cleaned_ai:
        return cleaned_ai

    raw = re.sub(r"\[IMAGE:[^\]]+\]", " ", content or "")
    raw = re.sub(r"\s+", " ", raw).strip()
    if not raw:
        return f"Chiến dịch đe dọa được ghi nhận: {title}."

    sentences = re.split(r"(?<=[.!?])\s+", raw[:4500])
    signal_words = (
        "vulnerability", "flaw", "cve-", "allows", "remote code", "rce", "exploit",
        "bypass", "injection", "attacker", "patch", "upgrade", "version", "affected",
        "malicious", "campaign", "backdoor", "stealer", "phishing", "extension",
    )
    scored: List[Tuple[int, int, str]] = []
    for idx, sent in enumerate(sentences):
        s = sent.strip()
        if len(s) < 40 or len(s) > 360:
            continue
        sl = s.lower()
        hits = sum(1 for w in signal_words if w in sl)
        if hits > 0:
            scored.append((hits, -idx, s))

    scored.sort(reverse=True)
    picked = [item[2] for item in scored[:2]]
    if not picked:
        picked = [s.strip() for s in sentences[:2] if len(s.strip()) >= 30]
    brief = " ".join(picked).strip()
    return (brief[:380] + "...") if len(brief) > 380 else brief


def _normalize_title_key(title: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (title or "").lower()).strip()


def _format_mitre_list(mitre_tactics: Sequence[Any]) -> List[str]:
    out: List[str] = []
    for t in mitre_tactics or []:
        if isinstance(t, dict):
            tid = t.get("technique_id") or ""
            tname = t.get("technique_name") or ""
            label = f"{tid} ({tname})".strip() if (tid or tname) else ""
        elif isinstance(t, str):
            label = t.strip()
        else:
            tid = getattr(t, "technique_id", "") or ""
            tname = getattr(t, "technique_name", "") or ""
            label = f"{tid} ({tname})".strip() if (tid or tname) else str(t).strip()
        if label and label not in out:
            out.append(label)
    return out


def _format_ioc_summary(malicious_iocs: Sequence[Any]) -> str:
    parts: List[str] = []
    for x in (malicious_iocs or [])[:12]:
        if isinstance(x, dict):
            ioc_obj = x.get("ioc") if isinstance(x.get("ioc"), dict) else x
            itype = ioc_obj.get("ioc_type") or x.get("ioc_type") or "IOC"
            ival = ioc_obj.get("value") or x.get("ioc_value") or ""
            score = x.get("reputation_score", 0)
        else:
            ioc_obj = getattr(x, "ioc", None)
            itype = getattr(ioc_obj, "ioc_type", None) or getattr(x, "ioc_type", "IOC")
            ival = getattr(ioc_obj, "value", None) or getattr(x, "ioc_value", "")
            score = getattr(x, "reputation_score", 0)
        if ival:
            parts.append(f"{itype}:{ival}({score}đ)")
    return ", ".join(parts) or "Không có IOC vượt ngưỡng 80"


def build_agent_skill_synthesis_prompts(
    title: str,
    content: str,
    malicious_iocs: Sequence[Any],
    mitre_tactics: Sequence[Any],
    target_stack: str = "",
) -> Tuple[str, str]:
    """Tạo cặp System/User prompt yêu cầu Local LLM tổng hợp Luật Kỹ Năng Tác Tử JSON theo từng bài báo."""
    clean_body = re.sub(r"\[IMAGE:\s*https?://[^\]]+\]", " ", content or "", flags=re.IGNORECASE)
    clean_body = re.sub(r"\s+", " ", clean_body).strip()
    if len(clean_body) > 9500:
        clean_body = clean_body[:7000] + "\n[...]\n" + clean_body[-2500:]
    cves = list(dict.fromkeys(c.upper() for c in re.findall(r"\bCVE-\d{4}-\d{4,7}\b", f"{title} {clean_body}", re.I)))
    mitre_labels = _format_mitre_list(mitre_tactics)
    ioc_breakdown = _format_ioc_summary(malicious_iocs)
    stack_note = target_stack.strip() if target_stack and target_stack.strip() else "Ứng dụng mục tiêu theo Scope đã cấu hình"

    system_prompt = (
        "Bạn là Tác tử AI Tự chủ chuyên tổng hợp Luật Phòng Thủ (Autonomous Cyber Defense Skill Author). "
        "Nhiệm vụ của bạn là đọc bài báo CTI thật dưới đây và xuất DUY NHẤT MỘT ĐỐI TƯỢNG JSON HỢP LỆ "
        "(không viết thêm văn bản markdown hay lời giải thích nào bên ngoài cặp ngoặc nhọn `{ ... }`). "
        "Nội dung viết bằng tiếng Việt súc tích, giữ nguyên tên API/CVE/hàm kỹ thuật bằng tiếng Anh, bám sát 100% dữ liệu bài báo (tuyệt đối không bịa đặt CVE/IP).\n"
        "Cấu trúc JSON bắt buộc gồm đúng 8 khóa sau:\n"
        "{\n"
        '  "executive_summary": "Tóm tắt 3-4 gạch đầu dòng bằng tiếng Việt nêu rõ mã độc/APT/CVE và hướng xử lý cho bài này",\n'
        '  "attack_type": "Tên ngắn gọn, cụ thể của lỗ hổng hoặc kỹ thuật tấn công trong bài (ví dụ: GeoDjango Form Validation RCE)",\n'
        '  "affected_components": "Liệt kê đúng framework, thư viện, sản phẩm hoặc phiên bản bị ảnh hưởng theo bài báo",\n'
        '  "exploit_mechanism": "2-3 câu mô tả cụ thể cách kẻ tấn công khai thác lỗ hổng hoặc triển khai chiến dịch trong bài báo",\n'
        '  "code_audit_rules": ["2 đến 4 dấu hiệu/hàm/cấu hình cụ thể mà AI Coding Agent phải grep hoặc kiểm tra trong mã nguồn dự án"],\n'
        '  "remediation_steps": ["2 đến 4 bước vá lỗi hoặc gia cố kiến trúc cụ thể cho lỗ hổng này"],\n'
        '  "secure_code_guidance": "Đoạn code hoặc cấu hình vá lỗi ngắn gọn (3-10 dòng) gắn trực tiếp với lỗ hổng này; KHÔNG viết mẫu ping -c 1 hay SELECT * FROM users chung chung không liên quan bài báo",\n'
        '  "verification_check": "1-2 câu hoặc lệnh cụ thể để kiểm chứng dự án đã an toàn sau khi vá"\n'
        "}"
    )

    user_prompt = (
        f"Tiêu đề bài báo: {title}\n"
        f"Công nghệ dự án đang bảo vệ: {stack_note}\n"
        f"Mã CVE trích xuất từ bài: {', '.join(cves[:10]) if cves else 'Không ghi nhận CVE tường minh'}\n"
        f"Danh sách IOC độc hại (Score > 80): {ioc_breakdown}\n"
        f"Kỹ thuật MITRE ATT&CK ánh xạ: {', '.join(mitre_labels) if mitre_labels else 'Đang phân tích'}\n"
        f"Nội dung bài báo gốc:\n{clean_body}"
    )
    return system_prompt, user_prompt


def _coerce_str_list(val: Any, limit: int = 5) -> List[str]:
    items: List[str] = []
    if isinstance(val, list):
        raw_items = val
    elif isinstance(val, str):
        raw_items = [line.strip(" -*\t•") for line in val.splitlines() if line.strip(" -*\t•")]
    else:
        raw_items = []
    for item in raw_items:
        s = str(item or "").strip()
        if s and s not in items:
            items.append(s[:400])
        if len(items) >= limit:
            break
    return items


def _strip_json_fences(raw_text: str) -> str:
    txt = re.sub(r"<think>.*?</think>\s*", "", raw_text or "", flags=re.DOTALL).strip()
    fence_match = re.search(r"```(?:json)?\s*([\s\S]*?)```", txt, flags=re.IGNORECASE)
    if fence_match:
        txt = fence_match.group(1).strip()
    start = txt.find("{")
    end = txt.rfind("}")
    if start != -1 and end != -1 and end > start:
        return txt[start : end + 1]
    return txt


def parse_llm_skill_rule_response(
    raw_content: str,
    title: str,
    content: str,
    mitre_tactics: Sequence[Any],
    model_used: str,
    llm_status: str,
    article_id: str = "",
    source_name: str = "",
) -> Tuple[str, Dict[str, Any]]:
    """Phân tích đầu ra JSON/text từ Local LLM thành tóm tắt UI + bản ghi `learned_skill_rules`."""
    cves = list(dict.fromkeys(c.upper() for c in re.findall(r"\bCVE-\d{4}-\d{4,7}\b", f"{title} {content}", re.I)))[:8]
    mitre_labels = _format_mitre_list(mitre_tactics)
    mitre_str = ", ".join(mitre_labels[:3]) if mitre_labels else "T1190 / Initial Access"
    is_ai_generated = (llm_status or "").strip() == "live_local_ollama_success"

    clean_raw = re.sub(r"<think>.*?</think>\s*", "", raw_content or "", flags=re.DOTALL).strip()
    parsed: Optional[Dict[str, Any]] = None
    if is_ai_generated and clean_raw:
        candidate = _strip_json_fences(clean_raw)
        try:
            obj = json.loads(candidate, strict=False)
            if isinstance(obj, dict):
                parsed = obj
        except Exception:
            parsed = None

    patterns = classify_attack_patterns(title, content, clean_raw)
    default_attack_type = patterns[0]["name"] if patterns else (title[:90] or "Mối đe dọa an ninh mạng")
    default_remediation = (
        patterns[0]["remediation"]
        if patterns
        else "Rà soát các điểm tiếp nhận dữ liệu đầu vào, áp dụng cơ chế kiểm tra đầu vào Fail-Closed và cập nhật bản vá chính thức."
    )

    if parsed and (
        str(parsed.get("exploit_mechanism") or "").strip()
        or parsed.get("code_audit_rules")
        or parsed.get("remediation_steps")
    ):
        attack_type = str(parsed.get("attack_type") or default_attack_type).strip()[:280]
        affected_components = str(
            parsed.get("affected_components")
            or (", ".join(cves) if cves else "Thành phần liên quan theo bài báo CTI")
        ).strip()[:380]
        exploit_mechanism = str(parsed.get("exploit_mechanism") or "").strip()
        if not exploit_mechanism:
            exploit_mechanism = extract_article_exploit_brief(title, content, clean_raw)
        code_audit_rules = _coerce_str_list(parsed.get("code_audit_rules"), limit=5)
        remediation_steps = _coerce_str_list(parsed.get("remediation_steps"), limit=5)
        secure_code_guidance = str(parsed.get("secure_code_guidance") or "").strip()
        verification_check = str(
            parsed.get("verification_check")
            or "Kiểm tra lại phiên bản phụ thuộc, chạy kiểm thử bảo mật scripts/verify_exploit.py và rà soát log qua scripts/verify_threat.py."
        ).strip()

        raw_exec = parsed.get("executive_summary")
        if isinstance(raw_exec, list):
            ui_summary = "\n".join(f"- {str(x).strip()}" for x in raw_exec if str(x).strip())
        else:
            ui_summary = str(raw_exec or "").strip()
        if not ui_summary:
            steps_preview = "; ".join(remediation_steps[:2]) or default_remediation
            ui_summary = (
                f"- Phân loại tấn công: {attack_type}\n"
                f"- Thành phần ảnh hưởng: {affected_components}\n"
                f"- Cơ chế khai thác: {exploit_mechanism}\n"
                f"- Khuyến nghị khắc phục: {steps_preview}"
            )
    elif is_ai_generated and clean_raw:
        # Local LLM phản hồi dạng text tự do: giữ nguyên tri thức thật của LLM thay vì vứt bỏ
        attack_type = default_attack_type
        affected_components = ", ".join(cves) if cves else "Theo phân tích ngữ cảnh từ bài báo CTI"
        bullets = [
            re.sub(r"^[\-\*•\d\.\)\s]+", "", ln).strip()
            for ln in clean_raw.splitlines()
            if len(ln.strip()) >= 12
        ]
        exploit_mechanism = " ".join(bullets[:2])[:900] if bullets else clean_raw[:900]
        code_audit_rules = [b for b in bullets[1:4]] or [
            f"Rà soát các thành phần xử lý dữ liệu liên quan đến: {title[:90]}"
        ]
        remediation_steps = [b for b in bullets[2:5]] or [default_remediation]
        secure_code_guidance = ""
        verification_check = "Chạy scripts/verify_exploit.py và scripts/verify_threat.py để kiểm chứng sau khi vá."
        ui_summary = clean_raw
    else:
        # Offline / Heuristic fallback (gắn cờ rõ ràng không phải LLM sinh)
        attack_type = default_attack_type
        affected_components = ", ".join(cves) if cves else "Thành phần theo ngữ cảnh bài báo CTI"
        exploit_mechanism = extract_article_exploit_brief(title, content)
        fallback_audits: List[str] = []
        if patterns:
            sinks_map = patterns[0].get("sinks_by_lang") or {}
            for lk in list(sinks_map.keys())[:2]:
                for tip in sinks_map.get(lk, [])[:1]:
                    fallback_audits.append(f"[{lk.upper()}] {tip}")
        if not fallback_audits:
            fallback_audits = [f"Kiểm tra mã nguồn và cấu hình đối với chiến dịch: {title[:90]}"]
        code_audit_rules = fallback_audits
        remediation_steps = [default_remediation]
        secure_code_guidance = ""
        verification_check = "Chạy scripts/verify_threat.py và scripts/verify_exploit.py với bộ kiểm thử Fail-Closed."
        ui_summary = clean_raw or (
            f"- Cơ chế ghi nhận (Heuristic): {exploit_mechanism}\n"
            f"- Khắc phục đề xuất: {default_remediation}"
        )

    rule_record: Dict[str, Any] = {
        "article_id": (article_id or "").strip(),
        "article_title": (title or "").strip()[:300],
        "source_name": (source_name or "").strip()[:120],
        "model_used": (model_used or "").strip()[:160],
        "is_ai_generated": bool(is_ai_generated),
        "attack_type": attack_type,
        "mitre_technique": mitre_str,
        "affected_components": affected_components,
        "exploit_mechanism": exploit_mechanism,
        "code_audit_rules": code_audit_rules,
        "remediation_steps": remediation_steps,
        "secure_code_guidance": secure_code_guidance,
        "verification_check": verification_check,
        "cves": cves,
        "raw_llm_output": clean_raw[:4000],
    }
    return ui_summary, rule_record


def _parse_json_list_safe(raw_json: Any) -> List[str]:
    if isinstance(raw_json, list):
        return [str(x).strip() for x in raw_json if str(x).strip()]
    if not raw_json or not isinstance(raw_json, str):
        return []
    try:
        data = json.loads(raw_json)
        if isinstance(data, list):
            return [str(x).strip() for x in data if str(x).strip()]
    except Exception:
        pass
    return []


def _match_ai_run_summary(title: str, runs_list: List[Dict[str, Any]]) -> Tuple[str, str]:
    """Ghép bài báo với bản phân tích LLM đã lưu trong bảng ai_analysis_runs."""
    t_norm = _normalize_title_key(title)
    if not t_norm or not runs_list:
        return "", ""
    t_prefix = t_norm[:36]
    for r in runs_list:
        ct_norm = _normalize_title_key(r.get("campaign_title") or "")
        if t_prefix and (t_prefix in ct_norm or ct_norm[:36] in t_norm):
            return r.get("defense_summary") or "", r.get("model_used") or ""
    return "", ""


def _match_learned_skill_rule(
    article_id: str,
    title: str,
    by_id: Dict[str, Dict[str, Any]],
    by_title: Dict[str, Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    aid = (article_id or "").strip()
    if aid and aid in by_id:
        return by_id[aid]
    t_norm = _normalize_title_key(title)
    if not t_norm:
        return None
    if t_norm in by_title:
        return by_title[t_norm]
    prefix = t_norm[:40]
    if len(prefix) >= 16:
        for k, row in by_title.items():
            if prefix in k or k[:40] in t_norm:
                return row
    return None


def build_living_skill_knowledge(
    db_path: Path,
    scope_id: str,
    detected_techs: Optional[Sequence[str]] = None,
    runtime_versions: Optional[Dict[str, str]] = None,
    max_playbooks: int = 15,
) -> Dict[str, Any]:
    """
    Tổng hợp toàn bộ tri thức sống từ CSDL SQLite cho một phân hệ & ngăn xếp dự án:
      - Ưu tiên tuyệt đối luật do Local AI Agent tự tổng hợp (`learned_skill_rules`)
      - Đánh dấu rõ nguồn gốc (`AI-SYNTHESIZED • <model>` vs fallback từ bài gốc)
      - Không chèn khuôn mẫu code `ping`/`SELECT * FROM users` cố định vào `SKILL.md`
    """
    detected_techs = list(detected_techs or [])
    runtime_versions = dict(runtime_versions or {})
    proj_lang_keys = detect_project_language_keys(detected_techs, runtime_versions)

    completed_rows: List[Dict[str, Any]] = []
    fallback_rows: List[Dict[str, Any]] = []
    ai_runs: List[Dict[str, Any]] = []
    learned_rules_by_id: Dict[str, Dict[str, Any]] = {}
    learned_rules_by_title: Dict[str, Dict[str, Any]] = {}

    if db_path and Path(db_path).exists():
        try:
            with sqlite3.connect(db_path) as conn:
                conn.row_factory = sqlite3.Row
                completed_rows = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT article_id, source_name, title, url, published_date, sort_ts, content, status, last_analyzed_at "
                        "FROM articles_archive WHERE status = 'completed' ORDER BY COALESCE(last_analyzed_at, sort_ts) DESC LIMIT 80"
                    ).fetchall()
                ]
                if len(completed_rows) < 6:
                    fallback_rows = [
                        dict(r)
                        for r in conn.execute(
                            "SELECT article_id, source_name, title, url, published_date, sort_ts, content, status, last_analyzed_at "
                            "FROM articles_archive WHERE status != 'completed' ORDER BY sort_ts DESC LIMIT 40"
                        ).fetchall()
                    ]
                try:
                    ai_runs = [
                        dict(r)
                        for r in conn.execute(
                            "SELECT campaign_title, model_used, defense_summary, created_at_utc "
                            "FROM ai_analysis_runs ORDER BY rowid DESC LIMIT 120"
                        ).fetchall()
                    ]
                except Exception:
                    ai_runs = []
                try:
                    lr_rows = conn.execute(
                        "SELECT article_id, article_title, source_name, model_used, is_ai_generated, "
                        "attack_type, mitre_technique, affected_components, exploit_mechanism, "
                        "code_audit_rules_json, remediation_steps_json, secure_code_guidance, "
                        "verification_check, cves_json, created_at_utc "
                        "FROM learned_skill_rules ORDER BY rule_id DESC LIMIT 120"
                    ).fetchall()
                    for lr in lr_rows:
                        d = dict(lr)
                        if d.get("article_id"):
                            learned_rules_by_id[str(d["article_id"])] = d
                        tk = _normalize_title_key(d.get("article_title") or "")
                        if tk and tk not in learned_rules_by_title:
                            learned_rules_by_title[tk] = d
                except Exception:
                    pass
        except Exception:
            pass

    try:
        from wizard_api_service import evaluate_article_stack_match, compute_scope_relevance
    except Exception:
        evaluate_article_stack_match = None
        compute_scope_relevance = None

    source_rows = completed_rows if completed_rows else fallback_rows
    if not completed_rows and compute_scope_relevance and scope_id and scope_id != "SCOPE_ALL":
        scoped_fb = [r for r in source_rows if compute_scope_relevance(scope_id, r.get("title", ""), r.get("content", "")) >= 20]
        if scoped_fb:
            source_rows = scoped_fb

    enriched_entries: List[Dict[str, Any]] = []
    pattern_agg: Dict[str, Dict[str, Any]] = {}

    for r in source_rows:
        art_id = str(r.get("article_id") or "")
        title = r.get("title") or "Báo cáo CTI"
        content = r.get("content") or ""
        ai_sum, ai_model = _match_ai_run_summary(title, ai_runs)
        lr = _match_learned_skill_rule(art_id, title, learned_rules_by_id, learned_rules_by_title)

        cves = list(dict.fromkeys(c.upper() for c in re.findall(r"\bCVE-\d{4}-\d{4,7}\b", title + " " + content, re.I)))
        if lr:
            for lc in _parse_json_list_safe(lr.get("cves_json")):
                if lc.upper() not in cves:
                    cves.append(lc.upper())

        match_level = "NONE"
        match_detail = ""
        if evaluate_article_stack_match and (detected_techs or runtime_versions):
            m_info = evaluate_article_stack_match(title, content, detected_techs, runtime_versions)
            match_level = m_info.get("match_level", "NONE")
            if match_level == "EXACT_VERSION":
                ex = m_info.get("exact_version_matches") or []
                match_detail = ", ".join(f"{x['tech']} {x['project_version']} (khớp {x['matched_expr']})" for x in ex)
            elif match_level == "STACK_ONLY":
                st = m_info.get("stack_only_matches") or []
                match_detail = ", ".join(
                    f"{x['tech']} (dự án dùng {x['project_version']})" if x.get("project_version") else x["tech"]
                    for x in st
                )

        patterns = classify_attack_patterns(title, content, ai_sum)

        if lr:
            is_ai_gen = bool(lr.get("is_ai_generated"))
            rule_model = lr.get("model_used") or ai_model
            attack_type = (lr.get("attack_type") or "").strip() or (patterns[0]["name"] if patterns else title[:85])
            mitre_line = (lr.get("mitre_technique") or "").strip() or (patterns[0]["mitre"] if patterns else "T1190")
            affected_components = (lr.get("affected_components") or "").strip() or (", ".join(cves[:4]) if cves else "Theo ngữ cảnh bài báo")
            exploit_mechanism = (lr.get("exploit_mechanism") or "").strip() or extract_article_exploit_brief(title, content, ai_sum)
            code_audit_rules = _parse_json_list_safe(lr.get("code_audit_rules_json"))
            remediation_steps = _parse_json_list_safe(lr.get("remediation_steps_json"))
            secure_code_guidance = (lr.get("secure_code_guidance") or "").strip()
            verification_check = (lr.get("verification_check") or "").strip()
        else:
            is_ai_gen = bool(ai_sum and "live_local_ollama" in (ai_model or "").lower())
            rule_model = ai_model
            attack_type = patterns[0]["name"] if patterns else title[:85]
            mitre_line = ", ".join(dict.fromkeys(p["mitre"] for p in patterns)) if patterns else "T1190"
            affected_components = ", ".join(cves[:4]) if cves else (match_detail or "Thành phần liên quan trong phân hệ")
            exploit_mechanism = extract_article_exploit_brief(title, content, ai_sum)
            code_audit_rules = []
            if patterns:
                sinks_map = patterns[0].get("sinks_by_lang") or {}
                chosen_langs = [lk for lk in proj_lang_keys if lk in sinks_map] or list(sinks_map.keys())[:2]
                for lk in chosen_langs:
                    for tip in sinks_map.get(lk, []):
                        code_audit_rules.append(f"[{lk.upper()}] {tip}")
            remediation_steps = [patterns[0]["remediation"]] if patterns else [
                "Đối chiếu mã nguồn liên quan, cập nhật bản vá chính thức và kiểm chứng bằng scripts/verify_threat.py."
            ]
            secure_code_guidance = ""
            verification_check = "Chạy scripts/verify_threat.py và scripts/verify_exploit.py để xác nhận không còn bề mặt khai thác."

        if not code_audit_rules:
            code_audit_rules = [f"Kiểm tra mã nguồn và cấu hình đối với lỗ hổng/chiến dịch: {title[:90]}"]
        if not remediation_steps:
            remediation_steps = ["Cập nhật thành phần bị ảnh hưởng lên phiên bản vá mới nhất và áp dụng Fail-Closed validation."]

        entry = {
            "article_id": art_id,
            "title": title,
            "source": r.get("source_name") or "OSINT CTI",
            "date": str(r.get("sort_ts") or r.get("published_date") or "")[:10],
            "status": r.get("status") or "pending",
            "cves": cves[:5],
            "match_level": match_level,
            "match_detail": match_detail,
            "attack_patterns": [p["name"] for p in patterns],
            "mitre_ids": list(dict.fromkeys(p["mitre"] for p in patterns)) or [mitre_line],
            "mitre_technique": mitre_line,
            "attack_type": attack_type,
            "affected_components": affected_components,
            "exploit_mechanism": exploit_mechanism,
            "brief": exploit_mechanism,
            "code_audit_rules": code_audit_rules,
            "remediation_steps": remediation_steps,
            "remediation": remediation_steps[0],
            "secure_code_guidance": secure_code_guidance,
            "verification_check": verification_check,
            "is_ai_generated": is_ai_gen,
            "ai_model": rule_model,
        }
        enriched_entries.append(entry)

        for p in patterns:
            pid = p["id"]
            if pid not in pattern_agg:
                pattern_agg[pid] = {
                    "pattern": p,
                    "article_count": 0,
                    "sample_titles": [],
                    "cves": [],
                    "has_exact_match": False,
                    "has_stack_match": False,
                }
            agg = pattern_agg[pid]
            agg["article_count"] += 1
            if title not in agg["sample_titles"] and len(agg["sample_titles"]) < 4:
                agg["sample_titles"].append(title)
            for cv in cves:
                if cv not in agg["cves"] and len(agg["cves"]) < 8:
                    agg["cves"].append(cv)
            if match_level == "EXACT_VERSION":
                agg["has_exact_match"] = True
            elif match_level == "STACK_ONLY":
                agg["has_stack_match"] = True

    ai_synthesized_rules_count = sum(1 for e in enriched_entries if e.get("is_ai_generated"))

    enriched_entries.sort(
        key=lambda e: (
            2 if e["match_level"] == "EXACT_VERSION" else (1 if e["match_level"] == "STACK_ONLY" else 0),
            1 if e["is_ai_generated"] else 0,
            1 if e["status"] == "completed" else 0,
            1 if e["cves"] else 0,
            e["date"],
        ),
        reverse=True,
    )
    top_playbooks = enriched_entries[:max_playbooks]

    sorted_patterns = sorted(
        pattern_agg.values(),
        key=lambda a: (
            2 if a["has_exact_match"] else (1 if a["has_stack_match"] else 0),
            a["article_count"],
            len(a["cves"]),
        ),
        reverse=True,
    )

    md_lines: List[str] = []
    md_lines.append("## PHẦN 1: LUẬT PHÒNG THỦ DO LOCAL AI AGENT TỰ TỔNG HỢP TỪ TỪNG BÀI BÁO CTI")
    md_lines.append("")
    if top_playbooks:
        md_lines.append(
            f"> Tổng hợp từ **{ai_synthesized_rules_count} luật do Local AI LLM tự sinh** trên tổng số **{len(completed_rows)} bài đã học** "
            f"(thuộc `{scope_id}`, không dùng khuôn mẫu code gán cứng; mỗi bài báo đã học tạo ra một luật kiểm toán & vá lỗi riêng biệt)."
        )
        md_lines.append("")

        for idx, pb in enumerate(top_playbooks, 1):
            if pb["match_level"] == "EXACT_VERSION":
                match_badge = f"[CẢNH BÁO ĐỎ - TRÙNG PHIÊN BẢN: {pb['match_detail']}]"
            elif pb["match_level"] == "STACK_ONLY":
                match_badge = f"[CẢNH BÁO VÀNG - LIÊN QUAN STACK: {pb['match_detail']}]"
            else:
                match_badge = "[TRI THỨC PHÂN HỆ]"

            provenance_tag = (
                f"AI-SYNTHESIZED • {pb['ai_model'] or 'Local LLM'}"
                if pb["is_ai_generated"]
                else "TRÍCH XUẤT TỪ BÀI GỐC (CHỜ LOCAL LLM)"
            )
            cve_line = f"`{', '.join(pb['cves'])}`" if pb["cves"] else "`Chưa gắn mã CVE (Kỹ thuật/Chiến dịch mới)`"
            heading_name = pb["attack_type"] or pb["title"]

            md_lines.append(f"### 1.{idx}. {heading_name} {match_badge}")
            md_lines.append(
                f"- **Nguồn sinh luật:** `{provenance_tag}` &bull; **Bài gốc:** {pb['title']} (`{pb['source']}`, {pb['date'] or 'N/A'})"
            )
            md_lines.append(
                f"- **Thành phần / Phiên bản ảnh hưởng:** {pb['affected_components']} &bull; **CVE:** {cve_line} &bull; **MITRE:** `{pb['mitre_technique']}`"
            )
            md_lines.append(f"- **Cơ chế tấn công thực tế:** {pb['exploit_mechanism']}")
            md_lines.append("- **Quy tắc kiểm toán mã nguồn (Code Audit Checklist):**")
            for audit_item in pb["code_audit_rules"]:
                md_lines.append(f"  - {audit_item}")
            md_lines.append("- **Hướng dẫn vá & gia cố cụ thể:**")
            for rem_item in pb["remediation_steps"]:
                md_lines.append(f"  - {rem_item}")
            if pb["secure_code_guidance"]:
                code_lang = proj_lang_keys[0] if proj_lang_keys else ""
                md_lines.append("- **Mẫu vá / Cấu hình đề xuất cho bài này:**")
                md_lines.append(f"```{code_lang}")
                md_lines.append(pb["secure_code_guidance"])
                md_lines.append("```")
            if pb["verification_check"]:
                md_lines.append(f"- **Kiểm chứng sau khi vá:** {pb['verification_check']}")
            md_lines.append("")
    else:
        md_lines.append("Chưa có bài báo phân tích trong kho SQLite. Ngay sau khi Local AI Agent hoàn tất bài báo đầu tiên, luật kiểm toán mã nguồn riêng cho bài đó sẽ được chèn trực tiếp vào đây.")
        md_lines.append("")

    md_lines.append("## PHẦN 2: MA TRẬN NHÓM KỸ THUẬT TẤN CÔNG ĐÃ GHI NHẬN (TỔNG QUAN PHÂN HỆ)")
    md_lines.append("")
    if sorted_patterns:
        md_lines.append("| Nhóm kỹ thuật tấn công | MITRE ATT&CK | Số bài ghi nhận | CVE tiêu biểu | Mức liên quan dự án |")
        md_lines.append("| :--- | :--- | :---: | :--- | :--- |")
        for agg in sorted_patterns[:10]:
            p = agg["pattern"]
            rel_label = (
                "Cảnh báo đỏ - Trùng phiên bản"
                if agg["has_exact_match"]
                else ("Liên quan stack dự án" if agg["has_stack_match"] else "Phòng ngừa theo phân hệ")
            )
            cve_col = f"`{', '.join(agg['cves'][:4])}`" if agg["cves"] else "-"
            md_lines.append(
                f"| {p['name']} | `{p['mitre']}` | {agg['article_count']} | {cve_col} | {rel_label} |"
            )
        md_lines.append("")
    else:
        md_lines.append("Chưa có nhóm kỹ thuật nào được tổng hợp.")
        md_lines.append("")

    return {
        "learned_articles_count": len(completed_rows),
        "ai_synthesized_rules_count": ai_synthesized_rules_count,
        "total_considered_articles": len(source_rows),
        "project_language_keys": proj_lang_keys,
        "dynamic_attack_rules": [
            {
                "id": a["pattern"]["id"],
                "name": a["pattern"]["name"],
                "mitre": a["pattern"]["mitre"],
                "article_count": a["article_count"],
                "cves": a["cves"],
                "sample_titles": a["sample_titles"],
                "remediation": a["pattern"]["remediation"],
                "has_exact_match": a["has_exact_match"],
                "has_stack_match": a["has_stack_match"],
            }
            for a in sorted_patterns[:10]
        ],
        "learned_playbooks": top_playbooks,
        "markdown_sections": "\n".join(md_lines).strip(),
    }
