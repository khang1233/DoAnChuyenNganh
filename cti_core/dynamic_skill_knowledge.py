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


def _match_ai_run_summary(title: str, runs_list: List[Dict[str, Any]]) -> Tuple[str, str]:
    """Ghép bài báo với bản phân tích LLM đã lưu trong bảng ai_analysis_runs."""
    t_norm = re.sub(r"[^a-z0-9]+", " ", (title or "").lower()).strip()
    if not t_norm or not runs_list:
        return "", ""
    t_prefix = t_norm[:36]
    for r in runs_list:
        ct_norm = re.sub(r"[^a-z0-9]+", " ", (r.get("campaign_title") or "").lower()).strip()
        if t_prefix and (t_prefix in ct_norm or ct_norm[:36] in t_norm):
            return r.get("defense_summary") or "", r.get("model_used") or ""
    return "", ""


def build_living_skill_knowledge(
    db_path: Path,
    scope_id: str,
    detected_techs: Optional[Sequence[str]] = None,
    runtime_versions: Optional[Dict[str, str]] = None,
    max_playbooks: int = 12,
) -> Dict[str, Any]:
    """
    Tổng hợp toàn bộ tri thức sống từ CSDL SQLite cho một phân hệ & ngăn xếp dự án:
      - `learned_playbooks`: danh sách lỗ hổng / chiến dịch cụ thể đã học (ưu tiên bài completed & trùng stack/version)
      - `dynamic_attack_rules`: các nhóm kỹ thuật tấn công thực sự xuất hiện trong các bài đã học
      - `learned_articles_count`: số bài đã hoàn thành AI phân tích
      - `markdown_sections`: khối Markdown sinh động để nhúng trực tiếp vào SKILL.md
    """
    detected_techs = list(detected_techs or [])
    runtime_versions = dict(runtime_versions or {})
    proj_lang_keys = detect_project_language_keys(detected_techs, runtime_versions)

    completed_rows: List[Dict[str, Any]] = []
    fallback_rows: List[Dict[str, Any]] = []
    ai_runs: List[Dict[str, Any]] = []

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
        title = r.get("title") or "Báo cáo CTI"
        content = r.get("content") or ""
        ai_sum, ai_model = _match_ai_run_summary(title, ai_runs)
        cves = list(dict.fromkeys(c.upper() for c in re.findall(r"\bCVE-\d{4}-\d{4,7}\b", title + " " + content, re.I)))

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
        brief = extract_article_exploit_brief(title, content, ai_sum)

        entry = {
            "article_id": r.get("article_id") or "",
            "title": title,
            "source": r.get("source_name") or "OSINT CTI",
            "date": str(r.get("sort_ts") or r.get("published_date") or "")[:10],
            "status": r.get("status") or "pending",
            "cves": cves[:5],
            "match_level": match_level,
            "match_detail": match_detail,
            "attack_patterns": [p["name"] for p in patterns],
            "mitre_ids": list(dict.fromkeys(p["mitre"] for p in patterns)),
            "brief": brief,
            "remediation": patterns[0]["remediation"] if patterns else "Đối chiếu mã nguồn liên quan, cập nhật phiên bản vá mới nhất và chạy scripts/verify_threat.py.",
            "ai_model": ai_model,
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

    enriched_entries.sort(
        key=lambda e: (
            2 if e["match_level"] == "EXACT_VERSION" else (1 if e["match_level"] == "STACK_ONLY" else 0),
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

    md_lines.append("## PHẦN 1: LUẬT KIỂM TOÁN MÃ NGUỒN TIẾN HÓA TỪ CÁC KỸ THUẬT TẤN CÔNG ĐÃ HỌC")
    md_lines.append("")
    if sorted_patterns:
        mode_note = (
            f"Tổng hợp động từ **{len(completed_rows)} bài báo đã được AI phân tích** (chỉ kích hoạt các luật tấn công thực sự xuất hiện trong kho CTI)."
            if completed_rows
            else f"Khởi tạo động từ **{len(source_rows)} bài báo mới nhất trong phân hệ `{scope_id}`** (tự động mở rộng thêm sau mỗi bài AI học xong)."
        )
        md_lines.append(f"> {mode_note}")
        md_lines.append("")

        for idx, agg in enumerate(sorted_patterns[:8], 1):
            p = agg["pattern"]
            sev_tag = (
                "ƯU TIÊN CAO - TRÙNG PHIÊN BẢN DỰ ÁN"
                if agg["has_exact_match"]
                else ("LIÊN QUAN TRỰC TIẾP STACK DỰ ÁN" if agg["has_stack_match"] else "PHÒNG NGỪA CHỦ ĐỘNG THEO PHÂN HỆ")
            )
            cve_part = f" • CVE tiêu biểu: `{', '.join(agg['cves'][:5])}`" if agg["cves"] else ""
            md_lines.append(f"### 1.{idx}. {p['name']} [{sev_tag}]")
            md_lines.append(f"- **MITRE ATT&CK:** `{p['mitre']}`")
            md_lines.append(f"- **Tần suất tri thức CTI:** Ghi nhận trong **{agg['article_count']} bài báo**{cve_part}")
            md_lines.append(f"- **Chiến dịch dẫn chứng:** {'; '.join(agg['sample_titles'][:3])}")

            sinks_map = p.get("sinks_by_lang") or {}
            chosen_langs = [lk for lk in proj_lang_keys if lk in sinks_map]
            if not chosen_langs:
                chosen_langs = list(sinks_map.keys())[:2]
            md_lines.append("- **Checklist AI Coding Agent bắt buộc rà soát trong mã nguồn:**")
            for lk in chosen_langs:
                for sink_tip in sinks_map.get(lk, []):
                    md_lines.append(f"  - [{lk.upper()}] {sink_tip}")
            md_lines.append(f"- **Hướng dẫn khắc phục chuẩn:** {p['remediation']}")
            md_lines.append("")
    else:
        md_lines.append("Chưa có bài báo phân tích trong kho SQLite. Hệ thống sẽ tự động bổ sung luật tấn công ngay sau bài đầu tiên hoàn tất.")
        md_lines.append("")

    md_lines.append("## PHẦN 2: HỒ SƠ LỖ HỔNG CVE & CHIẾN DỊCH TẤN CÔNG THỰC TẾ ĐÃ HỌC")
    md_lines.append("")
    if top_playbooks:
        for idx, pb in enumerate(top_playbooks, 1):
            if pb["match_level"] == "EXACT_VERSION":
                badge = f"[CẢNH BÁO ĐỎ - TRÙNG PHIÊN BẢN: {pb['match_detail']}]"
            elif pb["match_level"] == "STACK_ONLY":
                badge = f"[CẢNH BÁO VÀNG - LIÊN QUAN STACK: {pb['match_detail']}]"
            else:
                badge = "[TRI THỨC PHÂN HỆ]"

            st_label = "Đã AI thẩm định" if pb["status"] == "completed" else "Mới thu thập"
            cve_line = f"`{', '.join(pb['cves'])}`" if pb["cves"] else "`Chưa gắn mã CVE (Kỹ thuật/Chiến dịch mới)`"
            tech_line = ", ".join(pb["attack_patterns"]) if pb["attack_patterns"] else "Tấn công ứng dụng / hạ tầng"

            md_lines.append(f"### 2.{idx}. {pb['title']} {badge}")
            md_lines.append(f"- **Nguồn & Thời gian:** `{pb['source']}` ({pb['date'] or 'N/A'}) • Trạng thái: **{st_label}**")
            md_lines.append(f"- **Mã CVE liên quan:** {cve_line}")
            md_lines.append(f"- **Nhóm kỹ thuật khai thác:** {tech_line}")
            md_lines.append(f"- **Cơ chế tấn công & Ngữ cảnh thực tế:** {pb['brief']}")
            md_lines.append(f"- **Hành động rà soát cho AI Agent:** {pb['remediation']}")
            md_lines.append("")
    else:
        md_lines.append("Chưa có chiến dịch nào được nạp vào hồ sơ.")
        md_lines.append("")

    return {
        "learned_articles_count": len(completed_rows),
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
