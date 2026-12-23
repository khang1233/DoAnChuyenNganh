# DANH SÁCH 400 BÀI CTI & CVE MỚI NHẤT (100 BÀI / SCOPE) ĐỂ CHẤM TAY

- **Ngày quét:** 2026-12-23 18:49 (GMT+7)
- **Tổng số bài:** **400** bài duy nhất (đã chống trùng chéo nguồn trên 11 nguồn CTI & CVE)
- **Tệp dữ liệu gốc:** `cti_core/benchmark/articles_400_4scopes_2026.json`
- **Tệp mẫu điền đáp án:** `cti_core/benchmark/ground_truth_400_template.json`

## Tổng hợp phân bổ theo Scope

| Phân hệ Scope | Số bài | Các nguồn chính |
| :--- | :---: | :--- |
| `SCOPE_WEB` | **100** | GitHub Advisory (35), CISA US Gov (20), NVD NIST (14), TheHackerNews (11), OSV.dev (10), Exploit-DB (9), Kaspersky Securelist (1) |
| `SCOPE_NETWORK` | **100** | CISA US Gov (61), TheHackerNews (25), Kaspersky Securelist (6), NVD NIST (6), Exploit-DB (1), The DFIR Report (1) |
| `SCOPE_ENDPOINT` | **100** | TheHackerNews (30), The DFIR Report (25), NVD NIST (25), Kaspersky Securelist (12), CISA US Gov (8) |
| `SCOPE_HARDWARE` | **100** | NVD NIST (71), CISA US Gov (16), TheHackerNews (8), Kaspersky Securelist (3), Exploit-DB (2) |

## 8 trường cần trả lời khi chấm tay cho từng bài (khớp chuẩn `evaluate_50_articles.py`)

1. **`scope_verified`**: Ghi `TRUE` nếu phân hệ đúng, hoặc ghi lại Scope đúng (`SCOPE_WEB` / `SCOPE_NETWORK` / `SCOPE_ENDPOINT` / `SCOPE_HARDWARE`).
2. **`ips`**: Chỉ điền IP độc hại / C2 thật (không tính `8.8.8.8`, `1.1.1.1`, `192.168.x.x`, số version `25.1.4.434`).
3. **`domains`**: Chỉ điền tên miền độc hại / C2 / phishing thật (không tính `github.com`, `microsoft.com`, `images.contentstack.io`, CDN sạch).
4. **`urls`**: URL chứa mã độc, gate C2 hoặc PoC độc hại (nếu bài có nêu).
5. **`md5` / `sha256`**: Mã băm mẫu mã độc nguyên văn trong bài.
6. **`cves`**: Mã `CVE-YYYY-NNNN` trọng tâm của bài.
7. **`attack_behaviors`**: 2–4 hành vi tấn công / cơ chế lỗi chính.
8. **`annotator_notes`**: Ghi chú bẫy báo động giả (FP) hoặc phiên bản đã vá.

## SCOPE_WEB — Web, API & App Stack (100 bài)

| STT | Ngày | Nguồn | Tiêu đề bài báo / Khuyến cáo | Link gốc |
| :---: | :---: | :--- | :--- | :--- |
| 1 | 2026-12-22 | GitHub Advisory | [CVE-2026-59261] (npm) OpenClaw : Workspace dotenv files could override provider credentials | [Mở](https://github.com/advisories/GHSA-4pqj-3c56-5fqq) |
| 2 | 2026-12-22 | GitHub Advisory | [CVE-2026-100597] (npm) OpenClaw : OpenShell filesystem mutations could race path validation | [Mở](https://github.com/advisories/GHSA-crg9-c62w-j2p5) |
| 3 | 2026-12-22 | GitHub Advisory | [CVE-2026-100580] (npm) OpenClaw : Cron tool could accept mixed-case command payloads | [Mở](https://github.com/advisories/GHSA-8xxh-v4vc-qvm4) |
| 4 | 2026-12-22 | GitHub Advisory | [CVE-2026-100579] (npm) OpenClaw : message.action could trust spoofed requester provenance | [Mở](https://github.com/advisories/GHSA-4wvr-f35r-f8w4) |
| 5 | 2026-12-22 | GitHub Advisory | [CVE-2026-100570] (npm) OpenClaw: Workspace Cloud SDK arguments could execute code during Gmail setup | [Mở](https://github.com/advisories/GHSA-5mrc-77hj-xjxv) |
| 6 | 2026-12-22 | GitHub Advisory | [CVE-2026-150361] (pip) zeep: XML Signature Wrapping in WS-Security signature verification | [Mở](https://github.com/advisories/GHSA-26xg-pprf-xrpv) |
| 7 | 2026-12-22 | GitHub Advisory | [CVE-2026-145164] (npm) domutils: Nested feed items multiply media objects in getFeed() | [Mở](https://github.com/advisories/GHSA-67qx-9g9r-35qr) |
| 8 | 2026-12-22 | GitHub Advisory | [CVE-2026-86600] (npm) Snowflake drivers: Workload identity attestation generated before login host validation | [Mở](https://github.com/advisories/GHSA-q57w-g8rw-8595) |
| 9 | 2026-12-22 | GitHub Advisory | [CVE-2026-102343] (npm) chrome-devtools-axi: DNS rebinding against the unauthenticated local bridge yields full control of the user's Chrome session via arbitrary CDP commands | [Mở](https://github.com/advisories/GHSA-x439-jhfh-v9x2) |
| 10 | 2026-12-22 | GitHub Advisory | [CVE-2026-97386] (pip) AbstractIntegratedModule: Pickle loads Security Vulnerability in the P2P Layer | [Mở](https://github.com/advisories/GHSA-cj6c-8r52-wgg4) |
| 11 | 2026-12-22 | GitHub Advisory | [CVE-2026-85735] (pip) mcp-shell-server: Allowlisted `git` permits arbitrary command execution via unfiltered `git -c` config keys (core.fsmonitor, diff.external) | [Mở](https://github.com/advisories/GHSA-56qh-7rgp-wfgr) |
| 12 | 2026-12-22 | GitHub Advisory | [CVE-2026-63347] (pip) suricata-update: rule archive path traversal allows arbitrary file write | [Mở](https://github.com/advisories/GHSA-6v4p-4w5x-9fp2) |
| 13 | 2026-12-22 | GitHub Advisory | [CVE-2026-81874] (npm) KeyGuard Express has cross-tenant authorization bypass in org-scoped admin tokens | [Mở](https://github.com/advisories/GHSA-f3h5-h6ch-chp2) |
| 14 | 2026-12-22 | GitHub Advisory | [CVE-2026-145165] (npm) domutils: Many nodes from deeply nested or wide documents cause excessive CPU use in removeSubsets() | [Mở](https://github.com/advisories/GHSA-42h4-gpjh-8xhf) |
| 15 | 2026-12-22 | GitHub Advisory | [CVE-2026-150312] (pip) pypdf allows excessive memory use through crafted CMap entries | [Mở](https://github.com/advisories/GHSA-vxwm-8m4v-3m2w) |
| 16 | 2026-12-22 | GitHub Advisory | [CVE-2026-145650] (npm) pnpm v12 global-virtual-store escape: dependency manifest version path traversal writes files outside the store | [Mở](https://github.com/advisories/GHSA-jg5c-8mvg-5wph) |
| 17 | 2026-12-22 | GitHub Advisory | [CVE-2026-144776] (npm) es-toolkit `compat` `template` compiles attacker-controlled options into executable source (three injection sites) | [Mở](https://github.com/advisories/GHSA-mc5p-3gj7-h877) |
| 18 | 2026-12-22 | GitHub Advisory | [CVE-2026-141323] (npm) better-auth: Phone numbers can be claimed before they are verified | [Mở](https://github.com/advisories/GHSA-q747-mqgr-4gh7) |
| 19 | 2026-12-22 | GitHub Advisory | [CVE-2026-139876] (npm) axios: Prototype-polluted unsubscribe causes an uncaught exception in fetch signal cleanup | [Mở](https://github.com/advisories/GHSA-6746-99mh-37fc) |
| 20 | 2026-12-22 | GitHub Advisory | [CVE-2026-137952] (pip) svglib: Unbounded Recursive Fragment Expansion and Exponential DoS via Internal <image href="#..."> Vector References in SvgRenderer.renderNode() | [Mở](https://github.com/advisories/GHSA-cmj4-5g24-pp37) |
| 21 | 2026-12-22 | GitHub Advisory | [CVE-2026-93606] (npm) vm2 host Promise species handling allows sandbox escape | [Mở](https://github.com/advisories/GHSA-6454-5x88-m6jw) |
| 22 | 2026-12-22 | GitHub Advisory | [CVE-2026-93603] (npm) vm2: Sandbox escape to host RCE via nullish this-receiver on non-strict host function | [Mở](https://github.com/advisories/GHSA-j89j-5m6r-cr2q) |
| 23 | 2026-12-21 | GitHub Advisory | [CVE-2026-149205] (pip) numcodecs: Arbitrary code execution when decoding data with the Pickle codec | [Mở](https://github.com/advisories/GHSA-jqc8-qjfv-5m6r) |
| 24 | 2026-12-21 | GitHub Advisory | [CVE-2026-134164] (npm) probe-image-size EXIF sub-IFD fan-out blocks the event loop (9.6 KB JPEG, 23 s) | [Mở](https://github.com/advisories/GHSA-gvwc-5hr5-44p8) |
| 25 | 2026-12-21 | GitHub Advisory | [CVE-2026-139877] (npm) mysql2: SQL injection under the server's NO_BACKSLASH_ESCAPES SQL mode | [Mở](https://github.com/advisories/GHSA-f763-mv98-7rv9) |
| 26 | 2026-12-18 | GitHub Advisory | [CVE-2026-34583] (npm) TerriaJS Server allows server-side request forgery through incomplete reserved IP filtering | [Mở](https://github.com/advisories/GHSA-r86g-382c-jjp2) |
| 27 | 2026-12-18 | GitHub Advisory | [GHSA-5948-5q78-cvg6] (pip) pretalx: Stored Cross-Site Scripting in Organiser Backend | [Mở](https://github.com/advisories/GHSA-5948-5q78-cvg6) |
| 28 | 2026-12-17 | GitHub Advisory | [CVE-2026-143945] (npm) Node.js: V8's JSON parser has a use-after-free | [Mở](https://github.com/advisories/GHSA-x786-6gw9-p85p) |
| 29 | 2026-12-17 | TheHackerNews | To Me, My PHP Admins! Get Ready for a Critical Security Release Coming December 17 | [Mở](http://thehackernews.com/2026/12/to-me-my-php-admins-get-ready-for.html) |
| 30 | 2026-12-16 | TheHackerNews | Hackers Breach Julia Programming Language CI Systems, Steal AWS Keys and PyPI Tokens | [Mở](http://thehackernews.com/2026/12/hackers-breach-julia-programming.html) |
| 31 | 2026-12-16 | GitHub Advisory | [CVE-2026-133968] (pip) MONAILabel: Path traversal in datastore upload endpoints allows arbitrary file write | [Mở](https://github.com/advisories/GHSA-qc22-rmgc-vg94) |
| 32 | 2026-12-16 | GitHub Advisory | [CVE-2026-59719] (pip) vllm: Oversized images can exhaust server memory and disrupt service | [Mở](https://github.com/advisories/GHSA-v267-gpq6-pvhv) |
| 33 | 2026-12-16 | GitHub Advisory | [CVE-2026-140097] (npm) Vite: Network-exposed development server permits remote code execution | [Mở](https://github.com/advisories/GHSA-p4f5-76q4-ffq7) |
| 34 | 2026-12-16 | CISA US Gov | [CVE-2024-38474] Apache HTTP Server — Apache HTTP Server Improper Encoding or Escaping of Output Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2024-38474) |
| 35 | 2026-12-16 | CISA US Gov | [CVE-2025-29927] Vercel Next.js — Vercel Next.js Improper Authorization Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2025-29927) |
| 36 | 2026-12-16 | CISA US Gov | [CVE-2025-4123] Grafana Grafana — Grafana Cross-Site Scripting and Open Redirect Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2025-4123) |
| 37 | 2026-12-16 | CISA US Gov | [CVE-2025-46337] ADOdb ADOdb — ADOdb SQL Injection Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2025-46337) |
| 38 | 2026-12-16 | CISA US Gov | [CVE-2023-45648] Apache Tomcat — Apache Tomcat Improper Input Validation Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2023-45648) |
| 39 | 2026-12-15 | GitHub Advisory | [CVE-2026-69154] (npm) Coder VS Code extension allowed workspace settings to trigger command execution | [Mở](https://github.com/advisories/GHSA-9q2g-22gh-hmgg) |
| 40 | 2026-12-14 | GitHub Advisory | [CVE-2026-150442] (npm) tedious: Infinite Loop in OutgoingMessageStream via ENVCHANGE PACKET_SIZE | [Mở](https://github.com/advisories/GHSA-2mw9-3rwf-qwcg) |
| 41 | 2026-12-14 | GitHub Advisory | [CVE-2026-150447] (npm) parse-nested-form-data vulnerable to denial of service via large array indices | [Mở](https://github.com/advisories/GHSA-27g4-8gfp-mm2j) |
| 42 | 2026-12-14 | TheHackerNews | Attackers Exploit Critical Vite Bug to Plant Backdoor Targeting Claude Code and Codex | [Mở](http://thehackernews.com/2026/12/attackers-exploit-critical-vite-bug-to.html) |
| 43 | 2026-12-12 | GitHub Advisory | [GHSA-qw8j-4xj7-6f28] (npm) convex: DNS rebinding can execute code on a developer’s computer in anonymous mode | [Mở](https://github.com/advisories/GHSA-qw8j-4xj7-6f28) |
| 44 | 2026-12-11 | TheHackerNews | Hackers Exploit Critical Vite Flaw to Deploy Havoc via Shellcode Hidden in Battery Chemistry Data | [Mở](http://thehackernews.com/2026/12/hackers-exploit-critical-vite-flaw-to.html) |
| 45 | 2026-12-11 | TheHackerNews | Python Library With 238 Million Monthly Downloads Has Unpatched Code Execution Flaws | [Mở](http://thehackernews.com/2026/12/python-library-with-238-million-monthly.html) |
| 46 | 2026-12-07 | TheHackerNews | Apache Warns of Critical 9.8-Rated Submarine Vulnerability With No Patch Planned | [Mở](http://thehackernews.com/2026/12/apache-warns-of-critical-98-rated.html) |
| 47 | 2026-12-02 | TheHackerNews | New Django4Shell Vulnerability Enables Django RCE via GeoDjango Form Validation | [Mở](http://thehackernews.com/2026/12/new-django4shell-vulnerability-enables.html) |
| 48 | 2026-11-24 | CISA US Gov | [CVE-2026-131914] Idunno AntiCsrf — Idunno AntiCsrf Deserialization of Untrusted Data Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-131914) |
| 49 | 2026-11-23 | CISA US Gov | [CVE-2026-134624] N-able MailAssure — N-able MailAssure (SpamExperts) Server-Side Request Forgery (SSRF) Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-134624) |
| 50 | 2026-11-20 | CISA US Gov | [CVE-2026-129448] Apache Roller — Apache Roller Deserialization of Untrusted Data Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-129448) |
| 51 | 2026-11-19 | TheHackerNews | phpAfterShell Explained: How Hackers Could Turn a PHP Session Flaw Into Code Execution | [Mở](http://thehackernews.com/2026/11/phpaftershell-explained-how-hackers.html) |
| 52 | 2026-11-19 | TheHackerNews | Ruby Ships Fixes for 7 Flaws, Including Critical Ruby2Shell, Said to Hit Default Rails Apps Pre-Auth | [Mở](http://thehackernews.com/2026/11/ruby-releases-fixes-for-7-regex-and.html) |
| 53 | 2026-11-19 | TheHackerNews | PHP Warns of Critical Security Flaws Affecting All Supported Versions, Fixes Coming November 19 | [Mở](http://thehackernews.com/2026/11/php-warns-of-critical-security-flaws.html) |
| 54 | 2026-11-18 | CISA US Gov | [CVE-2026-40217] BerriAI LiteLLM — BerriAI LiteLLM Unprotected Alternate Channel Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-40217) |
| 55 | 2026-11-18 | CISA US Gov | [CVE-2026-90436] Apache Axis — Apache Axis Unsafe Reflection Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-90436) |
| 56 | 2026-11-17 | NVD NIST | [CVE-2026-118497] The affected products do not sufficiently validate CODESYS Automation Server TLS certificates when a user starts the cer | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-118497) |
| 57 | 2026-11-17 | NVD NIST | [CVE-2026-120387] An improper JWT signature verification vulnerability in CIRCUTOR PowerStudio SCADA WAVE desktop version allows an unauth | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-120387) |
| 58 | 2026-11-17 | CISA US Gov | [CVE-2026-115731] Perforce Puppet Enterprise — Perforce Puppet Enterprise Deserialization of Untrusted Data Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-115731) |
| 59 | 2026-11-16 | OSV.dev | [CVE-2026-128125] aiohttp@3.9.0 (PyPI) — AIOHTTP: Unbounded cookie storage in client CookieJar | [Mở](https://osv.dev/vulnerability/GHSA-5pv8-vvhc-h7jv) |
| 60 | 2026-11-16 | OSV.dev | [CVE-2026-128127] aiohttp@3.9.0 (PyPI) — AIOHTTP: Base64 multipart parts bypass client_max_size | [Mở](https://osv.dev/vulnerability/GHSA-24c4-3p7v-29cm) |
| 61 | 2026-11-16 | OSV.dev | [CVE-2026-128128] aiohttp@3.9.0 (PyPI) — AIOHTTP: WebSocket max_msg_size bypass via integer overflow | [Mở](https://osv.dev/vulnerability/GHSA-3rp8-rxj8-mvjw) |
| 62 | 2026-11-16 | OSV.dev | [CVE-2026-128130] aiohttp@3.9.0 (PyPI) — AIOHTTP: Pure-Python parser request replay and buffer growth behind a declined upgrade | [Mở](https://osv.dev/vulnerability/GHSA-28qf-cpwq-vmc2) |
| 63 | 2026-11-16 | OSV.dev | [CVE-2026-128132] aiohttp@3.9.0 (PyPI) — AIOHTTP: WebSocket receive queue limits bypassed by small or compressed messages | [Mở](https://osv.dev/vulnerability/GHSA-5rmc-48h2-hvcm) |
| 64 | 2026-11-10 | TheHackerNews | Attackers Exploit AhsayCBS Flaws to Deploy Sandbox-Evading Python Backdoor | [Mở](http://thehackernews.com/2026/11/attackers-exploit-ahsaycbs-flaws-to.html) |
| 65 | 2026-10-26 | CISA US Gov | [CVE-2026-109619] PHP Group PHP — PHP Stale Internal Request-State Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-109619) |
| 66 | 2026-10-23 | CISA US Gov | [CVE-2026-114625] Arista VeloCloud Orchestrator — Arista VeloCloud Orchestrator SQL Injection Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-114625) |
| 67 | 2026-10-22 | Exploit-DB | [remote] PHP > 5.4 - 'PHP2Shell' Remote Code Execution (RCE) | [Mở](https://www.exploit-db.com/exploits/52704) |
| 68 | 2026-10-21 | Kaspersky Securelist | Critical RCE vulnerabilities in PHP (CVE-2026-109618, CVE-2026-109619) | [Mở](https://securelist.com/tr/php2shell-critical-vulnerabilities-in-php/121596/) |
| 69 | 2026-10-21 | NVD NIST | [CVE-2026-59562] Missing authentication for critical function vulnerability in Apache IoTDB | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-59562) |
| 70 | 2026-10-21 | NVD NIST | [CVE-2026-41114] Uncontrolled Resource Consumption vulnerability in Apache IoTDB JDBC driver | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-41114) |
| 71 | 2026-10-21 | NVD NIST | [CVE-2026-58663] An authentication bypass vulnerability exists in Apache IoTDB's Thrift RPC service



This issue affects Apache IoTDB: f | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-58663) |
| 72 | 2026-10-21 | Exploit-DB | [webapps] Automotive Shop Management System 1.0 - SQL Injection (SQLi) | [Mở](https://www.exploit-db.com/exploits/52697) |
| 73 | 2026-10-21 | Exploit-DB | [webapps] GUnet Open eClass 3.15 - Remote Code Execution (RCE) | [Mở](https://www.exploit-db.com/exploits/52698) |
| 74 | 2026-10-20 | OSV.dev | [CVE-2026-111065] aiohttp@3.9.0 (PyPI) — AIOHTTP: Connector pool exhaustion via Max-Age overflow | [Mở](https://osv.dev/vulnerability/GHSA-6cjc-53gc-5rqm) |
| 75 | 2026-10-20 | OSV.dev | [CVE-2026-111066] aiohttp@3.9.0 (PyPI) — AIOHTTP: File descriptor exhaustion in multipart requests | [Mở](https://osv.dev/vulnerability/GHSA-9xw5-w5jj-pvcg) |
| 76 | 2026-10-20 | CISA US Gov | [CVE-2026-96655] Plex Media Server — Plex Media Server Server-Side Request Forgery (SSRF) Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-96655) |
| 77 | 2026-10-20 | CISA US Gov | [CVE-2026-96652] Plex Media Server — Plex Media Server Server-Side Request Forgery (SSRF) Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-96652) |
| 78 | 2026-10-19 | OSV.dev | [CVE-2026-111064] aiohttp@3.9.0 (PyPI) — aiohttp server lacks an initial request/header timeout | [Mở](https://osv.dev/vulnerability/GHSA-5wr8-gcqf-gqf3) |
| 79 | 2026-10-19 | OSV.dev | [CVE-2026-111063] aiohttp@3.9.0 (PyPI) — AIOHTTP: Secure attribute not enforced for shared cookie | [Mở](https://osv.dev/vulnerability/GHSA-494j-54xm-rwp3) |
| 80 | 2026-10-19 | OSV.dev | [CVE-2026-123817] aiohttp@3.9.0 (PyPI) — aiohttp: Multiple instances of excessive or unbounded memory/CPU use | [Mở](https://osv.dev/vulnerability/GHSA-2g87-pp6c-29x5) |
| 81 | 2026-10-08 | CISA US Gov | [CVE-2016-3081] Apache Struts — Apache Struts Command Injection Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2016-3081) |
| 82 | 2026-10-01 | Exploit-DB | [webapps] Krayin CRM 2.2.4 - Insecure Direct Object Reference (IDOR) | [Mở](https://www.exploit-db.com/exploits/52687) |
| 83 | 2026-10-01 | Exploit-DB | [webapps] InvoicePlane 1.7.1 - Remote Code Execution (RCE) | [Mở](https://www.exploit-db.com/exploits/52685) |
| 84 | 2026-09-30 | NVD NIST | [CVE-2026-102511] Improper Verification of Source of a Communication Channel in the ADS discovery of the Go implementation of Apache PLC4X | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-102511) |
| 85 | 2026-09-30 | NVD NIST | [CVE-2026-102508] Improper Verification of Cryptographic Signature and Improper Certificate Validation in the OPC UA driver of Apache PLC4 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-102508) |
| 86 | 2026-09-17 | NVD NIST | [CVE-2026-92943] Improper validation of certificate with host mismatch in the MQTT client TLS connection layer in AWS IoT Device SDK for | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-92943) |
| 87 | 2026-09-11 | Exploit-DB | [remote] ILIAS < 9.22 / 10.0 < 10.10 / 11.0 < 11.3 - 'Shibboleth' Unauthenticated PHP Object Injection / Remote Code Execution (RCE) | [Mở](https://www.exploit-db.com/exploits/52682) |
| 88 | 2026-09-10 | NVD NIST | [CVE-2026-88877] Traefik is a HTTP reverse proxy and load balancer | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-88877) |
| 89 | 2026-09-10 | NVD NIST | [CVE-2026-9163] Improper neutralization of special elements used in an SQL command ('SQL injection') vulnerability in GIS Informatics Gi | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-9163) |
| 90 | 2026-09-08 | NVD NIST | [CVE-2026-53933] Maravel, a PHP framework oriented towards dependency injection, prior to version 10 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-53933) |
| 91 | 2026-09-08 | NVD NIST | [CVE-2026-78623] The Okta Access Gateway does not sanitize SAML assertion values before interpolating them into database queries in the a | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-78623) |
| 92 | 2026-09-08 | NVD NIST | [CVE-2026-77098] Private Metrics Server contained an SQL injection condition affecting database operations | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-77098) |
| 93 | 2026-09-08 | NVD NIST | [CVE-2026-77092] Content Extractor contained a deserialization of untrusted data issue affecting privilege management | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-77092) |
| 94 | 2026-09-03 | Exploit-DB | [webapps] Metabase 0.61.0 - Authenticated Remote Code Execution (RCE) | [Mở](https://www.exploit-db.com/exploits/52680) |
| 95 | 2026-09-02 | Exploit-DB | [webapps] Langflow 1.10.0 - '/api/v1/validate/code' Unauthenticated Remote Code Execution (RCE) | [Mở](https://www.exploit-db.com/exploits/52675) |
| 96 | 2026-09-02 | Exploit-DB | [webapps] Ghost_CMS 6.19.0 - Remote Code Execution (RCE) (Metasploit) | [Mở](https://www.exploit-db.com/exploits/52676) |
| 97 | 2026-09-02 | CISA US Gov | [CVE-2026-48710] Kludex Starlette — Kludex Starlette HTTP Request/Response Smuggling Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-48710) |
| 98 | 2026-09-02 | CISA US Gov | [CVE-2026-59822] BerriAI LiteLLM — BerriAI LiteLLM Improper Authentication Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-59822) |
| 99 | 2026-09-02 | CISA US Gov | [CVE-2026-9586] Sangoma Switchvox — Sangoma Switchvox SQL Injection Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-9586) |
| 100 | 2026-08-26 | CISA US Gov | [CVE-2021-23758] Ajax.NET Professional Ajax.NET Professional — Ajax.NET Professional Deserialization of Untrusted Data Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2021-23758) |

## SCOPE_NETWORK — Mạng, Tầng biên & C2 (100 bài)

| STT | Ngày | Nguồn | Tiêu đề bài báo / Khuyến cáo | Link gốc |
| :---: | :---: | :--- | :--- | :--- |
| 101 | 2026-12-23 | TheHackerNews | Scylla Attacker Got Back In Using Stolen Credentials ScyllaDB Had Already Deleted From Jenkins | [Mở](http://thehackernews.com/2026/12/scylla-attacker-got-back-in-using.html) |
| 102 | 2026-12-22 | CISA US Gov | [CVE-2026-138442] ServiceNow ServiceNow AI Platform — ServiceNow AI Platform Unsafe Reflection Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-138442) |
| 103 | 2026-12-18 | TheHackerNews | SonicWall Warns of Suspected Exploitation Attempts Targeting Critical SMA 1000 Vulnerability | [Mở](http://thehackernews.com/2026/12/sonicwall-warns-of-suspected.html) |
| 104 | 2026-12-18 | CISA US Gov | [CVE-2026-146888] Mitel MiCollab — Mitel MiCollab OS Command Injection Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-146888) |
| 105 | 2026-12-18 | CISA US Gov | [CVE-2026-146879] Mitel MiCollab — Mitel MiCollab Use of Hard-coded Credentials Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-146879) |
| 106 | 2026-12-18 | CISA US Gov | [CVE-2026-146868] Mitel MiCollab and MiVoice — Mitel MiCollab and MiVoice Unrestricted Upload of File with Dangerous Type Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-146868) |
| 107 | 2026-12-18 | CISA US Gov | [CVE-2026-146859] Mitel MiCollab — Mitel MiCollab OS Command Injection Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-146859) |
| 108 | 2026-12-18 | CISA US Gov | [CVE-2026-146857] Mitel MiCollab — Mitel MiCollab SQL Injection Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-146857) |
| 109 | 2026-12-18 | CISA US Gov | [CVE-2026-155117] Mitel MiCollab — Mitel MiCollab Untrusted Search Path Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-155117) |
| 110 | 2026-12-18 | CISA US Gov | [CVE-2026-155111] Mitel MiCollab — Mitel MiCollab Initialization of a Resource with an Insecure Default Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-155111) |
| 111 | 2026-12-18 | CISA US Gov | [CVE-2026-155112] Mitel MiCollab — Mitel MiCollab OS Command Injection Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-155112) |
| 112 | 2026-12-17 | TheHackerNews | Drupal Warns of Actively Exploited Critical JSON:API Flaw That Can Expose Restricted Data | [Mở](http://thehackernews.com/2026/12/drupal-warns-of-actively-exploited.html) |
| 113 | 2026-12-17 | TheHackerNews | Hackers Exploit Critical FortiWeb Flaw to Plant Admin Backdoors that Survive Patching | [Mở](http://thehackernews.com/2026/12/hackers-exploit-critical-fortiweb-flaw.html) |
| 114 | 2026-12-17 | TheHackerNews | Cisco Discloses Actively Exploited CVSS 10.0 VPN RCE Flaw in ASA and FTD Firewalls | [Mở](http://thehackernews.com/2026/12/cisco-discloses-actively-exploited-cvss.html) |
| 115 | 2026-12-17 | CISA US Gov | [CVE-2026-151754] Barracuda Networks Email Security Gateway (ESG) — Barracuda Email Security Gateway OS Command Injection Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-151754) |
| 116 | 2026-12-17 | CISA US Gov | [CVE-2026-154269] Drupal Core — Drupal Core Missing Authorization Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-154269) |
| 117 | 2026-12-16 | CISA US Gov | [CVE-2026-41225] F5 BIG-IP — F5 BIG-IP Incorrect Use of Privileged APIs Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-41225) |
| 118 | 2026-12-16 | CISA US Gov | [CVE-2026-142383] Fortinet FortiWeb — Fortinet FortiWeb Path Traversal Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-142383) |
| 119 | 2026-12-16 | CISA US Gov | [CVE-2026-131524] Cisco Secure Firewall Adaptive Security Appliance (ASA) Software and Secure Firewall Threat Defense (FTD) Software — Cisco Secure Firewall Adaptive Security Appliance (ASA) Software and Secure Firewall Threat Defense (FTD) Software Heap-based Buffer Overflow Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-131524) |
| 120 | 2026-12-15 | CISA US Gov | [CVE-2026-123903] Broadcom VMware vCenter Server — Broadcom VMware vCenter Server Improper Authentication Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-123903) |
| 121 | 2026-12-14 | TheHackerNews | Etherscan Says Attackers Exploited ASP.NET and IIS Flaws to Breach Some Servers | [Mở](http://thehackernews.com/2026/12/etherscan-says-attackers-exploited.html) |
| 122 | 2026-12-12 | TheHackerNews | NemesIIS Hackers Use ARTEX AI to Hunt for ASP.NET Keys That Could Preserve Post-Patch Access | [Mở](http://thehackernews.com/2026/12/nemesiis-hackers-use-artex-ai-to-hunt.html) |
| 123 | 2026-12-11 | TheHackerNews | GitLab Quietly Shipped Hidden Instructions for AI Agents, Pointing Them to a File It Controls | [Mở](http://thehackernews.com/2026/12/gitlab-quietly-shipped-hidden.html) |
| 124 | 2026-12-11 | TheHackerNews | Critical Fortinet Flaw Allowing Unauthenticated Code Execution Under Active Exploitation | [Mở](http://thehackernews.com/2026/12/critical-fortinet-flaw-allowing.html) |
| 125 | 2026-12-10 | TheHackerNews | Critical ASP.NET NemesIIS Flaw Under Mass Exploitation, Impacting Over 2,200 Hosts | [Mở](http://thehackernews.com/2026/12/critical-aspnet-nemesiis-flaw-under.html) |
| 126 | 2026-12-10 | Kaspersky Securelist | Critical RCE vulnerability in Microsoft IIS ASP.NET (CVE-2026-142748) | [Mở](https://securelist.com/tr/cve-2026-142748-nemesiis/122238/) |
| 127 | 2026-12-10 | TheHackerNews | F5 Warns of Two Actively Exploited Flaws, Including Critical BIG-IP RCE Vulnerability | [Mở](http://thehackernews.com/2026/12/f5-warns-of-two-actively-exploited.html) |
| 128 | 2026-12-10 | CISA US Gov | [CVE-2026-147577] Fortinet FortiAnalyzer and FortiManager — Fortinet FortiAnalyzer and FortiManager Improper Authentication Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-147577) |
| 129 | 2026-12-09 | TheHackerNews | Critical ASP.NET NemesIIS Flaw Draws Exploitation Attempts Just Hours After Disclosure | [Mở](http://thehackernews.com/2026/12/critical-aspnet-nemesiis-flaw-draws.html) |
| 130 | 2026-12-09 | TheHackerNews | Ivanti, SAP, and WatchGuard Patch Critical Flaws, Including Three CVSS 10.0 Bugs Requiring No Login | [Mở](http://thehackernews.com/2026/12/ivanti-sap-and-watchguard-patch.html) |
| 131 | 2026-12-09 | CISA US Gov | [CVE-2026-145717] F5 BIG-IP APM — F5 BIG-IP APM Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection') Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-145717) |
| 132 | 2026-12-09 | CISA US Gov | [CVE-2026-144435] F5 AI Guardrails and Red Team — F5 AI Guardrails and Red Team Server-Side Request Forgery Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-144435) |
| 133 | 2026-12-09 | CISA US Gov | [CVE-2026-131530] Cisco Secure Email Gateway — Cisco Secure Email Gateway Improper Neutralization of Directives in Dynamically Evaluated Code Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-131530) |
| 134 | 2026-12-04 | CISA US Gov | [CVE-2026-139934] Microsoft Azure API Management (APIM) — Microsoft Azure API Management Incorrect Authorization Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-139934) |
| 135 | 2026-12-03 | TheHackerNews | Critical vBulletin Flaw Gets Public Exploit for Unauthenticated Remote Code Execution | [Mở](http://thehackernews.com/2026/12/critical-vbulletin-flaw-gets-public.html) |
| 136 | 2026-11-30 | TheHackerNews | GreedyRat Botnet Turns Hijacked Android TV Boxes Into Cash via Legitimate Bandwidth-Sharing Apps | [Mở](http://thehackernews.com/2026/11/greedyrat-botnet-turns-hijacked-android.html) |
| 137 | 2026-11-30 | CISA US Gov | [CVE-2026-125160] TYPO3 TYPO3 CMS — TYPO3 CMS Information Disclosure Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-125160) |
| 138 | 2026-11-30 | CISA US Gov | [CVE-2026-61500] Rejetto HTTP File Server (HFS) — Rejetto HTTP File Server (HFS) Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG) Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-61500) |
| 139 | 2026-11-27 | CISA US Gov | [CVE-2026-136716] Drupal Core — Drupal Core Improper Check for Unusual or Exceptional Conditions Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-136716) |
| 140 | 2026-11-26 | TheHackerNews | Drupal Warns of New Highly Critical Site Takeover Vulnerability Under Active Exploitation | [Mở](http://thehackernews.com/2026/11/drupal-warns-of-new-highly-critical.html) |
| 141 | 2026-11-26 | TheHackerNews | Hackers Exploit 10 Vulnerabilities Across Mitel, Juniper, Vates, and Danfoss Products | [Mở](http://thehackernews.com/2026/11/hackers-exploit-10-vulnerabilities.html) |
| 142 | 2026-11-25 | TheHackerNews | Drupal Fail2Install Exploit Details Emerge as Critical RCE Flaw Faces Active Exploitation | [Mở](http://thehackernews.com/2026/11/drupal-fail2install-exploit-details.html) |
| 143 | 2026-11-25 | CISA US Gov | [CVE-2026-103406] Hewlett Packard Enterprise (HPE) Juniper Session Smart Conductor and Session Smart Router — Hewlett Packard Enterprise (HPE) Juniper Session Smart Conductor and Session Smart Router OS Command Injection Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-103406) |
| 144 | 2026-11-25 | CISA US Gov | [CVE-2026-133324] Mitel MiCollab — Mitel MiCollab Not Failing Securely Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-133324) |
| 145 | 2026-11-25 | CISA US Gov | [CVE-2026-133275] Mitel MiCollab — Mitel MiCollab Unrestricted Upload of File with Dangerous Type Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-133275) |
| 146 | 2026-11-25 | CISA US Gov | [CVE-2026-133311] Mitel MiCollab — Mitel MiCollab Weak Authentication Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-133311) |
| 147 | 2026-11-25 | CISA US Gov | [CVE-2026-133303] Mitel MiCollab — Mitel MiCollab XML Injection Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-133303) |
| 148 | 2026-11-25 | CISA US Gov | [CVE-2026-133323] Mitel MiCollab — Mitel MiCollab OS Command Injection Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-133323) |
| 149 | 2026-11-24 | TheHackerNews | OpenAI and Cisco Unveil AI-Assisted Linux Security Tool to Block Exploits Before Patching | [Mở](http://thehackernews.com/2026/11/openai-and-cisco-unveil-ai-assisted.html) |
| 150 | 2026-11-24 | CISA US Gov | [CVE-2026-132165] Drupal Core — Drupal Core Remote Code Execution Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-132165) |
| 151 | 2026-11-23 | TheHackerNews | ⚡ Weekly Recap: VMware 0-Day, Java4Shell, NGINX2Root, Ruby2Shell, and a Whole Lot of Shell Trouble | [Mở](http://thehackernews.com/2026/11/weekly-recap-vmware-0-day-java4shell.html) |
| 152 | 2026-11-21 | TheHackerNews | Hackers Exploit Critical VMware, Cisco, and Apache Flaws as Espionage Attacks Emerge | [Mở](http://thehackernews.com/2026/11/hackers-exploit-critical-vmware-cisco.html) |
| 153 | 2026-11-20 | CISA US Gov | [CVE-2026-76466] Cisco Expressway Series — Cisco Expressway Series Use of Hard-coded Credentials Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-76466) |
| 154 | 2026-11-20 | CISA US Gov | [CVE-2026-123890] Broadcom VMware vCenter — VMWare vCenter Authentication Bypass Using an Alternate Path or Channel Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-123890) |
| 155 | 2026-11-20 | CISA US Gov | [CVE-2025-42884] SAP NetWeaver — SAP NetWeaver Improper Neutralization of Special Elements in Data Query Logic Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2025-42884) |
| 156 | 2026-11-19 | TheHackerNews | Everything Is a Web Application, Including Your Firewall | [Mở](http://thehackernews.com/2026/11/everything-is-web-application-including.html) |
| 157 | 2026-11-17 | TheHackerNews | New GitDoor and GraphDoor Backdoors Turn GitHub and SharePoint Into Covert C2 Channels | [Mở](http://thehackernews.com/2026/11/new-gitdoor-and-graphdoor-backdoors.html) |
| 158 | 2026-11-13 | CISA US Gov | [CVE-2026-123039] Check Point Multiple Products — Check Point Multiple Products Incorrect Permission Assignment for Critical Resource Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-123039) |
| 159 | 2026-11-10 | TheHackerNews | Beyond the Alert: The Case for Rich Network Data | [Mở](http://thehackernews.com/2026/11/beyond-alert-case-for-rich-network-data.html) |
| 160 | 2026-11-10 | TheHackerNews | Russian Turla Hackers Use New Cereal Malware to Steal Emails From Government Exchange Servers | [Mở](http://thehackernews.com/2026/11/russian-turla-hackers-use-new-cereal.html) |
| 161 | 2026-11-10 | CISA US Gov | [CVE-2026-116606] Barracuda Networks Barracuda Email Security Gateway (ESG) — Barracuda Networks Email Security Gateway (ESG) Authentication Bypass Using an Alternate Path or Channel Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-116606) |
| 162 | 2026-11-10 | CISA US Gov | [CVE-2026-20320] Cisco BroadWorks — Cisco BroadWorks Improper Restriction of XML External Entity Reference Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-20320) |
| 163 | 2026-11-10 | CISA US Gov | [CVE-2026-111560] Barracuda Networks Multiple Products — Barracuda Networks Multiple Products OS Command Injection Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-111560) |
| 164 | 2026-11-06 | CISA US Gov | [CVE-2026-19868] SonicWall SonicOS SSLVPN — SonicWall SonicOS SSLVPN Use of Single-factor Authentication Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-19868) |
| 165 | 2026-11-05 | Kaspersky Securelist | The SOC Files 5: Ghost in the pipeline, or a fileless SharePoint breach by Storm-2603 | [Mở](https://securelist.com/storm-2603-fileless-toolshell-attack/121467/) |
| 166 | 2026-11-03 | CISA US Gov | [CVE-2026-119977] WordPress WordPress Core — WordPress WordPress Core Time-of-check Time-of-use (TOCTOU) Race Condition Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-119977) |
| 167 | 2026-10-30 | CISA US Gov | [CVE-2026-118527] Ivanti Connect Secure — Ivanti Connect Secure Generation of Predictable Numbers or Identifiers Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-118527) |
| 168 | 2026-10-30 | CISA US Gov | [CVE-2026-111357] Ivanti Connect Secure — Ivanti Connect Secure Missing Authentication for Critical Function Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-111357) |
| 169 | 2026-10-29 | CISA US Gov | [CVE-2026-97229] GitLab Community Edition and Enterprise Edition — GitLab Community Edition and Enterprise Edition Integer Overflow or Wraparound Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-97229) |
| 170 | 2026-10-29 | CISA US Gov | [CVE-2026-76418] Cisco Secure Firewall ASA Software and Cisco Secure FTD Software — Cisco Secure Firewall ASA Software and Cisco Secure FTD Software Unchecked Return Value to NULL Pointer Dereference Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-76418) |
| 171 | 2026-10-27 | Kaspersky Securelist | An insecure neighbor: how a vulnerability chain led to an isolation bypass in cloud infrastructure | [Mở](https://securelist.com/cloud-infrastructure-isolation-bypass/121609/) |
| 172 | 2026-10-27 | CISA US Gov | [CVE-2026-48356] Adobe Commerce and Magento — Adobe Commerce and Magento Unrestricted Upload of File with Dangerous Type Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-48356) |
| 173 | 2026-10-16 | CISA US Gov | [CVE-2026-102764] BeyondTrust Remote Support — BeyondTrust Remote Support Authentication Bypass by Spoofing Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-102764) |
| 174 | 2026-10-16 | CISA US Gov | [CVE-2025-61624] Fortinet Multiple Products — Fortinet Multiple Products Path Traversal Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2025-61624) |
| 175 | 2026-10-14 | CISA US Gov | [CVE-2026-76519] Cisco Secure Email Gateway — Cisco Secure Email Gateway Relative Path Traversal Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-76519) |
| 176 | 2026-10-14 | CISA US Gov | [CVE-2026-0322] Palo Alto Networks PAN-OS — Palo Alto Networks PAN-OS Code Injection Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-0322) |
| 177 | 2026-10-13 | CISA US Gov | [CVE-2026-104935] Ivanti Connect Secure — Ivanti Connect Secure Authentication Bypass by Spoofing Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-104935) |
| 178 | 2026-10-04 | CISA US Gov | [CVE-2026-88779] Citrix NetScaler — Citrix NetScaler Improper Restriction of Operations within the Bounds of a Memory Buffer Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-88779) |
| 179 | 2026-10-01 | Exploit-DB | [webapps] WordPress 7.0.2 - Path Travesal | [Mở](https://www.exploit-db.com/exploits/52690) |
| 180 | 2026-10-01 | CISA US Gov | [CVE-2026-104286] Fortinet FortiMail — Fortinet FortiMail Path Traversal Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-104286) |
| 181 | 2026-09-30 | CISA US Gov | [CVE-2026-76504] Cisco Catalyst SD-WAN Manager — Cisco Catalyst SD-WAN Manager Hex Encoding Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-76504) |
| 182 | 2026-09-27 | CISA US Gov | [CVE-2026-88772] Citrix NetScaler — Citrix NetScaler Improper Restriction of Operations within the Bounds of a Memory Buffer Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-88772) |
| 183 | 2026-09-27 | CISA US Gov | [CVE-2026-88771] Citrix NetScaler — Citrix NetScaler Improper Input Validation Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-88771) |
| 184 | 2026-09-25 | CISA US Gov | [CVE-2026-65660] Microsoft SharePoint — Microsoft SharePoint Code Injection Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-65660) |
| 185 | 2026-09-25 | CISA US Gov | [CVE-2026-87902] WordPress Core — WordPress Core Remote File Inclusion Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-87902) |
| 186 | 2026-09-24 | CISA US Gov | [CVE-2026-71362] Adobe Commerce and Magento — Adobe Commerce and Magento Incorrect Authorization Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-71362) |
| 187 | 2026-09-22 | CISA US Gov | [CVE-2026-94127] F5 BIG-IP APM — F5 BIG-IP APM Heap-based Buffer Overflow Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-94127) |
| 188 | 2026-09-22 | CISA US Gov | [CVE-2026-93616] Check Point Multiple Products — Check Point Multiple Products Path Traversal Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-93616) |
| 189 | 2026-09-22 | CISA US Gov | [CVE-2026-85102] Check Point Multiple Products — Check Point Multiple Products Improper Certificate Validation Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-85102) |
| 190 | 2026-09-16 | CISA US Gov | [CVE-2026-76460] Cisco Identity Services Engine — Cisco Identity Services Engine Incorrect Use of Privileged APIs Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-76460) |
| 191 | 2026-09-10 | NVD NIST | [CVE-2026-88763] A flaw was found in the skupper-router component of Red Hat Service Interconnect, which is used to provide secure commun | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-88763) |
| 192 | 2026-09-08 | NVD NIST | [CVE-2026-67643] Heap-based buffer overflow in SQL Server allows an unauthorized attacker to execute code over a network | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-67643) |
| 193 | 2026-09-08 | NVD NIST | [CVE-2026-67631] Heap-based buffer overflow in SQL Server allows an unauthorized attacker to execute code over a network | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-67631) |
| 194 | 2026-09-08 | NVD NIST | [CVE-2026-67636] Out-of-bounds read in SQL Server allows an unauthorized attacker to execute code over a network | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-67636) |
| 195 | 2026-09-08 | NVD NIST | [CVE-2026-67378] Untrusted pointer dereference in SQL Server allows an unauthorized attacker to execute code over a network | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-67378) |
| 196 | 2026-09-08 | NVD NIST | [CVE-2026-82075] An uncontrolled resource consumption weakness exists in the request-handling path of the MongoDB sharded-cluster router | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-82075) |
| 197 | 2026-08-11 | Kaspersky Securelist | Project CAV3RN continues: Google Apps Script as C2 relay and DNS-based C2 channel selection | [Mở](https://securelist.com/project-cav3rn-continues/120991/) |
| 198 | 2026-08-04 | Kaspersky Securelist | How legitimate cloud platforms enable phishers to bypass MFA | [Mở](https://securelist.com/cloud-platforms-in-phishing/120832/) |
| 199 | 2026-07-31 | Kaspersky Securelist | Network Anomaly Detection in KATA | [Mở](https://securelist.com/tr/network-anomaly-detection-in-kata/120892/) |
| 200 | 2024-03-04 | The DFIR Report | Threat Brief: WordPress Plugin Exploit Leads to Godzilla Web Shell, Discovery & New CVE | [Mở](https://thedfirreport.com/2024/03/04/threat-brief-wordpress-exploit-leads-to-godzilla-web-shell-discovery-new-cve/) |

## SCOPE_ENDPOINT — Máy trạm, Mã độc & EDR (100 bài)

| STT | Ngày | Nguồn | Tiêu đề bài báo / Khuyến cáo | Link gốc |
| :---: | :---: | :--- | :--- | :--- |
| 201 | 2026-12-14 | TheHackerNews | Police Seize Over 300 Servers and Domains, €3 Million in Akira Ransomware Takedown | [Mở](http://thehackernews.com/2026/12/police-seize-over-300-servers-and.html) |
| 202 | 2026-12-14 | The DFIR Report | CrushFTP Exploit Leads to Data Exfiltration and INC Ransomware | [Mở](https://thedfirreport.com/2026/12/14/crushftp-exploit-leads-to-data-exfiltration-and-inc-ransomware/) |
| 203 | 2026-12-04 | TheHackerNews | U.K. to Ban Hospitals, Schools, and Critical Infrastructure From Paying Ransomware Gangs | [Mở](http://thehackernews.com/2026/12/uk-to-ban-hospitals-schools-and.html) |
| 204 | 2026-12-03 | TheHackerNews | Lunex Stealer Targets European Hospitality Firms With Fake Google Translate Extension | [Mở](http://thehackernews.com/2026/12/lunex-stealer-targets-european.html) |
| 205 | 2026-12-02 | TheHackerNews | New TZRat Android Malware Silently Hijacks Phones and Streams Victims' Screens | [Mở](http://thehackernews.com/2026/12/new-tzrat-android-malware-silently.html) |
| 206 | 2026-12-01 | TheHackerNews | WhatsApp to Force iPhone Users to Update iOS as Website-Based Malware Attacks Spread | [Mở](http://thehackernews.com/2026/12/whatsapp-to-force-iphone-users-to.html) |
| 207 | 2026-11-30 | TheHackerNews | Critical RubyGems Flaw Could Have Let Any Gem Publisher Run Code on the Registry | [Mở](http://thehackernews.com/2026/11/critical-rubygems-flaw-could-have-let.html) |
| 208 | 2026-11-27 | TheHackerNews | Hackers Trojanize Official Q-Dir and DesktopOK Downloads to Deliver Remote Access Malware | [Mở](http://thehackernews.com/2026/11/hackers-trojanize-official-q-dir-and.html) |
| 209 | 2026-11-26 | TheHackerNews | 13 Malicious NuGet Packages Turn Fake .NET Job Assessments Into Malware Delivery Traps | [Mở](http://thehackernews.com/2026/11/13-malicious-nuget-packages-turn-fake.html) |
| 210 | 2026-11-25 | TheHackerNews | Hackers Exploited CVSS 10.0 Hex.pm RCE Flaw to Compromise 6 Package Registry Servers | [Mở](http://thehackernews.com/2026/11/hackers-exploited-cvss-100-hexpm-rce.html) |
| 211 | 2026-11-25 | Kaspersky Securelist | How to protect against preinstalled Android malware | [Mở](https://securelist.com/tr/how-to-protect-against-preinstalled-android-malware/122093/) |
| 212 | 2026-11-23 | TheHackerNews | Hackers Exploited GL.iNet Cloud Flaw to Install Malware on Routers and KVM Devices | [Mở](http://thehackernews.com/2026/11/hackers-exploited-glinet-cloud-flaw-to.html) |
| 213 | 2026-11-20 | TheHackerNews | Bazuka Android Malware Uses Fake Screen Overlays to Hide Credential Theft and Device Control | [Mở](http://thehackernews.com/2026/11/bazuka-android-malware-uses-fake-screen.html) |
| 214 | 2026-11-18 | TheHackerNews | New EggStreme Malware Variant Goes Silent to Evade Security Tools in Government Attacks | [Mở](http://thehackernews.com/2026/11/eggstreme-hackers-rebuild-malware-with.html) |
| 215 | 2026-11-18 | Kaspersky Securelist | The forced audit: how AuditTeam’s OpsAgent framework masks ransomware as consulting | [Mở](https://securelist.com/auditteam-opsagent-forced-audit/122031/) |
| 216 | 2026-11-16 | TheHackerNews | Retadup Worm Resurfaces 7 Years After Takedown to Spread CoffeeLoader Malware | [Mở](http://thehackernews.com/2026/11/retadup-worm-resurfaces-7-years-after.html) |
| 217 | 2026-11-16 | TheHackerNews | SANSAR Linux Cryptomining Malware Uses Modified NVIDIA Library to Hide GPU Activity | [Mở](http://thehackernews.com/2026/11/sansar-linux-cryptomining-malware-uses.html) |
| 218 | 2026-11-13 | Kaspersky Securelist | Ransomware at the hypervisor layer: how attackers use ESXi and vCenter features for malicious purposes | [Mở](https://securelist.com/esxi-ransomware/121959/) |
| 219 | 2026-11-12 | TheHackerNews | SCKit Malware Turns ScreenConnect Support Sessions Into Potential MSP Attack Paths | [Mở](http://thehackernews.com/2026/11/sckit-malware-targets-screenconnect.html) |
| 220 | 2026-11-12 | TheHackerNews | Attacker Used 4,837 Hijacked GitHub Accounts to Run a CI Secret Stealer in 1,806+ Repositories | [Mở](http://thehackernews.com/2026/11/4837-hijacked-github-accounts-ran-ci.html) |
| 221 | 2026-11-11 | Kaspersky Securelist | Citrus Ransomware: VLESS for traffic, Sn00py for encryption, and LLMs lending a hand | [Mở](https://securelist.com/citrus-ransomware/121879/) |
| 222 | 2026-11-10 | TheHackerNews | Hackers Compromise Ethersphere's bee-js and Swarm Desktop to Deliver Wallet-Stealing Malware | [Mở](http://thehackernews.com/2026/11/hackers-compromise-etherspheres-bee-js.html) |
| 223 | 2026-11-03 | TheHackerNews | Russia-Aligned Gorbag Hackers Exploit WinRAR Flaw to Deploy Data-Stealing Malware | [Mở](http://thehackernews.com/2026/11/russia-aligned-gorbag-hackers-exploit.html) |
| 224 | 2026-11-03 | TheHackerNews | Synology NAS Devices Targeted in Ransomware Attacks Exploiting Patched DSM Flaw | [Mở](http://thehackernews.com/2026/11/synology-nas-devices-targeted-in.html) |
| 225 | 2026-11-02 | Kaspersky Securelist | CyberStrikeAI in the wild: the use of AI in real-world attacks on organizations | [Mở](https://securelist.com/tr/cyberstrikeai-attacks/121715/) |
| 226 | 2026-11-01 | TheHackerNews | NetamLoader Malware Targets Government Windows 10 Systems in Asia via .NET Injection | [Mở](http://thehackernews.com/2026/11/netamloader-malware-targets-government.html) |
| 227 | 2026-10-27 | TheHackerNews | Australia Gets Into Amadey Malware Backend, Cuts Off Access to 180,000 Infected Computers | [Mở](http://thehackernews.com/2026/10/australia-gets-into-amadey-malware.html) |
| 228 | 2026-10-24 | TheHackerNews | Exposed Infrastructure Reveals How Ransomware Affiliates Used AI Agents to Execute Intrusions | [Mở](http://thehackernews.com/2026/10/exposed-infrastructure-reveals-how.html) |
| 229 | 2026-10-22 | TheHackerNews | LiteLLM Compromised in Supply Chain Attack Delivering Credential Stealer and Backdoor | [Mở](http://thehackernews.com/2026/10/litellm-compromised-in-supply-chain.html) |
| 230 | 2026-10-20 | TheHackerNews | Hackers Hijack Five OVHcloud CLI Releases to Distribute Secret-Stealing Malware | [Mở](http://thehackernews.com/2026/10/hackers-hijack-five-ovhcloud-cli.html) |
| 231 | 2026-10-20 | TheHackerNews | Hackers Use New ROMULUS ClickFix Platform to Deliver LegionLoader and Other Malware | [Mở](http://thehackernews.com/2026/10/romulus-clickfix-platform-tricks-users.html) |
| 232 | 2026-10-19 | TheHackerNews | GhostAction Attackers Target Nearly 23,000 GitHub Repos with Credential-Stealing Malware | [Mở](http://thehackernews.com/2026/10/ghostaction-attackers-plant-credential.html) |
| 233 | 2026-10-16 | TheHackerNews | PEERSTITCH Malware Deployed via FortiOS Flaw Bypasses Checks on Tagged VPN Sessions | [Mở](http://thehackernews.com/2026/10/attackers-exploit-fortios-flaw-to.html) |
| 234 | 2026-10-12 | TheHackerNews | ⚡ Weekly Recap: Helpdesk 0-Days, Rogue Certs, ShinyHunters Arrest, AI-Fooling Malware and More | [Mở](http://thehackernews.com/2026/10/weekly-recap-helpdesk-0-days-rogue.html) |
| 235 | 2026-10-09 | TheHackerNews | ThreatsDay: Ransomware Affiliate Betrayal, WhatsApp RAT, Exposed Hacker Tools and 12 More Stories | [Mở](http://thehackernews.com/2026/10/threatsday-ransomware-affiliate.html) |
| 236 | 2026-10-07 | TheHackerNews | PoeLLM Malware Infects 3,400+ Servers to Expand Crypto Mining Botnet | [Mở](http://thehackernews.com/2026/10/poellm-malware-infects-3400-servers-to.html) |
| 237 | 2026-09-21 | Kaspersky Securelist | Group Policy hijacked: PAYLOAD ransomware weaponizes Active Directory GPO | [Mở](https://securelist.com/tr/payload-ransomware-via-group-policy/121335/) |
| 238 | 2026-09-08 | NVD NIST | [CVE-2026-28593] In getItemList of SettingsFragment | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-28593) |
| 239 | 2026-09-08 | NVD NIST | [CVE-2026-28572] In onCreate of InstallLaunch | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-28572) |
| 240 | 2026-09-08 | NVD NIST | [CVE-2026-28583] In validate_camera_metadata_structure of camera_metadata | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-28583) |
| 241 | 2026-09-08 | NVD NIST | [CVE-2026-28590] In multiple locations, there is a possible improper encryption key validation due to a logic error in the code | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-28590) |
| 242 | 2026-09-08 | NVD NIST | [CVE-2026-0084] In multiple functions of HostEmulationManager | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-0084) |
| 243 | 2026-09-08 | NVD NIST | [CVE-2026-0065] In areBackgroundActivityStartsAllowed of BackgroundLaunchProcessController | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-0065) |
| 244 | 2026-09-08 | NVD NIST | [CVE-2026-84385] A improper access control vulnerability in Fortinet FortiSOAR PaaS 7 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-84385) |
| 245 | 2026-09-08 | NVD NIST | [CVE-2026-86719] WWBN AVideo before 29 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-86719) |
| 246 | 2026-09-08 | NVD NIST | [CVE-2026-77654] Improper Privilege Management vulnerability in Horizon Security Analyzer (formerly AlgoSec Firewall Analyzer) on Linux, | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-77654) |
| 247 | 2026-09-08 | NVD NIST | [CVE-2026-81792] Incorrect Privilege Assignment vulnerability in MultiVendorX Product Catalog Enquiry for WooCommerce by MultiVendorX woo | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-81792) |
| 248 | 2026-09-07 | NVD NIST | [CVE-2026-86482] In JetBrains YouTrack before 2026 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-86482) |
| 249 | 2026-09-07 | NVD NIST | [CVE-2026-77699] Zohocorp ManageEngine Endpoint Central versions below 11 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-77699) |
| 250 | 2026-09-07 | NVD NIST | [CVE-2026-77698] Zohocorp ManageEngine Endpoint Central versions before 11 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-77698) |
| 251 | 2026-09-07 | NVD NIST | [CVE-2026-20509] In Power HAL, there is a possible out of bounds write due to a missing bounds check | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-20509) |
| 252 | 2026-09-07 | NVD NIST | [CVE-2026-20511] In SurfaceFlinger, there is a possible memory corruption due to use after free | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-20511) |
| 253 | 2026-09-07 | NVD NIST | [CVE-2026-20501] In vdec, there is a possible out of bounds write due to a heap buffer overflow | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-20501) |
| 254 | 2026-09-07 | NVD NIST | [CVE-2026-20502] In vdec, there is a possible out of bounds write due to a missing bounds check | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-20502) |
| 255 | 2026-09-06 | NVD NIST | [CVE-2026-86283] MISP's UiBeta theme collection view (app/View/Themed/UiBeta/Collections/view | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-86283) |
| 256 | 2026-09-05 | NVD NIST | [CVE-2026-86060] RouterOS contains an argument-handling flaw in the SSH login
path involving usernames that begin with a prohibited chara | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-86060) |
| 257 | 2026-09-05 | NVD NIST | [CVE-2026-86195] grav-plugin-api versions before 1 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-86195) |
| 258 | 2026-09-04 | NVD NIST | [CVE-2026-80115] PassMark PerformanceTest before 11 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-80115) |
| 259 | 2026-09-04 | NVD NIST | [CVE-2026-80116] PassMark PerformanceTest before 11 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-80116) |
| 260 | 2026-09-04 | NVD NIST | [CVE-2026-80117] PassMark PerformanceTest before 11 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-80117) |
| 261 | 2026-09-04 | NVD NIST | [CVE-2026-80113] PassMark PerformanceTest before 11 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-80113) |
| 262 | 2026-09-04 | NVD NIST | [CVE-2026-6958] Acunetix 25 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-6958) |
| 263 | 2026-09-01 | Kaspersky Securelist | Mirage Kitten targeting aviation and FinTech sectors across the Middle East and Africa with a new malware set | [Mở](https://securelist.com/mirage-kitten-new-backdoors-noderabbit-pollcat/121244/) |
| 264 | 2026-07-30 | Kaspersky Securelist | Toy Ghouls’ new toy: the GenieLocker ransomware | [Mở](https://securelist.com/genielocker-ransomware-for-windows-linux-and-esxi/120843/) |
| 265 | 2026-07-15 | Kaspersky Securelist | OkoBot: new sophisticated malware framework targets cryptocurrency users | [Mở](https://securelist.com/okobot-framework-targets-cryptocurrency-wallets/120660/) |
| 266 | 2026-07-14 | CISA US Gov | [CVE-2026-56155] Microsoft Active Directory Federation Services — Microsoft Active Directory Federation Services Insufficient Granularity of Access Control Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-56155) |
| 267 | 2026-06-29 | The DFIR Report | From Bing Search to Ransomware: Bumblebee and AdaptixC2 Deliver Akira | [Mở](https://thedfirreport.com/2026/06/29/from-bing-search-to-ransomware-bumblebee-and-adaptixc2-deliver-akira-3/) |
| 268 | 2026-06-03 | Kaspersky Securelist | Argamal: Malware hidden in hentai games | [Mở](https://securelist.com/argamal-rat-distributed-with-hentai-games/119999/) |
| 269 | 2026-05-26 | CISA US Gov | [CVE-2026-48172] LiteSpeed cPanel Plugin — LiteSpeed cPanel Plugin Privilege Escalation Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-48172) |
| 270 | 2026-05-20 | CISA US Gov | [CVE-2026-41091] Microsoft Defender — Microsoft Defender Link Following Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-41091) |
| 271 | 2026-05-20 | CISA US Gov | [CVE-2026-45498] Microsoft Defender — Microsoft Defender Denial of Service Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-45498) |
| 272 | 2026-05-12 | Kaspersky Securelist | State of ransomware in 2026 | [Mở](https://securelist.com/state-of-ransomware-in-2026/119761/) |
| 273 | 2026-05-11 | The DFIR Report | Flash Alert: EtherRat and TukTuk C2 End in The Gentleman Ransomware | [Mở](https://thedfirreport.com/2026/05/11/flash-alert-etherrat-and-tuktuk-c2-end-in-the-gentleman-ransomware/) |
| 274 | 2026-04-24 | Kaspersky Securelist | PhantomRPC: A new privilege escalation technique in Windows RPC | [Mở](https://securelist.com/phantomrpc-rpc-vulnerability/119428/) |
| 275 | 2026-04-22 | CISA US Gov | [CVE-2026-33825] Microsoft Defender — Microsoft Defender Insufficient Granularity of Access Control Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-33825) |
| 276 | 2026-02-23 | The DFIR Report | Apache ActiveMQ Exploit Leads to LockBit Ransomware | [Mở](https://thedfirreport.com/2026/02/23/apache-activemq-exploit-leads-to-lockbit-ransomware/) |
| 277 | 2026-02-17 | CISA US Gov | [CVE-2024-7694] TeamT5 ThreatSonar Anti-Ransomware — TeamT5 ThreatSonar Anti-Ransomware Unrestricted Upload of File with Dangerous Type Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2024-7694) |
| 278 | 2025-12-18 | The DFIR Report | Cat’s Got Your Files: Lynx Ransomware | [Mở](https://thedfirreport.com/2025/12/17/cats-got-your-files-lynx-ransomware/) |
| 279 | 2025-12-02 | CISA US Gov | [CVE-2025-48572] Android Framework — Android Framework Privilege Escalation Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2025-48572) |
| 280 | 2025-10-06 | CISA US Gov | [CVE-2021-43226] Microsoft Windows — Microsoft Windows Privilege Escalation Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2021-43226) |
| 281 | 2025-09-08 | The DFIR Report | Blurring the Lines: Intrusion Shows Connection With Three Major Ransomware Gangs | [Mở](https://thedfirreport.com/2025/09/08/blurring-the-lines-intrusion-shows-connection-with-three-major-ransomware-gangs/) |
| 282 | 2025-05-19 | The DFIR Report | Another Confluence Bites the Dust: Falling to ELPACO-team Ransomware | [Mở](https://thedfirreport.com/2025/05/19/another-confluence-bites-the-dust-falling-to-elpaco-team-ransomware/) |
| 283 | 2025-03-31 | The DFIR Report | Fake Zoom Ends in BlackSuit Ransomware | [Mở](https://thedfirreport.com/2025/03/31/fake-zoom-ends-in-blacksuit-ransomware/) |
| 284 | 2024-09-30 | The DFIR Report | Nitrogen Campaign Drops Sliver and Ends With BlackCat Ransomware | [Mở](https://thedfirreport.com/2024/09/30/nitrogen-campaign-drops-sliver-and-ends-with-blackcat-ransomware/) |
| 285 | 2024-08-26 | The DFIR Report | BlackSuit Ransomware | [Mở](https://thedfirreport.com/2024/08/26/blacksuit-ransomware/) |
| 286 | 2024-06-10 | The DFIR Report | IcedID Brings ScreenConnect and CSharp Streamer to ALPHV Ransomware Deployment | [Mở](https://thedfirreport.com/2024/06/10/icedid-brings-screenconnect-and-csharp-streamer-to-alphv-ransomware-deployment/) |
| 287 | 2024-04-29 | The DFIR Report | From IcedID to Dagon Locker Ransomware in 29 Days | [Mở](https://thedfirreport.com/2024/04/29/from-icedid-to-dagon-locker-ransomware-in-29-days/) |
| 288 | 2024-01-29 | The DFIR Report | Buzzing on Christmas Eve: Trigona Ransomware in 3 Hours | [Mở](https://thedfirreport.com/2024/01/29/buzzing-on-christmas-eve-trigona-ransomware-in-3-hours/) |
| 289 | 2023-09-25 | The DFIR Report | From ScreenConnect to Hive Ransomware in 61 hours | [Mở](https://thedfirreport.com/2023/09/25/from-screenconnect-to-hive-ransomware-in-61-hours/) |
| 290 | 2023-05-22 | The DFIR Report | IcedID Macro Ends in Nokoyawa Ransomware | [Mở](https://thedfirreport.com/2023/05/22/icedid-macro-ends-in-nokoyawa-ransomware/) |
| 291 | 2023-04-03 | The DFIR Report | Malicious ISO File Leads to Domain Wide Ransomware | [Mở](https://thedfirreport.com/2023/04/03/malicious-iso-file-leads-to-domain-wide-ransomware/) |
| 292 | 2022-06-16 | The DFIR Report | SANS Ransomware Summit 2022, Can You Detect This? | [Mở](https://thedfirreport.com/2022/06/16/sans-ransomware-summit-2022-can-you-detect-this/) |
| 293 | 2022-04-25 | The DFIR Report | Quantum Ransomware | [Mở](https://thedfirreport.com/2022/04/25/quantum-ransomware/) |
| 294 | 2022-04-04 | The DFIR Report | Stolen Images Campaign Ends in Conti Ransomware | [Mở](https://thedfirreport.com/2022/04/04/stolen-images-campaign-ends-in-conti-ransomware/) |
| 295 | 2021-12-13 | The DFIR Report | Diavol Ransomware | [Mở](https://thedfirreport.com/2021/12/13/diavol-ransomware/) |
| 296 | 2021-11-29 | The DFIR Report | CONTInuing the Bazar Ransomware Story | [Mở](https://thedfirreport.com/2021/11/29/continuing-the-bazar-ransomware-story/) |
| 297 | 2021-10-18 | The DFIR Report | IcedID to XingLocker Ransomware in 24 hours | [Mở](https://thedfirreport.com/2021/10/18/icedid-to-xinglocker-ransomware-in-24-hours/) |
| 298 | 2021-09-13 | The DFIR Report | BazarLoader to Conti Ransomware in 32 Hours | [Mở](https://thedfirreport.com/2021/09/13/bazarloader-to-conti-ransomware-in-32-hours/) |
| 299 | 2021-05-12 | The DFIR Report | Conti Ransomware | [Mở](https://thedfirreport.com/2021/05/12/conti-ransomware/) |
| 300 | 2021-03-29 | The DFIR Report | Sodinokibi (aka REvil) Ransomware | [Mở](https://thedfirreport.com/2021/03/29/sodinokibi-aka-revil-ransomware/) |

## SCOPE_HARDWARE — Phần cứng, Firmware, IoT & OT/ICS (100 bài)

| STT | Ngày | Nguồn | Tiêu đề bài báo / Khuyến cáo | Link gốc |
| :---: | :---: | :--- | :--- | :--- |
| 301 | 2026-12-17 | Kaspersky Securelist | Threat landscape for industrial automation systems. Q3 2026 | [Mở](https://securelist.com/industrial-threat-report-q3-2026/122383/) |
| 302 | 2026-12-16 | CISA US Gov | [CVE-2022-0342] Zyxel Multiple Firewalls — Zyxel Multiple Firewalls Improper Authentication Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2022-0342) |
| 303 | 2026-12-12 | NVD NIST | [CVE-2026-41435] A heap buffer overflow was found in QEMU's UEFI variable service | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-41435) |
| 304 | 2026-12-12 | NVD NIST | [CVE-2026-41436] An out-of-bounds read was found in QEMU's UEFI variable service | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-41436) |
| 305 | 2026-12-11 | TheHackerNews | SharePoint 0-Day Exploited 2 Months Pre-Patch, NetScaler Hit With Firmware-Resistant Bootkit | [Mở](http://thehackernews.com/2026/12/sharepoint-0-day-exploited-2-months-pre.html) |
| 306 | 2026-12-09 | TheHackerNews | New TURNTAG Malware Alters Alarm and Safety Settings on Internet-Exposed Rockwell PLCs | [Mở](http://thehackernews.com/2026/12/new-turntag-malware-alters-alarm-and.html) |
| 307 | 2026-12-09 | NVD NIST | [CVE-2026-135482] Teco Tecomat TC700 and Foxtrot CP-1xxx PLCs running firmware before 10 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-135482) |
| 308 | 2026-12-04 | TheHackerNews | Critical CODESYS Flaw Lets Hackers Take Over Industrial Controllers Without a Password | [Mở](http://thehackernews.com/2026/12/critical-codesys-flaw-lets-hackers-take.html) |
| 309 | 2026-12-01 | TheHackerNews | New Weight2Shell Attack Hides AI Backdoors That Activate on Specific Hardware | [Mở](http://thehackernews.com/2026/11/new-weight2shell-attack-hides-ai.html) |
| 310 | 2026-11-18 | CISA US Gov | [CVE-2024-10441] Synology DiskStation Manager (DSM) — Synology DiskStation Manager (DSM) Improper Encoding or Escaping of Output Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2024-10441) |
| 311 | 2026-11-13 | TheHackerNews | New Mior and Skyfall Attacks Let Rogue Cloud Hosts Steal Secrets From AMD SEV-SNP VMs | [Mở](http://thehackernews.com/2026/11/new-mior-and-skyfall-attacks-let-rogue.html) |
| 312 | 2026-11-10 | NVD NIST | [CVE-2026-57891] Out-of-bounds write in the XmlCliCommonDxe for the Intel(R) Server Board D50DNP and Intel(R) Server Board M50FCP within | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-57891) |
| 313 | 2026-11-10 | NVD NIST | [CVE-2026-55716] Out-of-bounds read in the CheckUefiVgaMode for the Intel(R) Server Board D50DNP and Intel(R) Server Board M50FCP within | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-55716) |
| 314 | 2026-11-10 | NVD NIST | [CVE-2026-56435] Out-of-bounds write in the XmlCliCommonDxe for the Intel(R) Server Board D50DNP and Intel(R) Server Board M50FCP within | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-56435) |
| 315 | 2026-11-10 | NVD NIST | [CVE-2026-57882] Out-of-bounds write in the XmlCliCommonDxe for the Intel(R) Server Board D50DNP and Intel(R) Server Board M50FCP within | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-57882) |
| 316 | 2026-11-10 | NVD NIST | [CVE-2026-50249] Out-of-bounds read in the GenerationSetup for the Intel(R) Server Board D50DNP and Intel(R) Server Board M50FCP within R | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-50249) |
| 317 | 2026-11-10 | NVD NIST | [CVE-2026-41224] Out-of-bounds write in the UEFI firmware for the Intel(R) Slim Bootloader within Ring 0: Bare Metal OS may allow an esca | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-41224) |
| 318 | 2026-11-10 | NVD NIST | [CVE-2026-41221] Integer overflow in the UEFI firmware for the Intel(R) Slim Bootloader within Ring 0: Bare Metal OS may allow an escalat | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-41221) |
| 319 | 2026-11-10 | NVD NIST | [CVE-2026-35500] Stack-based buffer overflow in the UEFI firmware for the Intel(R) Slim Bootloader within Ring 0: Bare Metal OS may allow | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-35500) |
| 320 | 2026-11-10 | TheHackerNews | Apple Patches iMessage Group Chat Privacy Flaws and Bluetooth Pairing Vulnerabilities | [Mở](http://thehackernews.com/2026/11/apple-patches-imessage-group-chat.html) |
| 321 | 2026-11-03 | Kaspersky Securelist | MLEP in KICS for Networks 5.0: how machine learning helps track network behavior of OT devices | [Mở](https://securelist.com/tr/machine-learning-event-processor-in-kics-for-networks/121794/) |
| 322 | 2026-10-28 | CISA US Gov | [CVE-2026-41709] Broadcom VMware ESX — Broadcom VMWare ESX Insufficient Logging Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-41709) |
| 323 | 2026-10-26 | NVD NIST | [CVE-2026-116638] The Windows Recovery Environment (WinRE) in Windows 10 and 11 may allow an attacker to bypass firmware security controls | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-116638) |
| 324 | 2026-10-24 | NVD NIST | [CVE-2026-115803] A flaw has been found in Scada-LTS 2 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-115803) |
| 325 | 2026-10-21 | Exploit-DB | [remote] Edimax BR-6478AC firmware 2.20 - 'setWAN' Authenticated Command Injection | [Mở](https://www.exploit-db.com/exploits/52696) |
| 326 | 2026-10-21 | Exploit-DB | [remote] ProSoft RLX-IFH24E 2.2.44 - Unsigned Firmware Upgrade Package Executed as Root | [Mở](https://www.exploit-db.com/exploits/52693) |
| 327 | 2026-10-20 | NVD NIST | [CVE-2026-91386] Vulnerability in the JD Edwards EnterpriseOne Orchestrator product of Oracle JD Edwards (component: E1 IOT Orchestrator | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-91386) |
| 328 | 2026-10-20 | NVD NIST | [CVE-2026-91299] Vulnerability in the JD Edwards EnterpriseOne Orchestrator product of Oracle JD Edwards (component: E1 IOT Orchestrator | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-91299) |
| 329 | 2026-10-20 | NVD NIST | [CVE-2026-91277] Vulnerability in the JD Edwards EnterpriseOne Orchestrator product of Oracle JD Edwards (component: E1 IOT Orchestrator | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-91277) |
| 330 | 2026-10-20 | NVD NIST | [CVE-2026-91285] Vulnerability in the JD Edwards EnterpriseOne Orchestrator product of Oracle JD Edwards (component: E1 IOT Orchestrator | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-91285) |
| 331 | 2026-10-20 | NVD NIST | [CVE-2026-91276] Vulnerability in the JD Edwards EnterpriseOne Orchestrator product of Oracle JD Edwards (component: E1 IOT Orchestrator | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-91276) |
| 332 | 2026-10-20 | CISA US Gov | [CVE-2026-110936] Siemens Software Center — Siemens Software Center Uncontrolled Search Path Element Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-110936) |
| 333 | 2026-10-14 | TheHackerNews | Anthropic Warns Small AI Models Could Soon Form Self-Propagating IoT Botnets | [Mở](http://thehackernews.com/2026/10/anthropic-warns-small-ai-models-could.html) |
| 334 | 2026-10-13 | NVD NIST | [CVE-2026-49785] Improper resource shutdown or release in Windows UEFI allows an authorized attacker to bypass a security feature locally | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-49785) |
| 335 | 2026-10-13 | NVD NIST | [CVE-2026-44414] A vulnerability has been identified in Industrial Edge Cloud Device (IECD), Industrial Edge Device Kit - arm64 V1 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-44414) |
| 336 | 2026-10-12 | NVD NIST | [CVE-2026-92876] IBM Maximo Application Suite - IoT Component 9 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-92876) |
| 337 | 2026-10-12 | NVD NIST | [CVE-2026-75881] IBM Maximo Application Suite - IoT Component 9 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-75881) |
| 338 | 2026-10-09 | TheHackerNews | TP-Link Sued by Four More U.S. States Over Router Security and China Ties | [Mở](http://thehackernews.com/2026/10/tp-link-sued-by-four-more-us-states.html) |
| 339 | 2026-09-21 | CISA US Gov | [CVE-2026-7273] Zyxel GS1900 Series Switches — Zyxel GS1900 Series Switches Stack-Based Buffer Overflow Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-7273) |
| 340 | 2026-09-16 | NVD NIST | [CVE-2026-89780] In the Linux kernel, the following vulnerability has been resolved:

net: qualcomm: rmnet: restore skb->dev on deaggrega | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-89780) |
| 341 | 2026-09-14 | NVD NIST | [CVE-2026-54334] UEFI Firmware Parser parses BIOS, Intel ME, and UEFI firmware structures including volumes, file systems, and files | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-54334) |
| 342 | 2026-09-14 | NVD NIST | [CVE-2026-54333] UEFI Firmware Parser parses BIOS, Intel ME, and UEFI firmware structures including volumes, file systems, and files | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-54333) |
| 343 | 2026-09-14 | NVD NIST | [CVE-2026-89020] MikroTik RouterOS before 7 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-89020) |
| 344 | 2026-09-11 | NVD NIST | [CVE-2026-89594] In the Linux kernel, the following vulnerability has been resolved:

hsi: omap_ssi_core: fix missing DMA mask setup for | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-89594) |
| 345 | 2026-09-11 | NVD NIST | [CVE-2026-89547] In the Linux kernel, the following vulnerability has been resolved:

SUNRPC: Check svc pool percpu counter allocation

_ | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-89547) |
| 346 | 2026-09-11 | NVD NIST | [CVE-2026-89470] In the Linux kernel, the following vulnerability has been resolved:

power: supply: cros_usbpd: Limit port counts to EC_ | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-89470) |
| 347 | 2026-09-11 | NVD NIST | [CVE-2026-89471] In the Linux kernel, the following vulnerability has been resolved:

power: supply: cros_usbpd-charger: bound the EC-rep | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-89471) |
| 348 | 2026-09-11 | NVD NIST | [CVE-2026-81006] In the Linux kernel, the following vulnerability has been resolved:

ipmi: Remove all sysfs files on registration failur | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-81006) |
| 349 | 2026-09-11 | NVD NIST | [CVE-2026-79396] Use of hardcoded default credentials in Xiongmai IP Camera XM530 firmware HMT | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-79396) |
| 350 | 2026-09-11 | NVD NIST | [CVE-2026-79394] An insecure default configuration in the embedded Happytime RTSP server within the Sofia IPC daemon in Xiongmai IP Camer | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-79394) |
| 351 | 2026-09-11 | NVD NIST | [CVE-2026-62088] Insertion of Sensitive Information Into Sent Data vulnerability in 10up ElasticPress allows Retrieve Embedded Sensitive | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-62088) |
| 352 | 2026-09-11 | NVD NIST | [CVE-2026-89009] WAVLINK WN535M1 and WN535M3 routers running firmware prior to M35M1_V250922 contain an unauthenticated arbitrary file wr | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-89009) |
| 353 | 2026-09-11 | NVD NIST | [CVE-2026-89010] WAVLINK WN535M1 and WN535M3 routers running firmware prior to M35M1_V250922 contain an unauthenticated OS command inject | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-89010) |
| 354 | 2026-09-11 | NVD NIST | [CVE-2026-87986] An arbitrary code execution vulnerability in Mistral Vibe allows an attacker to bypass command permission checks using s | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-87986) |
| 355 | 2026-09-11 | NVD NIST | [CVE-2026-85083] The ANJIA AJL33PC0801 IP camera uses a hard-coded credential for bootloader authentication | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-85083) |
| 356 | 2026-09-11 | NVD NIST | [CVE-2026-18964] The Floating Chat Widget: Contact Chat Icons, Telegram Chat, Line Messenger, WeChat, Email, SMS, Call Button – Chaty plu | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-18964) |
| 357 | 2026-09-10 | NVD NIST | [CVE-2026-49836] psd-tools is a Python package for working with Adobe Photoshop PSD files | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-49836) |
| 358 | 2026-09-10 | NVD NIST | [CVE-2026-88027] Improper neutralization of special elements in data query logic in the embedded-document relation handling of the MongoD | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-88027) |
| 359 | 2026-09-10 | NVD NIST | [CVE-2026-88878] Traefik is an HTTP reverse proxy and load balancer | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-88878) |
| 360 | 2026-09-09 | NVD NIST | [CVE-2026-82563] An attacker could impersonate the camera and place themselves in a man-in-the-middle or device-emulation position | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-82563) |
| 361 | 2026-09-09 | NVD NIST | [CVE-2026-81640] An attacker could derive the camera's Wi-Fi password and connect to its wireless network | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-81640) |
| 362 | 2026-09-09 | NVD NIST | [CVE-2026-87809] Siyuan before v3 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-87809) |
| 363 | 2026-09-09 | NVD NIST | [CVE-2026-87827] Certain KGUARD DVR devices running vulnerable firmware expose a system command execution service on all network interfac | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-87827) |
| 364 | 2026-09-09 | NVD NIST | [CVE-2026-6485] UEFI BIOS embedded Shell could be used to bypass Secure Boot via shell commands or startup scripts | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-6485) |
| 365 | 2026-09-08 | NVD NIST | [CVE-2026-78624] The Okta Access Gateway backup restore function does not validate the filename embedded in an encrypted backup payload | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-78624) |
| 366 | 2026-09-08 | NVD NIST | [CVE-2026-9216] An insufficient input validation vulnerability in the listed NETGEAR RAX series models allows a network-adjacent attacke | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-9216) |
| 367 | 2026-09-08 | NVD NIST | [CVE-2026-69430] Use after free in Windows Embedded Mode Service allows an authorized attacker to elevate privileges locally | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-69430) |
| 368 | 2026-09-08 | NVD NIST | [CVE-2026-82060] In MongoDB, insufficient validation of shard key values during document insertion allowed authenticated users to store d | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-82060) |
| 369 | 2026-09-08 | NVD NIST | [CVE-2026-20293] A vulnerability in the Unified Extensible Firmware Interface (UEFI) Shell implementation of Cisco UCS Servers and UCS-ba | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-20293) |
| 370 | 2026-09-08 | NVD NIST | [CVE-2026-61516] Netis NX10 firmware V4 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-61516) |
| 371 | 2026-09-08 | NVD NIST | [CVE-2026-61517] Netis NX10 firmware V4 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-61517) |
| 372 | 2026-09-08 | NVD NIST | [CVE-2026-33197] AMI APTIOV contains a vulnerability in BIOS where a privileged user may cause the “Incomplete List of Disallowed Inputs” | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-33197) |
| 373 | 2026-09-08 | NVD NIST | [CVE-2026-67367] A vulnerability has been identified in SIMOVE Fleetmanager V3 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-67367) |
| 374 | 2026-09-08 | NVD NIST | [CVE-2026-34223] A vulnerability has been identified in Desigo CC ClickOnce Client V6 (All versions), Desigo CC ClickOnce Client V7 (All | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-34223) |
| 375 | 2026-09-07 | NVD NIST | [CVE-2026-86437] Lara Dashboard before 1 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-86437) |
| 376 | 2026-09-07 | NVD NIST | [CVE-2026-19843] A flaw was found in 389-ds-base | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-19843) |
| 377 | 2026-09-07 | NVD NIST | [CVE-2026-14297] A buffer overflow in the Bluetooth Continuous Glucose
     Monitoring Service (CGMS) Record Access Control Point (RACP) | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-14297) |
| 378 | 2026-09-05 | NVD NIST | [CVE-2026-67278] MikroTik RouterOS accepts malformed RSA/PKCS#1 v1 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-67278) |
| 379 | 2026-09-04 | NVD NIST | [CVE-2026-80114] PassMark PerformanceTest before 11 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-80114) |
| 380 | 2026-09-04 | NVD NIST | [CVE-2026-85656] An OS command injection issue in the log4j-cve-2021-44228-hotpatch package in Amazon Linux before 1 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-85656) |
| 381 | 2026-09-04 | NVD NIST | [CVE-2026-53758] Emlog is an open source website building system | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-53758) |
| 382 | 2026-09-04 | NVD NIST | [CVE-2026-80872] In the Linux kernel, the following vulnerability has been resolved:

ALSA: hda/tas2781: Cancel async firmware request at | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-80872) |
| 383 | 2026-09-04 | NVD NIST | [CVE-2026-80759] In the Linux kernel, the following vulnerability has been resolved:

Bluetooth: hci_aml: validate firmware segment lengt | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-80759) |
| 384 | 2026-09-04 | NVD NIST | [CVE-2026-78658] IBM UCD - IBM UrbanCode Deploy 7 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-78658) |
| 385 | 2026-09-04 | NVD NIST | [CVE-2026-19306] IBM Langflow OSS 1 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-19306) |
| 386 | 2026-09-04 | NVD NIST | [CVE-2026-85613] OpenPanel before 2 | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-85613) |
| 387 | 2026-09-04 | NVD NIST | [CVE-2026-19051] Plaintext storage of a password vulnerability in Menulux Software Inc | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-19051) |
| 388 | 2026-09-04 | NVD NIST | [CVE-2026-45197] Kernel software installed and running inside a Guest VM may post improper commands to the GPU Firmware to trigger a read | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-45197) |
| 389 | 2026-06-26 | Kaspersky Securelist | Beware of the license manager: how a Schneider Electric software vulnerability puts industrial facilities at risk | [Mở](https://securelist.com/tr/schneider-electric-cve-2024-2658-vulnerability/120436/) |
| 390 | 2026-05-27 | CISA US Gov | [CVE-2026-48027] Nx Nx Console — Nx Console Embedded Malicious Code Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-48027) |
| 391 | 2026-05-27 | CISA US Gov | [CVE-2026-8398] Daemon Daemon Tools Lite — Daemon Tools Lite Embedded Malicious Code Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-8398) |
| 392 | 2026-04-24 | CISA US Gov | [CVE-2025-29635] D-Link DIR-823X — D-Link DIR-823X Command Injection Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2025-29635) |
| 393 | 2026-03-26 | CISA US Gov | [CVE-2026-33634] Aquasecurity Trivy — Aquasecurity Trivy Embedded Malicious Code Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-33634) |
| 394 | 2026-03-05 | CISA US Gov | [CVE-2021-22681] Rockwell Multiple Products — Rockwell Multiple Products Insufficient Protected Credentials Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2021-22681) |
| 395 | 2026-03-03 | CISA US Gov | [CVE-2026-22719] Broadcom VMware Aria Operations — Broadcom VMware Aria Operations Command Injection Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-22719) |
| 396 | 2026-03-03 | CISA US Gov | [CVE-2026-21385] Qualcomm Multiple Chipsets — Qualcomm Multiple Chipsets Memory Corruption Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2026-21385) |
| 397 | 2026-01-22 | CISA US Gov | [CVE-2025-54313] Prettier eslint-config-prettier — Prettier eslint-config-prettier Embedded Malicious Code Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2025-54313) |
| 398 | 2025-12-17 | CISA US Gov | [CVE-2025-59374] ASUS Live Update — ASUS Live Update Embedded Malicious Code Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2025-59374) |
| 399 | 2025-12-08 | CISA US Gov | [CVE-2022-37055] D-Link Routers — D-Link Routers Buffer Overflow Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2022-37055) |
| 400 | 2025-10-30 | CISA US Gov | [CVE-2025-41244] Broadcom VMware Aria Operations and VMware Tools — Broadcom VMware Aria Operations and VMware Tools Privilege Defined with Unsafe Actions Vulnerability | [Mở](https://nvd.nist.gov/vuln/detail/CVE-2025-41244) |
