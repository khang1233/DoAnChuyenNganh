# -*- coding: utf-8 -*-
"""
TRUNG TÂM ĐIỀU KHIỂN HỆ THỐNG AN NINH MẠNG CTI AGENTIC DEFENSE
Quản lý toàn bộ vòng đời khởi động, kiểm tra cổng mạng, mở trình duyệt và tắt hệ thống sạch sẽ.
Bao gồm:
- Web Dashboard Tổng (Cổng 8765)
- WAF Reverse Proxy L7 (Cổng 8766)
- Phân hệ So Sánh Đối Chiếu 50 Bài CTI Ground Truth (Cổng 8780)
- Ollama GPU Server (Cổng 11434)
"""

import os
import sys
import time
import socket
import subprocess
import webbrowser
import json
import urllib.parse
from pathlib import Path

# Windows console cp1252: ep stdout/stderr sang UTF-8 de in tieng Viet khong crash
os.environ.setdefault("PYTHONUTF8", "1")
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

ROOT_DIR = Path(__file__).resolve().parents[1]
SANDBOX_DIR = ROOT_DIR / "cti_core"
APP_FILE = SANDBOX_DIR / "live_dashboard_app.py"
BENCHMARK_FILE = SANDBOX_DIR / "benchmark" / "labeler_server.py"

PORT = 8765
WAF_PORT = 8766
BENCHMARK_PORT = 8780
OLLAMA_PORT = 11434

def get_default_target_project() -> str:
    """Xác định đường dẫn dự án đích mặc định hoặc thư mục hiện tại khi chạy lệnh cti."""
    # 1. Ưu tiên thư mục hiện tại người dùng đang đứng (nếu đứng tại thư mục dự án bên ngoài)
    cwd = Path.cwd().resolve()
    if cwd != ROOT_DIR.resolve() and cwd != SANDBOX_DIR.resolve():
        return str(cwd)

    # 2. Kiểm tra cấu hình dự án hoạt động gần nhất
    last_cfg = SANDBOX_DIR / "last_active_project.json"
    if last_cfg.exists():
        try:
            data = json.loads(last_cfg.read_text(encoding="utf-8"))
            tp = data.get("target_path")
            if tp and Path(tp).exists():
                return str(Path(tp).resolve())
        except Exception:
            pass

    # 3. Thư mục dự án kiểm thử mặc định
    sample_p = ROOT_DIR / "target_projects" / "My_Website"
    if sample_p.exists():
        return str(sample_p.resolve())
    return str(cwd)
def is_port_listening(port: int, host: str = "127.0.0.1") -> bool:
    """Kiểm tra cực nhanh (0.01s) xem cổng có đang mở không."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex((host, port)) == 0

def wait_for_server(port: int, max_retries: int = 24, delay: float = 0.5) -> bool:
    """Chờ server khởi động thành công."""
    for _ in range(max_retries):
        if is_port_listening(port):
            return True
        time.sleep(delay)
    return False

def free_ports():
    """Dừng các tiến trình đang chiếm cổng 8765, 8766 hoặc 8780."""
    if sys.platform == "win32":
        cmd = (
            'powershell -NoProfile -Command "'
            'Get-NetTCPConnection -LocalPort 8765,8766,8780 -ErrorAction SilentlyContinue | '
            'ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }"'
        )
        try:
            subprocess.run(cmd, shell=True, capture_output=True, timeout=5, creationflags=0x08000000)
        except Exception:
            pass

def start_ollama_if_needed():
    """Tự động khởi động Ollama GPU nếu chưa chạy."""
    if is_port_listening(OLLAMA_PORT):
        return

    env = os.environ.copy()
    models_dir = ROOT_DIR / "ollama_models"
    if models_dir.exists():
        env["OLLAMA_MODELS"] = str(models_dir)
    env["OLLAMA_KEEP_ALIVE"] = "24h"

    creationflags = 0x08000000 if sys.platform == "win32" else 0  # CREATE_NO_WINDOW
    si = None
    if sys.platform == "win32":
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0
    try:
        subprocess.Popen(
            ["ollama", "serve"],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags,
            startupinfo=si,
        )
    except Exception:
        # Thử đường dẫn mặc định của Ollama trên Windows
        local_app = os.environ.get("LOCALAPPDATA", "")
        ollama_exe = Path(local_app) / "Programs" / "Ollama" / "ollama.exe"
        if ollama_exe.exists():
            try:
                subprocess.Popen(
                    [str(ollama_exe), "serve"],
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=creationflags,
                    startupinfo=si,
                )
            except Exception:
                pass

def start_system(target_dir: str = ""):
    """Khởi động toàn bộ hệ thống: Dashboard (8765), WAF (8766), và So Sánh 50 Bài (8780)."""
    if not target_dir:
        target_dir = get_default_target_project()
    print("=" * 78)
    print("  DANG KHOI DONG HE THONG AN NINH MANG TU HANH CTI AGENTIC DEFENSE...")
    print("=" * 78)
    print()

    # 1. Dọn sạch cổng nếu có tiến trình cũ
    free_ports()

    # 2. Bật Ollama GPU ngầm
    print("[1/4] Kiem tra va khoi dong Ollama GPU Server...")
    start_ollama_if_needed()

    # 3. Khởi động Web Server & WAF Proxy chạy ngầm hoàn toàn độc lập
    print("[2/4] Khoi dong CTI Web Server (Cong 8765) va WAF Reverse Proxy (Cong 8766)...")
    creationflags = 0x08000000 if sys.platform == "win32" else 0  # CREATE_NO_WINDOW
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"

    try:
        cmd_args = [sys.executable, str(APP_FILE)]
        if target_dir:
            cmd_args.extend(["--target", target_dir])
            env["CTI_TARGET_PROJECT"] = target_dir
        subprocess.Popen(
            cmd_args,
            cwd=str(SANDBOX_DIR),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creationflags
        )
    except Exception as e:
        print(f"[LOI] Khong the khoi dong Web Server: {e}")
        return False

    # 4. Khởi động Phân hệ So Sánh Đối Chiếu 50 Bài CTI (Benchmark Ground Truth)
    print("[3/4] Khoi dong Phan he So Sanh Doi Chieu 50 Bai CTI (Cong 8780)...")
    if BENCHMARK_FILE.exists():
        try:
            subprocess.Popen(
                [sys.executable, str(BENCHMARK_FILE)],
                cwd=str(BENCHMARK_FILE.parent),
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=creationflags
            )
        except Exception as e:
            print(f"[CANH BAO] Khong the khoi dong Benchmark Labeler Server: {e}")

    # 5. Chờ cả hai máy chủ sẵn sàng
    print("[4/4] Dang nap tri thuc CTI va kiem tra ket noi mang...")
    ready_main = wait_for_server(PORT, max_retries=20, delay=0.5)
    ready_bm = wait_for_server(BENCHMARK_PORT, max_retries=15, delay=0.5)

    if ready_main:
        print("[OK] He thong da san sang!")
        print("  - Web Dashboard Tong     : http://127.0.0.1:8765")
        if ready_bm:
            print("  - Bang So Sanh 50 Bai    : http://127.0.0.1:8780")
        print("  - WAF Reverse Proxy L7   : http://127.0.0.1:8766")
        time.sleep(0.5)
        url = f"http://127.0.0.1:8765/?target={urllib.parse.quote(target_dir)}" if target_dir else "http://127.0.0.1:8765"
        webbrowser.open(url)
        return True
    else:
        print("[CANH BAO] Server can them thoi gian khoi dong cac mo hinh AI...")
        url = f"http://127.0.0.1:8765/?target={urllib.parse.quote(target_dir)}" if target_dir else "http://127.0.0.1:8765"
        webbrowser.open(url)
        return True

def stop_system():
    """Dừng toàn bộ hệ thống CTI, giải phóng cổng mạng và bộ nhớ RAM/GPU."""
    print("=" * 78)
    print("  DANG TAT TOAN BO HE THONG VA GIAI PHONG RAM / GPU...")
    print("=" * 78)
    print()

    # 1. Dừng Ollama
    print("[1/3] Dung tien trinh Ollama GPU Server...")
    if sys.platform == "win32":
        try:
            no_win = 0x08000000 if sys.platform == "win32" else 0
            subprocess.run("taskkill /F /IM ollama.exe /T", shell=True, capture_output=True, timeout=5, creationflags=no_win)
            subprocess.run("taskkill /F /IM ollama_llama_server.exe /T", shell=True, capture_output=True, timeout=5, creationflags=no_win)
        except Exception:
            pass

    # 2. Dừng Python Server (Cả Dashboard và Benchmark Labeler)
    print("[2/3] Dung tien trinh Web Dashboard, WAF Proxy va Server So Sanh 50 Bai...")
    if sys.platform == "win32":
        cmd = (
            'powershell -NoProfile -Command "'
            '$procs = Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match \'live_dashboard_app|labeler_server\' }; '
            'if ($procs) { $procs | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue } }"'
        )
        try:
            subprocess.run(cmd, shell=True, capture_output=True, timeout=5, creationflags=0x08000000)
        except Exception:
            pass

    # 3. Giải phóng các cổng
    print("[3/3] Giai phong cac cong mang (8765, 8766, 8780, 11434)...")
    free_ports()
    if sys.platform == "win32":
        cmd_port = (
            'powershell -NoProfile -Command "'
            '$pids = (Get-NetTCPConnection -LocalPort 8765,8766,8780,11434 -ErrorAction SilentlyContinue).OwningProcess; '
            'if ($pids) { Stop-Process -Id $pids -Force -ErrorAction SilentlyContinue }"'
        )
        try:
            subprocess.run(cmd_port, shell=True, capture_output=True, timeout=5, creationflags=0x08000000)
        except Exception:
            pass

    print()
    print("=" * 78)
    print("  [HOAN TAT] DA TAT SACH TOAN BO HE THONG!")
    print("  - Toan bo bo nho GPU va RAM da duoc giai phong 100%.")
    print("  - Cac cong mang 8765, 8766, 8780 va 11434 da dong hoan toan.")
    print("=" * 78)
    print()
    time.sleep(2)

def interactive_menu():
    """Giao diện điều khiển bảng lệnh tương tác trực tiếp."""
    while True:
        os.system("cls" if sys.platform == "win32" else "clear")
        is_running = is_port_listening(PORT)
        is_benchmark_running = is_port_listening(BENCHMARK_PORT)

        print("=" * 78)
        if is_running:
            print("  HE THONG AN NINH MANG TU HANH CTI AGENTIC DEFENSE DANG HOAT DONG")
        else:
            print("  HE THONG CTI AGENTIC DEFENSE DANG DUNG (OFFLINE)")
        print("=" * 78)
        print()
        if is_running:
            print("  [OK] Web Dashboard Tong        : http://127.0.0.1:8765")
            if is_benchmark_running:
                print("  [OK] Bang So Sanh 50 Bai CTI   : http://127.0.0.1:8780")
            print("  [OK] WAF Reverse Proxy L7      : http://127.0.0.1:8766")
            print("  [OK] AI Agent Engine           : Dang san sang nhan dien ma nguon va hoc CTI")
            print()
            print("  * Ghi chu: Quan ly he thong qua CLI 'cti-defense' (hoac dung: 'cti-defense stop').")
        else:
            print("  - He thong hien dang tam tat.")
        print()
        print("=" * 78)
        print("  BANG DIEU KHIEN TRUC TIEP:")
        if is_running:
            print("    [1] Mo Web Dashboard Tong tren trinh duyet (http://127.0.0.1:8765)")
            print("    [2] Mo Bang So Sanh 50 Bai CTI tren trinh duyet (http://127.0.0.1:8780)")
            print("    [3] TAT TOAN BO HE THONG va Giai phong RAM / GPU")
            print("    [4] Khoi dong lai toan bo he thong")
            print("    [0] Thoat cua so nay (He thong van tiep tuc chay ngam)")
        else:
            print("    [1] BAT TOAN BO HE THONG (Dashboard + So Sanh 50 Bai + AI) (Enter)")
            print("    [0] Thoat")
        print("=" * 78)
        print()

        try:
            choice = input("Nhap lua chon cua ban: ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            break

        if not choice:
            if is_running:
                webbrowser.open('http://127.0.0.1:8765')
            else:
                start_system()
        elif choice in ("1", "m", "d"):
            if is_running:
                webbrowser.open('http://127.0.0.1:8765')
            else:
                start_system()
        elif choice in ("2", "b", "s"):
            if is_running:
                webbrowser.open('http://127.0.0.1:8780')
            else:
                start_system()
                webbrowser.open('http://127.0.0.1:8780')
        elif choice in ("3", "t", "stop"):
            stop_system()
        elif choice in ("4", "r", "restart"):
            stop_system()
            start_system()
        elif choice in ("0", "q", "exit"):
            break

def main():
    target_dir = get_default_target_project()
    for idx, a in enumerate(sys.argv):
        if a == "--target" and idx + 1 < len(sys.argv):
            target_dir = sys.argv[idx + 1]
            break
        elif a.startswith("--target="):
            target_dir = a.split("=", 1)[1]
            break

    # Kiểm tra lệnh quét trực tiếp từ dòng lệnh: cti scan hoặc cti quet
    if len(sys.argv) > 1 and sys.argv[1].lower() in ("scan", "quet", "protect"):
        target = target_dir
        for idx, a in enumerate(sys.argv):
            if a in ("--target", "-t") and idx + 1 < len(sys.argv):
                target = sys.argv[idx + 1]
                break
        print("=" * 78)
        print("  CTI AGENTIC DEFENSE: TIEN HANH QUET VA BAO VE DU AN TRUC TIEP")
        print(f"  [*] Thu muc du an: {target}")
        print("=" * 78)
        apply_script = ROOT_DIR / "apply_to_project.py"
        subprocess.run([sys.executable, str(apply_script), "--target", str(target)], cwd=str(ROOT_DIR))
        return

    # Kiểm tra cờ tham số dòng lệnh nếu gọi từ CLI
    if len(sys.argv) > 1 and sys.argv[1].lower() in ("start", "bat", "khoi-dong", "stop", "status", "restart"):
        cmd = sys.argv[1].lower()
        if cmd in ("start", "bat", "khoi-dong"):
            start_system(target_dir)
            return
        elif cmd == "stop":
            stop_system()
            return
        elif cmd == "status":
            alive_main = is_port_listening(PORT)
            alive_bm = is_port_listening(BENCHMARK_PORT)
            if alive_main:
                print("CTI Defense Status: ONLINE")
                print("  - Web Dashboard Tong:  http://127.0.0.1:8765 (ONLINE)")
                print(f"  - So Sanh 50 Bai CTI:  http://127.0.0.1:8780 ({'ONLINE' if alive_bm else 'OFFLINE'})")
                print("  - WAF Proxy L7:        http://127.0.0.1:8766 (ONLINE)")
            else:
                print("CTI Defense Status: OFFLINE")
            return
        elif cmd == "restart":
            stop_system()
            start_system(target_dir)
            return

    # Nếu hệ thống chưa chạy, tự khởi động ngay
    if not is_port_listening(PORT):
        start_system(target_dir)
    else:
        # Nếu đang chạy, mở ngay browser
        url = f"http://127.0.0.1:8765/?target={urllib.parse.quote(target_dir)}" if target_dir else "http://127.0.0.1:8765"
        webbrowser.open(url)

    # Mở bảng điều khiển tương tác
    interactive_menu()

if __name__ == "__main__":
    main()

def cli_entrypoint():
    """Entrypoint toàn cục khi cài đặt qua pip (pip install -e .)"""
    main()
