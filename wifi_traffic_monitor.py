# -*- coding: utf-8 -*-
"""
WiFi 流量监控工具
只统计指定 WiFi 网络的每日上网流量，后台托盘运行。
附带：网络管控（阻止/恢复指定程序联网）。
"""
import os
import sys
import time
import sqlite3
import subprocess
import threading
import logging
import ctypes
from datetime import datetime

import psutil
import pystray
from PIL import Image, ImageDraw
import tkinter as tk
from tkinter import scrolledtext, messagebox, ttk

# ============ 默认配置 ============
FALLBACK_SSID = ""            # 首次运行时若读不到当前网络，留空则需手动选择
POLL_INTERVAL = 300            # 采样间隔（秒）

# 兼容源码运行与 PyInstaller 打包：数据文件始终放在 exe/脚本所在目录
if getattr(sys, "frozen", False):
    BASE_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DB_PATH = os.path.join(BASE_DIR, "traffic_log.db")
LOG_PATH = os.path.join(BASE_DIR, "traffic_monitor.log")
# ==================================

CREATE_NO_WINDOW = 0x08000000

logging.basicConfig(
    filename=LOG_PATH,
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    encoding="utf-8",
)
logging.getLogger("PIL").setLevel(logging.WARNING)
log = logging.getLogger("traffic")


# ============ 数据库 ============

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""CREATE TABLE IF NOT EXISTS daily_traffic (
                        date TEXT PRIMARY KEY,
                        rx_bytes INTEGER DEFAULT 0,
                        tx_bytes INTEGER DEFAULT 0)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS state (
                        key TEXT PRIMARY KEY,
                        value TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS blocked_apps (
                        exe_path TEXT PRIMARY KEY,
                        exe_name TEXT,
                        rule_name TEXT,
                        added_time TEXT)""")
    return conn


def get_target_ssid():
    """读取要统计的网络名。未设置时默认取当前连接的网络。"""
    conn = get_db()
    cur = conn.execute("SELECT value FROM state WHERE key='target_ssid'")
    row = cur.fetchone()
    conn.close()
    if row and row[0]:
        return row[0]
    cur_ssid, _ = get_wlan_info()
    return cur_ssid or FALLBACK_SSID


def set_target_ssid(ssid):
    conn = get_db()
    conn.execute("INSERT OR REPLACE INTO state (key, value) VALUES ('target_ssid', ?)", (ssid,))
    conn.commit()
    conn.close()
    log.info(f"目标网络已更改为: {ssid}")


# ============ 网络识别 ============

def _decode_bytes(data):
    """优先 UTF-8 严格解码，失败则回退 GBK。中文 SSID 以 UTF-8 存储。"""
    try:
        return data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return data.decode("gbk", errors="replace")


def get_wlan_info():
    """获取当前连接的网络名（Profile）和网卡名。

    注意：netsh 的 SSID 行对中文 SSID 存在编码问题会乱码，
    因此改用 Profile 行识别当前网络（UTF-8 下正确）。
    """
    ssid, iface = None, None
    try:
        result = subprocess.run(
            ["netsh", "wlan", "show", "interfaces"],
            capture_output=True, timeout=10, creationflags=CREATE_NO_WINDOW,
        )
        output = _decode_bytes(result.stdout)
        for line in output.split("\n"):
            line = line.strip()
            if line.startswith("Profile") or line.startswith("配置文件"):
                ssid = line.split(":", 1)[1].strip()
            elif line.startswith("Name") or line.startswith("名称"):
                iface = line.split(":", 1)[1].strip()
    except Exception as e:
        log.error(f"get_wlan_info 异常: {e}")
    return ssid, iface


def get_saved_networks():
    """读取本机已保存的 WiFi 网络名称列表。"""
    names = []
    try:
        result = subprocess.run(
            ["netsh", "wlan", "show", "profiles"],
            capture_output=True, timeout=10, creationflags=CREATE_NO_WINDOW,
        )
        output = _decode_bytes(result.stdout)
        for line in output.split("\n"):
            line = line.strip()
            if ("Profile" in line and ":" in line) or ("配置文件" in line and ":" in line):
                name = line.split(":", 1)[1].strip()
                if name and name != "<None>":
                    names.append(name)
        seen = set()
        uniq = []
        for n in names:
            if n not in seen:
                seen.add(n)
                uniq.append(n)
        return uniq
    except Exception as e:
        log.error(f"get_saved_networks 异常: {e}")
        return names


def get_iface_counters(iface_name):
    try:
        counters = psutil.net_io_counters(pernic=True)
        if iface_name in counters:
            return counters[iface_name].bytes_recv, counters[iface_name].bytes_sent
    except Exception:
        pass
    return None, None


def fmt_bytes(b):
    b = float(b)
    if b < 1024:
        return f"{b:.0f} B"
    elif b < 1024 ** 2:
        return f"{b / 1024:.1f} KB"
    elif b < 1024 ** 3:
        return f"{b / 1024 ** 2:.1f} MB"
    else:
        return f"{b / 1024 ** 3:.2f} GB"


# ============ 采样 ============

def sample_once():
    """执行一次采样：读当前网络与网卡计数器，在目标网络上累加增量。"""
    conn = get_db()
    try:
        ssid, iface = get_wlan_info()
        rx, tx = get_iface_counters(iface) if iface else (None, None)
        target_ssid = get_target_ssid()

        if rx is None or tx is None:
            return

        row = conn.execute("SELECT value FROM state WHERE key='last_rx'").fetchone()
        last_rx = int(row[0]) if row else None
        row = conn.execute("SELECT value FROM state WHERE key='last_tx'").fetchone()
        last_tx = int(row[0]) if row else None

        # 先更新基线：无论是否在目标网络都更新，避免切网时把别的网络流量算进来
        conn.execute("INSERT OR REPLACE INTO state (key, value) VALUES ('last_rx', ?)", (str(rx),))
        conn.execute("INSERT OR REPLACE INTO state (key, value) VALUES ('last_tx', ?)", (str(tx),))

        if ssid == target_ssid and last_rx is not None and last_tx is not None:
            # 计数器回退（系统重启/网卡重置）时按当前值计
            delta_rx = rx - last_rx if rx >= last_rx else rx
            delta_tx = tx - last_tx if tx >= last_tx else tx
            if delta_rx > 0 or delta_tx > 0:
                today = datetime.now().strftime("%Y-%m-%d")
                conn.execute("""
                    INSERT INTO daily_traffic (date, rx_bytes, tx_bytes)
                    VALUES (?, ?, ?)
                    ON CONFLICT(date) DO UPDATE SET
                        rx_bytes = rx_bytes + ?, tx_bytes = tx_bytes + ?
                """, (today, delta_rx, delta_tx, delta_rx, delta_tx))
        conn.commit()
    finally:
        conn.close()


def poll_loop(icon_ref):
    log.info("轮询线程启动")
    while True:
        try:
            sample_once()
            try:
                if icon_ref[0] is not None:
                    rx_today, tx_today = get_today_usage()
                    icon_ref[0].title = f"今日: {fmt_bytes(rx_today + tx_today)}\n(↓{fmt_bytes(rx_today)} ↑{fmt_bytes(tx_today)})"
            except Exception:
                pass
        except Exception as e:
            log.exception(f"轮询异常: {e}")
        time.sleep(POLL_INTERVAL)


def get_today_usage(conn=None):
    own = False
    if conn is None:
        conn = get_db()
        own = True
    today = datetime.now().strftime("%Y-%m-%d")
    cur = conn.execute("SELECT rx_bytes, tx_bytes FROM daily_traffic WHERE date=?", (today,))
    row = cur.fetchone()
    if own:
        conn.close()
    return (row[0], row[1]) if row else (0, 0)


def get_history(days=14):
    conn = get_db()
    cur = conn.execute(
        "SELECT date, rx_bytes, tx_bytes FROM daily_traffic ORDER BY date DESC LIMIT ?", (days,))
    rows = cur.fetchall()
    conn.close()
    return rows


# ============ 管理员权限 ============

def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def relaunch_as_admin():
    """以管理员身份重新启动本程序（兼容源码运行与打包后的 exe）。"""
    if getattr(sys, "frozen", False):
        target = sys.executable
    else:
        target = os.path.abspath(__file__)
    ctypes.windll.shell32.ShellExecuteW(None, "runas", target, None, None, 1)
    os._exit(0)


# ============ 网络管控（防火墙） ============

def get_blocked_apps():
    conn = get_db()
    cur = conn.execute("SELECT exe_path, exe_name, rule_name FROM blocked_apps")
    rows = cur.fetchall()
    conn.close()
    return rows


def firewall_add_block(exe_path, exe_name):
    rule_name = f"WiFiMonitor_Block_{exe_name}"
    try:
        result = subprocess.run(
            ["netsh", "advfirewall", "firewall", "add", "rule",
             f"name={rule_name}", "dir=out", "action=block",
             f"program={exe_path}", "enable=yes"],
            capture_output=True, timeout=15, creationflags=CREATE_NO_WINDOW,
        )
        output = _decode_bytes(result.stdout)
        if result.returncode == 0:
            conn = get_db()
            conn.execute(
                "INSERT OR REPLACE INTO blocked_apps (exe_path, exe_name, rule_name, added_time) VALUES (?,?,?,?)",
                (exe_path, exe_name, rule_name, datetime.now().strftime("%Y-%m-%d %H:%M")))
            conn.commit()
            conn.close()
            return True, "已阻止联网"
        else:
            return False, f"防火墙命令失败: {output.strip()}"
    except Exception as e:
        return False, f"异常: {e}"


def firewall_remove_block(exe_path):
    conn = get_db()
    cur = conn.execute("SELECT rule_name FROM blocked_apps WHERE exe_path=?", (exe_path,))
    row = cur.fetchone()
    if not row:
        conn.close()
        return False, "未找到该程序的阻止记录"
    rule_name = row[0]
    try:
        result = subprocess.run(
            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
            capture_output=True, timeout=15, creationflags=CREATE_NO_WINDOW,
        )
        if result.returncode == 0:
            conn.execute("DELETE FROM blocked_apps WHERE exe_path=?", (exe_path,))
            conn.commit()
            conn.close()
            return True, "已恢复联网"
        else:
            output = _decode_bytes(result.stdout)
            return False, f"删除规则失败: {output.strip()}"
    except Exception as e:
        return False, f"异常: {e}"


def get_running_processes():
    procs = []
    seen = set()
    for p in psutil.process_iter(['name', 'exe', 'pid', 'memory_info']):
        try:
            info = p.info
            exe = info.get('exe')
            name = info.get('name')
            if not exe or not name or exe in seen:
                continue
            seen.add(exe)
            mem = info['memory_info'].rss / 1024 / 1024 if info.get('memory_info') else 0
            procs.append({'name': name, 'exe': exe, 'pid': info['pid'], 'mem_mb': mem})
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    procs.sort(key=lambda x: x['mem_mb'], reverse=True)
    return procs


# ============ 窗口 ============

def show_network_control_window():
    if not is_admin():
        root = tk.Tk()
        root.withdraw()
        messagebox.showwarning(
            "需要管理员权限",
            "阻止程序联网需要修改 Windows 防火墙规则，必须以管理员身份运行。\n\n"
            "请点击托盘菜单中的「以管理员身份重启」后再使用此功能。",
            parent=root)
        root.destroy()
        return

    win = tk.Tk()
    win.title("网络管控 — 阻止/恢复程序联网")
    win.geometry("720x480")

    blocked_paths = {row[0] for row in get_blocked_apps()}
    tk.Label(win, text=f"已阻止 {len(blocked_paths)} 个程序联网。选中进程后点下方按钮操作。",
             fg='#c62828', font=("Microsoft YaHei", 9)).pack(pady=5)

    search_frame = tk.Frame(win)
    search_frame.pack(fill=tk.X, padx=10)
    tk.Label(search_frame, text="搜索:").pack(side=tk.LEFT)
    search_var = tk.StringVar()
    tk.Entry(search_frame, textvariable=search_var, width=30).pack(side=tk.LEFT, padx=5)

    cols = ("进程名", "PID", "内存(MB)", "状态")
    tree = ttk.Treeview(win, columns=cols, show="headings", height=15)
    for c, w in zip(cols, (220, 70, 90, 120)):
        tree.heading(c, text=c)
        tree.column(c, width=w)
    tree.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

    scrollbar = ttk.Scrollbar(tree, orient=tk.VERTICAL, command=tree.yview)
    tree.configure(yscrollcommand=scrollbar.set)
    scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

    all_procs = []

    def refresh_list(filter_text=""):
        tree.delete(*tree.get_children())
        nonlocal all_procs
        all_procs = get_running_processes()
        blocked_local = {row[0] for row in get_blocked_apps()}
        for p in all_procs:
            if filter_text and filter_text.lower() not in p['name'].lower():
                continue
            status = "已阻止" if p['exe'] in blocked_local else "正常"
            tag = "blocked" if p['exe'] in blocked_local else ""
            tree.insert("", tk.END, values=(p['name'], p['pid'], f"{p['mem_mb']:.0f}", status), tags=(tag,))
        tree.tag_configure("blocked", foreground='#c62828')

    refresh_list()
    search_var.trace_add("write", lambda *a: refresh_list(search_var.get()))

    def get_selected_exe():
        sel = tree.selection()
        if not sel:
            return None, None
        item = tree.item(sel[0])
        name = item['values'][0]
        for p in all_procs:
            if p['name'] == name and p['pid'] == item['values'][1]:
                return p['exe'], p['name']
        return None, None

    def on_block():
        exe, name = get_selected_exe()
        if not exe:
            messagebox.showinfo("提示", "请先选中一个进程", parent=win)
            return
        ok, msg = firewall_add_block(exe, name)
        if ok:
            messagebox.showinfo("成功", f"{name} 已被阻止联网", parent=win)
        else:
            messagebox.showerror("失败", msg, parent=win)
        refresh_list(search_var.get())

    def on_unblock():
        exe, name = get_selected_exe()
        if not exe:
            messagebox.showinfo("提示", "请先选中一个已阻止的进程", parent=win)
            return
        ok, msg = firewall_remove_block(exe)
        if ok:
            messagebox.showinfo("成功", f"{name} 已恢复联网", parent=win)
        else:
            messagebox.showerror("失败", msg, parent=win)
        refresh_list(search_var.get())

    btn_frame = tk.Frame(win)
    btn_frame.pack(pady=8)
    tk.Button(btn_frame, text="阻止联网", command=on_block,
              bg='#c62828', fg='white', width=12).pack(side=tk.LEFT, padx=5)
    tk.Button(btn_frame, text="恢复联网", command=on_unblock,
              bg='#2e7d32', fg='white', width=12).pack(side=tk.LEFT, padx=5)
    tk.Button(btn_frame, text="刷新列表", command=lambda: refresh_list(search_var.get()),
              width=10).pack(side=tk.LEFT, padx=5)

    win.mainloop()


def show_history_window():
    rows = get_history(14)
    target = get_target_ssid()
    root = tk.Tk()
    root.title("WiFi 流量历史")
    root.geometry("480x340")
    header = f"统计目标: {target}\n\n"
    header += f"{'日期':<14}{'下载':>12}{'上传':>12}{'合计':>12}\n"
    header += "-" * 50 + "\n"
    body = ""
    total_all = 0
    for date, rx, tx in reversed(rows):
        total = rx + tx
        total_all += total
        body += f"{date:<14}{fmt_bytes(rx):>12}{fmt_bytes(tx):>12}{fmt_bytes(total):>12}\n"
    footer = "-" * 50 + "\n"
    footer += f"{'近14天合计':<14}{'':>12}{'':>12}{fmt_bytes(total_all):>12}"
    w = scrolledtext.ScrolledText(root, wrap=tk.WORD, font=("Consolas", 11), padx=10, pady=10)
    w.insert(tk.END, header + body + footer)
    w.config(state=tk.DISABLED)
    w.pack(fill=tk.BOTH, expand=True)
    root.mainloop()


def change_ssid_dialog():
    """从本机已保存网络列表中选择要统计的网络。"""
    saved = get_saved_networks()
    cur_ssid, _ = get_wlan_info()
    if cur_ssid and cur_ssid not in saved:
        saved.insert(0, cur_ssid)

    if not saved:
        messagebox.showwarning(
            "没有可用网络",
            "没有读取到本机已保存的 WiFi 网络。\n"
            "请先连接一次想统计的网络，或检查无线网卡是否正常。")
        return

    current = get_target_ssid()

    win = tk.Tk()
    win.title("选择要统计的网络")
    win.geometry("420x180")
    win.resizable(False, False)

    tk.Label(win, text="选择要统计流量的 WiFi 网络：",
             font=("Microsoft YaHei", 10)).pack(pady=(15, 5))

    var = tk.StringVar(value=current if current in saved else saved[0])
    ttk.Combobox(win, textvariable=var, values=saved,
                 state="readonly", width=35, font=("Microsoft YaHei", 10)).pack(pady=5)

    def on_ok():
        selected = var.get().strip()
        if selected:
            set_target_ssid(selected)
            win.destroy()
            messagebox.showinfo("成功", f"已切换为统计: {selected}")
        else:
            messagebox.showwarning("提示", "请先选择一个网络")

    btn_frame = tk.Frame(win)
    btn_frame.pack(pady=10)
    tk.Button(btn_frame, text="确定", command=on_ok, width=10,
              bg='#1976D2', fg='white').pack(side=tk.LEFT, padx=8)
    tk.Button(btn_frame, text="取消", command=win.destroy, width=10).pack(side=tk.LEFT, padx=8)

    win.mainloop()


# ============ 托盘图标 ============

def create_icon_image():
    img = Image.new('RGB', (64, 64), color='#1976D2')
    draw = ImageDraw.Draw(img)
    bars = [(8, 42, 16, 54), (20, 34, 28, 54), (32, 26, 40, 54), (44, 18, 52, 54)]
    for x1, y1, x2, y2 in bars:
        draw.rectangle([x1, y1, x2, y2], fill='white')
    return img


def main():
    icon_ref = [None]
    t = threading.Thread(target=poll_loop, args=(icon_ref,), daemon=True)
    t.start()

    def on_show_history(icon, item):
        show_history_window()

    def on_change_ssid(icon, item):
        change_ssid_dialog()

    def on_network_control(icon, item):
        show_network_control_window()

    def on_relaunch_admin(icon, item):
        relaunch_as_admin()

    def on_exit(icon, item):
        icon.stop()

    def label_rx(item):
        rx, _ = get_today_usage()
        return f"今日下载: {fmt_bytes(rx)}"

    def label_tx(item):
        _, tx = get_today_usage()
        return f"今日上传: {fmt_bytes(tx)}"

    def label_total(item):
        rx, tx = get_today_usage()
        return f"今日合计: {fmt_bytes(rx + tx)}"

    def label_ssid(item):
        return f"当前统计: {get_target_ssid()}"

    def label_admin(item):
        return "以管理员身份重启" if not is_admin() else "（已是管理员权限）"

    menu = pystray.Menu(
        pystray.MenuItem(label_rx, None),
        pystray.MenuItem(label_tx, None),
        pystray.MenuItem(label_total, None),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem(label_ssid, None),
        pystray.MenuItem("选择统计网络...", on_change_ssid),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("网络管控（阻止程序联网）...", on_network_control),
        pystray.MenuItem(label_admin, on_relaunch_admin, visible=lambda item: not is_admin()),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("最近14天用量...", on_show_history),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("退出", on_exit),
    )

    icon = pystray.Icon("wifi_traffic", create_icon_image(), "WiFi流量监控", menu)
    icon_ref[0] = icon

    rx, tx = get_today_usage()
    icon.title = f"今日: {fmt_bytes(rx + tx)}\n(↓{fmt_bytes(rx)} ↑{fmt_bytes(tx)})"
    icon.run()


if __name__ == "__main__":
    main()