#!/usr/bin/env python3
"""
CodeAlpha Task 1 - Network Sniffer // Hacker Dashboard (Tkinter + scapy)

  - Neon-green terminal theme
  - START / STOP / CLEAR / SAVE .pcap / TEST TRAFFIC buttons
  - Smart interface picker (shows Wi-Fi / Ethernet with IP, default = real
    internet interface, plus an "ALL ACTIVE" option)
  - BPF capture filter + live search box for the table
  - Live packet table, protocol bars, packets/sec graph, top source IPs
  - Click a packet: layers + HEX dump + payload

Run:
    Windows : open CMD as Administrator ->  python gui_dashboard.py
              (Npcap must be installed, WinPcap API-compatible mode)
    Linux   : sudo venv/bin/python gui_dashboard.py

Use only on networks you own or have permission to monitor.
"""

import os
import queue
import socket
import subprocess
import threading
import time
import tkinter as tk
import urllib.request
from collections import Counter, deque
from datetime import datetime
from tkinter import filedialog, messagebox, ttk

from scapy.all import (
    ARP, DNS, ICMP, IP, TCP, UDP, AsyncSniffer, IPv6, Raw, conf, get_if_list,
    wrpcap,
)

try:
    from scapy.all import hexdump
except ImportError:  # very old scapy
    hexdump = None

# ---------- theme ----------
BG = "#050805"
PANEL = "#0a140b"
GREEN = "#00ff41"
DIM = "#00a82b"
DARK = "#0d2b12"
AMBER = "#ffd400"
RED = "#ff3131"
MONO = ("Consolas", 10)
MONO_B = ("Consolas", 10, "bold")
BIG = ("Consolas", 22, "bold")
TITLE = ("Consolas", 18, "bold")

PROTO_COLORS = {
    "TCP": "#00e5ff",
    "UDP": "#00ff41",
    "DNS": "#ffd400",
    "ICMP": "#ff3131",
    "ARP": "#ff4dff",
    "OTHER": "#8a8a8a",
}
MAX_ROWS = 1000
ALL_LABEL = "ALL ACTIVE INTERFACES"


# ---------- helpers ----------
def get_interfaces():
    """Return (list of (label, iface, active), default_label)."""
    items = []
    default_name = None
    try:
        default_name = str(conf.iface.name)
        for i in conf.ifaces.values():
            ip = getattr(i, "ip", "") or ""
            active = bool(ip) and ip != "0.0.0.0" and not ip.startswith(
                ("169.254", "127."))
            label = f"{i.name}  [{ip}]" if ip else str(i.name)
            items.append((label, i, active, str(i.name)))
    except Exception:
        items = []

    if not items:
        for n in get_if_list():
            items.append((n, n, n != "lo", n))

    # active interfaces first, default interface at the very top
    items.sort(key=lambda t: (t[3] != default_name, not t[2]))
    default_label = items[0][0] if items else ""
    return [(l, i, a) for l, i, a, _ in items], default_label


def parse_packet(pkt):
    info = {
        "time": datetime.now().strftime("%H:%M:%S"),
        "proto": "OTHER",
        "src": "-",
        "dst": "-",
        "ports": "-",
        "len": len(pkt),
    }
    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        info.update(proto="ARP", src=arp.psrc, dst=arp.pdst)
        return info

    if pkt.haslayer(IP):
        info["src"], info["dst"] = pkt[IP].src, pkt[IP].dst
    elif pkt.haslayer(IPv6):
        info["src"], info["dst"] = pkt[IPv6].src, pkt[IPv6].dst
    else:
        return info

    if pkt.haslayer(DNS):
        info["proto"] = "DNS"
        if pkt.haslayer(UDP):
            info["ports"] = f"{pkt[UDP].sport} -> {pkt[UDP].dport}"
    elif pkt.haslayer(TCP):
        info["proto"] = "TCP"
        info["ports"] = f"{pkt[TCP].sport} -> {pkt[TCP].dport}"
    elif pkt.haslayer(UDP):
        info["proto"] = "UDP"
        info["ports"] = f"{pkt[UDP].sport} -> {pkt[UDP].dport}"
    elif pkt.haslayer(ICMP):
        info["proto"] = "ICMP"
    return info


def payload_text(pkt, limit=400):
    if pkt.haslayer(Raw):
        data = bytes(pkt[Raw].load)[:limit]
        return "".join(chr(b) if 32 <= b < 127 else "." for b in data)
    return "(no payload)"


def is_admin():
    if os.name == "nt":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return True
    return os.geteuid() == 0


def hacker_button(parent, text, command, color=GREEN):
    return tk.Button(
        parent, text=text, command=command, bg=PANEL, fg=color,
        activebackground=color, activeforeground=BG, relief="flat", bd=0,
        highlightthickness=1, highlightbackground=color, highlightcolor=color,
        font=MONO_B, padx=12, pady=5, cursor="hand2",
        disabledforeground="#24402a",
    )


def hacker_entry(parent, var, width):
    return tk.Entry(
        parent, textvariable=var, width=width, bg=PANEL, fg=GREEN,
        insertbackground=GREEN, relief="flat", font=MONO,
        highlightthickness=1, highlightbackground=DIM, highlightcolor=GREEN,
    )


# ---------- GUI ----------
class SnifferGUI:
    def __init__(self, root):
        self.root = root
        root.title("CODEALPHA // PACKET INTERCEPTOR")
        root.geometry("1250x800")
        root.minsize(1000, 650)
        root.configure(bg=BG)

        self.q = queue.Queue()
        self.sniffer = None
        self.capturing = False
        self.start_ts = 0.0
        self.hint_shown = False
        self.packets = []
        self.infos = []
        self.stats = Counter()
        self.talkers = Counter()
        self.total_bytes = 0
        self.sec_count = 0
        self.last_tick = time.time()
        self.pps = deque([0] * 60, maxlen=60)
        self.cursor_on = True

        self.iface_map = {}
        self.setup_style()
        self.build_header()
        self.build_controls()
        self.build_stats()
        self.build_table()
        self.build_details()
        self.build_footer()

        self.poll()
        self.blink()

    # ----- style -----
    def setup_style(self):
        s = ttk.Style()
        s.theme_use("clam")
        s.configure("Treeview", background=BG, fieldbackground=BG,
                    foreground=GREEN, rowheight=22, borderwidth=0, font=MONO)
        s.configure("Treeview.Heading", background=DARK, foreground=GREEN,
                    font=MONO_B, relief="flat", borderwidth=0)
        s.map("Treeview", background=[("selected", "#0f4d1f")],
              foreground=[("selected", "#ffffff")])
        s.map("Treeview.Heading", background=[("active", "#145c26")])
        s.configure("TCombobox", fieldbackground=PANEL, background=DARK,
                    foreground=GREEN, arrowcolor=GREEN, bordercolor=DIM,
                    lightcolor=PANEL, darkcolor=PANEL)
        s.map("TCombobox", fieldbackground=[("readonly", PANEL)],
              foreground=[("readonly", GREEN)],
              selectbackground=[("readonly", PANEL)],
              selectforeground=[("readonly", GREEN)])
        s.configure("Vertical.TScrollbar", background=DARK, troughcolor=BG,
                    arrowcolor=GREEN, bordercolor=BG, lightcolor=DARK,
                    darkcolor=DARK)
        self.root.option_add("*TCombobox*Listbox.background", PANEL)
        self.root.option_add("*TCombobox*Listbox.foreground", GREEN)
        self.root.option_add("*TCombobox*Listbox.selectBackground", DARK)
        self.root.option_add("*TCombobox*Listbox.selectForeground", GREEN)
        self.root.option_add("*TCombobox*Listbox.font", MONO)

    # ----- header -----
    def build_header(self):
        f = tk.Frame(self.root, bg=BG)
        f.pack(fill="x", padx=12, pady=(10, 2))
        tk.Label(f, text="[ CODEALPHA // PACKET INTERCEPTOR ]", bg=BG,
                 fg=GREEN, font=TITLE).pack(side="left")
        right = tk.Frame(f, bg=BG)
        right.pack(side="right")
        self.status = tk.Label(right, text="STATUS: IDLE", bg=BG, fg=DIM,
                               font=MONO_B)
        self.status.pack(side="left")
        self.cursor = tk.Label(right, text="█", bg=BG, fg=GREEN, font=MONO_B)
        self.cursor.pack(side="left", padx=(2, 0))
        tk.Label(self.root, text="root@kali:~# sniffer --live --task01",
                 bg=BG, fg=DIM, font=MONO, anchor="w").pack(fill="x", padx=14)
        tk.Frame(self.root, bg=GREEN, height=1).pack(fill="x", padx=12, pady=6)

    # ----- controls -----
    def build_controls(self):
        bar = tk.Frame(self.root, bg=BG)
        bar.pack(fill="x", padx=12, pady=2)

        tk.Label(bar, text="IFACE>", bg=BG, fg=GREEN, font=MONO_B).pack(
            side="left")
        entries, default_label = get_interfaces()
        labels = []
        active_objs = []
        for label, iface, active in entries:
            self.iface_map[label] = iface
            labels.append(label)
            if active:
                active_objs.append(iface)
        if len(active_objs) > 1:
            self.iface_map[ALL_LABEL] = active_objs
            labels.append(ALL_LABEL)

        self.iface_var = tk.StringVar(value=default_label)
        self.iface_box = ttk.Combobox(bar, textvariable=self.iface_var,
                                      values=labels, width=38,
                                      state="readonly")
        self.iface_box.pack(side="left", padx=(4, 12))

        tk.Label(bar, text="BPF>", bg=BG, fg=GREEN, font=MONO_B).pack(
            side="left")
        self.filter_var = tk.StringVar()
        hacker_entry(bar, self.filter_var, 20).pack(side="left", padx=(4, 12),
                                                    ipady=3)

        self.start_btn = hacker_button(bar, "▶ START", self.start)
        self.start_btn.pack(side="left", padx=3)
        self.stop_btn = hacker_button(bar, "■ STOP", self.stop, RED)
        self.stop_btn.config(state="disabled")
        self.stop_btn.pack(side="left", padx=3)
        hacker_button(bar, "CLEAR", self.clear, AMBER).pack(side="left", padx=3)
        hacker_button(bar, "SAVE .PCAP", self.save).pack(side="left", padx=3)
        hacker_button(bar, "TEST TRAFFIC", self.test_traffic,
                      "#00e5ff").pack(side="left", padx=3)

        row2 = tk.Frame(self.root, bg=BG)
        row2.pack(fill="x", padx=12, pady=(6, 2))
        tk.Label(row2, text="GREP>", bg=BG, fg=GREEN, font=MONO_B).pack(
            side="left")
        self.search_var = tk.StringVar()
        hacker_entry(row2, self.search_var, 30).pack(side="left", padx=(4, 8),
                                                     ipady=3)
        tk.Label(row2, text="(filter table: tcp, dns, 8.8.8.8, 443 ...)",
                 bg=BG, fg=DIM, font=MONO).pack(side="left")
        self.search_var.trace_add("write", lambda *_: self.rebuild_table())

        self.autoscroll = tk.BooleanVar(value=True)
        tk.Checkbutton(row2, text="AUTO-SCROLL", variable=self.autoscroll,
                       bg=BG, fg=GREEN, selectcolor=BG, activebackground=BG,
                       activeforeground=GREEN, font=MONO_B,
                       highlightthickness=0).pack(side="right")

    # ----- stats -----
    def card(self, parent, title):
        f = tk.Frame(parent, bg=PANEL, highlightthickness=1,
                     highlightbackground=DIM)
        f.pack(side="left", padx=4, ipadx=10, ipady=4)
        tk.Label(f, text=title, bg=PANEL, fg=DIM, font=("Consolas", 9)).pack()
        var = tk.StringVar(value="0")
        tk.Label(f, textvariable=var, bg=PANEL, fg=GREEN, font=BIG).pack()
        return var

    def build_stats(self):
        frame = tk.Frame(self.root, bg=BG)
        frame.pack(fill="x", padx=12, pady=8)

        cards = tk.Frame(frame, bg=BG)
        cards.pack(side="left")
        self.v_packets = self.card(cards, "PACKETS")
        self.v_kb = self.card(cards, "DATA KB")
        self.v_ips = self.card(cards, "UNIQUE IPs")
        self.v_pps = self.card(cards, "PKT/SEC")

        for attr, title, w in (("chart", "PROTOCOL DISTRIBUTION", 330),
                               ("pps_canvas", "TRAFFIC / SEC (60s)", 260)):
            box = tk.Frame(frame, bg=PANEL, highlightthickness=1,
                           highlightbackground=DIM)
            box.pack(side="left", padx=6, fill="both", expand=True)
            tk.Label(box, text=title, bg=PANEL, fg=DIM,
                     font=("Consolas", 9)).pack(anchor="w", padx=6)
            c = tk.Canvas(box, height=95, bg=PANEL, highlightthickness=0,
                          width=w)
            c.pack(fill="both", expand=True, padx=4, pady=(0, 4))
            setattr(self, attr, c)

        tb = tk.Frame(frame, bg=PANEL, highlightthickness=1,
                      highlightbackground=DIM)
        tb.pack(side="left", padx=4)
        tk.Label(tb, text="TOP SOURCE IPs", bg=PANEL, fg=DIM,
                 font=("Consolas", 9)).pack(anchor="w", padx=6)
        self.talk_list = tk.Listbox(tb, width=26, height=5, bg=PANEL, fg=GREEN,
                                    selectbackground=DARK, relief="flat",
                                    highlightthickness=0, font=MONO,
                                    activestyle="none")
        self.talk_list.pack(padx=4, pady=(0, 4))

    # ----- table -----
    def build_table(self):
        frame = tk.Frame(self.root, bg=BG)
        frame.pack(fill="both", expand=True, padx=12)

        cols = ("no", "time", "proto", "src", "dst", "ports", "len")
        heads = {"no": "#", "time": "TIME", "proto": "PROTO",
                 "src": "SOURCE", "dst": "DESTINATION", "ports": "PORTS",
                 "len": "LEN"}
        widths = {"no": 60, "time": 90, "proto": 80, "src": 260, "dst": 260,
                  "ports": 150, "len": 70}
        self.tree = ttk.Treeview(frame, columns=cols, show="headings",
                                 selectmode="browse")
        for c in cols:
            self.tree.heading(c, text=heads[c])
            self.tree.column(c, width=widths[c], anchor="w")
        for proto, color in PROTO_COLORS.items():
            self.tree.tag_configure(proto, foreground=color)

        sb = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", self.show_details)

    # ----- details -----
    def build_details(self):
        box = tk.Frame(self.root, bg=PANEL, highlightthickness=1,
                       highlightbackground=DIM)
        box.pack(fill="x", padx=12, pady=8)
        tk.Label(box, text="PACKET INSPECTOR  (select a row)", bg=PANEL,
                 fg=DIM, font=("Consolas", 9)).pack(anchor="w", padx=6)
        inner = tk.Frame(box, bg=PANEL)
        inner.pack(fill="x")
        self.details = tk.Text(inner, height=10, wrap="none", bg=BG, fg=GREEN,
                               insertbackground=GREEN, relief="flat",
                               font=("Consolas", 9), highlightthickness=0)
        sb = ttk.Scrollbar(inner, command=self.details.yview)
        self.details.configure(yscrollcommand=sb.set)
        self.details.pack(side="left", fill="x", expand=True, padx=4, pady=4)
        sb.pack(side="right", fill="y")

    def build_footer(self):
        tk.Label(self.root,
                 text="[!] Educational use only. Sniff only networks you own "
                      "or have permission to monitor.",
                 bg=BG, fg=DIM, font=("Consolas", 9)).pack(pady=(0, 6))

    # ---------- status / blink ----------
    def set_status(self, text, color=GREEN):
        self.status.config(text="STATUS: " + text, fg=color)

    def blink(self):
        self.cursor_on = not self.cursor_on
        self.cursor.config(text="█" if self.cursor_on else " ")
        self.root.after(500, self.blink)

    # ---------- capture control ----------
    def start(self):
        if os.name != "nt" and not is_admin():
            messagebox.showwarning(
                "Root required",
                "Packet capture needs root.\nRun:\n"
                "sudo venv/bin/python gui_dashboard.py")
            return
        target = self.iface_map.get(self.iface_var.get())
        bpf = self.filter_var.get().strip() or None
        try:
            self.sniffer = AsyncSniffer(iface=target, filter=bpf,
                                        prn=self.q.put, store=False)
            self.sniffer.start()
        except Exception as e:
            self.sniffer = None
            messagebox.showerror("Could not start", str(e))
            return

        self.capturing = True
        self.start_ts = time.time()
        self.hint_shown = False
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.iface_box.config(state="disabled")
        warn = "" if is_admin() else "  (NOT ADMIN)"
        self.set_status("INTERCEPTING" + warn, GREEN if not warn else AMBER)

    def stop(self):
        if self.sniffer is not None:
            try:
                self.sniffer.stop()
            except Exception:
                pass
            self.sniffer = None
        self.capturing = False
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self.iface_box.config(state="readonly")
        self.set_status("STOPPED", DIM)

    def capture_failed(self):
        err = getattr(self.sniffer, "exception", None)
        self.sniffer = None
        self.stop()
        self.set_status("CAPTURE FAILED", RED)
        messagebox.showerror(
            "Capture failed",
            f"{err or 'Capture thread stopped unexpectedly.'}\n\n"
            "Check:\n"
            "1. Npcap installed (WinPcap API-compatible mode)\n"
            "2. CMD / terminal is running as Administrator / root\n"
            "3. Try a different interface from the dropdown")

    def clear(self):
        self.tree.delete(*self.tree.get_children())
        self.details.delete("1.0", "end")
        self.packets.clear()
        self.infos.clear()
        self.stats.clear()
        self.talkers.clear()
        self.total_bytes = 0
        self.pps.extend([0] * 60)
        while not self.q.empty():
            try:
                self.q.get_nowait()
            except queue.Empty:
                break
        self.refresh_stats()

    def save(self):
        if not self.packets:
            messagebox.showinfo("Nothing to save", "No packets captured yet.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".pcap", filetypes=[("PCAP file", "*.pcap")],
            initialfile="capture.pcap")
        if path:
            wrpcap(path, self.packets)
            messagebox.showinfo(
                "Saved", f"{len(self.packets)} packets saved to\n{path}")

    def test_traffic(self):
        if not self.capturing:
            messagebox.showinfo("Start first",
                                "Press START, then TEST TRAFFIC.")
            return
        threading.Thread(target=self._generate, daemon=True).start()
        self.set_status("INTERCEPTING + TEST TRAFFIC SENT", GREEN)

    @staticmethod
    def _generate():
        """Harmless test traffic: DNS, HTTP, UDP, ping."""
        try:
            socket.gethostbyname("example.com")
        except OSError:
            pass
        try:
            urllib.request.urlopen("http://example.com", timeout=5).read(200)
        except Exception:
            pass
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.sendto(b"codealpha sniffer test", ("8.8.8.8", 9999))
            s.close()
        except OSError:
            pass
        try:
            cmd = (["ping", "-n", "3", "8.8.8.8"] if os.name == "nt"
                   else ["ping", "-c", "3", "8.8.8.8"])
            flags = 0x08000000 if os.name == "nt" else 0  # no console flash
            subprocess.run(cmd, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=15,
                           creationflags=flags)
        except Exception:
            pass

    # ---------- live updates ----------
    def poll(self):
        # did the capture thread die?
        if self.capturing and self.sniffer is not None:
            th = getattr(self.sniffer, "thread", None)
            if (th is not None and not th.is_alive()
                    and time.time() - self.start_ts > 0.5):
                self.capture_failed()

        added = 0
        while added < 300:
            try:
                pkt = self.q.get_nowait()
            except queue.Empty:
                break
            self.add_packet(pkt)
            added += 1
        self.sec_count += added

        now = time.time()
        if now - self.last_tick >= 1:
            self.pps.append(self.sec_count)
            self.v_pps.set(str(self.sec_count))
            self.sec_count = 0
            self.last_tick = now
            self.draw_pps()
        if added:
            self.refresh_stats()

        if (self.capturing and not self.hint_shown and not self.packets
                and now - self.start_ts > 5):
            self.hint_shown = True
            self.set_status("NO PACKETS YET - try TEST TRAFFIC / other iface",
                            AMBER)

        self.root.after(200, self.poll)

    def matches(self, info):
        needle = self.search_var.get().strip().lower()
        if not needle:
            return True
        hay = f"{info['proto']} {info['src']} {info['dst']} {info['ports']}"
        return needle in hay.lower()

    def insert_row(self, idx, info):
        self.tree.insert(
            "", "end", iid=str(idx), tags=(info["proto"],),
            values=(idx, info["time"], info["proto"], info["src"], info["dst"],
                    info["ports"], info["len"]))

    def add_packet(self, pkt):
        info = parse_packet(pkt)
        self.packets.append(pkt)
        self.infos.append(info)
        idx = len(self.packets)
        self.stats[info["proto"]] += 1
        self.total_bytes += info["len"]
        if info["src"] != "-":
            self.talkers[info["src"]] += 1

        if self.matches(info):
            self.insert_row(idx, info)
            children = self.tree.get_children()
            if len(children) > MAX_ROWS:
                self.tree.delete(children[0])
            if self.autoscroll.get():
                self.tree.see(str(idx))

    def rebuild_table(self):
        self.tree.delete(*self.tree.get_children())
        shown = []
        for i in range(len(self.infos) - 1, -1, -1):
            if self.matches(self.infos[i]):
                shown.append(i)
                if len(shown) >= MAX_ROWS:
                    break
        for i in reversed(shown):
            self.insert_row(i + 1, self.infos[i])

    def refresh_stats(self):
        self.v_packets.set(str(len(self.packets)))
        self.v_kb.set(f"{self.total_bytes / 1024:.1f}")
        self.v_ips.set(str(len(self.talkers)))
        self.talk_list.delete(0, "end")
        for ip, n in self.talkers.most_common(5):
            self.talk_list.insert("end", f"{ip}  ({n})")
        self.draw_chart()

    def draw_chart(self):
        c = self.chart
        c.delete("all")
        w = max(c.winfo_width(), 300)
        h = max(c.winfo_height(), 90)
        protos = list(PROTO_COLORS)
        biggest = max(self.stats.values(), default=0)
        slot = w / len(protos)
        for i, p in enumerate(protos):
            n = self.stats.get(p, 0)
            bar_h = 0 if biggest == 0 else (h - 38) * n / biggest
            x0 = i * slot + slot * 0.2
            x1 = (i + 1) * slot - slot * 0.2
            y1 = h - 16
            c.create_rectangle(x0, y1 - bar_h, x1, y1,
                               fill=PROTO_COLORS[p], outline="")
            c.create_text((x0 + x1) / 2, y1 - bar_h - 8, text=str(n),
                          fill=PROTO_COLORS[p], font=("Consolas", 9))
            c.create_text((x0 + x1) / 2, h - 6, text=p, fill=DIM,
                          font=("Consolas", 9))

    def draw_pps(self):
        c = self.pps_canvas
        c.delete("all")
        w = max(c.winfo_width(), 200)
        h = max(c.winfo_height(), 80)
        peak = max(max(self.pps), 1)
        for k in range(1, 4):  # grid lines
            y = h * k / 4
            c.create_line(0, y, w, y, fill="#0f2a14")
        pts = []
        n = len(self.pps)
        for i, v in enumerate(self.pps):
            x = i * (w - 6) / (n - 1) + 3
            y = h - 6 - (h - 16) * v / peak
            pts.extend([x, y])
        if len(pts) >= 4:
            c.create_line(*pts, fill=GREEN, width=2)
        c.create_text(w - 4, 8, text=f"peak {peak}/s", fill=DIM, anchor="e",
                      font=("Consolas", 8))

    def show_details(self, _event=None):
        sel = self.tree.selection()
        if not sel:
            return
        pkt = self.packets[int(sel[0]) - 1]
        self.details.delete("1.0", "end")
        self.details.insert("end", "=== LAYERS ===\n")
        self.details.insert("end", pkt.show(dump=True))
        if hexdump is not None:
            try:
                self.details.insert("end", "\n=== HEX DUMP ===\n")
                self.details.insert("end", hexdump(pkt, dump=True))
            except Exception:
                pass
        self.details.insert("end", "\n\n=== PAYLOAD (ascii) ===\n")
        self.details.insert("end", payload_text(pkt))


def main():
    root = tk.Tk()
    gui = SnifferGUI(root)
    root.protocol("WM_DELETE_WINDOW", lambda: (gui.stop(), root.destroy()))
    root.mainloop()


if __name__ == "__main__":
    main()
