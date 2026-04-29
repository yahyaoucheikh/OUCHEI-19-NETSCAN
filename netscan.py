# ---------- OUCHEI-19 NETSCAN ----------

print("\033c")

print("\033[96m" + r"""
==================================================
                OUCHEI-19 SYSTEM
              NETWORK SECURITY TOOL
==================================================

 ██████╗ ██╗   ██╗ ██████╗ ██╗  ██╗ ██████╗  ██╗
██╔═══██╗██║   ██║██╔════╝ ██║  ██║██╔═████╗███║
██║   ██║██║   ██║██║      ███████║██║██╔██║╚██║
██║   ██║██║   ██║██║      ██╔══██║████╔╝██║ ██║
╚██████╔╝╚██████╔╝╚██████╗ ██║  ██║╚██████╔╝ ██║
 ╚═════╝  ╚═════╝  ╚═════╝ ╚═╝  ╚═╝ ╚═════╝  ╚═╝

==================================================
""" + "\033[0m")


# ---------- IMPORTS ----------
import subprocess
import re
import socket
import time


# ---------- COLORS ----------
GREEN = "\033[92m"
CYAN  = "\033[96m"
RESET = "\033[0m"


# ---------- GET IP ----------
def get_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except:
        ip = "127.0.0.1"
    finally:
        s.close()
    return ip


# ---------- SIMPLE DEVICE DETECTION ----------
def detect_device(ip, mac):
    mac = mac.lower()

    if ip.endswith(".1"):
        return "ROUTER", "🟣"

    if mac.startswith(("48-a4-72", "64-a2-00", "a4-c3-f0")):
        return "PHONE", "🟡"

    if "vmware" in mac or "intel" in mac:
        return "PC", "🟢"

    return "UNKNOWN", "🔴"


# ---------- INFO ----------
ip = get_ip()
network = ip.rsplit(".", 1)[0] + ".0/24"

print(GREEN + f"[ SYSTEM ] IP Local   : {ip}")
print(f"[ SYSTEM ] Network    : {network}")
print(f"[ SYSTEM ] Status     : ONLINE\n" + RESET)

print(CYAN + "[ START ] Scanning network...\n" + RESET)


# ---------- ARP ----------
output = subprocess.check_output("arp -a", text=True, encoding="utf-8", errors="ignore")

lines = []

for line in output.splitlines():
    match = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f:-]{17})", line, re.I)
    if match:
        ip_addr = match.group(1)
        mac = match.group(2)

        if ip_addr.startswith(("224.", "239.")) or ip_addr.endswith(".255"):
            continue

        lines.append((ip_addr, mac))


# ---------- TABLE MODE ----------
results = []
total = len(lines)

for i, (ip_addr, mac) in enumerate(lines, start=1):

    typ, icon = detect_device(ip_addr, mac)

    results.append((i, ip_addr, mac, f"{icon} {typ}"))

    bar_len = 10
    filled = int((i / total) * bar_len)
    bar = "▰" * filled + "▱" * (bar_len - filled)

    print(f"\rPROGRESS : [{bar}] {i}/{total}", end="")
    time.sleep(0.05)

print("\n")

# ---------- TABLE OUTPUT ----------
print("=" * 60)
print("               OUCHEI-19 SCAN TABLE")
print("=" * 60)

print("+----+-----------------+------------------------+-----------+")
print("| #  | IP              | MAC                    | TYPE      |")
print("+----+-----------------+------------------------+-----------+")

for r in results:
    i, ip_addr, mac, typ = r

    print("| {:<2} | {:<15} | {:<22} | {:<9} |".format(
        i, ip_addr, mac, typ
    ))

print("+----+-----------------+------------------------+-----------+")

print("\n[ DONE ] Scan finished")
print("=" * 60)

input("\nPress Enter to exit...")
