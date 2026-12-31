import csv, ctypes, io, shutil, subprocess
class MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]
m = MEMORYSTATUSEX(dwLength=ctypes.sizeof(MEMORYSTATUSEX))
ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
gb = 1024 ** 3
print(f"Memory: {(m.ullTotalPhys - m.ullAvailPhys)/gb:.2f} / {m.ullTotalPhys/gb:.2f} GB ({m.dwMemoryLoad}% used)")
for drv in ("C:\\", "D:\\"):
    try:
        u = shutil.disk_usage(drv)
        print(f"Disk {drv}: {u.used/gb:.1f} / {u.total/gb:.1f} GB used ({u.free/gb:.1f} GB free)")
    except OSError:
        pass
out = subprocess.check_output(["tasklist", "/FO", "CSV", "/NH"], text=True, errors="replace")
rows = []
for row in csv.reader(io.StringIO(out)):
    if len(row) >= 5:
        kb = int("".join(ch for ch in row[4] if ch.isdigit()) or "0")
        rows.append((kb, row[0], row[1]))
rows.sort(reverse=True)
print("Top 10 Processes by Memory:")
for kb, name, pid in rows[:10]:
    print(f"  {name:<28} PID={pid:<6} {kb/1024:.1f} MB")
