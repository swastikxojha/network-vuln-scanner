#!/usr/bin/env python3

import nmap
import tkinter as tk
from tkinter import scrolledtext
from concurrent.futures import ThreadPoolExecutor

def classify_risk(port, service):
    service = (service or "").lower()

    high_ports = {21, 23, 25, 69, 110, 139, 445}
    medium_ports = {22, 53, 80, 143, 443, 3306, 3389}

    high_services = {"ftp", "telnet", "smtp", "tftp", "pop3", "netbios", "smb"}
    medium_services = {"ssh", "dns", "http", "imap", "https", "mysql", "rdp"}

    if port in high_ports or service in high_services:
        return "HIGH"
    elif port in medium_ports or service in medium_services:
        return "MEDIUM"
    elif port < 1024:
        return "MEDIUM"
    else:
        return "LOW"

def scan_hosts():
    targets = entry_targets.get().split()
    threads = int(entry_threads.get())
    full_scan = full_scan_var.get()

    output.delete(1.0, tk.END)
    status_label.config(text="Scanning...")
    root.update_idletasks()

    def scan_host(target):
        scanner = nmap.PortScanner()

        scan_args = '-sS -sV'
        if full_scan:
            scan_args += ' -p-'

        result_text = f"\n[+] Scanning {target}...\n"

        scanner.scan(hosts=target, arguments=scan_args)

        if target in scanner.all_hosts():
            for proto in scanner[target].all_protocols():
                for port in scanner[target][proto]:
                    service = scanner[target][proto][port]['name']
                    state = scanner[target][proto][port]['state']
                    risk = classify_risk(port, service)

                    result_text += f"Port: {port} | Service: {service} | State: {state} | Risk: {risk}\n"

        return result_text

    with ThreadPoolExecutor(max_workers=threads) as executor:
        results = executor.map(scan_host, targets)

    for res in results:
        output.insert(tk.END, res + "\n")

    status_label.config(text="Scan Completed ✔")

root = tk.Tk()
root.title("Network Vulnerability Scanner")
root.geometry("700x520")

label_targets = tk.Label(root, text="Targets (space-separated):")
label_targets.pack()

entry_targets = tk.Entry(root, width=50)
entry_targets.pack()
entry_targets.insert(0, "127.0.0.1")

label_threads = tk.Label(root, text="Threads:")
label_threads.pack()

entry_threads = tk.Entry(root, width=10)
entry_threads.pack()
entry_threads.insert(0, "3")

full_scan_var = tk.BooleanVar()
checkbox_full_scan = tk.Checkbutton(root, text="Full Port Scan (1-65535)", variable=full_scan_var)
checkbox_full_scan.pack()

scan_button = tk.Button(root, text="Start Scan", command=scan_hosts)
scan_button.pack(pady=10)

output = scrolledtext.ScrolledText(root, width=80, height=20)
output.pack()

status_label = tk.Label(root, text="Idle")
status_label.pack()

root.mainloop()

