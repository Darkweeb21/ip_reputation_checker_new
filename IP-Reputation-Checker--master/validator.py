import ipaddress

def is_valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False

def is_private_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False

def load_ips_from_file(file_path: str) -> list:
    unique_ips = set()
    valid_ips = []

    try:
        with open(file_path, "r") as f:
            for line in f:
                ip = line.strip()
                if not ip:
                    continue
                if is_valid_ip(ip) and ip not in unique_ips:
                    unique_ips.add(ip)
                    valid_ips.append(ip)
    except Exception as e:
        print(f"❌ Error reading file: {e}")
        return []

    return valid_ips
def select_ip_file():
    try:
        import tkinter as tk
        from tkinter import filedialog

        root = tk.Tk()
        root.withdraw()  # hide main window

        file_path = filedialog.askopenfilename(
            title="Select IP list file",
            filetypes=[("Text Files", "*.txt")]
        )

        return file_path
    except Exception as e:
        print(f"❌ File picker error: {e}")
        return None
