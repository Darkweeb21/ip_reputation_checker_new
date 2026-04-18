import sys
from tqdm import tqdm

from validator import (
    is_valid_ip,
    is_private_ip,
    load_ips_from_file,
    select_ip_file
)

# OSINT SOURCES
from sources.abuseipdb import check_abuseipdb
from sources.abuse_ch import check_abuse_ch
from sources.alienvault import check_alienvault
from sources.virustotal import check_virustotal
from sources.ipinfo import check_ipinfo

# CYBERHUB SOURCE
from sources.cyberhub import check_cyberhub

from scorer import (
    score_abuseipdb,
    score_abuse_ch,
    score_alienvault,
    score_virustotal,
    score_ipinfo,
    normalize_score
)

from output import (
    print_report,
    write_excel_report,
    write_excel_report_cyberhub
)


def main():
    if len(sys.argv) < 2:
        print("Usage:")
        print("  python main.py <IP1> <IP2> ...")
        print("  python main.py select-file [verbose]")
        print("  python main.py select-file cyberhub")
        return

    file_mode = sys.argv[1].lower() == "select-file"
    verbose_mode = "verbose" in [arg.lower() for arg in sys.argv]

    cyberhub_mode = (
        file_mode and
        len(sys.argv) >= 3 and
        sys.argv[2].lower() == "cyberhub"
    )


    # CLI MODE (ORIGINAL BEHAVIOR — CONSOLE ONLY)

    if not file_mode:
        ips = sys.argv[1:]

        valid_ips = []
        invalid_ips = []

        for ip in ips:
            if is_valid_ip(ip):
                valid_ips.append(ip)
            else:
                invalid_ips.append(ip)

        if invalid_ips:
            print("⚠️ Invalid IPs skipped:", ", ".join(invalid_ips))

        if not valid_ips:
            print("❌ No valid IPs provided")
            return

        for ip in valid_ips:

            if is_private_ip(ip):
                print("\n" + "=" * 85)
                print(f"IP: {ip}")
                print("=" * 85)
                print("📌 IP Type: PRIVATE / INTERNAL")
                print("ℹ️ External OSINT lookups skipped")
                print("📈 Final Score: 0 / 10")
                print("Risk Level: Internal (Not Applicable)")
                continue

            abuseipdb = check_abuseipdb(ip)
            abuse_ch = check_abuse_ch(ip)
            alienvault = check_alienvault(ip)
            vt = check_virustotal(ip)
            ipinfo = check_ipinfo(ip)

            print_report(
                ip,
                abuseipdb,
                abuse_ch,
                alienvault,
                vt,
                ipinfo
            )

        return  # ⬅ STOP AFTER CLI MODE

    # ==================================================
    # FILE MODE (FILE PICKER + DEDUP)
    # ==================================================
    file_path = select_ip_file()
    if not file_path:
        print("❌ No file selected")
        return

    ips = load_ips_from_file(file_path)
    if not ips:
        print("❌ No valid IPs found in file")
        return

    valid_ips = ips

    # ==================================================
    # CYBERHUB FAST MODE (EXCEL ONLY)
    # ==================================================
    if cyberhub_mode:

        cyberhub_results = []

        for ip in tqdm(valid_ips, desc="Processing IPs (CyberHub)", unit="ip"):

            result = check_cyberhub(ip)

            cyberhub_results.append({
                "ip": ip,
                "malicious": result.get("malicious"),
                "suspicious": result.get("suspicious"),
                "as_owner": result.get("as_owner"),
                "country": result.get("country")
            })

        write_excel_report_cyberhub(cyberhub_results)
        return

    # ==================================================
    # OSINT FILE MODE (SAFE / VERBOSE)
    # ==================================================
    batch_results = []
    reports_to_print = [] if verbose_mode else None

    for ip in tqdm(valid_ips, desc="Processing IPs", unit="ip"):

        if is_private_ip(ip):
            if verbose_mode:
                reports_to_print.append({
                    "type": "private",
                    "ip": ip
                })
            continue

        abuseipdb = check_abuseipdb(ip)
        abuse_ch = check_abuse_ch(ip)
        alienvault = check_alienvault(ip)
        vt = check_virustotal(ip)
        ipinfo = check_ipinfo(ip)

        abuseipdb_score = score_abuseipdb(abuseipdb)
        abuse_ch_score = score_abuse_ch(abuse_ch)
        alienvault_score = score_alienvault(alienvault)
        vt_score = score_virustotal(vt)
        ipinfo_score = score_ipinfo(ipinfo)

        raw_total = (
            abuseipdb_score +
            abuse_ch_score +
            alienvault_score +
            vt_score +
            ipinfo_score
        )

        final_score = normalize_score(raw_total)

        risk = (
            "Clean" if final_score <= 2 else
            "Low Risk" if final_score <= 4 else
            "Suspicious" if final_score <= 6 else
            "High Risk" if final_score <= 8 else
            "Malicious"
        )

        batch_results.append({
            "ip": ip,
            "final_score": final_score,
            "risk": risk,
            "abuseipdb": abuseipdb_score,
            "abuse_ch": abuse_ch_score,
            "alienvault": alienvault_score,
            "virustotal": vt_score,
            "ipinfo_score": ipinfo_score,
            "org": ipinfo.get("org"),
            "country": ipinfo.get("country"),
            "city": ipinfo.get("city"),
            "asn": ipinfo.get("asn")
        })

        if verbose_mode:
            reports_to_print.append({
                "type": "public",
                "ip": ip,
                "abuseipdb": abuseipdb,
                "abuse_ch": abuse_ch,
                "alienvault": alienvault,
                "vt": vt,
                "ipinfo": ipinfo
            })

    write_excel_report(batch_results)

    if verbose_mode:
        print("\n" + "=" * 30)
        print("📊 ANALYSIS RESULTS")
        print("=" * 30)

        for r in reports_to_print:
            if r["type"] == "private":
                print("\n" + "=" * 85)
                print(f"IP: {r['ip']}")
                print("=" * 85)
                print("📌 IP Type: PRIVATE / INTERNAL")
                print("ℹ️ External OSINT lookups skipped")
                print("📈 Final Score: 0 / 10")
                print("Risk Level: Internal (Not Applicable)")
            else:
                print_report(
                    r["ip"],
                    r["abuseipdb"],
                    r["abuse_ch"],
                    r["alienvault"],
                    r["vt"],
                    r["ipinfo"]
                )


if __name__ == "__main__":
    main()
