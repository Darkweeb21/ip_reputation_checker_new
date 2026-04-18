from scorer import (
    score_abuseipdb,
    score_abuse_ch,
    score_alienvault,
    score_virustotal,
    score_ipinfo,
    normalize_score
)

def print_report(ip, abuseipdb, abuse_ch, alienvault, vt, ipinfo):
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

    print("\n" + "=" * 85)
    print(f"IP: {ip}")
    print("=" * 85)

    print("\n📊 Per-Source Scores:")
    print(f"  AbuseIPDB     : {abuseipdb_score}")
    print(f"  abuse.ch      : {abuse_ch_score}")
    print(f"  AlienVaultOTX : {alienvault_score}")
    print(f"  VirusTotal    : {vt_score}")
    print(f"  IPinfo        : {ipinfo_score}")

    print("\n📈 Final Normalized Score:")
    print(f"  {final_score} / 10")

    risk = (
        "Clean" if final_score <= 2 else
        "Low Risk" if final_score <= 4 else
        "Suspicious" if final_score <= 6 else
        "High Risk" if final_score <= 8 else
        "Malicious"
    )
    print(f"  Risk Level: {risk}")

    print("\n🌍 IP Context:")
    print(f"  Company / ISP : {ipinfo.get('org')}")
    print(f"  Country       : {ipinfo.get('country')}")
    print(f"  City          : {ipinfo.get('city')}")
    print(f"  ASN           : {ipinfo.get('asn')}")

    print("\n🔎 Raw Source Details:")
    print("  AbuseIPDB   :", abuseipdb)
    print("  abuse.ch    :", abuse_ch)
    print("  AlienVault  :", alienvault)
    print("  VirusTotal  :", vt)
    print("  IPinfo      :", ipinfo)


def write_excel_report(results, filename=None):
    from openpyxl import Workbook
    from openpyxl.utils import get_column_letter
    import datetime
    import os

    if not filename:
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"ip_reputation_report_{timestamp}.xlsx"

    wb = Workbook()
    ws = wb.active
    ws.title = "IP Reputation"

    headers = [
        "IP Address",
        "Final Score",
        "Risk Level",
        "AbuseIPDB Score",
        "abuse.ch Score",
        "AlienVault Score",
        "VirusTotal Score",
        "IPinfo Score",
        "ISP / Org",
        "Country",
        "City",
        "ASN"
    ]

    # Write header
    ws.append(headers)

    # Write data
    for r in results:
        ws.append([
            r["ip"],
            r["final_score"],
            r["risk"],
            r["abuseipdb"],
            r["abuse_ch"],
            r["alienvault"],
            r["virustotal"],
            r["ipinfo_score"],
            r["org"],
            r["country"],
            r["city"],
            r["asn"]
        ])

    # ✅ ENABLE FILTERS
    ws.auto_filter.ref = ws.dimensions

    # ✅ AUTO-ADJUST COLUMN WIDTH BASED ON HEADER
    for col_index, header in enumerate(headers, start=1):
        col_letter = get_column_letter(col_index)
        ws.column_dimensions[col_letter].width = max(len(header) + 4, 15)

    # Optional polish: freeze header row
    ws.freeze_panes = "A2"

    wb.save(filename)
    print(f"\n📊 Excel report saved as: {filename}")

    # ✅ AUTO-OPEN EXCEL FILE (WINDOWS)
    try:
        os.startfile(filename)
    except Exception:
        print("⚠️ Could not auto-open Excel file")

def write_excel_report_cyberhub(results, filename=None):
    from openpyxl import Workbook
    from openpyxl.utils import get_column_letter
    import datetime
    import os

    if not filename:
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"cyberhub_ip_report_{timestamp}.xlsx"

    wb = Workbook()
    ws = wb.active
    ws.title = "CyberHub Results"

    headers = [
        "IP Address",
        "Malicious",
        "Suspicious",
        "AS Owner",
        "Country"
    ]

    ws.append(headers)

    for r in results:
        ws.append([
            r.get("ip"),
            r.get("malicious"),
            r.get("suspicious"),
            r.get("as_owner"),
            r.get("country")
        ])

    ws.auto_filter.ref = ws.dimensions

    for i, h in enumerate(headers, start=1):
        ws.column_dimensions[get_column_letter(i)].width = max(len(h) + 4, 20)

    ws.freeze_panes = "A2"

    wb.save(filename)
    print(f"\n📊 CyberHub Excel report saved as: {filename}")

    try:
        os.startfile(filename)
    except Exception:
        pass
