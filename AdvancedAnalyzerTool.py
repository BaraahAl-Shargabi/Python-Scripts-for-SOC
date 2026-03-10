from collections import Counter

print("SOC Log Analyzer Tool")
print("---------------------")

log_file = input("Enter log file name: ")

ips = []
failed_logins = []
status_codes = []
suspicious_ips = []

try:
    with open(log_file, "r") as file:
        for line in file:

            parts = line.split()

            if len(parts) < 2:
                continue

            ip = parts[0]
            status = parts[-1]

            ips.append(ip)
            status_codes.append(status)

            if status == "401":
                failed_logins.append(ip)

    ip_count = Counter(ips)
    failed_count = Counter(failed_logins)
    status_count = Counter(status_codes)

    print("\n----- SOC REPORT -----")

    print("\nTop Active IPs:")
    for ip, count in ip_count.most_common(5):
        print(f"{ip} -> {count} requests")

    print("\nFailed Login Attempts:")
    for ip, count in failed_count.items():
        print(f"{ip} -> {count}")

        if count >= 3:
            suspicious_ips.append(ip)

    print("\nStatus Codes:")
    for code, count in status_count.items():
        print(f"{code} -> {count}")

    print("\n⚠ Suspicious IPs (Possible Brute Force):")
    for ip in suspicious_ips:
        print(ip)

    with open("report.txt", "w") as report:

        report.write("SOC Log Analysis Report\n\n")

        report.write("Top IPs\n")
        for ip, count in ip_count.most_common():
            report.write(f"{ip} -> {count}\n")

        report.write("\nFailed Logins\n")
        for ip, count in failed_count.items():
            report.write(f"{ip} -> {count}\n")

        report.write("\nSuspicious IPs\n")
        for ip in suspicious_ips:
            report.write(f"{ip}\n")

    print("\nReport saved to report.txt")

except FileNotFoundError:
    print("Log file not found.")