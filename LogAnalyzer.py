from collections import Counter

log_file = "access.log"

ips = []
failed_logins = []
status_codes = []

with open(log_file, "r") as file:
    for line in file:
        parts = line.split()

        ip = parts[0]
        status = parts[-1]

        ips.append(ip)
        status_codes.append(status)

        if status == "401":
            failed_logins.append(ip)

print("------ Log Analysis Report ------")

print("\nTop IP Addresses:")
ip_count = Counter(ips)

for ip, count in ip_count.most_common():
    print(f"{ip} -> {count} requests")

print("\nFailed Login Attempts:")
failed_count = Counter(failed_logins)

for ip, count in failed_count.items():
    print(f"{ip} -> {count} failed logins")

print("\nStatus Codes:")
status_count = Counter(status_codes)

for code, count in status_count.items():
    print(f"{code} -> {count}")