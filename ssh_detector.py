# CYB 333 - Security Automation Final Project
# Author: Gabino Martinez
# Project: SSH Failed-Login Detection and Reporting Tool
# Purpose: Analyze Linux authentication logs and identify
# potential SSH brute-force attacks.

import re
import csv
from collections import Counter
from pathlib import Path

# Project configuration
LOG_FILE = "sample_auth.log"
REPORT_FILE = "failed_login_report.csv"
THRESHOLD = 5


# Read the authentication log and extract failed SSH logins.
def analyze_log(log_file):
    failed_logins = []
    ip_counts = Counter()

    # Match the timestamp, username, and source IP address.
    pattern = re.compile(
        r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
        r".*?sshd\[\d+\]: Failed password for "
        r"(?:invalid user )?(\S+) from (\S+) port \d+"
    )

    with open(log_file, "r", encoding="utf-8") as file:
        for line in file:
            match = pattern.search(line)

            if match:
                timestamp, username, ip_address = match.groups()

                failed_logins.append({
                    "timestamp": timestamp,
                    "username": username,
                    "ip_address": ip_address
                })

                ip_counts[ip_address] += 1

    return failed_logins, ip_counts

# Display the failed login summary and identify suspicious IPs.
def display_summary(failed_logins, ip_counts):
    print("\n" + "=" * 55)
    print("SSH FAILED-LOGIN DETECTION REPORT")
    print("=" * 55)

    print(f"Total failed login attempts: {len(failed_logins)}")
    print(f"Unique source IP addresses: {len(ip_counts)}")
    print(f"Detection threshold: {THRESHOLD} attempts")

    suspicious_count = 0

    print("\nFailed Login Attempts by IP:")
    print("-" * 55)

    for ip_address, count in ip_counts.most_common():
        if count >= THRESHOLD:
            status = "WARNING: Potential brute-force attack"
            suspicious_count += 1
        else:
            status = "Below threshold"

        print(f"{ip_address}: {count} attempts - {status}")

    print("-" * 55)
    print(f"Total suspicious IP addresses: {suspicious_count}")

    if suspicious_count == 0:
        print("No IP addresses met the detection threshold.")

    print("=" * 55)


# Export failed login records and detection results to a CSV file.
def export_report(failed_logins, ip_counts, report_file):
    fieldnames = [
        "timestamp",
        "username",
        "ip_address",
        "total_failed_attempts",
        "status"
    ]

    with open(report_file, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()

        for login in failed_logins:
            ip_address = login["ip_address"]
            count = ip_counts[ip_address]

            if count >= THRESHOLD:
                status = "Potential brute-force attack"
            else:
                status = "Below threshold"

            writer.writerow({
                "timestamp": login["timestamp"],
                "username": login["username"],
                "ip_address": ip_address,
                "total_failed_attempts": count,
                "status": status
            })

    print(f"\nCSV report successfully saved to: {report_file}")

 # Main function to run the SSH detection tool.
def main():
    log_file = Path(LOG_FILE)

    # Check that the authentication log exists.
    if not log_file.is_file():
        print(f"Error: Log file '{LOG_FILE}' was not found.")
        return

    try:
        failed_logins, ip_counts = analyze_log(log_file)
        display_summary(failed_logins, ip_counts)
        export_report(failed_logins, ip_counts, REPORT_FILE)

    except OSError as error:
        print(f"File error: {error}")


# Start the program.
if __name__ == "__main__":
    main()
   