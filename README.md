# SSH Failed-Login Detection and Reporting Tool

**Author:** Gabino Martinez
**Course:** CYB 333 - Security Automation
**University:** National University

## Project Overview

This project is a Python-based security automation tool designed
to analyze Linux authentication logs and identify potential SSH
brute-force attacks. The program automates the process of
identifying failed login attempts, reducing the amount of manual
log analysis required by security personnel.

## Project Objectives

- Automate the analysis of Linux authentication logs.
- Identify failed SSH login attempts.
- Extract timestamps, usernames, and source IP addresses.
- Count failed login attempts by IP address.
- Identify potential brute-force attacks.
- Generate a readable terminal summary and CSV report.
- Provide basic error handling for missing files.

## Features

- Automated SSH authentication log analysis.
- Regular expressions for extracting relevant information.
- Detection threshold of five failed attempts per IP address.
- Identification of suspicious IP addresses.
- CSV report generation for further investigation.
- Basic file error handling.

## Requirements

- Python 3
- Windows, Linux, or macOS
- Terminal or command prompt

The project was developed and tested using Python 3.12.16,
Visual Studio Code, and an Anaconda environment.

The following Python standard libraries are used:

- re
- csv
- collections
- pathlib

No additional packages or API keys are required.

## Project Files

- ssh_detector.py - Main Python detection script.
- sample_auth.log - Simulated Linux authentication log.
- failed_login_report.csv - Generated security report.
- README.md - Project documentation.
- Screenshots/ - Project development and testing evidence.

## Setup and Execution

1. Clone the GitHub repository:

   git clone https://github.com/00QckSlvrLight/CYB-333-Final-Project.git

2. Navigate to the final project directory:

   cd CYB-333-Final-Project

3. Run the Python script:

   python ssh_detector.py

4. Review the results displayed in the terminal.

5. Open failed_login_report.csv to review the detailed findings.

## Detection Method

The script reads the authentication log line by line and
identifies failed SSH password attempts. Each failed attempt
is recorded with its timestamp, username, and source IP address.

The program counts failed attempts from each IP address.
Any IP address with five or more failed attempts across the
log file is flagged as a potential brute-force attack.

This detection method relates to MITRE ATT&CK technique
T1110 - Brute Force.

## Testing Results

The simulated authentication log contains 12 entries,
including nine failed login attempts and three successful
login attempts.

The following results were verified during testing:

- Total failed login attempts: 9
- Unique source IP addresses with failures: 3
- Detection threshold: 5
- Suspicious IP addresses identified: 1
- Suspicious IP address: 198.51.100.50
- Failed attempts from suspicious IP: 6
- CSV records generated: 9

Missing file error handling was also successfully tested.
The program displayed an error message and exited without
crashing.

## Security and Privacy

The sample authentication log contains simulated data and
IP addresses reserved for documentation. No actual credentials,
sensitive authentication logs, or API keys are included.

## Limitations and Future Improvements

The current detection threshold applies to the entire log
file rather than a specific time window. Repeated failed
login attempts indicate suspicious activity but do not
necessarily confirm an attack.

The program currently supports the traditional SSH
authentication log format used in the sample file.

Future improvements could include time-based detection,
real-time monitoring, automated notifications, and
timestamped report filenames.

## AI Assistance

ChatGPT was used to assist with Python code development,
troubleshooting, code explanations, and documentation.
The author implemented the code in Visual Studio Code,
executed the program, verified the results, and documented
the testing process.

## Reference

MITRE ATT&CK - Brute Force (T1110)
https://attack.mitre.org/techniques/T1110/

