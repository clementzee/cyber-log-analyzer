# Cyber Log Analyzer

A beginner-friendly Python cybersecurity project that analyzes authentication logs and flags suspicious login activity.

This project is simple enough for a portfolio, but professional enough to show practical skills in:

- Python scripting
- CSV data processing
- Cybersecurity log analysis
- Brute-force login detection
- Markdown report generation
- Unit testing

## Project Summary

`Cyber Log Analyzer` reads a CSV file of login events and produces a security report showing:

- Total login attempts
- Successful vs failed logins
- Failed login count by IP address
- Users with repeated failed login attempts
- IP addresses that may indicate brute-force behavior

## Folder Structure

```text
cyber_log_analyzer/
├── data/
│   └── sample_auth_logs.csv
├── src/
│   └── log_analyzer.py
├── tests/
│   └── test_log_analyzer.py
├── .gitignore
├── README.md
└── requirements.txt
```

## How to Run

From the project folder, run:

```bash
python src/log_analyzer.py data/sample_auth_logs.csv
```

To generate a report file:

```bash
python src/log_analyzer.py data/sample_auth_logs.csv --output report.md
```

## Example Output

```text
Security Log Summary
--------------------
Total attempts: 18
Successful logins: 7
Failed logins: 11

Suspicious IPs:
- 45.88.12.10: 5 failed attempts
- 91.200.34.25: 4 failed attempts
```

## CSV Format

The input file should use this format:

```csv
timestamp,username,ip_address,status
2026-06-01 08:15:22,jdoe,192.168.1.10,SUCCESS
2026-06-01 08:16:01,admin,45.88.12.10,FAILED
```

## Detection Logic

An IP address is flagged as suspicious when it has **3 or more failed login attempts**.

You can adjust this threshold in the command line:

```bash
python src/log_analyzer.py data/sample_auth_logs.csv --threshold 5
```

## Run Tests

```bash
python -m unittest discover tests
```

## Why This Project Matters

Security teams often review authentication logs to identify failed login spikes, brute-force behavior, and suspicious access attempts. This project demonstrates a practical entry-level cybersecurity skill using clean Python code.
