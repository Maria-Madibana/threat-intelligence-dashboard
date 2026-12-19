# Threat Intelligence Dashboard

A Flask web app that checks IP addresses against the AbuseIPDB threat database. You paste IPs or upload a log file, and the dashboard shows which IPs are known to be bad.

Built by Madibana Maria, BCIS student at the University of the Free State, as part of a Blue Team / SOC analyst portfolio.

## What it does

- Takes pasted IPs or an uploaded log file (auth.log, firewall log, web server log)
- Finds every IP address in the text and counts how many times each one appears
- Checks each public IP with AbuseIPDB and gives it a risk level: Clean, Low, Medium or High
- Skips private IPs (like 192.168.x.x), which are never sent to AbuseIPDB
- Shows the results on a map of the 9 South African provinces
- Sorts the table with the highest risk first
- Downloads the report as CSV or PDF

## How to run it

1. Clone the project: `git clone https://github.com/Maria-Madibana/threat-intelligence-dashboard.git`
2. Install the packages: `pip install -r requirements.txt`
3. Copy `.env.example` to `.env` and put your free AbuseIPDB key in it (get one at abuseipdb.com/account/api)
4. Start the app: `python app.py`
5. Open http://127.0.0.1:5000

## Try it

Paste some IPs into the box (for example 8.8.8.8 and 185.220.101.4), or upload any log file that contains IP addresses.

## Good to know

- It checks a log once when you click Run scan. It is not live monitoring.
- A scan checks up to 50 public IPs. The most frequent IPs are checked first.
- AbuseIPDB lookups are kept for 1 hour, so repeat checks do not use up your daily limit (1,000 checks per day on the free plan).
- AbuseIPDB only gives the country. For South African IPs, the province comes from the free ip-api.com service, which uses plain http. Only IPs that AbuseIPDB places in South Africa are sent to it.
- The province is a guess based on where the internet provider is, so mobile networks are often placed in Gauteng.
- IPs from other countries stay in the table but are not drawn on the map.
- Scan results are kept in memory and are lost when you stop the app.

## Security

- The API key is in a `.env` file that is not uploaded to GitHub.
- Debug mode is off.
- Text from logs is shown as plain text, and CSV values are protected against spreadsheet formula injection.

## Built with

Python, Flask, AbuseIPDB API, ReportLab (PDF), Leaflet (map)