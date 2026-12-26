# Argus — Web Log Threat Analyzer

This is my capstone project for the Codomax Cybersecurity & Ethical Hacking internship. I wanted to build something that actually connects to what I learned in the earlier modules instead of a random unrelated app, so this tool reads web server logs and flags the same kind of attacks I tested for in Module 03 (SQL Injection, XSS) plus a few extra categories I researched while building this (command injection, path traversal, brute-force logins, request-rate anomalies, known scanner user-agents).

**Live demo:** _add your Netlify link here once deployed_
**Video walkthrough:** _add your demo video link here_

## Why I built it this way

Instead of just one big script, I split it into three files so it's easier to read and to change later:

- `index.html` – the page structure and the tabs (Overview, Findings, IP Watchlist, Timeline, Settings)
- `style.css` – all the visual design, dark "security console" theme
- `app.js` – the actual detection logic

Everything runs **entirely in the browser**. There's no backend and no data is sent anywhere — you paste a log, it's analyzed locally in JavaScript, and nothing leaves your device. I did it this way on purpose so it's safe to use on real logs without worrying about where the data goes, and so it can be hosted for free as a static site.

## How detection works

Each line of the log is checked against a set of regex-based rules (see `RULES` in `app.js`). If a line matches, it gets tagged with a risk level:

| Risk level | Example trigger |
|---|---|
| Critical | SQL injection syntax, `<script>` tags, command injection characters |
| High | Path traversal (`../../`), repeated failed logins from one IP |
| Medium | Access to admin/sensitive paths, known scanner user-agents, unusual request rate |
| Low | A single failed login attempt |

On top of the per-line rules, there are two heuristics that look across multiple lines:

- **Brute-force detection** – if the same IP fails to log in more times than the threshold set in Settings (default 3), every one of those lines gets flagged as a brute-force attempt.
- **Rate anomaly detection** – if one IP sends more requests in a single minute than the threshold in Settings (default 20), those requests get flagged, since that can mean a bot or a scripted attack.

All of this can be tuned from the **Settings** tab — rules can be turned off individually if they create too many false positives for a particular log format, and both thresholds are adjustable.

The **Overview** tab also calculates a 0–100 "exposure score" for the whole log, based on how many findings there are and how severe they are, just to give a quick at-a-glance read before digging into the details.

## Known limitations

This is a learning project, not a production SOC tool, so I want to be upfront about what it doesn't do:

- Detection is pattern-based (regex), so a well-obfuscated attack could slip past it — this is the same limitation real signature-based tools have before they add more advanced detection.
- It only understands the Apache/Nginx "Common Log Format" style timestamp (`[26/Dec/2026:14:02:11]`) for the Timeline tab. Other log formats will still be scanned for attack patterns, just without a timeline.
- It currently only accepts logs pasted as text, not uploaded log files directly.

## How to use it

1. Open the page.
2. Paste a log into the text box, or click **Load sample log** to try it with the included example.
3. Click **Scan log**.
4. Use the tabs to look at the overall score, the individual flagged lines, which IPs are the worst offenders, and (if timestamps are available) when the activity happened.
5. Click **Export report** to download a plain-text summary of the findings.

A sample log is also included at `sample-logs/demo.log` if you want to test it outside the "Load sample log" button.

## Tech used

Plain HTML, CSS and JavaScript — no frameworks, no build step, no dependencies to install. This was a deliberate choice so the whole thing can be deployed just by uploading the files, with nothing to compile.

## Disclaimer

This tool is for learning and demonstration purposes as part of my internship. Only use it to analyze logs you own or have explicit permission to review.

— Aditiya Singh
