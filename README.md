# LinkSentry — URL Security Scanner

LinkSentry is an educational cybersecurity capstone project. It provides a clean web interface for submitting a URL to the VirusTotal API and displaying the returned analysis counts.

## Features

- Responsive white-and-blue interface
- URL input validation (HTTP and HTTPS)
- VirusTotal URL submission and analysis polling
- Malicious, suspicious, harmless and undetected result counts
- Link to the full VirusTotal report
- API key stored server-side in `.env`, never in browser code

## Requirements

- Python 3.9+
- Internet connection
- VirusTotal API key

## Setup on Windows

1. Extract the ZIP file.
2. Open the extracted `LinkSentry` folder in VS Code.
3. Open Terminal → New Terminal.
4. Create a virtual environment:

   ```bash
   python -m venv venv
   ```

5. Activate it:

   ```bash
   venv\Scripts\activate
   ```

6. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

7. Copy `.env.example` and rename the copy to `.env`.
8. Open `.env` and replace the placeholder with your VirusTotal API key:

   ```env
   VIRUSTOTAL_API_KEY=your_actual_api_key
   ```

9. Start the application:

   ```bash
   python app.py
   ```

10. Open `http://127.0.0.1:5000` in your browser.

## Important API notes

- LinkSentry uses VirusTotal API v3.
- API quotas and rate limits depend on the VirusTotal account and apply to all projects using that key.
- Do not commit `.env` or share your API key. `.gitignore` excludes `.env`.
- Submitted URLs are sent to VirusTotal. Do not submit private, confidential, internal, or sensitive URLs.
- VirusTotal results are reputation signals, not a guarantee that a URL is safe or malicious.
- A pending analysis can occur when VirusTotal has not finished processing the submission. Open the linked report to review its latest status.
- This project does not visit or crawl the submitted website itself.

## Project structure

```text
LinkSentry/
├── app.py
├── requirements.txt
├── .env.example
├── .gitignore
├── README.md
├── templates/
│   └── index.html
└── static/
    ├── css/
    │   └── style.css
    └── js/
        └── script.js
```
