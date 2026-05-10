Gmail Threat Scanner & Security Scorer
A comprehensive security tool designed to detect and score potential phishing threats in Gmail. This project consists of a Google Apps Script Add-on for the user interface and a FastAPI (Python) Backend containerized with Docker for deep security analysis.

🚀 Features
The system evaluates emails based on a multi-layered security scoring engine (0-100 score):

Trusted Domains Whitelist: Automatically identifies and trusts emails from verified domains like google.com or openu.ac.il.

Thread Analysis: Distinguishes between new unsolicited emails and ongoing conversations to reduce false positives.

Executable Detection: Scans attachments for dangerous file extensions (.exe, .vbs, .bat, etc.).

Authentication Check (SPF): Analyzes raw email headers to verify sender identity via SPF status.

Link Analysis: Detects external URLs and warns users about potential malicious redirects.

Keyword Heuristics: Identifies suspicious keywords like "password", "urgent", or "bank".

🛠️ Project Structure

/addOn: Contains the Google Apps Script code (code.js and appsscript.json) used for the Gmail interface.

/backend: Contains the Python FastAPI logic (main.py) and the Dockerfile for containerization.

💻 Local Simulation Mode
To simplify demonstration, the Gmail Add-on currently runs in Simulation Mode. All security logic and scoring are performed locally within the Apps Script environment, ensuring seamless operation without external network dependencies while maintaining 100% logic consistency with the Python Backend.

🐳 Running the Backend (Docker)
To test the advanced security API:

Navigate to the backend folder.

Build the image: docker build -t email-security-backend ..

Run the container: docker run -p 8000:8000 email-security-backend.

Access interactive docs at: http://localhost:8000/docs.
