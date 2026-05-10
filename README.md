# Gmail Threat Scanner & Security Scorer

A comprehensive security tool designed to detect and score potential phishing threats in Gmail. This project consists of a Google Apps Script Add-on for the user interface and a containerized FastAPI (Python) Backend for deep security analysis.

## 🚀 Overview
The **Malicious Email Scorer** evaluates emails based on a multi-layered security engine. It assigns a risk score (0-100) and provides a clear verdict (SAFE, SUSPICIOUS, or DANGEROUS) to help users identify phishing attempts before they interact with malicious content.

## 🛠️ System Architecture & Design Decisions
The solution is split into two main components to balance user experience with sophisticated analysis:

1.  **Gmail Add-on (Frontend):** Built using Google Apps Script. It provides the UI directly within the Gmail interface.
2.  **FastAPI Backend (Analysis Engine):** A Python-based service that handles the heavy lifting of security logic.

### Why this architecture?
* **Decoupling:** Separating the UI from the logic allows for independent scaling and easier updates to the scoring algorithm without touching the Google Workspace configuration.
* **Security:** Sensitive analysis logic is kept on a controlled backend.
* **Simulation Mode:** For demonstration purposes, the Add-on includes a **Local Simulation Mode**. This ensures the tool remains functional even without a deployed public endpoint, maintaining 100% logic consistency with the Python backend.

## 🛡️ Security Scoring Logic
The engine evaluates the following markers:

| Feature | Description | Risk Impact |
| :--- | :--- | :--- |
| **Trusted Domains** | Whitelist of high-reputation domains (e.g., google.com, openu.ac.il). | **Immediate Trust** |
| **SPF Authentication** | Checks the Sender Policy Framework status from email headers. | **High** |
| **Executable Detection** | Scans attachments for dangerous extensions (.exe, .vbs, .bat). | **Critical** |
| **Link Analysis** | Detects external URLs that might lead to phishing sites. | **Medium** |
| **Keyword Heuristics** | Scans for urgency and credential-related terms (e.g., "password", "urgent"). | **Medium** |
| **Thread Context** | Distinguishes between new unsolicited emails and ongoing threads. | **Low** |

## 💻 Technical Stack
* **Frontend:** Google Apps Script (Javascript), Card Service API.
* **Backend:** Python 3.9, FastAPI, Pydantic, Uvicorn.
* **DevOps:** Docker, Clasp (Command Line Apps Script Projects).

## 🐳 Getting Started (Docker)
To run the analysis engine locally:

1.  Navigate to the `/backend` folder.
2.  **Build the image:**
    ```bash
    docker build -t email-security-backend .
    ```
3.  **Run the container:**
    ```bash
    docker run -p 8000:8000 email-security-backend
    ```
4.  **Interactive API Docs:** Access [http://localhost:8000/docs](http://localhost:8000/docs) to test the analysis endpoint.

## 📋 Security Considerations & Trade-offs
* **Data Privacy:** Only essential email metadata (headers, plain body) is processed to minimize exposure.
* **Input Validation:** All inputs are treated as untrusted. The backend uses Pydantic for strict schema validation.
* **Performance vs. Depth:** The local simulation mode in the Add-on prioritizes low latency for the user, while the Backend is designed for deeper asynchronous analysis.

---
*Developed as part of the Upwind Security Engineering Bootcamp Home Assignment.*
