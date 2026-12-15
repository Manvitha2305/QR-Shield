# QR Shield — Malicious QR Code Scanner

A beginner-friendly Streamlit prototype for a cybersecurity hackathon.

## Features
- Upload and decode QR code images.
- Manually enter a URL for analysis.
- Heuristic URL risk score (0–100) with explanations.
- Optional URLhaus lookup (requires a valid URLhaus Auth-Key).
- Does not automatically open or visit scanned URLs.

## Requirements
- Python 3.10 or newer
- Internet connection for installing packages and optional URLhaus lookup

## Run on Windows
1. Extract the ZIP file.
2. Open the `QR_Shield` folder in VS Code.
3. Open Terminal → New Terminal.
4. (Optional but recommended) create a virtual environment:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

5. Install dependencies:

   ```powershell
   python -m pip install -r requirements.txt
   ```

6. Start the app:

   ```powershell
   python -m streamlit run app.py
   ```

7. Streamlit will show a local address, usually http://localhost:8501.

## URLhaus
The local URL checks work without URLhaus. To enable URLhaus, tick "Allow URLhaus lookup" in the sidebar and enter your URLhaus Auth-Key if you have one. The URL is sent to URLhaus only after you enable the lookup. If no key is available or the service fails, the app reports that the lookup is unavailable.

## Important safety limitations
- Risk score is a simple heuristic, not a probability or a guarantee.
- A low score does not prove a URL is safe.
- No URL is automatically opened by this application.
- The optional URLhaus lookup sends the submitted URL to a third-party service.
- This is a hackathon prototype, not a production security product.
