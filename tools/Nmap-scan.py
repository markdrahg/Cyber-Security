#v1.3

import subprocess
import requests
import xml.etree.ElementTree as ET
import json
import re
import urllib.parse
from datetime import datetime

# ==========================================
# --- CONFIGURATION ---
# Change this to the target the interviewer gives you
TARGET = "scanme.nmap.org" 
# ==========================================

XML_FILE = "myscan.xml"
JSON_REPORT = "pentest_report.json"
HTML_REPORT = "pentest_report.html"
MODEL_NAME = "pentesting-model" 

# --- NVD API Function ---
def get_cves(product_name):
    if not product_name or product_name == "unknown" or product_name.strip() == "":
        return []
    
    print(f"[*] Querying NVD API for '{product_name}'...")
    encoded_name = urllib.parse.quote(product_name.strip())
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={encoded_name}&resultsPerPage=3"
    
    try:
        headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'}
        response = requests.get(url, headers=headers, timeout=15)
        
        if response.status_code != 200:
            print(f"[!] NVD API returned status code: {response.status_code}")
            return []
            
        data = response.json()
        
        if data.get('totalResults', 0) == 0:
            print(f"[-] NVD API returned 0 results for '{product_name}'.")
            return []
            
        cves = []
        for vuln in data.get('vulnerabilities', []):
            cve_id = vuln['cve']['id']
            description = vuln['cve']['descriptions'][0]['value']
            cves.append(f"{cve_id}: {description}")
            
        print(f"[+] NVD API found {len(cves)} CVEs.")
        return cves
        
    except Exception as e:
        print(f"[!] NVD API Exception: {e}")
        return []

# --- Main Execution ---
print(f"[*] Running Nmap scan against {TARGET} via WSL...")
# We removed the hardcoded port. It will now scan the top 1000 ports automatically.
# We added -T4 (faster timing) and --max-retries 1 to prevent it from hanging on firewalls.
nmap_cmd = ["wsl", "nmap", "-sV", "-T4", "--max-retries", "1", "-oX", XML_FILE, TARGET]

try:
    subprocess.run(nmap_cmd, check=True, timeout=300) # 5 minute timeout for the whole scan
except subprocess.TimeoutExpired:
    print("[!] Nmap scan timed out. The target might be heavily firewalled.")
    exit()

print("[*] Parsing XML results...")
tree = ET.parse(XML_FILE)
root = tree.getroot()

open_ports = []
real_cves = []

for host in root.findall('host'):
    for port in host.findall('.//port'):
        port_id = port.get('portid')
        state = port.find('state').get('state')
        service = port.find('service')
        
        if service is not None and state == 'open':
            service_name = service.get('name')
            product = service.get('product', '')
            version = service.get('version', '')
            
            port_info = f"Port {port_id}/tcp - {service_name} ({product} {version})"
            open_ports.append(port_info)
            
            if product:
                cves = get_cves(f"{product} {version}")
                if cves:
                    real_cves.extend(cves)

if not open_ports:
    print("\n[!] No open ports found on the top 1000 ports. The target might be heavily filtered.")
    scan_data = "No open ports found."
    cve_data = "N/A"
else:
    scan_data = "\n".join(open_ports)
    cve_data = "\n".join(real_cves) if real_cves else "No specific CVEs found in NVD for these exact versions."
    print(f"\n[+] Found Open Ports:\n{scan_data}")
    print(f"[+] Found Real CVEs:\n{cve_data}\n")

# --- AI Prompt ---
prompt = f"""
You are a senior penetration tester mentoring a junior. 
Here is the Nmap scan output for the target {TARGET}:
{scan_data}

Here is the REAL vulnerability data from the National Vulnerability Database (NVD) for these services:
{cve_data}

CRITICAL RULES:
1. ONLY use the NVD CVE data provided above. Do not invent or recall other CVEs from your memory.
2. If the NVD data says a CVE is an SSRF, do not call it Log4Shell.
3. Note that Apache HTTP Server is written in C and is NOT vulnerable to Java-based Log4j attacks.

Please provide:
1. A brief explanation of the open services.
2. An analysis of the provided NVD CVEs and their actual risk.
3. The next specific command or tool to run to investigate further.
"""

print("[*] Sending data to Local AI...")

try:
    response = requests.post('http://localhost:11434/api/generate', json={
        "model": MODEL_NAME,
        "prompt": prompt,
        "stream": False,
        "options": {
            "num_ctx": 8192
        }
    }, timeout=300) # 2 minute timeout for the AI to generate the response
    
    ai_analysis = response.json().get('response', 'AI failed to generate a response.')

    # Clean the thought tags
    ai_analysis = re.sub(r'<thought>.*?</thought>', '', ai_analysis, flags=re.DOTALL)
    ai_analysis = re.sub(r'<think>.*?</think>', '', ai_analysis, flags=re.DOTALL)
    ai_analysis = ai_analysis.replace("<thought>", "").replace("</thought>", "").replace("<think>", "").replace("</think>", "").strip()

    print("\n" + "="*50)
    print("🤖 AI PENTESTER ANALYSIS")
    print("="*50 + "\n")
    print(ai_analysis)

    # --- Save JSON Report ---
    print("\n[*] Saving structured report to JSON...")
    report_data = {
        "metadata": {
            "scan_time": datetime.now().isoformat(),
            "target": TARGET,
            "model_used": MODEL_NAME
        },
        "raw_scan_results": {
            "open_ports": open_ports,
            "nvd_cves": real_cves
        },
        "ai_analysis": ai_analysis
    }

    with open(JSON_REPORT, 'w') as json_file:
        json.dump(report_data, json_file, indent=4)
    print(f"[+] JSON saved to {JSON_REPORT}")

    # --- Save HTML Report ---
    print("[*] Generating HTML report...")
    ports_html = "".join([f"<li>{port}</li>" for port in open_ports]) if open_ports else "<li>No open ports found.</li>"
    cves_html = "".join([f"<li>{cve}</li>" for cve in real_cves]) if real_cves else "<li>No specific CVEs found.</li>"
    ai_html = ai_analysis.replace("\n", "<br>")
    
    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Pentest Report - {TARGET}</title>
    <style>
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #f4f7f6; color: #333; line-height: 1.6; padding: 20px; }}
        .container {{ max-width: 900px; margin: auto; background: #fff; padding: 30px; border-radius: 8px; box-shadow: 0 4px 8px rgba(0,0,0,0.1); }}
        h1 {{ color: #2c3e50; border-bottom: 2px solid #3498db; padding-bottom: 10px; }}
        h2 {{ color: #2980b9; margin-top: 30px; }}
        .meta {{ background: #ecf0f1; padding: 15px; border-radius: 5px; margin-bottom: 20px; font-size: 0.9em; }}
        .box {{ background: #f9f9f9; border-left: 4px solid #3498db; padding: 15px; margin-bottom: 20px; }}
        ul {{ margin-top: 0; }}
        .ai-response {{ background: #e8f4f8; padding: 20px; border-radius: 5px; border: 1px solid #bce8f1; white-space: pre-wrap; }}
        .warning {{ background: #fff3cd; color: #856404; padding: 15px; border-radius: 5px; border-left: 4px solid #ffeeba; margin-bottom: 20px; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🛡️ AI-Assisted Pentest Report</h1>
        
        <div class="meta">
            <strong>Target:</strong> {TARGET}<br>
            <strong>Date:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}<br>
            <strong>AI Model:</strong> {MODEL_NAME}
        </div>

        <div class="warning">
            <strong>Notice:</strong> This report was generated automatically by an AI pipeline. All findings require manual verification by a human security professional.
        </div>

        <h2>🔍 Open Ports & Services</h2>
        <div class="box">
            <ul>{ports_html}</ul>
        </div>

        <h2>🚨 Known Vulnerabilities (NVD)</h2>
        <div class="box">
            <ul>{cves_html}</ul>
        </div>

        <h2>🤖 AI Pentester Analysis</h2>
        <div class="ai-response">
            {ai_html}
        </div>
    </div>
</body>
</html>"""

    with open(HTML_REPORT, 'w', encoding='utf-8') as html_file:
        html_file.write(html_content)
    print(f"[+] HTML saved to {HTML_REPORT}")
    print("\n[✅] Pipeline complete! Open pentest_report.html in your browser.")

except Exception as e:
    print(f"[!] Error: {e}")