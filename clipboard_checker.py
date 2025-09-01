import streamlit as st
import requests
import pyperclip
import time
import base64

API_KEY = "a322ab6bc1ebefb91f96ede6d9b394059b4de5db3c48fcd023436289ebda0fd7"
URL_SCAN = "https://www.virustotal.com/api/v3/urls"

st.title("📋 Real-Time Phishing URL Checker (Clipboard Monitor)")
st.write("Copy a URL anywhere (email, message, browser), and it will be checked automatically.")

# Store last clipboard content
last_clipboard = ""

while True:
    clipboard_content = pyperclip.paste()
    
    if clipboard_content != last_clipboard:
        last_clipboard = clipboard_content
        
        if clipboard_content.startswith("http://") or clipboard_content.startswith("https://"):
            st.write(f"🔍 Checking URL: {clipboard_content}")
            
            try:
                # Encode URL in base64 for GET
                url_bytes = clipboard_content.encode('utf-8')
                url_b64 = base64.urlsafe_b64encode(url_bytes).decode().strip("=")

                report_response = requests.get(f"{URL_SCAN}/{url_b64}", headers={"x-apikey": API_KEY})
                report = report_response.json()

                if "data" in report:
                    stats = report["data"]["attributes"]["last_analysis_stats"]
                    malicious_votes = stats.get("malicious", 0)

                    if malicious_votes > 0:
                        st.error(f"⚠️ Malicious URL detected! ({malicious_votes} engines flagged it)")
                    else:
                        st.success("✅ URL is Safe / Legitimate")
                else:
                    st.warning("⚠️ URL not scanned yet. Try again in a few seconds.")
                    
            except Exception as e:
                st.error(f"Error checking URL: {e}")
    
    time.sleep(2)  # small delay to avoid busy-loop
