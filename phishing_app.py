import streamlit as st
import requests
import base64

API_KEY = "a322ab6bc1ebefb91f96ede6d9b394059b4de5db3c48fcd023436289ebda0fd7"
URL_SCAN = "https://www.virustotal.com/api/v3/urls"

st.title("🔒 Phishing URL Detection Tool")
st.write("Enter any URL to check if it is phishing or legitimate.")

url = st.text_input("Enter URL:")

if st.button("Check"):
    if url:
        try:
            # Encode URL in base64 (required for GET)
            url_bytes = url.encode('utf-8')
            url_b64 = base64.urlsafe_b64encode(url_bytes).decode().strip("=")

            # Step 1: Check if URL already exists in VirusTotal
            report_response = requests.get(f"{URL_SCAN}/{url_b64}", headers={"x-apikey": API_KEY})
            report = report_response.json()

            if "data" in report:
                stats = report["data"]["attributes"]["last_analysis_stats"]
                malicious_votes = stats.get("malicious", 0)
                harmless_votes = stats.get("harmless", 0)

                if malicious_votes > 0:
                    st.error(f"⚠️ This URL is detected as **Phishing/Malicious** ({malicious_votes} engines flagged it).")
                else:
                    st.success("✅ This URL is **Legitimate/Safe**.")
            else:
                st.warning("⚠️ This URL is new or not yet analyzed. Try another URL or wait a few minutes.")
                
        except Exception as e:
            st.error(f"An error occurred: {e}")
    else:
        st.warning("Please enter a URL")
