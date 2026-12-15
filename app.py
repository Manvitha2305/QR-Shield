import streamlit as st
from PIL import Image
import numpy as np

from qr_scanner import decode_qr
from url_analyzer import analyze_url
from threat_checker import check_urlhaus

st.set_page_config(
    page_title="QR Shield | QR Security Scanner",
    page_icon="🛡️",
    layout="wide",
)

st.markdown("""
<style>
.stApp { background: #07111f; color: #e8f0fb; }
.block-container { padding-top: 2rem; max-width: 1150px; }
.hero {
    padding: 1.5rem 1.7rem; border-radius: 18px;
    background: linear-gradient(120deg, #102b46, #102039);
    border: 1px solid #244968; margin-bottom: 1.2rem;
}
.hero h1 { color: #eaf6ff; margin: 0; }
.hero p { color: #a9c5dc; margin-bottom: 0; }
.panel {
    background: #0e1c2d; border: 1px solid #203951;
    border-radius: 14px; padding: 1rem 1.2rem;
}
.small-note { color: #9bb1c7; font-size: .9rem; }
div[data-testid="stMetric"] {
    background: #0e1c2d; border: 1px solid #203951;
    padding: 14px; border-radius: 12px;
}
</style>
""", unsafe_allow_html=True)

st.markdown("""
<div class="hero">
  <h1>🛡️ QR SHIELD</h1>
  <p>Inspect QR codes and URLs before you trust them.</p>
</div>
""", unsafe_allow_html=True)

st.warning(
    "Safety notice: QR Shield does not open scanned links. "
    "A low score or no threat-intelligence match does NOT guarantee that a URL is safe."
)

if "history" not in st.session_state:
    st.session_state.history = []

with st.sidebar:
    st.header("⚙️ Settings")
    st.caption("Threat-intelligence checking is optional.")
    check_external = st.checkbox(
        "Allow URLhaus lookup",
        value=False,
        help="If enabled, the URL you submit will be sent to URLhaus for checking."
    )
    urlhaus_key = st.text_input(
        "URLhaus Auth-Key (optional)",
        type="password",
        help="Enter a key only if you have one. It is used for this session and is not saved."
    )
    st.divider()
    st.markdown("### About")
    st.caption("QR Shield is a prototype. Its local URL score is heuristic, not a probability.")

tab_qr, tab_manual, tab_history = st.tabs(
    ["📷 Scan QR image", "🔗 Check a URL", "🕘 Session history"]
)

def show_analysis(raw_value: str):
    value = raw_value.strip()
    st.subheader("Decoded content")
    st.code(value, language=None)

    if not (value.lower().startswith("http://") or value.lower().startswith("https://")):
        st.info("This QR code does not contain an HTTP/HTTPS URL. Treat unexpected text or contact details cautiously.")
        return

    result = analyze_url(value)
    score = result["score"]
    level = result["level"]

    if level == "Critical":
        st.error(f"🚨 {level} risk — score {score}/100")
    elif level == "High":
        st.error(f"⚠️ {level} risk — score {score}/100")
    elif level == "Moderate":
        st.warning(f"⚠️ {level} risk — score {score}/100")
    else:
        st.success(f"🟢 {level} risk — score {score}/100")

    c1, c2, c3 = st.columns(3)
    c1.metric("Risk score", f"{score}/100")
    c2.metric("Classification", level)
    c3.metric("URL scheme", result["scheme"].upper())

    st.markdown("#### Why this URL received its score")
    if result["reasons"]:
        for reason in result["reasons"]:
            st.write(f"• {reason}")
    else:
        st.write("No listed heuristic warning was detected. This does not prove the URL is safe.")

    if check_external:
        with st.spinner("Checking URLhaus…"):
            threat = check_urlhaus(value, urlhaus_key.strip() or None)
        if threat["status"] == "malicious":
            st.error("URLhaus reports this URL as a known malicious URL. Do not visit it.")
            if threat.get("detail"):
                st.caption(threat["detail"])
            score = 100
            level = "Critical"
        elif threat["status"] == "not_found":
            st.info("URLhaus returned no match. This is not proof that the URL is safe.")
        else:
            st.warning(f"URLhaus check unavailable: {threat.get('detail', 'Unknown error')}")
    else:
        st.caption("URLhaus lookup was not requested. You can enable it in the sidebar.")

    st.markdown("#### Recommended action")
    if level in ("High", "Critical"):
        st.write("Do not open the link or enter personal information. Verify it independently using the organisation's official website or contact details.")
    elif level == "Moderate":
        st.write("Check the domain carefully and verify the sender before proceeding.")
    else:
        st.write("Continue to be cautious. Check the domain and context before opening it.")

    st.session_state.history.insert(0, {"content": value, "score": score, "level": level})
    st.session_state.history = st.session_state.history[:10]

with tab_qr:
    st.markdown("### Upload a QR code image")
    uploaded = st.file_uploader(
        "Choose a PNG, JPG or JPEG image",
        type=["png", "jpg", "jpeg"],
        key="qr_upload"
    )
    if uploaded is not None:
        try:
            image = Image.open(uploaded).convert("RGB")
            left, right = st.columns([1, 1])
            with left:
                st.image(image, caption="Uploaded QR image", use_container_width=True)
            with right:
                if st.button("🔍 Scan QR code", type="primary", use_container_width=True):
                    decoded = decode_qr(image)
                    if decoded:
                        show_analysis(decoded)
                    else:
                        st.error("No readable QR code was detected. Try a clearer, well-lit image.")
        except Exception as exc:
            st.error(f"Could not read this image: {exc}")

    st.divider()
    st.markdown("### 📷 Scan QR using Camera")

    if "start_camera" not in st.session_state:
        st.session_state.start_camera = False

    if not st.session_state.start_camera:
        if st.button("📷 Start Camera"):
            st.session_state.start_camera = True
            st.rerun()

    else:
        camera_photo = st.camera_input(
            "Take a picture of the QR code",
            key="qr_camera"
        )

        if camera_photo is not None:
            camera_image = Image.open(camera_photo).convert("RGB")

            if st.button("🔍 Scan Captured QR"):
                decoded = decode_qr(camera_image)

                if decoded:
                    show_analysis(decoded)
                else:
                    st.error("No QR code detected. Try again.")

        if st.button("❌ Close Camera"):
            st.session_state.start_camera = False
            st.rerun()
   

           
with tab_manual:
    st.markdown("### Enter a URL manually")
    manual_url = st.text_input("URL", placeholder="https://example.com")
    if st.button("Analyze URL", type="primary"):
        if not manual_url.strip():
            st.warning("Enter a URL first.")
        else:
            show_analysis(manual_url)

with tab_history:
    st.markdown("### Recent checks in this session")
    if not st.session_state.history:
        st.info("No scans yet.")
    else:
        for item in st.session_state.history:
            st.write(f"**{item['level']} — {item['score']}/100**")
            st.code(item["content"], language=None)

st.divider()
st.caption("QR Shield • Educational hackathon prototype • Never automatically opens scanned URLs.")
