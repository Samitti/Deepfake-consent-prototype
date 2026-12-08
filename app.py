import os
import tempfile
import streamlit as st
from PIL import Image
import numpy as np
from skimage.metrics import peak_signal_noise_ratio as psnr
from skimage.metrics import structural_similarity as ssim

from core_engine import (
    protect_image,
    verify_image,
    simulate_attack,
    load_registry,
)

st.set_page_config(
    page_title="Privacy-Preserving Deepfake Consent & Provenance",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ Privacy-Preserving Provenance & Consent Infrastructure")
st.caption(
    "Dual-Layer Protection: Pseudonymous C2PA Content Credentials (Hard Binding) + "
    "Invisible Perceptual Watermarking (Soft Binding) + DID Consent Registry"
)

tab1, tab2, tab3, tab4 = st.tabs([
    "1. Protect & Sign Photo",
    "2. Verify & Recover Consent",
    "3. Social Media Attack Simulator",
    "4. Pseudonymous Consent Registry",
])

# --- TAB 1: PROTECT & SIGN ---
with tab1:
    st.subheader("Attach Anonymous Consent Controls to Your Photo")
    col_left, col_right = st.columns([1, 1])

    with col_left:
        uploaded = st.file_uploader(
            "Upload a portrait or test image (.jpg / .png)", type=["jpg", "jpeg", "png"])
        do_not_train = st.checkbox(
            "Block AI Model Training (c2pa.ai_training = notAllowed)", value=True)
        no_likeness = st.checkbox(
            "Block Synthetic Likeness / Deepfake Cloning", value=True)
        anon_mode = st.checkbox(
            "Anonymous Mode (Strip PII; bind via hashed did:key)", value=True, disabled=True)
        salt = st.text_input(
            "Optional Private Passphrase / Salt (never stored in image)", type="password")

        run_protect = st.button(
            "🔒 Embed Watermark & Sign C2PA Credential", type="primary", disabled=uploaded is None)

    with col_right:
        if uploaded and run_protect:
            pil_in = Image.open(uploaded)
            with st.spinner("Embedding DWT-DCT-SVD watermark & signing C2PA manifest..."):
                res = protect_image(
                    pil_in,
                    do_not_train=do_not_train,
                    no_synthetic_likeness=no_likeness,
                    custom_salt=salt,
                )

            st.success(
                f"Protected! Consent ID: **{res['consent_id']}** | Subject DID: `{res['subject_did']}`")
            m1, m2, m3 = st.columns(3)
            m1.metric("Visual Quality (PSNR)",
                      f"{res['psnr_db']} dB", help=">35 dB is visually imperceptible")
            m2.metric("Structural Similarity (SSIM)",
                      f"{res['ssim']}", help="1.0000 = identical to human eye")
            m3.metric("Processing Time", f"{res['latency_ms']} ms")

            if not res["c2pa_attached"]:
                st.warning(
                    f"Note: C2PA manifest fallback triggered ({res['c2pa_error']}). Soft watermark active.")

            st.image(
                res["output_path"], caption="Protected Image (Visually Identical to Original)", width=360)
            with open(res["output_path"], "rb") as f:
                st.download_button(
                    label="⬇️ Download Protected Image",
                    data=f.read(),
                    file_name=f"protected_{res['consent_id']}.png",
                    mime="image/png",
                )

# --- TAB 2: VERIFY & RECOVER ---
with tab2:
    st.subheader("Verify Authenticity & Consent (Platform / AI Scraper Check)")
    verify_file = st.file_uploader("Upload an image to inspect C2PA & Watermark signals", type=[
                                   "jpg", "jpeg", "png"], key="verify_up")

    if verify_file:
        with tempfile.NamedTemporaryFile(delete=False, suffix=os.path.splitext(verify_file.name)[1]) as tmp:
            tmp.write(verify_file.read())
            tmp_path = tmp.name

        verdict = verify_image(tmp_path)
        os.remove(tmp_path)

        if "PROTECTED" in verdict["effective_consent_status"] or "VERIFIED" in verdict["effective_consent_status"]:
            st.error(f"🛑 **{verdict['effective_consent_status']}**")
        else:
            st.info(f"ℹ️ **{verdict['effective_consent_status']}**")

        c1, c2, c3 = st.columns(3)
        c1.metric("Layer 1: C2PA Manifest",
                  "INTACT" if verdict["c2pa_found"] else "STRIPPED / MISSING")
        c2.metric("Layer 2: Pixel Watermark ID",
                  verdict["watermark_id"] or "NOT DETECTED")
        c3.metric("Recovery Path", verdict["recovery_method"])

        if verdict["registry_match"]:
            st.markdown(
                "**Resolved Pseudonymous Registry Record (Zero PII Leaked):**")
            st.json(verdict["registry_match"])
        if verdict["c2pa_manifest"]:
            with st.expander("Inspect Raw C2PA Cryptographic Manifest JSON"):
                st.json(verdict["c2pa_manifest"])

# --- TAB 3: ATTACK SIMULATOR ---
with tab3:
    st.subheader("Simulate Social Media Stripping, Compression & Cropping")
    st.write(
        "Test what happens when a social media platform strips metadata or degrades the image.")

    attack_up = st.file_uploader("Upload a Protected Image from Tab 1", type=[
                                 "png", "jpg", "jpeg"], key="atk_up")
    attack_choice = st.selectbox(
        "Select Simulated Platform Transformation",
        options=[
            ("metadata_strip", "1. Metadata Stripping (Simulate Instagram / X Upload)"),
            ("jpeg_70", "2. Moderate JPEG Re-Compression (Quality = 70%)"),
            ("jpeg_50", "3. Heavy JPEG Re-Compression (Quality = 50%)"),
            ("resize_50", "4. 50% Downscale Resize (Geometric Attack)"),
            ("crop_15", "5. 15% Border Crop (Geometric Attack)"),
        ],
        format_func=lambda x: x[1],
    )

    if attack_up and st.button("⚡ Run Attack & Test Survival"):
        with tempfile.NamedTemporaryFile(delete=False, suffix=".png") as tmp:
            tmp.write(attack_up.read())
            orig_tmp = tmp.name

        attacked_path = simulate_attack(orig_tmp, attack_choice[0])
        post_verdict = verify_image(attacked_path)

        col_a, col_b = st.columns(2)
        with col_a:
            st.image(
                attacked_path, caption=f"After Transformation: {attack_choice[1]}", width=340)
        with col_b:
            st.markdown("### Survival Results")
            st.write(
                f"**C2PA Hard-Binding Survived?** {'✅ Yes' if post_verdict['c2pa_found'] else '❌ No (Stripped)'}")
            st.write(
                f"**Extracted Watermark ID:** `{post_verdict['watermark_id']}`")
            st.write(
                f"**Consent Record Recovered?** {'✅ Yes' if post_verdict['registry_match'] else '❌ Failed'}")
            st.write(
                f"**Active Recovery Mechanism:** {post_verdict['recovery_method']}")

        os.remove(orig_tmp)

# --- TAB 4: REGISTRY ---
with tab4:
    st.subheader("Pseudonymous Consent Registry (`consent_registry.json`)")
    st.write(
        "Stores only cryptographic DIDs and consent flags—no names, emails, or IP addresses.")
    reg = load_registry()
    if reg:
        st.json(reg)
    else:
        st.info(
            "No protected assets registered yet. Protect an image in Tab 1 to populate the registry.")
