import os
import io
import json
import time
import uuid
import hashlib
import datetime
from pathlib import Path

import cv2
import numpy as np
from PIL import Image
from skimage.metrics import peak_signal_noise_ratio as psnr
from skimage.metrics import structural_similarity as ssim

from imwatermark import WatermarkEncoder, WatermarkDecoder
import c2pa
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

REGISTRY_PATH = Path("consent_registry.json")
CERTS_DIR = Path("certs")
WM_METHOD = "dwtDctSvd"  # Frequency-domain DWT+DCT+SVD watermarking
WM_BIT_LENGTH = 64       # 8 ASCII characters = 64 bits


def ensure_test_certs():
    """Generates a local ES256 keypair and self-signed cert for C2PA prototype signing."""
    CERTS_DIR.mkdir(exist_ok=True)
    key_path = CERTS_DIR / "es256_private.pem"
    cert_path = CERTS_DIR / "es256_cert.pem"

    if not key_path.exists() or not cert_path.exists():
        private_key = ec.generate_private_key(ec.SECP256R1())
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "CA"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME,
                               "Pseudonymous Privacy Provenance Prototype"),
            x509.NameAttribute(NameOID.COMMON_NAME,
                               "did:key:pseudonymous-signer"),
        ])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
            .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(private_key, hashes.SHA256())
        )
        key_path.write_bytes(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    return cert_path.read_bytes(), key_path.read_bytes()


def load_registry() -> dict:
    if REGISTRY_PATH.exists():
        return json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    return {}


def save_registry(registry: dict):
    REGISTRY_PATH.write_text(json.dumps(registry, indent=2), encoding="utf-8")


def generate_pseudonymous_did(secret_salt: str = "") -> tuple[str, str]:
    """
    Creates an 8-char watermark pointer ID (64 bits) and a hashed pseudonymous DID
    so zero real-world identity/PII is embedded in the media file.
    """
    raw_seed = f"{uuid.uuid4()}-{secret_salt}-{time.time()}".encode("utf-8")
    digest = hashlib.sha256(raw_seed).hexdigest()
    short_id = digest[:8].upper()  # 8 chars = 64 bits for invisible watermark
    did = f"did:key:z6Mk{digest[8:40]}"
    return short_id, did


def embed_soft_watermark(bgr_img: np.ndarray, short_id: str) -> np.ndarray:
    """Embeds an 8-character (64-bit) consent ID invisibly into image frequency bands."""
    padded_id = short_id.ljust(8)[:8]
    encoder = WatermarkEncoder()
    encoder.set_watermark("bytes", padded_id.encode("utf-8"))
    return encoder.encode(bgr_img, WM_METHOD)


def decode_soft_watermark(bgr_img: np.ndarray) -> str | None:
    """Extracts the 64-bit consent ID from image pixels even if metadata is stripped."""
    try:
        decoder = WatermarkDecoder("bytes", WM_BIT_LENGTH)
        wm_bytes = decoder.decode(bgr_img, WM_METHOD)
        decoded = wm_bytes.decode(
            "utf-8", errors="ignore").strip("\x00").strip()
        return decoded if len(decoded) == 8 else None
    except Exception:
        return None


def sign_c2pa_manifest(
    input_path: str,
    output_path: str,
    did: str,
    short_id: str,
    do_not_train: bool = True,
    no_synthetic_likeness: bool = True,
):
    """Signs a C2PA Content Credential containing pseudonymous DID & training-mining assertions."""
    certs_pem, key_pem = ensure_test_certs()
    training_rule = "notAllowed" if do_not_train else "allowed"
    likeness_rule = "notAllowed" if no_synthetic_likeness else "allowed"

    manifest_json = {
        "claim_generator": "PrivacyProvenancePrototype/1.0",
        "title": f"ConsentProtectedAsset_{short_id}",
        "assertions": [
            {
                "label": "c2pa.training-mining",
                "data": {
                    "entries": {
                        "c2pa.ai_training": {"use": training_rule},
                        "c2pa.ai_generative_training": {"use": training_rule},
                        "c2pa.data_mining": {"use": training_rule},
                    }
                },
            },
            {
                "label": "org.privacy.biometric-consent",
                "data": {
                    "subject_did": did,
                    "consent_pointer_id": short_id,
                    "synthetic_likeness_cloning": likeness_rule,
                    "pii_included": False,
                },
            },
        ],
    }

    def sign_callback(data: bytes) -> bytes:
        priv_key = serialization.load_pem_private_key(key_pem, password=None)
        return priv_key.sign(data, ec.ECDSA(hashes.SHA256()))

    signer = c2pa.Signer.from_callback(
        callback=sign_callback,
        alg=c2pa.C2paSigningAlg.ES256,
        certs=certs_pem.decode("utf-8"),
        tsa_url=None,
    )
    builder = c2pa.Builder(manifest_json)
    builder.sign_file(input_path, output_path, signer)


def protect_image(
    pil_img: Image.Image,
    do_not_train: bool = True,
    no_synthetic_likeness: bool = True,
    custom_salt: str = "",
    output_dir: str = "protected_outputs",
) -> dict:
    """
    Full dual-layer protection pipeline:
    1. Embeds soft-binding invisible watermark first (so pixels are finalized).
    2. Signs hard-binding C2PA manifest second (so cryptographic hash covers watermarked pixels).
    3. Registers pseudonymous consent rules in local consent registry.
    """
    start_time = time.perf_counter()
    Path(output_dir).mkdir(exist_ok=True)

    short_id, did = generate_pseudonymous_did(custom_salt)
    rgb_orig = np.array(pil_img.convert("RGB"))
    bgr_orig = cv2.cvtColor(rgb_orig, cv2.COLOR_RGB2BGR)

    # Layer 1: Invisible Watermark
    bgr_wm = embed_soft_watermark(bgr_orig, short_id)
    rgb_wm = cv2.cvtColor(bgr_wm, cv2.COLOR_BGR2RGB)

    temp_wm_path = os.path.join(output_dir, f"temp_{short_id}.png")
    final_signed_path = os.path.join(output_dir, f"protected_{short_id}.png")
    Image.fromarray(rgb_wm).save(temp_wm_path, format="PNG")

    # Layer 2: C2PA Hard-Binding Manifest
    c2pa_attached = False
    c2pa_error = None
    try:
        sign_c2pa_manifest(
            temp_wm_path,
            final_signed_path,
            did=did,
            short_id=short_id,
            do_not_train=do_not_train,
            no_synthetic_likeness=no_synthetic_likeness,
        )
        c2pa_attached = True
    except Exception as exc:
        # Fallback if C2PA signing encounters an environment issue
        Image.fromarray(rgb_wm).save(final_signed_path, format="PNG")
        c2pa_error = str(exc)

    if os.path.exists(temp_wm_path):
        os.remove(temp_wm_path)

    # Compute imperceptibility metrics
    psnr_val = float(psnr(rgb_orig, rgb_wm, data_range=255))
    ssim_val = float(ssim(rgb_orig, rgb_wm, channel_axis=2, data_range=255))
    elapsed_ms = (time.perf_counter() - start_time) * 1000

    # Layer 3: Record in Pseudonymous Consent Registry
    registry = load_registry()
    registry[short_id] = {
        "consent_id": short_id,
        "subject_did": did,
        "do_not_train": do_not_train,
        "no_synthetic_likeness": no_synthetic_likeness,
        "status": "ACTIVE_OPT_OUT" if (do_not_train or no_synthetic_likeness) else "PERMISSIVE",
        "created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    save_registry(registry)

    return {
        "consent_id": short_id,
        "subject_did": did,
        "output_path": final_signed_path,
        "c2pa_attached": c2pa_attached,
        "c2pa_error": c2pa_error,
        "psnr_db": round(psnr_val, 2),
        "ssim": round(ssim_val, 4),
        "latency_ms": round(elapsed_ms, 1),
    }


def verify_image(image_path: str) -> dict:
    """
    Checks Layer 1 (C2PA manifest). If stripped, falls back to Layer 2 (invisible watermark)
    and queries the pseudonymous consent registry.
    """
    result = {
        "c2pa_found": False,
        "c2pa_manifest": None,
        "watermark_id": None,
        "registry_match": None,
        "effective_consent_status": "UNVERIFIED / NO CONSENT TAG FOUND",
        "recovery_method": "None",
    }

    # Step 1: Check C2PA Hard-Binding Manifest
    try:
        with c2pa.Reader(image_path) as reader:
            manifest_json = json.loads(reader.json())
            if manifest_json.get("active_manifest"):
                result["c2pa_found"] = True
                result["c2pa_manifest"] = manifest_json
                result["recovery_method"] = "Layer 1: C2PA Cryptographic Manifest"
    except Exception:
        result["c2pa_found"] = False

    # Step 2: Check Soft-Binding Invisible Watermark
    bgr = cv2.imread(image_path)
    if bgr is not None:
        extracted_id = decode_soft_watermark(bgr)
        result["watermark_id"] = extracted_id
        registry = load_registry()
        if extracted_id and extracted_id in registry:
            result["registry_match"] = registry[extracted_id]
            if not result["c2pa_found"]:
                result["recovery_method"] = "Layer 2 Fallback: Invisible Watermark + DID Registry"

    # Determine unified verdict
    if result["registry_match"]:
        rec = result["registry_match"]
        if rec["do_not_train"] or rec["no_synthetic_likeness"]:
            result["effective_consent_status"] = "PROTECTED: DO NOT TRAIN / NO SYNTHETIC LIKENESS"
        else:
            result["effective_consent_status"] = "ALLOWED BY CREATOR"
    elif result["c2pa_found"]:
        result["effective_consent_status"] = "C2PA VERIFIED (DO NOT TRAIN)"

    return result


def simulate_attack(image_path: str, attack_type: str, out_dir: str = "attack_outputs") -> str:
    """Applies simulated social media transformations to test provenance survival."""
    Path(out_dir).mkdir(exist_ok=True)
    pil_img = Image.open(image_path).convert("RGB")
    base_name = Path(image_path).stem

    if attack_type == "metadata_strip":
        # Strips all EXIF and C2PA JUMBF boxes by re-saving raw pixel array
        out_path = os.path.join(out_dir, f"{base_name}_stripped.png")
        clean_img = Image.fromarray(np.array(pil_img))
        clean_img.save(out_path, format="PNG")
        return out_path

    elif attack_type == "jpeg_70":
        out_path = os.path.join(out_dir, f"{base_name}_jpeg70.jpg")
        pil_img.save(out_path, format="JPEG", quality=70)
        return out_path

    elif attack_type == "jpeg_50":
        out_path = os.path.join(out_dir, f"{base_name}_jpeg50.jpg")
        pil_img.save(out_path, format="JPEG", quality=50)
        return out_path

    elif attack_type == "resize_50":
        out_path = os.path.join(out_dir, f"{base_name}_resize50.png")
        w, h = pil_img.size
        resized = pil_img.resize(
            (max(64, w // 2), max(64, h // 2)), Image.Resampling.BILINEAR)
        resized.save(out_path, format="PNG")
        return out_path

    elif attack_type == "crop_15":
        out_path = os.path.join(out_dir, f"{base_name}_crop15.png")
        w, h = pil_img.size
        dx, dy = int(w * 0.075), int(h * 0.075)
        cropped = pil_img.crop((dx, dy, w - dx, h - dy))
        cropped.save(out_path, format="PNG")
        return out_path

    raise ValueError(f"Unknown attack_type: {attack_type}")
