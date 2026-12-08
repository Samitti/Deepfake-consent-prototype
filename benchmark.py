from pathlib import Path
import pandas as pd
from PIL import Image
from core_engine import protect_image, verify_image, simulate_attack

SAMPLE_DIR = Path("sample_images")
ATTACKS = ["metadata_strip", "jpeg_70", "jpeg_50", "resize_50", "crop_15"]


def run_benchmarks():
    images = list(SAMPLE_DIR.glob("*.jpg")) + list(SAMPLE_DIR.glob("*.png"))
    if not images:
        print("Place 5–15 test images (.jpg or .png) inside ./sample_images/ first.")
        return

    rows = []
    for img_path in images:
        pil_img = Image.open(img_path)
        prot = protect_image(pil_img, do_not_train=True,
                             no_synthetic_likeness=True)
        expected_id = prot["consent_id"]

        # Baseline (Unattacked)
        base_verdict = verify_image(prot["output_path"])
        rows.append({
            "image": img_path.name,
            "condition": "unattacked_baseline",
            "expected_id": expected_id,
            "extracted_id": base_verdict["watermark_id"],
            "c2pa_intact": base_verdict["c2pa_found"],
            "watermark_recovered": base_verdict["watermark_id"] == expected_id,
            "consent_resolved": base_verdict["registry_match"] is not None,
            "psnr_db": prot["psnr_db"],
            "ssim": prot["ssim"],
            "latency_ms": prot["latency_ms"],
        })

        # Simulated Platform Attacks
        for atk in ATTACKS:
            atk_path = simulate_attack(prot["output_path"], atk)
            v = verify_image(atk_path)
            rows.append({
                "image": img_path.name,
                "condition": atk,
                "expected_id": expected_id,
                "extracted_id": v["watermark_id"],
                "c2pa_intact": v["c2pa_found"],
                "watermark_recovered": v["watermark_id"] == expected_id,
                "consent_resolved": v["registry_match"] is not None,
                "psnr_db": prot["psnr_db"],
                "ssim": prot["ssim"],
                "latency_ms": prot["latency_ms"],
            })

    df = pd.DataFrame(rows)
    df.to_csv("benchmark_results.csv", index=False)
    print("\n=== SUMMARY RECOVERY RATES BY CONDITION ===")
    summary = df.groupby("condition")[
        ["c2pa_intact", "watermark_recovered", "consent_resolved"]].mean() * 100
    print(summary.round(1))
    print("\nSaved detailed results to benchmark_results.csv")


if __name__ == "__main__":
    run_benchmarks()
