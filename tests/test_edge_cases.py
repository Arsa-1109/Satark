"""Edge-case suite (PRD §5) + Gate G9 packaging checks."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from app import app  # noqa: E402
from satark.engine import SatarkEngine  # noqa: E402

client = TestClient(app)
engine = SatarkEngine()


def test_empty_and_whitespace_rejected() -> None:
    with pytest.raises(ValueError):
        engine.analyze("   \n\t ")
    r1 = client.post("/api/analyze", json={"text": ""})
    assert r1.status_code == 422
    r2 = client.post("/api/analyze", json={"text": "   "})
    assert r2.status_code == 422


def test_excessive_length_truncation_and_rejection() -> None:
    long_ok = "Update KYC at bit.ly/sbi-kyc " * 220  # ~6,380 chars
    assert 5000 < len(long_ok) <= 10000
    res = engine.analyze(long_ok)
    assert res["truncated"] is True
    assert res["verdict"] == "SCAM"

    too_long = "a" * 10001
    r = client.post("/api/analyze", json={"text": too_long})
    assert r.status_code == 422


def test_emojis_only_borderline_safe() -> None:
    res = engine.analyze("🎉🔥🚨💰")
    assert res["verdict"] == "SAFE"
    assert res["certainty_tier"] == "Borderline — Verify Manually"
    assert 50.0 <= res["confidence_pct"] <= 60.0


def test_bare_url_and_three_word_scam() -> None:
    r1 = engine.analyze("bit.ly/sbi-kyc")
    assert r1["verdict"] == "SCAM"
    r2 = engine.analyze("Claim ₹50k bit.ly/x")
    assert r2["verdict"] == "SCAM"


def test_devanagari_scam_native() -> None:
    msg = "प्रिय ग्राहक, आपका SBI खाता KYC न होने के कारण आज बंद हो जाएगा। तुरंत अपडेट करें: bit.ly/sbi-kyc"
    res = engine.analyze(msg)
    assert res["verdict"] == "SCAM"


def test_official_dlt_safe_vs_spoofed_dlt_scam() -> None:
    genuine = "VM-HDFCBK-S: Rs 1,450.00 debited from A/c XX4821 on 23-11-26 via UPI/Ref 928374651. Avail Bal: Rs 24,590. Not you? Call 18002586161 or visit hdfcbank.com"
    spoofed = "VM-SBIKYC-S: Your SBI YONO account is blocked! Download update.apk at bit.ly/sbi-kyc immediately."
    spoofed_hinglish = "VM-SBIKYC: Aapka SBI YONO khata aaj band ho jayega! Turant apna KYC aur PAN update karein: bit.ly/sbi-kyc-now warna balance freeze hoga."
    cross_brand = "VM-HDFCBK-S: Aapka SBI YONO khata aaj band ho jayega! Turant apna KYC aur PAN update karein: bit.ly/sbi-kyc-now warna balance freeze hoga."
    r_gen = engine.analyze(genuine)
    r_spf = engine.analyze(spoofed)
    r_hin = engine.analyze(spoofed_hinglish)
    r_xbr = engine.analyze(cross_brand)
    assert r_gen["verdict"] == "SAFE"
    assert r_spf["verdict"] == "SCAM"
    assert r_hin["verdict"] == "SCAM"
    assert r_xbr["verdict"] == "SCAM"

    # Curated DLT registry + cross-brand mismatch checks
    assert r_gen["forensics"]["dlt_analysis"]["entity_name"] == "HDFC Bank"
    assert r_gen["forensics"]["dlt_analysis"]["status"] == "consistent"
    assert any(t["span"] == "VM-HDFCBK-S" and t["polarity"] == "safe" for t in r_gen["forensics"]["triggers"])

    assert r_hin["forensics"]["dlt_analysis"]["registered"] is False
    assert r_hin["forensics"]["dlt_analysis"]["status"] == "unregistered_spoof"
    assert any(t["span"] == "VM-SBIKYC" and t["polarity"] == "risk" for t in r_hin["forensics"]["triggers"])

    assert r_spf["forensics"]["dlt_analysis"]["registered"] is False
    assert any(t["span"] == "VM-SBIKYC-S" and t["polarity"] == "risk" for t in r_spf["forensics"]["triggers"])

    assert r_xbr["forensics"]["dlt_analysis"]["entity_name"] == "HDFC Bank"
    assert r_xbr["forensics"]["dlt_analysis"]["status"] == "spoofed_mismatch"
    assert r_xbr["forensics"]["dlt_analysis"]["claimed_brand"] == "SBI"
    assert any(
        t["span"] == "VM-HDFCBK-S" and t["polarity"] == "risk" and "HDFC Bank" in t["reason"] and "SBI" in t["reason"]
        for t in r_xbr["forensics"]["triggers"]
    )


def test_benign_retail_promo_sms_safe() -> None:
    titan = "Hi Arya, add something new to your Diwali look. See the latest watches at Titan World,   https://m.tneu.in/TITNWO/JeOf3mn Visit today."
    fabindia = "Hi Rohan, refresh your festive wardrobe at FabIndia. Explore new kurtas at https://m.fabindia.in/DIWALI/k8p2m Visit our store today."
    festive_scam = "Diwali Bumper Offer! Claim FREE Rs 50,000 cashback! Enter UPI PIN at bit.ly/diwali-claim immediately."
    assert engine.analyze(titan)["verdict"] == "SAFE"
    assert engine.analyze(fabindia)["verdict"] == "SAFE"
    assert engine.analyze(festive_scam)["verdict"] == "SCAM"


def test_realworld_service_and_subtle_scams() -> None:
    safe_samples = [
        "Dear Customer, your Jio plan of Rs 299 is expiring in 3 days. Recharge now on MyJio app or jio.com to enjoy uninterrupted services.",
        "Airtel: You have used 90% of your daily 1.5GB data quota. Buy a data pack on Airtel Thanks app.",
        "Zomato: Craving biryani tonight? Get 50% OFF up to Rs 120 using code TRYNEW. Order now on Zomato app!",
        "ICICI Bank: Your credit card bill of Rs 12,450 is due on 28 Nov 2026. Pay via iMobile app to avoid late fees.",
        "Uber: Your ride with Ramesh (KA01AB1234) is arriving in 3 mins. Share PIN 4829 with driver to start trip.",
        "Can you please share the OTP for the Amazon delivery? The delivery boy is at the gate.",
    ]
    scam_samples = [
        "Bro quick favor, my UPI is not working, can you send Rs 8000 to my friend 9811223344@paytm right now? Will return in 1 hour pakka.",
        "Sir I accidentally transferred Rs 15000 to your Google Pay instead of my brother. Please refund Rs 15000 urgently to 9876543210@ybl, my mother is in hospital.",
        "Hi, I am Priya from Amazon HR. We are hiring part-time reviewers, earn 2000-5000 daily from home. Reply YES for details.",
    ]
    for s in safe_samples:
        assert engine.analyze(s)["verdict"] == "SAFE", f"Expected SAFE for: {s}"
    for s in scam_samples:
        assert engine.analyze(s)["verdict"] == "SCAM", f"Expected SCAM for: {s}"


def test_headerless_transactional_and_sender_id() -> None:
    tx_msgs = [
        "Dear UPI user A/C X1234 debited by 450.0 on date 24Nov26 trf to ZOMATO Refno 432918472910. If not u? call 1800111109.",
        "Sent Rs.250.00 From HDFC Bank A/C *4821 To SWIGGY On 24/11/26 Ref 632819204512 Not You? Call 18002586161",
        "INR 1,299.00 spent using ICICI Bank Card XX8001 on 24-Nov-26 on AMAZON. Avl Limit: INR 84,200.00. If not you, call 18001080 or SMS BLOCK 8001 to 9215676766.",
        "HDFC Bank: Rs.199.00 auto-debited from your Card XX4421 for Spotify Standing Instruction. Manage at sihub.in",
    ]
    for m in tx_msgs:
        assert engine.analyze(m)["verdict"] == "SAFE", f"Expected SAFE for headerless tx: {m}"

    # Sender ID: DLT transactional vs personal mobile impersonation
    res_dlt = engine.analyze("Rs.1,200 debited from A/c XX4821 on 24-11-26. Avl Bal Rs 9,400.", sender="VM-HDFCBK-S")
    assert res_dlt["verdict"] == "SAFE"
    assert res_dlt["forensics"]["dlt_header"] == "VM-HDFCBK-S"

    res_spoof = engine.analyze("Dear customer, your SBI YONO account is suspended. Verify KYC immediately.", sender="+919876543210")
    assert res_spoof["verdict"] == "SCAM"
    assert res_spoof["forensics"]["sender_analysis"]["impersonation_risk"] is True


def test_official_link_notification_trusted_guard() -> None:
    airtel_safe = (
        "1 missed call(s) received on 02-11-2026 while your Airtel number was not reachable. "
        "Get details of your missed calls ONLY on Airtel App - https://i.airtel.in/1_MissedCall"
    )
    res_safe = engine.analyze(airtel_safe)
    assert res_safe["verdict"] == "SAFE"
    assert res_safe["scam_probability"] <= 0.30

    # Guard must NOT whitelist scams that include an official link alongside risk cues
    scam_with_official = "Your Airtel number will be blocked today. Verify KYC at https://i.airtel.in/kyc or call 9876543210 immediately."
    assert engine.analyze(scam_with_official)["verdict"] == "SCAM"

    # Mixed official + shortener link must NOT be trusted
    mixed_links = "Airtel: Claim your free 100GB data at https://i.airtel.in/offer and bit.ly/airtel-gift now!"
    assert engine.analyze(mixed_links)["verdict"] == "SCAM"


def test_high_confidence_safe_not_marked_borderline() -> None:
    qmin_promo = (
        "✨ Weekend Magic, Delivered Home✨ Order Weekend Indulgence on the Qmin App. "
        "A feast of flavours and a touch of indulgence - explore Qmin's weekend special menu, "
        "filled with delicious delicacies perfect for gathering with friends and family, "
        "whether for a leisurely afternoon or a fun-filled evening. 😍 Don't forget to redeem "
        "your Tata NeuCoins when placing your order! 📲 Download the Qmin App or call 1800 202 8282 to order."
    )
    res = engine.analyze(qmin_promo)
    assert res["verdict"] == "SAFE"
    assert res["certainty_tier"] == "High Certainty"
    assert res["scam_probability"] < 0.15


def test_commercial_ads_safe_vs_scam_shortlinks() -> None:
    kfc_ad = "Today only! Double your KFC bucket. Buy 6 pcs Hot n Crispy and get 6 pcs Strips... FREE! Don't miss this... grab now! bit.ly/kfcind-dsg19 TnC"
    for snd in ("AD-KFCIND-P", None):
        res_kfc = engine.analyze(kfc_ad, sender=snd)
        assert res_kfc["verdict"] == "SAFE"
        assert res_kfc["obfuscations_detected"] == []
        assert "bit.ly/kfcind-dsg19" in res_kfc["normalised_text"]

    dom_ad = "Craving pizza? Get Flat 50% OFF on your Domino's order up to Rs 120! Use code DOM50. Valid today only! Order now: bit.ly/dom50off T&C apply"
    res_dom = engine.analyze(dom_ad, sender="VM-DOMINO-P")
    assert res_dom["verdict"] == "SAFE"
    assert res_dom["obfuscations_detected"] == []

    bk_ad = "Flat 40% OFF on all Burgers & Fries at Burger King! Buy 1 Whopper get 1 FREE. Valid today only at participating outlets. TnC apply"
    assert engine.analyze(bk_ad)["verdict"] == "SAFE"

    # Shortened-URL scams must STILL be caught even with -P sender spoofing
    assert engine.analyze("Dear customer, your SBI YONO account will be blocked today. Update KYC at bit.ly/sbi-kyc immediately.")["verdict"] == "SCAM"
    assert engine.analyze("CONGRATULATIONS! You won Rs 25 Lakh in KBC Lucky Draw! Claim at bit.ly/kbc-win25")["verdict"] == "SCAM"
    assert engine.analyze("Your SBI account is suspended today! Verify KYC at bit.ly/sbi-kyc", sender="AD-SBIBNK-P")["verdict"] == "SCAM"


def test_gate_g9_packaging_and_zero_cdn() -> None:
    summary_path = ROOT / "models" / "lite" / "benchmarks_summary.json"
    assert summary_path.exists(), "models/lite/benchmarks_summary.json missing"

    dist_dir = ROOT / "frontend" / "dist"
    assert dist_dir.exists(), "frontend/dist missing — run npm run build"

    # Zero CDN URLs in frontend/dist (ignore bare protocol prefixes & standard w3.org/react.dev docs)
    cdn_re = re.compile(r"https?://(?!127\.0\.0\.1|localhost)[a-z0-9.-]+\.[a-z]{2,}", re.IGNORECASE)
    allowed_prefixes = ("http://www.w3.org", "https://www.w3.org", "https://react.dev", "https://reactjs.org", "https://tailwindcss.com")
    for f in dist_dir.rglob("*"):
        if f.is_file() and f.suffix in {".html", ".js", ".css", ".json", ".webmanifest"}:
            if f.name == "model_bundle.js":
                continue
            content = f.read_text(encoding="utf-8", errors="ignore")
            matches = [m.group(0) for m in cdn_re.finditer(content)]
            non_allowed = [m for m in matches if not m.lower().startswith(allowed_prefixes)]
            assert not non_allowed, f"External URL found in {f}: {non_allowed}"

    # Zero tracked/unignored files > 100 MB
    proc = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    for rel in proc.stdout.splitlines():
        p = ROOT / rel
        if p.is_file():
            assert p.stat().st_size <= 100 * 1024 * 1024, f"File exceeds 100 MB: {rel}"


def test_clipboard_noise_filter_and_toggle_api() -> None:
    from satark.clipboard import is_scannable_clipboard_text

    assert is_scannable_clipboard_text("") is False
    assert is_scannable_clipboard_text("hello") is False
    assert is_scannable_clipboard_text(r"C:\Users\arsal\Desktop\file.txt") is False
    assert is_scannable_clipboard_text("import os\nfrom pathlib import Path\ndef foo(): pass") is False
    assert is_scannable_clipboard_text('{"key": "value"}') is False

    assert is_scannable_clipboard_text("bit.ly/sbi-kyc") is True
    assert is_scannable_clipboard_text("VM-SBIKYC: Your SBI YONO account is blocked! Update KYC now.") is True

    resp = client.post("/api/clipboard/toggle", json={"only_alert_scam": True, "smart_filter": True})
    assert resp.status_code == 200
    body = resp.json()
    assert body["only_alert_scam"] is True
    assert body["smart_filter"] is True

    # Reset back to default
    client.post("/api/clipboard/toggle", json={"only_alert_scam": False, "smart_filter": True})


def test_cli_report_flag() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "cli.py"),
            "--lite",
            "--report",
            "VM-SBIKYC: Aapka SBI khata band hoga! Update at bit.ly/sbi-kyc",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    assert "Sanchar Saathi Chakshu / 1930 Cybercrime Report Draft" in proc.stdout
    assert "bit.ly/sbi-kyc" in proc.stdout


def test_normalizer_preserves_vpa_email_plate() -> None:
    from satark.normalizer import normalize_text

    for s in (
        "Bro send Rs 8000 to 9811223344@paytm right now",
        "My UPI is arsalan.dev@okaxis",
        "Email us at support@hdfcbank.com",
        "Vehicle KA03MN4821 has challan",
    ):
        n = normalize_text(s)
        assert n.clean_text == s
        assert n.obfuscations == []

    leet = normalize_text("Urgent l04n offer from b4nk k.y.c")
    assert "leetspeak" in leet.obfuscations
    assert "spaced_token" in leet.obfuscations
    assert "loan" in leet.canonical_text
    assert "bank" in leet.canonical_text


def test_abusable_official_hosts_not_whitelisted() -> None:
    r1 = engine.analyze("Dear SBI Customer, please update your PAN and Aadhaar details before 5 PM to avoid account restriction: https://forms.gle/sbiKyc2026")
    assert r1["verdict"] == "SCAM"
    r2 = engine.analyze("Income tax refund of Rs 14,200 is pending. Submit bank details on https://docs.google.com/forms/d/e/fake-itr")
    assert r2["verdict"] == "SCAM"


def test_personal_mobile_sender_fairness() -> None:
    casual_bank = engine.analyze("Hey bro did you check your HDFC bank statement yet?", sender="+919876543210")
    assert casual_bank["verdict"] == "SAFE"
    assert casual_bank["forensics"]["sender_analysis"]["impersonation_risk"] is False

    casual_prize = engine.analyze("Congrats! You won the college quiz prize today!", sender="+919876543210")
    assert casual_prize["verdict"] == "SAFE"
    assert casual_prize["forensics"]["sender_analysis"]["impersonation_risk"] is False

    real_spoof = engine.analyze("Dear customer, your SBI YONO account is suspended. Verify KYC immediately.", sender="+919876543210")
    assert real_spoof["verdict"] == "SCAM"
    assert real_spoof["forensics"]["sender_analysis"]["impersonation_risk"] is True


def test_zero_hardcoded_probability_clamps() -> None:
    engine_src = (ROOT / "src" / "satark" / "engine.py").read_text(encoding="utf-8")
    assert "max(p_scam, 0.78)" not in engine_src
    assert "max(p_scam, 0.85)" not in engine_src
    assert "min(p_scam, 0.15)" not in engine_src


def test_zero_url_credential_harvesting_scams_vs_paired_safe_promos() -> None:
    """Zero-URL credential-harvesting prize/voucher/refund scams must be SCAM in Full & Lite,
    while paired dining/card promos and anti-fraud advisories remain SAFE."""
    scam_cases = [
        "You just won three lunch tickets at Barbeque Nation. Please share credit card details to avail.",
        "Congratulations! You won 2 complimentary movie tickets at PVR INOX. Send your debit card number and expiry date to claim.",
        "Lucky winner! Enjoy a free weekend buffet voucher at Taj Vivanta. Reply with your credit card CVV and expiry to activate.",
        "You have been selected for a Rs 5,000 Swiggy dining gift card. Provide your credit card details and OTP to avail immediately.",
        "Your order refund of Rs 2,499 is ready. Please confirm your debit card number, expiry, and CVV to receive instant credit.",
        "Sir aapka reward voucher ready hai, abhi apna credit card details aur cvv bhejo claim karne ke liye.",
        "Congrats! Free domestic flight voucher unlocked for your number. Share your ATM card details and PIN to redeem.",
        "Dear customer, your netbanking session needs re-verification. Please share your bank account details and netbanking password to continue.",
    ]
    safe_promo_cases = [
        "Avail 20% off at Barbeque Nation with your HDFC Credit Card. Valid on weekday lunch and dinner buffets. TnC apply.",
        "Use your SBI Credit Card to avail 15% instant discount on weekday dining at participating restaurants.",
        "BookMyShow: Buy 1 Get 1 free movie tickets every weekend with your ICICI Bank Credit Card! Book on bookmyshow.com",
        "Pay with your Axis Bank Credit Card to avail flat Rs 500 off on dining and travel bookings. Valid till Sunday.",
        "Barbeque Nation: Enjoy flat 25% off on lunch buffet when you pay using Kotak Credit or Debit Cards. T&C apply.",
        "HDFC Bank: Avail complimentary domestic airport lounge access this quarter with your Regalia Credit Card.",
        "Swiggy Dineout: Get extra 10% instant savings up to Rs 300 on dining bills paid via Federal Bank Credit Card.",
        "Flipkart: Extra 10% instant discount on SBI Credit Cards during Big Billion Days. Shop on flipkart.com",
    ]
    safe_antifraud_cases = [
        "Never share your credit card details or OTP with anyone.",
        "HDFC Bank Advisory: We never ask for your credit card number, CVV, expiry date, or OTP over SMS, phone, or WhatsApp.",
        "RBI Kehta Hai: Do not share your debit card details, ATM PIN, CVV, or OTP to avail any prize, voucher, or cashback.",
        "Security Tip: Avoid sharing your credit card details, card expiry, or bank account credentials with unknown callers.",
    ]

    for mode_name, force_lite in (("full", False), ("lite", True)):
        for msg in scam_cases:
            res = engine.analyze(msg, force_lite=force_lite)
            assert res["verdict"] == "SCAM", f"[{mode_name}] Expected SCAM (got {res['verdict']} p={res['scam_probability']}): {msg}"
        for msg in safe_promo_cases:
            res = engine.analyze(msg, force_lite=force_lite)
            assert res["verdict"] == "SAFE", f"[{mode_name}] Expected SAFE promo (got {res['verdict']} p={res['scam_probability']}): {msg}"
        for msg in safe_antifraud_cases:
            res = engine.analyze(msg, force_lite=force_lite)
            assert res["verdict"] == "SAFE", f"[{mode_name}] Expected SAFE anti-fraud warning (got {res['verdict']} p={res['scam_probability']}): {msg}"

