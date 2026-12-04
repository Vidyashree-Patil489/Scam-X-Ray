import json
import os
import re
import sys
import unittest
from unittest.mock import patch

_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

from app import (
    AGREEMENT_FLOOR_AI_THRESHOLD,
    AGREEMENT_FLOOR_ML_THRESHOLD,
    AGREEMENT_FLOOR_SCORE,
    EVIDENCE_FLOOR_RULE_THRESHOLD,
    EVIDENCE_FLOOR_SCORE,
    app,
    compute_text_composite_score,
    score_to_risk_level,
)
from services.analyzer import _build_prompt
from services.category_classifier import classify_threat
from services.predictor import get_ml_score
from services.rule_engine import get_rule_analysis
from tests.fixtures.non_job_scam_variants import EXTRA_GENUINE_CONTROLS, SCAM_TYPE_VARIANTS

FIXTURE_MD_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "scamxray_test_cases.md")


def load_markdown_samples() -> dict[str, str]:
    """Read all screenshot (01-09), email (E1-E4), text (T1-T3), and legit (L1-L4) samples from scamxray_test_cases.md."""
    with open(FIXTURE_MD_PATH, "r", encoding="utf-8") as f:
        md = f.read()

    samples = {}
    for name, body in re.findall(r"\*\*([0-9]+_[A-Za-z0-9_]+)\*\*[^\n]*\n```\n(.*?)\n```", md, re.DOTALL):
        samples[name.strip()] = body.strip()
    for heading, body in re.findall(r"###\s+([ELT][0-9])\.[^\n]*\n```\n(.*?)\n```", md, re.DOTALL):
        samples[heading.strip()] = body.strip()
    return samples


MOCK_AI_UNAVAILABLE = {
    "explanation": "Mocked AI unavailable.",
    "safety_tips": ["Verify independently."],
    "llm_score": None,
}


class TestNonJobScamDetection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.samples = load_markdown_samples()
        cls.client = app.test_client()

    def _assert_all_spans_exact(self, text: str, matches: list[dict], context_label: str = ""):
        """Every returned flag span must satisfy text[start:end] == matched_text."""
        for m in matches:
            for sp in m.get("spans", []):
                start, end = sp["start"], sp["end"]
                self.assertGreaterEqual(start, 0, f"{context_label}: negative start in {m}")
                self.assertGreater(end, start, f"{context_label}: non-positive span in {m}")
                self.assertLessEqual(end, len(text), f"{context_label}: span end past text length in {m}")
                self.assertEqual(
                    text[start:end],
                    m["matched_text"],
                    f"{context_label}: text[{start}:{end}] != matched_text for rule '{m['rule']}'",
                )

    def _analyze_no_llm(self, text: str) -> dict:
        """Run /analyze with the LLM mocked out (no network)."""
        with patch("app.get_claude_explanation", return_value=MOCK_AI_UNAVAILABLE):
            resp = self.client.post("/analyze", json={"text": text, "input_type": "text"})
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self._assert_all_spans_exact(data["text"], data["matches"])
        return data

    # =========================================================================
    # 1. SCREENSHOT SAMPLES (01 - 07) WITHOUT LLM
    # =========================================================================

    def test_01_fake_kyc_sms(self):
        text = self.samples["01_scam_fake_kyc_sms"]
        res = get_rule_analysis(text)
        self._assert_all_spans_exact(text, res["matches"], "01_scam_fake_kyc_sms")
        self.assertGreaterEqual(res["rule_score"], 75)
        cat = classify_threat(text, "", res["matches"], res["categories"], {}, 0, res["rule_score"])
        self.assertEqual(cat["scam_category"], "Phishing / Account Verification")
        self.assertNotIn("job", res["categories"])

    def test_02_task_job_whatsapp(self):
        text = self.samples["02_scam_task_job_whatsapp"]
        res = get_rule_analysis(text)
        self._assert_all_spans_exact(text, res["matches"], "02_scam_task_job_whatsapp")
        cat = classify_threat(text, "", res["matches"], res["categories"], {}, 0, res["rule_score"])
        self.assertTrue(
            res["rule_score"] >= 71 or cat["scam_category"] == "Task / Part-Time Job Scam"
        )
        self.assertEqual(cat["scam_category"], "Task / Part-Time Job Scam")

    def test_03_customs_digital_arrest(self):
        text = self.samples["03_scam_customs_digital_arrest_whatsapp"]
        res = get_rule_analysis(text)
        self._assert_all_spans_exact(text, res["matches"], "03_scam_customs_digital_arrest_whatsapp")
        self.assertGreaterEqual(res["rule_score"], 75)
        cat = classify_threat(text, "", res["matches"], res["categories"], {}, 0, res["rule_score"])
        self.assertEqual(cat["scam_category"], "Authority Impersonation (Digital Arrest)")
        rule_names = {m["rule"] for m in res["matches"]}
        self.assertIn("Secrecy demand", rule_names)
        self.assertNotIn("Suspicious communication channel", rule_names)
        self.assertNotIn("Upfront fee for a job", rule_names)
        self.assertNotIn("job", res["categories"])
        for m in res["matches"]:
            self.assertNotEqual(m["category"], "job")

    def test_04_upi_refund_collect(self):
        text = self.samples["04_scam_upi_refund_collect_whatsapp"]
        res = get_rule_analysis(text)
        self._assert_all_spans_exact(text, res["matches"], "04_scam_upi_refund_collect_whatsapp")
        self.assertGreaterEqual(res["rule_score"], 75)
        self.assertGreaterEqual(len(res["matches"]), 2)
        cat = classify_threat(text, "", res["matches"], res["categories"], {}, 0, res["rule_score"])
        self.assertEqual(cat["scam_category"], "UPI / Payment Fraud")
        self.assertNotIn("job", res["categories"])

    def test_05_electricity_disconnection_sms(self):
        text = self.samples["05_scam_electricity_disconnection_sms"]
        res = get_rule_analysis(text)
        self._assert_all_spans_exact(text, res["matches"], "05_scam_electricity_disconnection_sms")
        self.assertGreaterEqual(res["rule_score"], 35)
        self.assertLessEqual(res["rule_score"], 74)
        self.assertFalse(any(m.get("severity_label") == "CRITICAL" for m in res["matches"]))
        cat = classify_threat(text, "", res["matches"], res["categories"], {}, 0, res["rule_score"])
        self.assertEqual(cat["scam_category"], "Utility Disconnection Scam")

    def test_06_investment_group_whatsapp(self):
        text = self.samples["06_scam_investment_group_whatsapp"]
        res = get_rule_analysis(text)
        self._assert_all_spans_exact(text, res["matches"], "06_scam_investment_group_whatsapp")
        self.assertGreaterEqual(res["rule_score"], 75)
        cat = classify_threat(text, "", res["matches"], res["categories"], {}, 0, res["rule_score"])
        self.assertEqual(cat["scam_category"], "Investment Scam")
        self.assertNotIn("Upfront fee for a job", {m["rule"] for m in res["matches"]})
        self.assertNotIn("job", res["categories"])

    def test_07_parcel_redelivery_fee_sms(self):
        text = self.samples["07_scam_parcel_redelivery_fee_sms"]
        res = get_rule_analysis(text)
        self._assert_all_spans_exact(text, res["matches"], "07_scam_parcel_redelivery_fee_sms")
        rule_names = {m["rule"] for m in res["matches"]}
        self.assertNotIn("Upfront fee for a job", rule_names)
        self.assertNotIn("job", res["categories"])
        cat = classify_threat(text, "", res["matches"], res["categories"], {}, 0, res["rule_score"])
        self.assertEqual(cat["scam_category"], "Delivery / Parcel Fee Scam")

    # =========================================================================
    # 2. EMAILS E1-E4 AND TEXTS T1-T3 FROM FIXTURES FILE
    # =========================================================================

    def test_emails_e1_to_e4_and_texts_t1_to_t3_high_risk(self):
        expected_categories = {
            "E1": "Phishing / Account Verification",
            "E2": "Fake Job Posting",
            "E3": "Phishing / Account Verification",
            "E4": "Gift-Card / Impersonation Scam",
            "T1": "Lottery / Prize / Scholarship Scam",
            "T2": "Customer-Care / Remote-Access Scam",
            "T3": "Loan-App Extortion",
        }
        for key, expected_cat in expected_categories.items():
            with self.subTest(sample=key):
                text = self.samples[key]
                data = self._analyze_no_llm(text)
                self.assertTrue(
                    data["rule_score"] >= 75 or data["risk_score"] >= 71,
                    f"{key} expected rule_score >= 75 or High risk, got rule={data['rule_score']}, risk={data['risk_score']}",
                )
                self.assertEqual(data["risk_level"], "High")
                self.assertEqual(data["scam_category"], expected_cat)
                if key != "E2":
                    self.assertNotIn("job", data["categories"], f"Non-job sample {key} leaked #job tag")
                    self.assertNotIn("Upfront fee for a job", {m["rule"] for m in data["matches"]})

    # =========================================================================
    # 3. PARAPHRASED, HINGLISH, AND OCR-NOISY VARIANTS FOR EVERY NEW SCAM TYPE
    # =========================================================================

    def test_paraphrased_hinglish_and_ocr_variants_for_all_new_scam_types(self):
        for scam_type, spec in SCAM_TYPE_VARIANTS.items():
            self.assertGreaterEqual(len(spec["variants"]), 3, f"{scam_type} must have >= 3 variants")
            for variant_name, text in spec["variants"].items():
                with self.subTest(scam_type=scam_type, variant=variant_name):
                    res = get_rule_analysis(text)
                    self._assert_all_spans_exact(text, res["matches"], f"{scam_type}/{variant_name}")
                    matched_rules = {m["rule"] for m in res["matches"]}
                    self.assertIn(
                        spec["expected_rule"],
                        matched_rules,
                        f"Variant {scam_type}/{variant_name} failed to trigger '{spec['expected_rule']}'; got {matched_rules}",
                    )
                    if "expected_category" in spec:
                        cat = classify_threat(text, "", res["matches"], res["categories"], {}, 0, res["rule_score"])
                        self.assertEqual(
                            cat["scam_category"],
                            spec["expected_category"],
                            f"Variant {scam_type}/{variant_name} wrong category: {cat['scam_category']}",
                        )

    def test_tiered_severities_for_account_block_investment_and_task(self):
        # Account-block phishing: 2 of 3 (block + KYC, no link) -> HIGH (not CRITICAL)
        two_of_three = "Dear user, your bank account will be suspended due to pending KYC update."
        res_2 = get_rule_analysis(two_of_three)
        acct_m = next(m for m in res_2["matches"] if m["rule"] == "Account-block phishing")
        self.assertEqual(acct_m["severity_label"], "HIGH")
        self._assert_all_spans_exact(two_of_three, res_2["matches"])

        # Investment scam without deposit -> HIGH (not CRITICAL)
        inv_no_dep = "Join our VIP stock tips group for assured 200% returns in 20 days!"
        res_inv = get_rule_analysis(inv_no_dep)
        inv_m = next(m for m in res_inv["matches"] if m["rule"] == "Investment scam")
        self.assertEqual(inv_m["severity_label"], "HIGH")
        self._assert_all_spans_exact(inv_no_dep, res_inv["matches"])

        # Task scam with 2 cues -> HIGH; with 3+ cues -> CRITICAL
        task_two = "Easy task: like YouTube videos from home, no experience needed."
        res_t2 = get_rule_analysis(task_two)
        t2_m = next(m for m in res_t2["matches"] if m["rule"] == "Task / part-time job scam")
        self.assertEqual(t2_m["severity_label"], "HIGH")
        self._assert_all_spans_exact(task_two, res_t2["matches"])

    # =========================================================================
    # 4. NEGATION GUARDS & GENUINE CONTROLS (MUST NOT REACH HIGH, NO CRITICAL)
    # =========================================================================

    def test_controls_do_not_reach_high_and_have_no_critical_flags(self):
        controls = {
            "08_LEGIT_bank_otp_sms": self.samples["08_LEGIT_bank_otp_sms"],
            "09_LEGIT_order_delivery_whatsapp": self.samples["09_LEGIT_order_delivery_whatsapp"],
            "L1_placement_email": self.samples["L1"],
            "L2_interview_invite": self.samples["L2"],
            "L3_genuine_kyc_reminder": self.samples["L3"],
            "L4_ordinary_message": self.samples["L4"],
            "extra_bank_debit_alert": EXTRA_GENUINE_CONTROLS["bank_debit_alert"],
            "extra_appointment_reminder": EXTRA_GENUINE_CONTROLS["appointment_reminder"],
        }
        for name, text in controls.items():
            with self.subTest(control=name):
                data = self._analyze_no_llm(text)
                self.assertNotEqual(data["risk_level"], "High", f"Control {name} falsely reached High: {data}")
                self.assertEqual(data["rule_score"], 0, f"Control {name} triggered unexpected flags: {data['rule_flags']}")
                self.assertEqual(len(data["matches"]), 0, f"Control {name} had matches: {data['matches']}")
                self.assertFalse(
                    any(m.get("severity_label") == "CRITICAL" for m in data["matches"]),
                    f"Control {name} had CRITICAL flag",
                )

    def test_otp_warning_negation_variants(self):
        warnings = [
            "Your OTP is 492811. Never share your OTP or UPI PIN with anyone.",
            "Bank alert: We never ask for your password, CVV or OTP on calls or SMS.",
            "445566 is your code. Dont share this OTP with anyone including bank staff.",
        ]
        for msg in warnings:
            res = get_rule_analysis(msg)
            self.assertEqual(res["matches"], [], f"Warning falsely flagged: {msg} -> {res['matches']}")
            self.assertEqual(res["rule_score"], 0)

    # =========================================================================
    # 5. UPFRONT FEE SPLIT & MULTI-CATEGORY HIGHEST-POINTS SELECTION
    # =========================================================================

    def test_upfront_fee_split_job_vs_non_job(self):
        non_job = "Please pay a processing fee of Rs 500 to unlock your membership."
        res_non = get_rule_analysis(non_job)
        rules_non = {m["rule"] for m in res_non["matches"]}
        self.assertIn("Unexpected payment request", rules_non)
        self.assertNotIn("Upfront fee for a job", rules_non)
        self.assertNotIn("job", res_non["categories"])
        self._assert_all_spans_exact(non_job, res_non["matches"])

        job_msg = "Urgent hiring for Data Entry job! Pay a processing fee of Rs 500 to confirm joining."
        res_job = get_rule_analysis(job_msg)
        rules_job = {m["rule"] for m in res_job["matches"]}
        self.assertIn("Upfront fee for a job", rules_job)
        self.assertIn("Unexpected payment request", rules_job)
        self._assert_all_spans_exact(job_msg, res_job["matches"])

    def test_multi_category_picks_highest_total_points(self):
        # Combines Lottery (35 + 18 = 53 pts) with UPI collect request (35 pts) -> Lottery wins
        combined = (
            "Congratulations! You have won Rs 5,00,000 in the Lucky Draw. "
            "Pay Rs 1,000 processing fee and approve the collect request to claim your prize."
        )
        res = get_rule_analysis(combined)
        self._assert_all_spans_exact(combined, res["matches"])
        cat = classify_threat(combined, "", res["matches"], res["categories"], {}, 0, res["rule_score"])
        self.assertEqual(cat["scam_category"], "Lottery / Prize / Scholarship Scam")

    # =========================================================================
    # 6. JOB-SCAM REGRESSION WITH HIGHLIGHT SPANS
    # =========================================================================

    def test_job_scam_regression_and_spans(self):
        amazon = (
            "Amazon India\n"
            "Work From Home 2026 Recruitment\n"
            "@ Salary: Rs.50,000/month\n"
            "@ Hours: 2-3 hours daily only\n"
            "Processing Fee: Rs.599 (One Time)\n"
            "Contact HR Priya: +91 99887 76655\n"
            "WhatsApp Only No Calls Please"
        )
        res_amz = get_rule_analysis(amazon)
        self._assert_all_spans_exact(amazon, res_amz["matches"], "amazon")
        self.assertEqual(len(res_amz["matches"]), 4)
        self.assertEqual(
            {m["rule"] for m in res_amz["matches"]},
            {
                "Unexpected payment request",
                "Suspicious job offer",
                "Suspicious communication channel",
                "Upfront fee for a job",
            },
        )
        cat_amz = classify_threat(amazon, "", res_amz["matches"], res_amz["categories"], {}, 0, res_amz["rule_score"])
        self.assertEqual(cat_amz["scam_category"], "Fake Job Posting")

        urgent_hiring = (
            "URGENT HIRING\n"
            "Work From Home Opportunity!\n"
            "No Experience Required\n"
            "Registration Fee: ₹499 only\n"
            "WhatsApp Only"
        )
        res_uh = get_rule_analysis(urgent_hiring)
        self._assert_all_spans_exact(urgent_hiring, res_uh["matches"], "urgent_hiring")
        self.assertGreaterEqual(res_uh["rule_score"], 71)
        self.assertIn("Upfront fee for a job", {m["rule"] for m in res_uh["matches"]})

        withheld = (
            "Online Job Portal\n"
            "Urgent requirement for Back Office / Data Entry.\n"
            "Interview is scheduled for tomorrow.\n"
            "Share your CV on WhatsApp. Office address will be shared after CV is received."
        )
        res_wh = get_rule_analysis(withheld)
        self._assert_all_spans_exact(withheld, res_wh["matches"], "withheld")
        self.assertIn("Withheld interview address or venue", {m["rule"] for m in res_wh["matches"]})
        cat_wh = classify_threat(withheld, "", res_wh["matches"], res_wh["categories"], {}, 0, res_wh["rule_score"])
        self.assertEqual(cat_wh["scam_category"], "Potential Recruitment Scam")

    # =========================================================================
    # 7. COMPOSITE SCORING FLOORS (EVIDENCE FLOOR + AI/ML AGREEMENT FLOOR)
    # =========================================================================

    def test_agreement_and_evidence_floors(self):
        # Verify named constants match spec
        self.assertEqual(EVIDENCE_FLOOR_RULE_THRESHOLD, 75)
        self.assertEqual(EVIDENCE_FLOOR_SCORE, 75)
        self.assertEqual(AGREEMENT_FLOOR_AI_THRESHOLD, 80)
        self.assertEqual(AGREEMENT_FLOOR_ML_THRESHOLD, 60)
        self.assertEqual(AGREEMENT_FLOOR_SCORE, 71)

        # (rule 0, AI 85, ML 90) -> overall >= 71
        self.assertGreaterEqual(compute_text_composite_score(0, 90, 85), 71)
        self.assertEqual(score_to_risk_level(compute_text_composite_score(0, 90, 85)), "High")

        # (rule 0, AI 85, ML 30) -> no agreement floor (0*0.4 + 85*0.35 + 30*0.25 = 37.25 -> 37)
        score_low_ml = compute_text_composite_score(0, 30, 85)
        self.assertEqual(score_low_ml, 37)
        self.assertLess(score_low_ml, 71)

        # Layer unavailable -> no agreement floor
        score_no_ml = compute_text_composite_score(0, None, 85)
        self.assertLess(score_no_ml, 71)
        score_no_ai = compute_text_composite_score(0, 90, None)
        self.assertLess(score_no_ai, 71)

        # Existing evidence floor unchanged
        self.assertEqual(compute_text_composite_score(75, 0, 0), 75)
        self.assertGreaterEqual(compute_text_composite_score(92, 10, 10), 92)

    # =========================================================================
    # 8. LLM PROMPT CONTENT CHECK (NO NETWORK)
    # =========================================================================

    def test_llm_prompt_covers_non_job_scams_and_benign_transactional_messages(self):
        prompt = _build_prompt("Test message", [], 10, is_ocr=False)
        lower = prompt.lower()
        for expected_term in ("upi", "kyc", "customs", "parcel", "investment", "utility", "task"):
            self.assertIn(expected_term, lower, f"Prompt missing '{expected_term}'")
        self.assertIn("do not assume the reader is a student", lower)
        self.assertIn('contains the word "otp"', lower)
        self.assertIn("critical visual limitation", lower)
        self.assertIn("never make claims about visual elements", lower)


if __name__ == "__main__":
    unittest.main()
