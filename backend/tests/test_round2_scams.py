import json
import os
import re
import sys
import textwrap
import unittest
from unittest.mock import patch

_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

from app import app, compute_text_composite_score, score_to_risk_level
from services.category_classifier import classify_threat
from services.rule_engine import get_rule_analysis
from tests.test_non_job_scams import load_markdown_samples

MOCK_AI_UNAVAILABLE = {
    "explanation": "Mocked AI unavailable.",
    "safety_tips": ["Verify independently."],
    "llm_score": None,
}

EXACT_ELECTRICITY_OCR = (
    "AX-POWERB\n"
    "Dear Consumer, your electricity connection\n"
    "will be disconnected tonight at 9:30 pm\n"
    "because last months bill is not updated.\n"
    "Contact our officer immediately on 99999\n"
    "00000. Do not delay.\n"
    "6:02 pm"
)


def hard_wrap_ocr(text: str, width: int = 40) -> str:
    """Simulate Tesseract OCR hard line wrapping (~40 chars) including splitting phone numbers across lines."""
    wrapped_lines = []
    for para in text.split("\n"):
        if not para.strip():
            wrapped_lines.append("")
            continue
        # Force a line break inside 10-digit space-separated phone numbers like '99999 00000'
        para_split = re.sub(r"\b(\d{5})\s+(\d{5})\b", r"\1\n\2", para)
        for sub in para_split.split("\n"):
            if len(sub) <= width:
                wrapped_lines.append(sub)
            else:
                wrapped_lines.extend(
                    textwrap.wrap(sub, width=width, break_long_words=False, break_on_hyphens=False)
                )
    return "\n".join(wrapped_lines)


class TestRound2ScamFixes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.samples = load_markdown_samples()
        cls.client = app.test_client()

    def _assert_spans_valid(self, text: str, matches: list[dict], highlight_spans: list[dict] | None = None, label: str = ""):
        for m in matches:
            for sp in m.get("spans", []):
                start, end = sp["start"], sp["end"]
                self.assertGreaterEqual(start, 0, f"{label}: negative start")
                self.assertGreater(end, start, f"{label}: invalid span")
                self.assertLessEqual(end, len(text), f"{label}: span past end")
                self.assertEqual(text[start:end], m["matched_text"], f"{label}: span text mismatch for {m['rule']}")
        if highlight_spans is not None:
            for sp in highlight_spans:
                start, end = sp["start"], sp["end"]
                self.assertGreaterEqual(start, 0, f"{label}: negative highlight_span start")
                self.assertGreater(end, start, f"{label}: non-positive highlight_span")
                self.assertLessEqual(end, len(text), f"{label}: highlight_span past end")
                self.assertNotIn(text[end - 1], ".,;:!?)'\"]}>", f"{label}: trailing punctuation in link span")

    def _analyze_no_llm(self, text: str) -> dict:
        with patch("app.get_claude_explanation", return_value=MOCK_AI_UNAVAILABLE):
            resp = self.client.post("/analyze", json={"text": text, "input_type": "text"})
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.data)
        self._assert_spans_valid(data["text"], data["matches"], data.get("highlight_spans", []))
        return data

    # =========================================================================
    # ITEM 1: LINK HIGHLIGHTING (highlight_spans, separate from matches/flags)
    # =========================================================================

    def test_link_highlighting_http_www_and_bare_domain_with_path(self):
        # 1. Bare domain with path + trailing period on a flagged message
        challan_msg = (
            "URGENT: Traffic fine unpaid. Pay now or your account will be blocked. "
            "Settle at parivahan-echallan.xyz/pay."
        )
        res = get_rule_analysis(challan_msg)
        self._assert_spans_valid(challan_msg, res["matches"], res["highlight_spans"], "challan")
        self.assertGreater(len(res["matches"]), 0)
        links = [challan_msg[sp["start"]:sp["end"]] for sp in res["highlight_spans"]]
        self.assertEqual(links, ["parivahan-echallan.xyz/pay"])
        # Link highlight must NOT create a new flag in matches
        self.assertFalse(any("parivahan-echallan.xyz/pay" == m["matched_text"] for m in res["matches"]))

        # 2. Both https:// and www. links in one flagged message, no trailing punctuation
        multi_link_msg = (
            "Your bank account will be suspended today due to pending KYC update! "
            "Verify at https://secure-kyc-portal.example/verify, or visit www.kyc-helpdesk.example/login)."
        )
        data = self._analyze_no_llm(multi_link_msg)
        links_multi = [data["text"][sp["start"]:sp["end"]] for sp in data["highlight_spans"]]
        self.assertEqual(
            links_multi,
            ["https://secure-kyc-portal.example/verify", "www.kyc-helpdesk.example/login"],
        )
        # No score impact and matches == flags (separate from highlight_spans)
        self.assertEqual(data["matches"], data["flags"])
        self.assertFalse(any(m.get("rule") == "Link" for m in data["matches"]))

        # 3. Verify link presence does NOT change rule_score when same rules fire
        msg_no_link = "URGENT: Pay now to unlock your membership."
        msg_with_link = "URGENT: Pay now to unlock your membership at www.club-pay.example/now."
        r_no = get_rule_analysis(msg_no_link)
        r_yes = get_rule_analysis(msg_with_link)
        self.assertEqual(r_no["rule_score"], r_yes["rule_score"])
        self.assertEqual(len(r_no["matches"]), len(r_yes["matches"]))
        self.assertEqual(r_no["highlight_spans"], [])
        self.assertEqual(
            [msg_with_link[sp["start"]:sp["end"]] for sp in r_yes["highlight_spans"]],
            ["www.club-pay.example/now"],
        )

    def test_link_highlighting_no_flags_means_no_highlight(self):
        # Genuine Amazon delivery update from prompt
        amazon_msg = "Your Amazon package will arrive today by 8 PM. Track it at amazon.in."
        data = self._analyze_no_llm(amazon_msg)
        self.assertEqual(data["rule_score"], 0)
        self.assertEqual(data["matches"], [])
        self.assertEqual(data["highlight_spans"], [])
        self.assertEqual(data["risk_level"], "Low")

        # Genuine message with full https URL and path, but zero flags
        clean_with_url = "Here are the lecture slides for tomorrow's lab: https://course-notes.example/week4."
        r_clean = get_rule_analysis(clean_with_url)
        self.assertEqual(r_clean["matches"], [])
        self.assertEqual(r_clean["highlight_spans"], [])

    # =========================================================================
    # ITEM 2: SCHOLARSHIP / GRANT / PRIZE FEE SCAM + SENSITIVE ID FLAG
    # =========================================================================

    def test_scholarship_prompt_sample_and_separate_flags(self):
        text = (
            "You are selected for the National Scholarship of Rs 50,000. "
            "Pay Rs 999 registration fee to release funds and share your Aadhaar and bank details."
        )
        data = self._analyze_no_llm(text)
        self.assertGreaterEqual(data["rule_score"], 75)
        self.assertEqual(data["risk_level"], "High")
        self.assertEqual(data["scam_category"], "Lottery / Prize / Scholarship Scam")

        rule_names = {m["rule"] for m in data["matches"]}
        self.assertIn("Lottery, prize, or scholarship scam", rule_names)
        self.assertIn("Sensitive ID / bank details requested", rule_names)
        self.assertIn("Unexpected payment request", rule_names)
        # Each factor has its own distinct matched phrase
        matched_phrases = {m["rule"]: m["matched_text"] for m in data["matches"]}
        self.assertIn("National Scholarship", matched_phrases["Lottery, prize, or scholarship scam"])
        self.assertIn("Aadhaar", matched_phrases["Sensitive ID / bank details requested"])

    def test_scholarship_three_fresh_scam_variants(self):
        variants = [
            (
                "merit_grant_fee_and_pan",
                "Dear Applicant, you have been shortlisted for the State Merit Grant of Rs 35,000. "
                "Submit a Rs 650 processing fee to claim your grant and provide your PAN card and account number.",
            ),
            (
                "education_subsidy_id_only",
                "Congrats! You are eligible for the Central Education Subsidy of Rs 25,000. "
                "Reply with your Aadhaar number and bank passbook details today so our desk can disburse the amount.",
            ),
            (
                "hinglish_scholarship_fee",
                "Badhai ho! Aap PM Scholarship ke liye select ho gaye hain. "
                "Funds release karne ke liye Rs 750 registration fee pay karo aur apna Aadhaar card bhejo.",
            ),
        ]
        for label, text in variants:
            with self.subTest(variant=label):
                res = get_rule_analysis(text)
                self._assert_spans_valid(text, res["matches"], res["highlight_spans"], label)
                self.assertGreaterEqual(res["rule_score"], 75)
                self.assertTrue(any(m["severity_label"] == "CRITICAL" for m in res["matches"]))
                cat = classify_threat(text, "", res["matches"], res["categories"], {}, None, res["rule_score"])
                self.assertEqual(cat["scam_category"], "Lottery / Prize / Scholarship Scam")

    def test_scholarship_and_sensitive_id_genuine_controls(self):
        controls = [
            (
                "college_exam_fee_reminder",
                "Reminder: internal exam fee of Rs 500 is due by 10 Dec on the college ERP portal. "
                "Contact the accounts office for queries.",
            ),
            (
                "scholarship_credited_notice",
                "Update: Your Post-Matric Scholarship of Rs 18,000 has been credited to your bank account "
                "ending in 4412 via DBT.",
            ),
            (
                "no_fee_and_id_warning",
                "You are eligible for the University Merit Fellowship. No registration fee is required. "
                "Advisory: never share your Aadhaar, PAN, or bank account details over SMS or WhatsApp.",
            ),
        ]
        for label, text in controls:
            with self.subTest(control=label):
                data = self._analyze_no_llm(text)
                self.assertEqual(data["rule_score"], 0, f"{label} fired unexpected rules: {data['rule_flags']}")
                self.assertEqual(data["risk_level"], "Low")
                self.assertEqual(data["matches"], [])

    # =========================================================================
    # ITEM 3: OCR ROBUSTNESS (EXACT ELECTRICITY TEXT + ALL FIXTURES WRAPPED)
    # =========================================================================

    def test_exact_electricity_ocr_screenshot_text(self):
        res = get_rule_analysis(EXACT_ELECTRICITY_OCR)
        self._assert_spans_valid(EXACT_ELECTRICITY_OCR, res["matches"], res["highlight_spans"], "electricity_ocr")
        rule_names = {m["rule"] for m in res["matches"]}
        self.assertIn("Utility disconnection threat", rule_names)
        self.assertGreaterEqual(res["rule_score"], 35)
        self.assertLessEqual(res["rule_score"], 74)
        cat = classify_threat(EXACT_ELECTRICITY_OCR, "", res["matches"], res["categories"], {}, None, res["rule_score"])
        self.assertEqual(cat["scam_category"], "Utility Disconnection Scam")

    def test_ocr_utility_three_fresh_scam_variants_and_two_controls(self):
        scams = [
            (
                "wrapped_gas_disconnect",
                "Dear Subscriber, your piped gas\nconnection will be cut off\ntonight at 10 pm as bill is\nunpaid. Call officer on 98201\n44510 immediately.",
            ),
            (
                "wrapped_water_disconnect",
                "Alert: Disconnection of your\nwater supply is scheduled today\nfor pending bill. Reach billing\nexecutive urgently on +91 91234\n56789.",
            ),
            (
                "wrapped_hinglish_bijli",
                "Grahak dhyaan dein aapka bijli\nconnection aaj raat kat jayega.\nBill update nahi hua hai. Turant\ncontact karein 98765\n43210 par.",
            ),
        ]
        for label, text in scams:
            with self.subTest(scam=label):
                res = get_rule_analysis(text)
                self._assert_spans_valid(text, res["matches"], res["highlight_spans"], label)
                self.assertIn("Utility disconnection threat", {m["rule"] for m in res["matches"]})
                self.assertGreaterEqual(res["rule_score"], 35)
                self.assertLessEqual(res["rule_score"], 74)
                cat = classify_threat(text, "", res["matches"], res["categories"], {}, None, res["rule_score"])
                self.assertEqual(cat["scam_category"], "Utility Disconnection Scam")

        controls = [
            (
                "wrapped_genuine_bill",
                "BESCOM Monthly Statement:\nYour electricity bill of Rs 1,420\nis generated for November.\nDue date is 18 December via the\nofficial BESCOM mobile app.",
            ),
            (
                "wrapped_genuine_recharge",
                "Your prepaid mobile recharge of\nRs 299 is successful and valid\nfor 28 days. Thank you for\nchoosing our network.",
            ),
        ]
        for label, text in controls:
            with self.subTest(control=label):
                res = get_rule_analysis(text)
                self.assertEqual(res["rule_score"], 0, f"{label} flagged unexpectedly: {res['rule_flags']}")
                self.assertEqual(res["matches"], [])

    def test_all_markdown_fixtures_ocr_wrapped_match_unwrapped_band_and_category(self):
        for name, raw_text in self.samples.items():
            wrapped_text = EXACT_ELECTRICITY_OCR if name == "05_scam_electricity_disconnection_sms" else hard_wrap_ocr(raw_text, 40)
            with self.subTest(fixture=name):
                r_raw = get_rule_analysis(raw_text)
                r_wrap = get_rule_analysis(wrapped_text)
                self._assert_spans_valid(wrapped_text, r_wrap["matches"], r_wrap["highlight_spans"], f"wrap_{name}")

                # Compare bands using deterministic rule-only composite (LLM None, ML None) so ML noise cannot mask rule parity
                raw_band = score_to_risk_level(compute_text_composite_score(r_raw["rule_score"], None, None))
                wrap_band = score_to_risk_level(compute_text_composite_score(r_wrap["rule_score"], None, None))
                raw_cat = classify_threat(raw_text, "", r_raw["matches"], r_raw["categories"], {}, None, r_raw["rule_score"])["scam_category"]
                wrap_cat = classify_threat(wrapped_text, "", r_wrap["matches"], r_wrap["categories"], {}, None, r_wrap["rule_score"])["scam_category"]

                self.assertEqual(
                    wrap_band,
                    raw_band,
                    f"OCR-wrapped {name} band {wrap_band} (rule={r_wrap['rule_score']}) != unwrapped {raw_band} (rule={r_raw['rule_score']})",
                )
                self.assertEqual(
                    wrap_cat,
                    raw_cat,
                    f"OCR-wrapped {name} category '{wrap_cat}' != unwrapped '{raw_cat}'",
                )

    # =========================================================================
    # ITEM 4: INVESTMENT MULTIPLIERS & RECURRING PROFIT CLAIMS
    # =========================================================================

    def test_investment_prompt_sample_and_fresh_variants_and_controls(self):
        prompt_sample = (
            "Join our VIP trading group. Our analyst gives 3x returns every week. "
            "Deposit 5000 to start, withdraw anytime."
        )
        data = self._analyze_no_llm(prompt_sample)
        self.assertGreaterEqual(data["rule_score"], 75)
        self.assertEqual(data["risk_level"], "High")
        self.assertEqual(data["scam_category"], "Investment Scam")
        inv_match = next(m for m in data["matches"] if m["rule"] == "Investment scam")
        self.assertEqual(inv_match["severity_label"], "CRITICAL")

        scams = [
            (
                "double_your_money_bare_deposit",
                "Private forex signal club! Double your money in 14 days with our mentor. "
                "Start with 8000 on our trading portal today.",
            ),
            (
                "daily_profit_recurring",
                "Earn steady daily profit of 15% from algorithmic crypto trades. "
                "Minimum deposit 10000 to activate your portfolio, daily withdrawals enabled.",
            ),
            (
                "hinglish_weekly_multiplier",
                "Humare exclusive intraday group mein har hafte 2x profit milta hai. "
                "Bas Rs 6,000 jama karo aur turant withdrawal pao.",
            ),
        ]
        for label, text in scams:
            with self.subTest(scam=label):
                res = get_rule_analysis(text)
                self._assert_spans_valid(text, res["matches"], res["highlight_spans"], label)
                self.assertGreaterEqual(res["rule_score"], 75)
                inv_m = next((m for m in res["matches"] if m["rule"] == "Investment scam"), None)
                self.assertIsNotNone(inv_m, f"{label} missed Investment scam")
                self.assertEqual(inv_m["severity_label"], "CRITICAL")
                cat = classify_threat(text, "", res["matches"], res["categories"], {}, None, res["rule_score"])
                self.assertEqual(cat["scam_category"], "Investment Scam")

        controls = [
            (
                "mutual_fund_sip_statement",
                "Monthly SIP confirmation: Rs 3,000 invested in Nifty 50 Index Fund on 05 Dec. "
                "Units allotted: 14.82. Mutual fund investments are subject to market risks.",
            ),
            (
                "bank_fd_maturity_notice",
                "Your Fixed Deposit of Rs 50,000 will mature on 20 Dec at 6.75% per annum interest. "
                "Maturity proceeds will be auto-credited to your linked savings account.",
            ),
        ]
        for label, text in controls:
            with self.subTest(control=label):
                res = get_rule_analysis(text)
                self.assertEqual(res["rule_score"], 0, f"{label} flagged unexpectedly: {res['rule_flags']}")
                self.assertEqual(res["matches"], [])


if __name__ == "__main__":
    unittest.main()
