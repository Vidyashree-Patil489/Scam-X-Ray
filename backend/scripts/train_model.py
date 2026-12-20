"""Train the binary ScamXRay text classifier from approved local datasets."""

from __future__ import annotations

import csv
import difflib
import io
import json
import os
import pickle
import re
import sys
import zipfile
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, TextIO
from unittest.mock import patch

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split


BACKEND_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = BACKEND_DIR / "data"
MODEL_DIR = BACKEND_DIR / "models"
BACKUP_DIR = MODEL_DIR / "backup_emscad"
CANDIDATE_DIR = MODEL_DIR / "candidate_transactional_attempt"
SEED = 42
TEST_SIZE = 0.2
POSITIVE_THRESHOLD = 0.5
MAX_FEATURES = 5000
EMSCAD_FAKE_JOB_SAMPLE_WEIGHT = 2.0
REAL_SMS_HAM_SAMPLE_WEIGHT = 2.0
WEIGHT_VALIDATION_SEED = 81173
REGULARIZATION_C = 1.5
REGULARIZATION_VALIDATION_SEED = 9001
TRANSACTIONAL_CATEGORIES = {
    "bank_alert",
    "otp",
    "delivery_update",
    "utility_bill",
    "telecom_reminder",
}
MAX_TRANSACTIONAL_FALSE_POSITIVES = 8
MIN_EMSCAD_FAKE_JOB_RECALL = 0.90
MIN_REAL_DATA_F1 = 0.90

DATASET_METADATA = {
    "emscad": {
        "name": "Employment Scam Aegean Dataset (local EMSCAD file)",
        "url": "Existing backend/data/fake_job_postings.csv",
        "license": "Not stated in the local dataset metadata",
    },
    "nazario": {
        "name": "Nazario.csv",
        "url": "https://zenodo.org/records/8339691",
        "license": "CC BY 4.0",
    },
    "nigerian_fraud": {
        "name": "Nigerian_Fraud.csv",
        "url": "https://zenodo.org/records/8339691",
        "license": "CC BY 4.0",
    },
    "spamassasin": {
        "name": "SpamAssasin.csv (record spelling)",
        "url": "https://zenodo.org/records/8339691",
        "license": "CC BY 4.0",
    },
    "mendeley_sms": {
        "name": "SMS PHISHING DATASET FOR MACHINE LEARNING AND PATTERN RECOGNITION",
        "url": "https://data.mendeley.com/datasets/f45bkkt8pr/1",
        "license": "CC BY 4.0",
        "file": "Dataset_5971.csv",
        "message_text_column": "TEXT",
    },
    "spam_ham_india": {
        "name": "Indian Telecom SMS Spam Collection",
        "url": "https://github.com/junioralive/india-spam-sms-classification",
        "license": "MIT",
    },
    "synthetic_audited": {
        "name": "Indian Scam SMS (synthetic, audited)",
        "url": "https://huggingface.co/datasets/Ridham115/indian-scam-sms-synthetic-audited",
        "license": "CC BY 4.0",
    },
    "phonecall_hinglish": {
        "name": "Indian Cyber Scam PhoneCall Hinglish Dataset",
        "url": "https://huggingface.co/datasets/ysangam/Indian_Cyber_Scam_PhoneCall_Hinglish_Dataset",
        "license": "Apache 2.0",
    },
    "synthetic_legit_transactional": {
        "name": "Synthetic legitimate transactional messages",
        "url": "Generated for this task; no external source URL",
        "license": "Synthetic; no third-party source license",
    },
}

APPROVED_TRANSACTIONAL_EVAL_MESSAGES = (
    "VK-SBIINB: Dear Customer, Rs.1,250.00 debited from A/cXX8841 on 14Dec26 at Metro Pharmacy POS. Avl Bal:Rs.24,610.75 .If not u, call toll-free no. on card back.",
    "Dear Customer, INR 15,000.00 has been credited to your account XX3019 via NEFT Ref N34826109451. Updated balance: INR 42,880.20.",
    "Your UPI transfer of Rs 480.00 to Ravi Stationary (UTR 434918273645) was successful on 03-Dec-26. Check your bank app for statement details.",
    "AX-HDFCBK  ATM Wdl Rs. 5000.00 frm A/c **7712 at Indiranagar ATM 09/12/26 18:42 hrs. Avl bal Rs.19205.00 -HDFC Bank",
    "VM-ICICIB:Stmt generated for Credit Card XX5529 (Nov26). Ttl Due:Rs.8,430.00 | Min Due:Rs.422.00 | Due Dt:25-12-26. Pay via iMobile app.",
    "Auto-debit confirmation: Rs 799.00 deducted from A/c XX6104 towards broadband subscription mandate. Ref MND9081234.",
    "Your cheque #204918 for Rs 12,000.00 has been cleared and debited from your savings account XX1190 on 11-Dec-26.",
    "Refund of Rs 649.00 from BookStore Online has been credited to your card ending 3381. Allow 2 working days to reflect in your statement.",
    "Your IMPS transfer of Rs 3,500.00 to Anita Verma was completed. Reference number 634011229988. Thank you for banking with us.",
    "Monthly account summary: 18 transactions posted to A/c XX4410 in November. View your e-statement in your official mobile banking app.",
    "JX-SBIOTP: 839204 is ur OTP for NetBanking login.Valid for 5 mins.DO NOT share OTP w/ anyone.-SBI",
    "Your OTP for card transaction of Rs 1,199 at GroceryMart is 472910. Valid for 3 mins. Never disclose OTP to callers or SMS senders.",
    "Use verification code 516382 to sign in to your email account. If you did not request this code, change your password in the app.",
    "OTP 294715 for adding a new beneficiary in mobile banking. Bank employees will never ask for your OTP.",
    "AD-HDFCBK  <#> 761048 is your 6-digit login code. Expires in 10min.Do NOT fwd this SMS to anyone!",
    "308519 is your OTP to confirm Aadhaar-based e-sign on the official portal. Keep this code confidential.",
    "Use OTP 940261 to complete your flight ticket payment of Rs 4,850.00. Valid for 2 minutes.",
    "Your verification code for resetting your workspace password is 625193. Ignore this SMS if you did not initiate the request.",
    "VK-NPCIUP: OTP  184629  for UPI app device regn.Never share code even w/ customer care.",
    "752038 is your one-time passcode for accessing your health insurance policy portal. Expires in 5 minutes.",
    "Order #OD4829103 has been packed and handed over to our courier partner. Expected delivery: Friday, 22 Dec.",
    "JM-BLUDRT:Out for delvry TODAY!! Shpmt AWB 781239405  est 11AM-2PM. Agent:Manoj.No OTP needed unless cod.",
    "Your package from Tech Accessories was delivered at reception at 3:18 PM and signed by Security Desk.",
    "Shipment update: Order #992014 has reached the Bengaluru sorting hub and is scheduled for local dispatch tomorrow.",
    "BW-DTDCIN: Attempt 1 missed for AWB550912834 .Re-attempt tmrw, Rs.0 fee applies.Check app for slot.",
    "Your return pickup for Order #OD3718290 is scheduled for tomorrow between 9 AM and 6 PM. Please keep the item ready in its original box.",
    "Your grocery order #GR8821 is confirmed and will be delivered to your saved address within 35 minutes.",
    "Invoice generated for your completed Order #OD6641209. Download it anytime from the My Orders section of the app.",
    "Delay notice: Due to heavy rain in your area, delivery of Order #410982 is moved to Monday. You can manage your order in the app.",
    "Prescription order #PH77312 has been dispatched from Central Pharmacy. Estimated arrival: tomorrow by 7 PM.",
    "TM-IGLGAS: Piped gas bill Rs.685.00 (Nov26) ready .Pay bef 28Dec26 via official utility app/regd biller.",
    "Water board notice: Bill #WB902184 for Rs 310.00 generated for billing cycle Oct-Nov. Payment due date is 30 Dec.",
    "Your broadband invoice of Rs 825.00 has been generated. Auto-pay is active and will process on 24 Dec. No action needed.",
    "Payment received: Thank you for paying Rs 1,180.00 towards your electricity bill (Consumer ID 44019283). Receipt available in the app.",
    "BZ-BESCOM: MAINT ALERT! Planned pwr shutdown Sec-4  tmrw 10:00AM-1:00PM for transformer work.Regret inconvenience.",
    "Your postpaid mobile bill of Rs 588.82 is generated. Due date: 27 Dec. View your itemized statement inside the carrier app.",
    "DTH account reminder: Your monthly pack renews on 23 Dec for Rs 349.00. Current wallet balance is Rs 412.00.",
    "LPG cylinder booking #BK551908 confirmed. Expected delivery in 2 to 3 working days. Pay standard cash-on-delivery amount on arrival.",
    "Property tax receipt #PT2026-8812 for Rs 2,400.00 has been recorded by the municipal corporation. Reference saved to your portal account.",
    "Reminder: Your annual vehicle insurance policy expires on 15 Jan 2027. Renew at your convenience through the insurer's official app or agent.",
    "AX-HDFCBK: URGENT - Did you spend Rs.18,450.00 abroad on Card XX5529 at DUTYFREE DUBAI on 20Dec? Reply YES if you, NO if not. We never ask for PIN or OTP.",
    "VK-ICICIB: Reminder: Your Credit Card XX3381 payment of Rs.6,240.00 is DUE TODAY (20-Dec-26). Ignore if already paid via the official banking app.",
    "FINAL REMINDER: Your home loan EMI of Rs.28,500.00 for Dec 2026 could not be auto-debited due to low balance. Please fund A/c XX4410 by tomorrow to avoid late fee.",
    "AIRTEL: Your prepaid pack of Rs.299 expires TONIGHT at 11:59 PM. Recharge anytime inside the Airtel Thanks app to keep outgoing calls active.",
    "Action required before 6 PM today: Your passport renewal appointment at PSK Lalbagh is tomorrow at 9:30 AM. Bring original documents; no online payment is needed.",
)


@dataclass(frozen=True)
class TextRecord:
    text: str
    label: int
    category: str
    source: str
    is_synthetic: bool


def normalize_text(value: object) -> str:
    return re.sub(r"\s+", " ", str(value if value is not None else "")).strip()


def normalize_label(value: object) -> int:
    label = normalize_text(value).casefold()
    if label in {
        "0",
        "ham",
        "legitimate",
        "legitimate (ham)",
        "legit",
        "safe",
        "non-scam",
        "non scam",
    }:
        return 0
    if label in {"1", "spam", "smishing", "scam", "fraud", "fraudulent", "phishing"}:
        return 1
    raise ValueError(f"Unsupported binary label: {value!r}")


def is_non_message_artifact(text: str) -> bool:
    value = text.casefold()
    return (
        "this text is part of the internal format of your mail folder" in value
        or "not a real message" in value
        or "folder internal data" in value
    )


def _column(row: dict[str, str], *names: str) -> str:
    lowered = {normalize_text(key).casefold(): value for key, value in row.items() if key}
    for name in names:
        value = lowered.get(name.casefold())
        if value is not None:
            return value
    return ""


def _read_csv_stream(stream: TextIO) -> list[dict[str, str]]:
    csv.field_size_limit(100_000_000)
    return list(csv.DictReader(stream))


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as stream:
        return _read_csv_stream(stream)


def read_mendeley_rows(data_dir: Path = DATA_DIR) -> list[dict[str, str]]:
    csv_paths = (
        data_dir / "mendeley_sms_phishing.csv",
        data_dir / "Dataset_5971.csv",
    )
    archive_path = data_dir / "Dataset_5971.zip"
    for csv_path in csv_paths:
        if csv_path.is_file():
            return read_csv(csv_path)
    if not archive_path.is_file():
        raise FileNotFoundError(
            "Mendeley SMS source is required: place Dataset_5971.csv, "
            "mendeley_sms_phishing.csv, or the official Dataset_5971.zip in backend/data"
        )

    with zipfile.ZipFile(archive_path) as archive:
        csv_names = [name for name in archive.namelist() if name.casefold().endswith(".csv")]
        matching_rows = []
        for name in csv_names:
            with archive.open(name) as raw:
                stream = io.TextIOWrapper(raw, encoding="utf-8-sig", errors="replace", newline="")
                rows = _read_csv_stream(stream)
            headers = (
                {normalize_text(name).casefold() for name in rows[0]}
                if rows
                else set()
            )
            if {"text", "label"}.issubset(headers):
                matching_rows.append(rows)
        if len(matching_rows) != 1:
            raise ValueError(
                f"Expected exactly one text/label CSV in {archive_path.name}; "
                f"found {len(matching_rows)}"
            )
        return matching_rows[0]


def _record(
    text: object,
    label: object,
    category: str,
    source: str,
    is_synthetic: bool,
) -> TextRecord | None:
    normalized = normalize_text(text)
    if not normalized or is_non_message_artifact(normalized):
        return None
    return TextRecord(
        text=normalized,
        label=normalize_label(label),
        category=category,
        source=source,
        is_synthetic=is_synthetic,
    )


def synthetic_legit_transactional_record(
    row: dict[str, str],
) -> TextRecord | None:
    label = normalize_label(_column(row, "label"))
    if label != 0:
        raise ValueError("Synthetic legitimate transactional rows must have label 0")
    if normalize_text(_column(row, "source")) != "synthetic_legit_transactional":
        raise ValueError("Synthetic legitimate transactional row has an invalid source tag")
    if normalize_text(_column(row, "is_synthetic")) != "1":
        raise ValueError("Synthetic legitimate transactional rows must set is_synthetic=1")
    category = normalize_text(_column(row, "category"))
    if category not in TRANSACTIONAL_CATEGORIES:
        raise ValueError(f"Unsupported transactional category: {category!r}")
    return _record(
        _column(row, "text"),
        label,
        category,
        "synthetic_legit_transactional",
        True,
    )


def load_records(data_dir: Path = DATA_DIR) -> tuple[list[TextRecord], dict[str, dict]]:
    records: list[TextRecord] = []
    stats: dict[str, dict] = {}

    def add_rows(source: str, rows: list[dict[str, str]], build_record) -> None:
        source_records = []
        for row in rows:
            item = build_record(row)
            if item is not None:
                source_records.append(item)
        records.extend(source_records)
        stats[source] = {
            "input_rows": len(rows),
            "usable_rows_before_dedup": len(source_records),
            "excluded_empty_or_non_message": len(rows) - len(source_records),
            "rows_used_after_dedup": 0,
            "labels_after_dedup": {},
            "categories_after_dedup": {},
        }

    emscad_path = data_dir / "fake_job_postings.csv"
    emscad_rows = read_csv(emscad_path)

    def emscad_record(row: dict[str, str]) -> TextRecord | None:
        text = "\n".join(
            normalize_text(_column(row, field))
            for field in ("title", "company_profile", "description", "requirements", "benefits")
            if normalize_text(_column(row, field))
        )
        label = normalize_label(_column(row, "fraudulent"))
        category = "fake_job_posting" if label else "legitimate_job_posting"
        return _record(text, label, category, "emscad", False)

    add_rows("emscad", emscad_rows, emscad_record)

    for source, filename in (
        ("nazario", "Nazario.csv"),
        ("nigerian_fraud", "Nigerian_Fraud.csv"),
        ("spamassasin", "SpamAssasin.csv"),
    ):
        rows = read_csv(data_dir / filename)

        def email_record(row: dict[str, str], source: str = source) -> TextRecord | None:
            label = normalize_label(_column(row, "label"))
            if source in {"nazario", "nigerian_fraud"} and label != 1:
                raise ValueError(f"{source} contains a non-phishing label")
            if source == "nazario":
                category = "phishing_email"
            elif source == "nigerian_fraud":
                category = "nigerian_419"
            else:
                category = "spam_email" if label else "legitimate_email"
            return _record(_column(row, "body"), label, category, source, False)

        add_rows(source, rows, email_record)

    mendeley_rows = read_mendeley_rows(data_dir)

    def mendeley_record(row: dict[str, str]) -> TextRecord | None:
        raw_label = _column(row, "label")
        label = normalize_label(raw_label)
        label_name = normalize_text(raw_label).casefold()
        category = "sms_smishing" if label_name == "smishing" else (
            "sms_spam" if label else "legitimate_sms"
        )
        return _record(_column(row, "text"), label, category, "mendeley_sms", False)

    add_rows("mendeley_sms", mendeley_rows, mendeley_record)
    stats["mendeley_sms"]["raw_label_counts"] = dict(
        sorted(
            Counter(normalize_text(_column(row, "label")) for row in mendeley_rows).items()
        )
    )

    india_rows = read_csv(data_dir / "spam_ham_india.csv")

    def india_record(row: dict[str, str]) -> TextRecord | None:
        label = normalize_label(_column(row, "label"))
        category = "sms_spam" if label else "legitimate_sms"
        return _record(_column(row, "msg"), label, category, "spam_ham_india", False)

    add_rows("spam_ham_india", india_rows, india_record)

    synthetic_rows = read_csv(data_dir / "synthetic_audited.csv")

    def synthetic_record(row: dict[str, str]) -> TextRecord | None:
        label = normalize_label(_column(row, "label"))
        scam_type = normalize_text(_column(row, "scam_type")) or "unknown"
        topic = normalize_text(_column(row, "topic")) or "unspecified"
        category = scam_type if label else f"safe:{topic}"
        return _record(_column(row, "text"), label, category, "synthetic_audited", True)

    add_rows("synthetic_audited", synthetic_rows, synthetic_record)

    transactional_rows = read_csv(data_dir / "synthetic_legit_transactional.csv")
    add_rows(
        "synthetic_legit_transactional",
        transactional_rows,
        synthetic_legit_transactional_record,
    )
    otp_rows = [
        row
        for row in records
        if row.source == "synthetic_legit_transactional" and row.category == "otp"
    ]
    if sum("OTP" in row.text for row in otp_rows) < 40:
        raise ValueError(
            "Synthetic legitimate transactional data must contain at least 40 "
            "OTP messages with the literal 'OTP'"
        )
    return records, stats


def deduplicate_records(
    records: Iterable[TextRecord],
) -> tuple[list[TextRecord], dict[str, int]]:
    groups: dict[str, list[TextRecord]] = defaultdict(list)
    for record in records:
        key = normalize_text(record.text).casefold()
        groups[key].append(record)

    kept = []
    conflicting_groups = 0
    conflict_rows = 0
    for group in groups.values():
        if len({record.label for record in group}) != 1:
            conflicting_groups += 1
            conflict_rows += len(group)
            continue
        kept.append(next((record for record in group if not record.is_synthetic), group[0]))

    total_duplicates = sum(len(group) - 1 for group in groups.values())
    return kept, {
        "duplicate_rows_removed": total_duplicates,
        "conflicting_groups_excluded": conflicting_groups,
        "conflicting_rows_excluded": conflict_rows,
    }


def split_random_by_source(
    records: list[TextRecord], test_size: float = TEST_SIZE, seed: int = SEED
) -> tuple[list[TextRecord], list[TextRecord]]:
    train: list[TextRecord] = []
    test: list[TextRecord] = []
    by_source: dict[str, list[TextRecord]] = defaultdict(list)
    for record in records:
        by_source[record.source].append(record)

    for offset, source in enumerate(sorted(by_source)):
        source_records = by_source[source]
        if len(source_records) < 2:
            train.extend(source_records)
            continue
        labels = [record.label for record in source_records]
        counts = Counter(labels)
        stratify = labels if min(counts.values()) >= 2 else None
        source_train, source_test = train_test_split(
            source_records,
            test_size=test_size,
            random_state=seed + offset,
            shuffle=True,
            stratify=stratify,
        )
        train.extend(source_train)
        test.extend(source_test)
    return train, test


def make_vectorizer() -> TfidfVectorizer:
    return TfidfVectorizer(
        max_features=MAX_FEATURES,
        ngram_range=(1, 2),
        stop_words="english",
    )


def fit_classifier(
    train_records: list[TextRecord],
) -> tuple[LogisticRegression, TfidfVectorizer]:
    labels = [record.label for record in train_records]
    if set(labels) != {0, 1}:
        raise ValueError("Training partition must contain both binary classes")
    vectorizer = make_vectorizer()
    matrix = vectorizer.fit_transform([record.text for record in train_records])
    model = LogisticRegression(
        C=REGULARIZATION_C,
        class_weight="balanced",
        max_iter=1000,
        random_state=SEED,
    )
    model.fit(matrix, labels, sample_weight=sample_weights(train_records))
    return model, vectorizer


def sample_weights(records: list[TextRecord]) -> list[float]:
    weights = []
    for record in records:
        if record.source == "emscad" and record.label == 1:
            weights.append(EMSCAD_FAKE_JOB_SAMPLE_WEIGHT)
        elif record.source in {"mendeley_sms", "spam_ham_india"} and record.label == 0:
            weights.append(REAL_SMS_HAM_SAMPLE_WEIGHT)
        else:
            weights.append(1.0)
    return weights


def positive_probabilities(model, vectorizer, texts: list[str]) -> list[float]:
    positive_index = list(model.classes_).index(1)
    return model.predict_proba(vectorizer.transform(texts))[:, positive_index].tolist()


def classification_metrics(labels: list[int], probabilities: list[float]) -> dict:
    predictions = [int(probability >= POSITIVE_THRESHOLD) for probability in probabilities]
    return {
        "rows": len(labels),
        "threshold": POSITIVE_THRESHOLD,
        "accuracy": float(accuracy_score(labels, predictions)),
        "precision": float(precision_score(labels, predictions, zero_division=0)),
        "recall": float(recall_score(labels, predictions, zero_division=0)),
        "f1": float(f1_score(labels, predictions, zero_division=0)),
        "confusion_matrix_labels_0_1": confusion_matrix(
            labels, predictions, labels=[0, 1]
        ).tolist(),
    }


def category_recall(
    test_records: list[TextRecord], probabilities: list[float], all_records: list[TextRecord]
) -> dict[str, dict]:
    real_positive_categories = {
        record.category
        for record in all_records
        if record.label == 1 and not record.is_synthetic
    }
    results: dict[str, dict] = {}
    grouped: dict[str, list[tuple[int, float, bool]]] = defaultdict(list)
    for record, probability in zip(test_records, probabilities):
        if record.label == 1:
            grouped[record.category].append(
                (int(probability >= POSITIVE_THRESHOLD), probability, record.is_synthetic)
            )
    for category, rows in sorted(grouped.items()):
        results[category] = {
            "positive_test_rows": len(rows),
            "true_positives": sum(prediction for prediction, _, _ in rows),
            "recall": sum(prediction for prediction, _, _ in rows) / len(rows),
            "synthetic_only_category": category not in real_positive_categories,
            "synthetic_test_rows": sum(is_synthetic for _, _, is_synthetic in rows),
        }
    return results


def evaluate_source_holdouts(records: list[TextRecord]) -> dict[str, dict]:
    results = {}
    sources = sorted({record.source for record in records})
    for source in sources:
        train_records = [record for record in records if record.source != source]
        test_records = [record for record in records if record.source == source]
        if {record.label for record in train_records} != {0, 1}:
            results[source] = {"skipped": "training partition lacks both classes"}
            continue
        model, vectorizer = fit_classifier(train_records)
        probs = positive_probabilities(
            model, vectorizer, [record.text for record in test_records]
        )
        results[source] = classification_metrics(
            [record.label for record in test_records], probs
        )
    return results


def _old_artifacts():
    with (BACKUP_DIR / "model.pkl").open("rb") as stream:
        old_model = pickle.load(stream)
    with (BACKUP_DIR / "vectorizer.pkl").open("rb") as stream:
        old_vectorizer = pickle.load(stream)
    return old_model, old_vectorizer


def _old_new_comparison(
    old_model,
    old_vectorizer,
    new_model,
    new_vectorizer,
    records: list[TextRecord],
) -> dict:
    texts = [record.text for record in records]
    labels = [record.label for record in records]
    return {
        "heldout_rows": len(records),
        "old_model": classification_metrics(
            labels, positive_probabilities(old_model, old_vectorizer, texts)
        ),
        "new_model": classification_metrics(
            labels, positive_probabilities(new_model, new_vectorizer, texts)
        ),
    }


def _emscad_fake_job_delta(
    old_model, old_vectorizer, new_model, new_vectorizer, test_records: list[TextRecord]
) -> dict:
    records = [
        record for record in test_records if record.source == "emscad" and record.label == 1
    ]
    if not records:
        return {"heldout_fake_jobs": 0, "reason": "No EMSCAD fake jobs in random test split"}
    texts = [record.text for record in records]
    old_probs = positive_probabilities(old_model, old_vectorizer, texts)
    new_probs = positive_probabilities(new_model, new_vectorizer, texts)
    old_hits = sum(probability >= POSITIVE_THRESHOLD for probability in old_probs)
    new_hits = sum(probability >= POSITIVE_THRESHOLD for probability in new_probs)
    old_recall = old_hits / len(records)
    new_recall = new_hits / len(records)
    return {
        "heldout_fake_jobs": len(records),
        "old_true_positives": old_hits,
        "new_true_positives": new_hits,
        "old_recall": old_recall,
        "new_recall": new_recall,
        "recall_delta_percentage_points": (new_recall - old_recall) * 100,
        "old_mean_probability": sum(old_probs) / len(old_probs),
        "new_mean_probability": sum(new_probs) / len(new_probs),
        "mean_probability_delta": sum(new_probs) / len(new_probs)
        - sum(old_probs) / len(old_probs),
    }


def evaluate_transactional_messages(old_model, old_vectorizer, new_model, new_vectorizer):
    old_probs = positive_probabilities(
        old_model, old_vectorizer, list(APPROVED_TRANSACTIONAL_EVAL_MESSAGES)
    )
    new_probs = positive_probabilities(
        new_model, new_vectorizer, list(APPROVED_TRANSACTIONAL_EVAL_MESSAGES)
    )
    return {
        "messages": len(APPROVED_TRANSACTIONAL_EVAL_MESSAGES),
        "training_rows": 0,
        "old_false_positives": sum(p >= POSITIVE_THRESHOLD for p in old_probs),
        "new_false_positives": sum(p >= POSITIVE_THRESHOLD for p in new_probs),
        "new_probability_range": [min(new_probs), max(new_probs)],
    }


def maximum_eval_text_similarity(records: list[TextRecord]) -> dict:
    synthetic_records = [
        record
        for record in records
        if record.source == "synthetic_legit_transactional"
    ]
    if not synthetic_records:
        raise ValueError("No synthetic legitimate transactional messages were loaded")
    best = max(
        (
            difflib.SequenceMatcher(
                None, record.text.casefold(), eval_text.casefold()
            ).ratio(),
            record.category,
            index + 1,
        )
        for record in synthetic_records
        for index, eval_text in enumerate(APPROVED_TRANSACTIONAL_EVAL_MESSAGES)
    )
    return {
        "metric": "character-level difflib.SequenceMatcher.ratio",
        "maximum_similarity": best[0],
        "synthetic_category": best[1],
        "eval_only_message_index": best[2],
        "use": "similarity audit only; eval messages are never training rows",
    }


def analyze_before_after(
    records: list[TextRecord], old_model, old_vectorizer, new_model, new_vectorizer
) -> dict[str, dict]:
    selected: dict[str, TextRecord] = {}
    for record in records:
        if record.label == 1:
            selected.setdefault(record.category, record)
    if not selected:
        return {}

    if str(BACKEND_DIR) not in sys.path:
        sys.path.insert(0, str(BACKEND_DIR))
    import app as app_module
    from services import predictor as predictor_module

    original_model = predictor_module._model
    original_vectorizer = predictor_module._vectorizer
    client = app_module.app.test_client()
    result = {}
    mocked_ai_result = {
        "explanation": "Local evaluation; AI explanation disabled.",
        "safety_tips": [],
        "llm_score": None,
    }
    try:
        with patch.object(
            app_module, "get_claude_explanation", return_value=mocked_ai_result
        ):
            for category, record in sorted(selected.items()):
                category_scores = {}
                for version, model, vectorizer in (
                    ("before", old_model, old_vectorizer),
                    ("after", new_model, new_vectorizer),
                ):
                    predictor_module._model = model
                    predictor_module._vectorizer = vectorizer
                    response = client.post("/analyze", json={"text": record.text})
                    if response.status_code != 200:
                        raise RuntimeError(
                            f"/analyze returned HTTP {response.status_code}"
                        )
                    body = response.get_json()
                    category_scores[version] = {
                        "overall_score": body["risk_score"],
                        "rule_score": body["rule_score"],
                        "ml_score_percent": body["ml_score"],
                        "source": record.source,
                        "synthetic": record.is_synthetic,
                    }
                result[category] = category_scores
    finally:
        predictor_module._model = original_model
        predictor_module._vectorizer = original_vectorizer
    return result


def save_artifacts(model, vectorizer, output_dir: Path = MODEL_DIR) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    model_tmp = output_dir / "model.pkl.tmp"
    vectorizer_tmp = output_dir / "vectorizer.pkl.tmp"
    with model_tmp.open("wb") as stream:
        pickle.dump(model, stream)
    with vectorizer_tmp.open("wb") as stream:
        pickle.dump(vectorizer, stream)
    os.replace(model_tmp, output_dir / "model.pkl")
    os.replace(vectorizer_tmp, output_dir / "vectorizer.pkl")


def verify_predictor_compatibility(
    probe_text: str,
    model_path: Path | None = None,
    vectorizer_path: Path | None = None,
) -> dict:
    if str(BACKEND_DIR) not in sys.path:
        sys.path.insert(0, str(BACKEND_DIR))
    from services import predictor as predictor_module

    original_model = predictor_module._model
    original_vectorizer = predictor_module._vectorizer
    original_model_path = predictor_module.MODEL_PATH
    original_vectorizer_path = predictor_module.VECTORIZER_PATH
    try:
        predictor_module._model = None
        predictor_module._vectorizer = None
        if model_path is not None:
            predictor_module.MODEL_PATH = os.fspath(model_path)
        if vectorizer_path is not None:
            predictor_module.VECTORIZER_PATH = os.fspath(vectorizer_path)
        score_percent = predictor_module.get_ml_score(probe_text)
        if predictor_module._model is None or predictor_module._vectorizer is None:
            raise RuntimeError("Predictor did not load the saved model artifacts")
        probabilities = predictor_module._model.predict_proba(
            predictor_module._vectorizer.transform([probe_text])
        )[0]
        positive_index = list(predictor_module._model.classes_).index(1)
        probability = float(probabilities[positive_index])
        if not 0 <= score_percent <= 100 or not 0.0 <= probability <= 1.0:
            raise ValueError("Predictor compatibility probe returned an out-of-range score")
        return {
            "class_labels": [int(label) for label in predictor_module._model.classes_],
            "get_ml_score_percent": int(score_percent),
            "class_1_probability_0_to_1": probability,
        }
    finally:
        predictor_module._model = original_model
        predictor_module._vectorizer = original_vectorizer
        predictor_module.MODEL_PATH = original_model_path
        predictor_module.VECTORIZER_PATH = original_vectorizer_path


def train(data_dir: Path = DATA_DIR) -> dict:
    records, source_stats = load_records(data_dir)
    records, dedup_stats = deduplicate_records(records)
    if {record.label for record in records} != {0, 1}:
        raise ValueError("Combined corpus must contain both legitimate and scam rows")

    for source, stats in source_stats.items():
        source_records = [record for record in records if record.source == source]
        stats["rows_used_after_dedup"] = len(source_records)
        stats["labels_after_dedup"] = dict(
            sorted(Counter(record.label for record in source_records).items())
        )
        stats["categories_after_dedup"] = dict(
            sorted(Counter(record.category for record in source_records).items())
        )

    train_records, test_records = split_random_by_source(records)
    evaluation_model, evaluation_vectorizer = fit_classifier(train_records)
    real_test = [record for record in test_records if not record.is_synthetic]
    synthetic_test = [record for record in test_records if record.is_synthetic]
    if not real_test or not synthetic_test:
        raise ValueError("Random split must retain both real and synthetic held-out rows")

    old_model, old_vectorizer = _old_artifacts()
    real_probabilities = positive_probabilities(
        evaluation_model, evaluation_vectorizer, [record.text for record in real_test]
    )
    synthetic_probabilities = positive_probabilities(
        evaluation_model, evaluation_vectorizer, [record.text for record in synthetic_test]
    )
    all_test_probabilities = positive_probabilities(
        evaluation_model, evaluation_vectorizer, [record.text for record in test_records]
    )

    final_model, final_vectorizer = fit_classifier(records)
    transactional_records = [
        record
        for record in records
        if record.source == "synthetic_legit_transactional"
    ]
    otp_records = [
        record for record in transactional_records if record.category == "otp"
    ]
    transactional_metrics = evaluate_transactional_messages(
        old_model, old_vectorizer, final_model, final_vectorizer
    )
    analyze_scores = analyze_before_after(
        test_records, old_model, old_vectorizer, final_model, final_vectorizer
    )
    source_metrics = evaluate_source_holdouts(records)
    report = {
        "seed": SEED,
        "test_size": TEST_SIZE,
        "label_mapping": {"0": "legitimate", "1": "scam"},
        "training_sample_weighting": {
            "class_weight": "balanced",
            "emscad_fake_job_multiplier": EMSCAD_FAKE_JOB_SAMPLE_WEIGHT,
            "real_sms_ham_multiplier": REAL_SMS_HAM_SAMPLE_WEIGHT,
            "validation_seed": WEIGHT_VALIDATION_SEED,
            "regularization_C": REGULARIZATION_C,
            "regularization_validation_seed": REGULARIZATION_VALIDATION_SEED,
            "validation_scope": "source-stratified split from the outer training partition; eval-only messages excluded",
        },
        "deduplication": dedup_stats,
        "source_rows": source_stats,
        "random_split": {
            "train_rows": len(train_records),
            "test_rows": len(test_records),
            "real_train_rows": sum(not row.is_synthetic for row in train_records),
            "synthetic_train_rows": sum(row.is_synthetic for row in train_records),
            "real_test_rows": len(real_test),
            "synthetic_test_rows": len(synthetic_test),
        },
        "real_data_headline_metrics": classification_metrics(
            [record.label for record in real_test], real_probabilities
        ),
        "synthetic_metrics_separate": classification_metrics(
            [record.label for record in synthetic_test], synthetic_probabilities
        ),
        "per_category_recall": category_recall(
            test_records, all_test_probabilities, records
        ),
        "source_dataset_holdout_metrics": source_metrics,
        "old_vs_new_on_same_real_heldout_set": _old_new_comparison(
            old_model,
            old_vectorizer,
            evaluation_model,
            evaluation_vectorizer,
            real_test,
        ),
        "emscad_fake_job_delta": _emscad_fake_job_delta(
            old_model,
            old_vectorizer,
            evaluation_model,
            evaluation_vectorizer,
            test_records,
        ),
        "transactional_eval_only": transactional_metrics,
        "synthetic_legitimate_dataset": {
            "rows_used_after_dedup": len(transactional_records),
            "category_counts": dict(
                sorted(Counter(record.category for record in transactional_records).items())
            ),
            "otp_rows": len(otp_records),
            "otp_rows_containing_literal_OTP": sum(
                "OTP" in record.text for record in otp_records
            ),
            "messages_under_80_characters": sum(
                len(record.text) < 80 for record in transactional_records
            ),
            "messages_at_least_180_characters": sum(
                len(record.text) >= 180 for record in transactional_records
            ),
            "sample_otp_training_messages": [
                record.text for record in otp_records[:6]
            ],
        },
        "evaluation_caveat": (
            "The synthetic legitimate transactional set was written by the same "
            "agent that authored the 45 eval-only messages; the eval result may "
            "therefore be optimistic."
        ),
        "maximum_text_similarity_to_eval_only_messages": (
            maximum_eval_text_similarity(records)
        ),
        "analyze_before_after": analyze_scores,
        "excluded_call_transcript_dataset": {
            "source": "phonecall_hinglish",
            "rows_inspected": 10000,
            "rows_used": 0,
            "columns": [
                "text",
                "label",
                "scam_category",
                "caller_type",
                "audio_duration",
                "urgency_level",
                "contains_blackmail",
                "language_style",
            ],
            "label_category_counts": {
                "0/none": 5000,
                "1/aadhaar": 260,
                "1/amazon": 273,
                "1/bank_kyc": 718,
                "1/lottery": 259,
                "1/police_blackmail": 1460,
                "1/police_digital_arrest": 1776,
                "1/relative": 254,
            },
            "reason": "The dataset consists of call-dialogue text with audio_duration/caller_type fields, not message content.",
        },
        "datasets": DATASET_METADATA,
    }

    save_artifacts(final_model, final_vectorizer, CANDIDATE_DIR)
    report["predictor_compatibility"] = verify_predictor_compatibility(
        APPROVED_TRANSACTIONAL_EVAL_MESSAGES[0],
        CANDIDATE_DIR / "model.pkl",
        CANDIDATE_DIR / "vectorizer.pkl",
    )
    report["acceptance_criteria"] = {
        "transactional_false_positives": {
            "actual": transactional_metrics["new_false_positives"],
            "required": f"<= {MAX_TRANSACTIONAL_FALSE_POSITIVES}",
            "passed": (
                transactional_metrics["new_false_positives"]
                <= MAX_TRANSACTIONAL_FALSE_POSITIVES
            ),
        },
        "emscad_fake_job_recall": {
            "actual": report["emscad_fake_job_delta"]["new_recall"],
            "required": f">= {MIN_EMSCAD_FAKE_JOB_RECALL:.0%}",
            "passed": (
                report["emscad_fake_job_delta"]["new_recall"]
                >= MIN_EMSCAD_FAKE_JOB_RECALL
            ),
        },
        "real_data_f1": {
            "actual": report["real_data_headline_metrics"]["f1"],
            "required": f">= {MIN_REAL_DATA_F1:.0%}",
            "passed": (
                report["real_data_headline_metrics"]["f1"] >= MIN_REAL_DATA_F1
            ),
        },
        "backend_test_suite": {"status": "pending"},
        "candidate_promoted": False,
    }
    report_path = MODEL_DIR / "training_report_transactional_attempt.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report


def main() -> None:
    report = train()
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
