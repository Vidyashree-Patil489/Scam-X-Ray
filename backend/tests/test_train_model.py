import csv
import sys
import tempfile
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from scripts.train_model import (
    APPROVED_TRANSACTIONAL_EVAL_MESSAGES,
    TextRecord,
    deduplicate_records,
    is_non_message_artifact,
    normalize_label,
    read_mendeley_rows,
    sample_weights,
    split_random_by_source,
    synthetic_legit_transactional_record,
)


class TrainModelHelpersTests(unittest.TestCase):
    def test_normalize_label_maps_binary_source_labels(self):
        self.assertEqual(normalize_label("ham"), 0)
        self.assertEqual(normalize_label("legitimate"), 0)
        self.assertEqual(normalize_label("Legitimate (Ham)"), 0)
        self.assertEqual(normalize_label("safe"), 0)
        self.assertEqual(normalize_label("spam"), 1)
        self.assertEqual(normalize_label("smishing"), 1)
        self.assertEqual(normalize_label("1"), 1)
        self.assertEqual(normalize_label(0), 0)
        self.assertEqual(normalize_label(1), 1)

    def test_non_message_folder_artifacts_are_filtered(self):
        self.assertTrue(
            is_non_message_artifact(
                "This text is part of the internal format of your mail folder."
            )
        )
        self.assertFalse(is_non_message_artifact("A regular email body."))

    def test_deduplication_drops_conflicts_and_prefers_real_rows(self):
        rows = [
            TextRecord("Same neutral text", 0, "ham", "sms", False),
            TextRecord(" same   neutral text ", 0, "safe", "synthetic", True),
            TextRecord("Conflicting neutral text", 0, "ham", "sms", False),
            TextRecord("conflicting neutral text", 1, "scam", "synthetic", True),
            TextRecord("Unique neutral text", 1, "spam", "email", False),
        ]

        deduplicated, stats = deduplicate_records(rows)

        self.assertEqual(
            [(row.text, row.source) for row in deduplicated],
            [
                ("Same neutral text", "sms"),
                ("Unique neutral text", "email"),
            ],
        )
        self.assertEqual(stats["duplicate_rows_removed"], 2)
        self.assertEqual(stats["conflicting_groups_excluded"], 1)

    def test_random_split_is_reproducible_and_keeps_each_source_in_both_splits(self):
        rows = [
            TextRecord(
                text=f"neutral words {source} {index}",
                label=index % 2,
                category="neutral",
                source=source,
                is_synthetic=source == "synthetic",
            )
            for source in ("real", "synthetic")
            for index in range(20)
        ]

        train_a, test_a = split_random_by_source(rows, seed=9)
        train_b, test_b = split_random_by_source(rows, seed=9)

        self.assertEqual([row.text for row in train_a], [row.text for row in train_b])
        self.assertEqual([row.text for row in test_a], [row.text for row in test_b])
        self.assertEqual({row.source for row in train_a}, {"real", "synthetic"})
        self.assertEqual({row.source for row in test_a}, {"real", "synthetic"})
        self.assertFalse({row.text for row in train_a} & {row.text for row in test_a})

    def test_approved_transactional_messages_are_eval_only(self):
        self.assertEqual(len(APPROVED_TRANSACTIONAL_EVAL_MESSAGES), 45)

    def test_synthetic_legitimate_transactional_rows_keep_required_tags(self):
        row = {
            "text": "OTP 912345 for account setup; valid in the app.",
            "label": "0",
            "category": "otp",
            "source": "synthetic_legit_transactional",
            "is_synthetic": "1",
        }

        record = synthetic_legit_transactional_record(row)

        self.assertEqual(
            record,
            TextRecord(
                row["text"],
                0,
                "otp",
                "synthetic_legit_transactional",
                True,
            ),
        )

    def test_synthetic_legitimate_transactional_rows_reject_invalid_tags(self):
        row = {
            "text": "A neutral transactional notice.",
            "label": "0",
            "category": "bank_alert",
            "source": "synthetic_legit_transactional",
            "is_synthetic": "1",
        }
        for field, value in (
            ("label", "1"),
            ("source", "mendeley_sms"),
            ("is_synthetic", "0"),
            ("category", "scam"),
        ):
            invalid_row = dict(row)
            invalid_row[field] = value
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    synthetic_legit_transactional_record(invalid_row)

    def test_reads_mendeley_original_filename_and_uppercase_headers(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "Dataset_5971.csv"
            with path.open("w", encoding="utf-8", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=["LABEL", "TEXT"])
                writer.writeheader()
                writer.writerow({"LABEL": "ham", "TEXT": "neutral parser fixture"})

            rows = read_mendeley_rows(Path(temp_dir))

        self.assertEqual(rows[0]["LABEL"], "ham")
        self.assertEqual(rows[0]["TEXT"], "neutral parser fixture")

    def test_sample_weight_only_boosts_real_emscad_fake_jobs(self):
        rows = [
            TextRecord("job scam", 1, "fake_job_posting", "emscad", False),
            TextRecord("legitimate job", 0, "legitimate_job_posting", "emscad", False),
            TextRecord("synthetic scam", 1, "loan_offer", "synthetic_audited", True),
            TextRecord("legitimate sms", 0, "legitimate_sms", "mendeley_sms", False),
            TextRecord("legitimate email", 0, "legitimate_email", "spamassasin", False),
        ]

        self.assertEqual(sample_weights(rows), [2.0, 1.0, 1.0, 2.0, 1.0])


if __name__ == "__main__":
    unittest.main()
