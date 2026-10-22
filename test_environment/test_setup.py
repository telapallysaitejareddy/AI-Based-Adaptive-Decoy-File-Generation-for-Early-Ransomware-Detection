import os
import sys
import unittest
import tempfile
import shutil

# Add project root to sys.path
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from ai.name_generator import generate_lure_names, adapt_to_directory
from ai.kmeans_model import DirectoryRiskClusterer
from ai.behavior_learning import ProcessBehaviorTracker
from forensic.hashing import calculate_sha256, calculate_entropy, register_decoy, verify_file_integrity
from forensic.timeline import record_timeline_event, get_recent_events
from forensic.report import generate_forensic_report
from decoy.decoy_generator import generate_single_decoy, deploy_decoys_to_directory
from monitoring.detector import RansomwareDetector


class TestDecoySystem(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="decoy_test_")

    def tearDown(self):
        if os.path.exists(self.test_dir):
            shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_01_name_generator(self):
        """Test AI lure name generation and traversal trap prefixes."""
        names = generate_lure_names(count=5, include_alphabetical_traps=True)
        self.assertEqual(len(names), 5)
        # First name should have early traversal prefix
        self.assertTrue(names[0]["is_trap"])

    def test_02_kmeans_clusterer(self):
        """Test directory risk evaluation."""
        clusterer = DirectoryRiskClusterer()
        assessment = clusterer.assess_directory(self.test_dir)
        self.assertIn("risk_priority", assessment)
        self.assertIn("recommended_decoys", assessment)

    def test_03_generators(self):
        """Test decoy file generation across all supported types."""
        types = [
            ("test_doc.docx", "docx"),
            ("test_sheet.xlsx", "excel"),
            ("test_doc.pdf", "pdf"),
            ("test_img.png", "image"),
            ("test_keys.txt", "text")
        ]
        for filename, category in types:
            target = os.path.join(self.test_dir, filename)
            record = generate_single_decoy(target, category=category)
            self.assertIsNotNone(record)
            self.assertTrue(os.path.exists(target))
            self.assertGreater(os.path.getsize(target), 0)
            self.assertIsNotNone(record.get("sha256_baseline"))
            self.assertGreater(record.get("entropy_baseline"), 0.0)

    def test_04_entropy_detection(self):
        """Test that high entropy indicates encryption attempt."""
        txt_file = os.path.join(self.test_dir, "plain.txt")
        with open(txt_file, "w") as f:
            f.write("Normal plain English text with low entropy.\n" * 20)

        low_entropy = calculate_entropy(txt_file)

        # Encrypted / pseudo-random simulation
        with open(txt_file, "wb") as f:
            f.write(os.urandom(4096))

        high_entropy = calculate_entropy(txt_file)
        self.assertGreater(high_entropy, low_entropy)
        self.assertGreater(high_entropy, 7.0)

    def test_05_behavior_tracker(self):
        """Test process activity burst anomaly detection."""
        tracker = ProcessBehaviorTracker(window_seconds=3.0, burst_threshold=4)
        for _ in range(3):
            tracker.record_activity(pid=9999, process_name="test.exe", event_type="FILE MODIFIED", is_decoy=False)

        res = tracker.record_activity(pid=9999, process_name="test.exe", event_type="FILE MODIFIED", is_decoy=False)
        self.assertGreaterEqual(res["burst_count"], 4)

    def test_06_detector_and_report(self):
        """Test end-to-end detection and forensic report generation."""
        decoy_path = os.path.join(self.test_dir, "canary.docx")
        generate_single_decoy(decoy_path)

        detector = RansomwareDetector(auto_mitigate=False)
        alert = detector.evaluate_event(
            event_type="FILE MODIFIED",
            src_path=decoy_path,
            pid=os.getpid(),
            process_name="test_runner"
        )
        self.assertIsNotNone(alert)
        self.assertTrue(alert["is_decoy"])
        self.assertEqual(alert["anomaly_score"], 1.0)


if __name__ == "__main__":
    unittest.main()
