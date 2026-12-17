import csv
import os
import tempfile
import unittest

from scripts.summarize_metrics import summarize


class MetricsSummaryTests(unittest.TestCase):
    def test_summary_uses_only_requested_run_and_reports_percentile(self) -> None:
        with tempfile.TemporaryDirectory() as log_dir:
            for run_id, elapsed in (("current", ("1", "2", "100")), ("other", ("999",))):
                path = os.path.join(log_dir, f"robot_a_metrics_{run_id}.csv")
                with open(path, "w", newline="", encoding="utf-8") as metrics_file:
                    writer = csv.writer(metrics_file)
                    writer.writerow(
                        ["component", "event", "elapsed_ms", "bytes_in", "bytes_out", "ok"]
                    )
                    for value in elapsed:
                        writer.writerow(["robot_a", "handshake", value, 10, 20, 1])

            rows = summarize(log_dir, "current")

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["samples"], 3)
        self.assertEqual(rows[0]["median_elapsed_ms"], 2.0)
        self.assertEqual(rows[0]["p95_elapsed_ms"], 100.0)


if __name__ == "__main__":
    unittest.main()
