import argparse
import csv
import math
import os
import statistics


def summarize(log_dir: str, run_id: str) -> list[dict[str, str | int | float]]:
    rows: list[dict[str, str | int | float]] = []
    for component in ("robot_a", "robot_b", "server"):
        path = os.path.join(log_dir, f"{component}_metrics_{run_id}.csv")
        if not os.path.isfile(path):
            continue
        with open(path, newline="", encoding="utf-8") as metrics_file:
            grouped: dict[str, list[dict[str, str]]] = {}
            for record in csv.DictReader(metrics_file):
                grouped.setdefault(record["event"], []).append(record)
        for event, samples in sorted(grouped.items()):
            times = sorted(float(record["elapsed_ms"]) for record in samples)
            p95 = times[max(0, math.ceil(0.95 * len(times)) - 1)]
            rows.append(
                {
                    "component": component,
                    "event": event,
                    "samples": len(times),
                    "mean_elapsed_ms": round(statistics.mean(times), 3),
                    "median_elapsed_ms": round(statistics.median(times), 3),
                    "stdev_elapsed_ms": round(
                        statistics.stdev(times) if len(times) > 1 else 0.0, 3
                    ),
                    "p95_elapsed_ms": round(p95, 3),
                    "avg_bytes_in": round(
                        statistics.mean(int(record["bytes_in"]) for record in samples), 1
                    ),
                    "avg_bytes_out": round(
                        statistics.mean(int(record["bytes_out"]) for record in samples), 1
                    ),
                }
            )
    return rows


def write_csv(path: str, rows: list[dict[str, str | int | float]]) -> None:
    if not rows:
        raise SystemExit("No metric rows found for this run; no summary was written.")
    with open(path, "w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description="Summarize one isolated POC run")
    parser.add_argument("--log-dir", default="logs")
    parser.add_argument("--run-id", required=True)
    args = parser.parse_args()

    rows = summarize(args.log_dir, args.run_id)
    dated_path = os.path.join(
        args.log_dir, f"paper_metrics_summary_{args.run_id}.csv"
    )
    latest_path = os.path.join(args.log_dir, "paper_metrics_summary_latest.csv")
    write_csv(dated_path, rows)
    write_csv(latest_path, rows)
    for row in rows:
        print(
            f"{row['component']}/{row['event']}: n={row['samples']} "
            f"mean={row['mean_elapsed_ms']} ms "
            f"median={row['median_elapsed_ms']} ms "
            f"p95={row['p95_elapsed_ms']} ms"
        )
    print(f"Summary: {dated_path}")


if __name__ == "__main__":
    main()
