import argparse

import httpx


def main() -> None:
    parser = argparse.ArgumentParser(description="Replay a captured local handshake")
    parser.add_argument("--robot-a", default="http://robot_a:8001")
    parser.add_argument("--robot-b", default="http://robot_b:8002")
    args = parser.parse_args()

    with httpx.Client(timeout=15.0) as client:
        session = client.post(
            f"{args.robot_a}/session-run",
            json={"target_robot": "R_B", "attributes": {}},
        )
        session.raise_for_status()
        initiation = session.json()["initiation_message"]

        replay = client.post(f"{args.robot_b}/handshake", json=initiation)
        print(f"Captured handshake replay: status={replay.status_code} body={replay.text}")
        if replay.status_code != 409:
            raise SystemExit("FAIL: expected the duplicate handshake to be rejected with 409")
        print("PASS: duplicate handshake rejected by the receiver replay cache")


if __name__ == "__main__":
    main()
