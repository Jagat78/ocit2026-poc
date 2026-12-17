import hashlib
import unittest

from fastapi.testclient import TestClient

from common.crypto_utils import encrypt_envelope, generate_ecc_keypair
from server import app as server_app


class StorageApiTests(unittest.TestCase):
    def setUp(self) -> None:
        server_app.registry.clear()
        server_app.objects.clear()
        server_app.used_nonces.clear()
        self.client = TestClient(server_app.app)
        for robot_id in ("R_A", "R_B"):
            response = self.client.post(
                "/register",
                json={"robot_id": robot_id, "attributes": {}},
            )
            self.assertEqual(response.status_code, 200)

        response = self.client.post(
            "/tokens",
            headers={"X-Admin-Token": server_app.ADMIN_TOKEN},
            json={"robot_id": "R_A", "object_id": "map-17", "role": "writer"},
        )
        self.assertEqual(response.status_code, 200)
        self.writer_token = response.json()["token"]

        response = self.client.post(
            "/tokens",
            headers={"X-Admin-Token": server_app.ADMIN_TOKEN},
            json={"robot_id": "R_B", "object_id": "map-17", "role": "reader"},
        )
        self.assertEqual(response.status_code, 200)
        self.reader_token = response.json()["token"]

        self.recipient_private_key, recipient_public_key = generate_ecc_keypair()
        self.recipient_public_key = recipient_public_key

    def _upload(self, version: int, nonce: str) -> dict[str, str | int]:
        encrypted, wrapped = encrypt_envelope(
            self.recipient_public_key,
            "map-17",
            version,
            "R_B",
            f"payload version {version}".encode(),
        )
        digest = hashlib.sha256(
            encrypted.encode("ascii") + b"." + wrapped.encode("ascii")
        ).hexdigest()
        return {
            "robot_id": "R_A",
            "recipient_id": "R_B",
            "version": version,
            "timestamp": server_app.now_ts(),
            "nonce": nonce,
            "encrypted_payload": encrypted,
            "wrapped_key": wrapped,
            "digest": digest,
        }

    def test_upload_and_scoped_latest_version_retrieval(self) -> None:
        upload = self.client.put(
            "/objects/map-17",
            headers={"Authorization": f"Bearer {self.writer_token}"},
            json=self._upload(1, "a" * 32),
        )
        self.assertEqual(upload.status_code, 200, upload.text)

        retrieved = self.client.post(
            "/objects/map-17/retrieve",
            headers={"Authorization": f"Bearer {self.reader_token}"},
            json={
                "robot_id": "R_B",
                "expected_version": 1,
                "timestamp": server_app.now_ts(),
                "nonce": "b" * 32,
            },
        )
        self.assertEqual(retrieved.status_code, 200, retrieved.text)
        self.assertEqual(retrieved.json()["version"], 1)

        replay = self.client.post(
            "/objects/map-17/retrieve",
            headers={"Authorization": f"Bearer {self.reader_token}"},
            json={
                "robot_id": "R_B",
                "expected_version": 1,
                "timestamp": server_app.now_ts(),
                "nonce": "b" * 32,
            },
        )
        self.assertEqual(replay.status_code, 409)

    def test_storage_rejects_rollback_and_wrong_token_scope(self) -> None:
        first = self.client.put(
            "/objects/map-17",
            headers={"Authorization": f"Bearer {self.writer_token}"},
            json=self._upload(1, "c" * 32),
        )
        self.assertEqual(first.status_code, 200, first.text)

        rollback = self.client.put(
            "/objects/map-17",
            headers={"Authorization": f"Bearer {self.writer_token}"},
            json=self._upload(1, "d" * 32),
        )
        self.assertEqual(rollback.status_code, 409)

        next_version = self.client.put(
            "/objects/map-17",
            headers={"Authorization": f"Bearer {self.writer_token}"},
            json=self._upload(2, "f" * 32),
        )
        self.assertEqual(next_version.status_code, 200, next_version.text)

        stale_version = self.client.post(
            "/objects/map-17/retrieve",
            headers={"Authorization": f"Bearer {self.reader_token}"},
            json={
                "robot_id": "R_B",
                "expected_version": 1,
                "timestamp": server_app.now_ts(),
                "nonce": "g" * 32,
            },
        )
        self.assertEqual(stale_version.status_code, 409)

        wrong_scope = self.client.put(
            "/objects/map-17",
            headers={"Authorization": f"Bearer {self.reader_token}"},
            json=self._upload(3, "e" * 32),
        )
        self.assertEqual(wrong_scope.status_code, 403)


if __name__ == "__main__":
    unittest.main()
