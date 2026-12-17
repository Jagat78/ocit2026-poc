import unittest

from cryptography.exceptions import InvalidTag

from common.crypto_utils import (
    decrypt_envelope,
    derive_session_key,
    ecc_point_mult,
    encrypt_envelope,
    generate_ecc_keypair,
    key_confirmation,
)


class CryptoUtilsTests(unittest.TestCase):
    def test_ephemeral_ecdh_and_hkdf_agree_with_transcript_binding(self) -> None:
        private_a, public_a = generate_ecc_keypair()
        private_b, public_b = generate_ecc_keypair()
        transcript = b"session|robot-a|robot-b|fresh values"

        key_a = derive_session_key(ecc_point_mult(private_a, public_b), transcript)
        key_b = derive_session_key(ecc_point_mult(private_b, public_a), transcript)

        self.assertEqual(key_a, key_b)
        self.assertNotEqual(
            key_a,
            derive_session_key(
                ecc_point_mult(private_a, public_b), transcript + b" altered"
            ),
        )
        self.assertEqual(
            key_confirmation(key_a, "robot-a", transcript),
            key_confirmation(key_b, "robot-a", transcript),
        )
        self.assertNotEqual(
            key_confirmation(key_a, "robot-a", transcript),
            key_confirmation(key_b, "robot-b", transcript),
        )

    def test_envelope_round_trip_and_metadata_binding(self) -> None:
        private_key, public_key = generate_ecc_keypair()
        payload = b"robot map and operational log"
        encrypted, wrapped_key = encrypt_envelope(
            public_key, "map-17", 1, "R_B", payload
        )

        self.assertNotIn(payload.decode(), encrypted)
        self.assertEqual(
            decrypt_envelope(private_key, "map-17", 1, "R_B", encrypted, wrapped_key),
            payload,
        )
        with self.assertRaises(InvalidTag):
            decrypt_envelope(private_key, "map-17", 2, "R_B", encrypted, wrapped_key)


if __name__ == "__main__":
    unittest.main()
