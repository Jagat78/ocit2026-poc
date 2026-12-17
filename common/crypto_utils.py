import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def h(*parts: str) -> str:
    material = "||".join(parts).encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def fresh_nonce(nbytes: int = 16) -> str:
    return secrets.token_hex(nbytes)


def now_ts() -> int:
    return int(time.time())


def fake_puf(attributes: dict[str, str]) -> str:
    """Deterministic placeholder only; this does not model a physical PUF."""
    items = [f"{key}={value}" for key, value in sorted(attributes.items())]
    return h(*items)


def generate_ecc_keypair() -> tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
    private_key = ec.generate_private_key(ec.SECP256R1())
    return private_key, private_key.public_key()


def ecc_point_mult(
    private_key: ec.EllipticCurvePrivateKey,
    peer_public_key: ec.EllipticCurvePublicKey,
) -> bytes:
    return private_key.exchange(ec.ECDH(), peer_public_key)


def serialize_pubkey(pubkey: ec.EllipticCurvePublicKey) -> bytes:
    return pubkey.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )


def deserialize_pubkey(pubkey_bytes: bytes) -> ec.EllipticCurvePublicKey:
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pubkey_bytes)


def derive_session_key(shared_secret: bytes, transcript: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=hashlib.sha256(transcript).digest(),
        info=b"SecureIoRT-PoC|ECDH-session-key-v1",
    ).derive(shared_secret)


def key_confirmation(key: bytes, role: str, transcript: bytes) -> str:
    context = hashlib.sha256(transcript).digest()
    message = b"SecureIoRT-PoC|key-confirmation|" + role.encode("ascii") + b"|" + context
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def key_fingerprint(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()[:16]


def handshake_transcript(
    session_id: str,
    initiator: str,
    responder: str,
    initiator_public_key: bytes,
    responder_public_key: bytes,
    initiator_nonce: str,
    initiator_timestamp: int,
    responder_nonce: str,
    responder_timestamp: int,
) -> bytes:
    fields = {
        "session_id": session_id,
        "initiator": initiator,
        "responder": responder,
        "initiator_public_key": base64.b64encode(initiator_public_key).decode("ascii"),
        "responder_public_key": base64.b64encode(responder_public_key).decode("ascii"),
        "initiator_nonce": initiator_nonce,
        "initiator_timestamp": initiator_timestamp,
        "responder_nonce": responder_nonce,
        "responder_timestamp": responder_timestamp,
    }
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def issue_access_token(
    secret: bytes,
    robot_id: str,
    object_id: str,
    role: str,
    ttl_seconds: int = 300,
) -> str:
    claims = {
        "sub": robot_id,
        "object_id": object_id,
        "role": role,
        "exp": now_ts() + ttl_seconds,
        "jti": secrets.token_hex(16),
    }
    payload = _b64url_encode(
        json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    signature = hmac.new(
        secret, payload.encode("ascii"), hashlib.sha256
    ).digest()
    return f"{payload}.{_b64url_encode(signature)}"


def verify_access_token(secret: bytes, token: str) -> dict[str, Any]:
    try:
        payload, encoded_signature = token.split(".", 1)
        signature = _b64url_decode(encoded_signature)
        expected = hmac.new(secret, payload.encode("ascii"), hashlib.sha256).digest()
        if not hmac.compare_digest(signature, expected):
            raise ValueError("invalid token signature")
        claims = json.loads(_b64url_decode(payload))
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError("invalid access token") from exc

    if not isinstance(claims, dict) or not isinstance(claims.get("exp"), int):
        raise ValueError("invalid token claims")
    if claims["exp"] <= now_ts():
        raise ValueError("access token expired")
    return claims


def storage_aad(object_id: str, version: int, recipient_id: str) -> bytes:
    return json.dumps(
        {"object_id": object_id, "version": version, "recipient_id": recipient_id},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def encrypt_envelope(
    recipient_public_key: ec.EllipticCurvePublicKey,
    object_id: str,
    version: int,
    recipient_id: str,
    plaintext: bytes,
) -> tuple[str, str]:
    data_key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    aad = storage_aad(object_id, version, recipient_id)
    encrypted_payload = nonce + AESGCM(data_key).encrypt(nonce, plaintext, aad)
    wrapped_key = ecc_encrypt(recipient_public_key, data_key)
    return (
        base64.b64encode(encrypted_payload).decode("ascii"),
        base64.b64encode(wrapped_key).decode("ascii"),
    )


def decrypt_envelope(
    recipient_private_key: ec.EllipticCurvePrivateKey,
    object_id: str,
    version: int,
    recipient_id: str,
    encrypted_payload: str,
    wrapped_key: str,
) -> bytes:
    payload = base64.b64decode(encrypted_payload, validate=True)
    wrapped = base64.b64decode(wrapped_key, validate=True)
    if len(payload) < 12 + 16:
        raise ValueError("encrypted payload is truncated")
    data_key = ecc_decrypt(recipient_private_key, wrapped)
    nonce, ciphertext = payload[:12], payload[12:]
    return AESGCM(data_key).decrypt(
        nonce,
        ciphertext,
        storage_aad(object_id, version, recipient_id),
    )


def ecc_encrypt(
    recipient_public_key: ec.EllipticCurvePublicKey, plaintext: bytes
) -> bytes:
    ephemeral_private, ephemeral_public = generate_ecc_keypair()
    ephemeral_bytes = serialize_pubkey(ephemeral_public)
    nonce = secrets.token_bytes(12)
    shared_secret = ecc_point_mult(ephemeral_private, recipient_public_key)
    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=nonce,
        info=b"SecureIoRT-PoC|ECIES-key-wrap-v1",
    ).derive(shared_secret)
    header = b"\x01" + ephemeral_bytes + nonce
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, header)
    return header + ciphertext


def ecc_decrypt(
    recipient_private_key: ec.EllipticCurvePrivateKey, encrypted: bytes
) -> bytes:
    header_length = 1 + 65 + 12
    if len(encrypted) < header_length + 16 or encrypted[0] != 1:
        raise ValueError("invalid or truncated ECIES key wrap")
    ephemeral_public = deserialize_pubkey(encrypted[1:66])
    nonce = encrypted[66:78]
    header = encrypted[:header_length]
    shared_secret = ecc_point_mult(recipient_private_key, ephemeral_public)
    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=nonce,
        info=b"SecureIoRT-PoC|ECIES-key-wrap-v1",
    ).derive(shared_secret)
    return AESGCM(key).decrypt(nonce, encrypted[header_length:], header)
