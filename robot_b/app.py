import base64
import hmac
import os
import threading
from dataclasses import dataclass

import httpx
from cryptography.exceptions import InvalidTag
from fastapi import FastAPI, HTTPException

from common.crypto_utils import (
    decrypt_envelope,
    derive_session_key,
    deserialize_pubkey,
    ecc_point_mult,
    fresh_nonce,
    generate_ecc_keypair,
    handshake_transcript,
    key_confirmation,
    key_fingerprint,
    now_ts,
    serialize_pubkey,
)
from common.metrics import MetricLogger, MetricRecord, measure
from common.models import (
    HandshakeConfirmation,
    HandshakeInitiation,
    HandshakeResponse,
    RegisterRequest,
    RobotRetrieveRequest,
    RobotRetrieveResponse,
)

app = FastAPI(title="SecureIoRT POC Robot B")

LOG_DIR = os.getenv("LOG_DIR", "./logs")
ROBOT_ID = os.getenv("ROBOT_ID", "R_B")
SERVER_URL = os.getenv("SERVER_URL", "http://localhost:8000")
ALLOWED_SKEW_SECONDS = int(os.getenv("ALLOWED_SKEW_SECONDS", "30"))
metrics = MetricLogger("robot_b", LOG_DIR)

storage_private_key, storage_public_key = generate_ecc_keypair()


@dataclass
class PendingSession:
    from_robot: str
    key: bytes
    transcript: bytes
    expires_at: int


@dataclass
class EstablishedSession:
    from_robot: str
    key: bytes


pending_sessions: dict[str, PendingSession] = {}
sessions: dict[str, EstablishedSession] = {}
seen_handshakes: dict[tuple[str, str], int] = {}
seen_session_ids: dict[str, int] = {}
state_lock = threading.RLock()


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "robot_b", "robot_id": ROBOT_ID}


@app.get("/public-key")
def public_key() -> dict[str, str]:
    return {
        "robot_id": ROBOT_ID,
        "public_key": base64.b64encode(serialize_pubkey(storage_public_key)).decode("ascii"),
    }


@app.post("/register")
def register_robot(req: RegisterRequest) -> dict[str, str]:
    with measure() as elapsed:
        with httpx.Client(timeout=10.0) as client:
            response = client.post(
                f"{SERVER_URL}/register",
                json=req.model_dump(),
            )
        if response.status_code != 200:
            raise HTTPException(
                status_code=response.status_code,
                detail=f"registration failed: {response.text}",
            )
    metrics.log(
        MetricRecord(
            component="robot_b",
            event="register",
            elapsed_ms=elapsed(),
            bytes_in=len(req.model_dump_json()),
            bytes_out=len(response.content),
            ok=True,
        )
    )
    return response.json()


@app.post("/handshake", response_model=HandshakeResponse)
def handshake(req: HandshakeInitiation) -> HandshakeResponse:
    raw_in = req.model_dump_json()
    with measure() as elapsed:
        if req.to_robot != ROBOT_ID:
            raise HTTPException(status_code=403, detail="wrong target robot")
        if abs(now_ts() - req.timestamp) > ALLOWED_SKEW_SECONDS:
            raise HTTPException(status_code=408, detail="stale handshake timestamp")
        replay_key = (req.from_robot, req.nonce)
        current_time = now_ts()
        with state_lock:
            for key, expiry in list(seen_handshakes.items()):
                if expiry <= current_time:
                    del seen_handshakes[key]
            for session, expiry in list(seen_session_ids.items()):
                if expiry <= current_time:
                    del seen_session_ids[session]
            for session, pending in list(pending_sessions.items()):
                if pending.expires_at <= current_time:
                    del pending_sessions[session]
            if (
                replay_key in seen_handshakes
                or req.session_id in seen_session_ids
                or req.session_id in pending_sessions
                or req.session_id in sessions
            ):
                raise HTTPException(status_code=409, detail="handshake replay detected")
            if len(seen_handshakes) >= 10000:
                raise HTTPException(status_code=503, detail="handshake replay cache is full")
            if len(sessions) + len(pending_sessions) >= 10000:
                raise HTTPException(status_code=503, detail="session cache is full")
            expiry = current_time + (2 * ALLOWED_SKEW_SECONDS) + 1
            seen_handshakes[replay_key] = expiry
            seen_session_ids[req.session_id] = expiry
        try:
            initiator_public_bytes = base64.b64decode(req.public_key, validate=True)
            initiator_public_key = deserialize_pubkey(initiator_public_bytes)
        except (InvalidTag, ValueError, TypeError) as exc:
            raise HTTPException(status_code=400, detail="invalid P-256 public key") from exc

        responder_private_key, responder_public_key = generate_ecc_keypair()
        responder_public_bytes = serialize_pubkey(responder_public_key)
        responder_public_b64 = base64.b64encode(responder_public_bytes).decode("ascii")
        responder_nonce = fresh_nonce()
        responder_timestamp = now_ts()
        transcript = handshake_transcript(
            req.session_id,
            req.from_robot,
            ROBOT_ID,
            initiator_public_bytes,
            responder_public_bytes,
            req.nonce,
            req.timestamp,
            responder_nonce,
            responder_timestamp,
        )
        session_key = derive_session_key(
            ecc_point_mult(responder_private_key, initiator_public_key),
            transcript,
        )
        with state_lock:
            pending_sessions[req.session_id] = PendingSession(
                from_robot=req.from_robot,
                key=session_key,
                transcript=transcript,
                expires_at=expiry,
            )
        response = HandshakeResponse(
            session_id=req.session_id,
            from_robot=ROBOT_ID,
            to_robot=req.from_robot,
            public_key=responder_public_b64,
            timestamp=responder_timestamp,
            nonce=responder_nonce,
            confirmation=key_confirmation(session_key, "robot-b", transcript),
            key_fingerprint=key_fingerprint(session_key),
        )

    metrics.log(
        MetricRecord(
            component="robot_b",
            event="handshake",
            elapsed_ms=elapsed(),
            bytes_in=len(raw_in),
            bytes_out=len(response.model_dump_json()),
            ok=True,
        )
    )
    return response


@app.post("/handshake/confirm")
def confirm_handshake(req: HandshakeConfirmation) -> dict[str, str]:
    with measure() as elapsed:
        with state_lock:
            pending = pending_sessions.get(req.session_id)
            if pending is None:
                raise HTTPException(status_code=404, detail="unknown or expired handshake")
            if pending.expires_at <= now_ts():
                del pending_sessions[req.session_id]
                raise HTTPException(status_code=408, detail="handshake confirmation expired")
            if req.from_robot != pending.from_robot or req.to_robot != ROBOT_ID:
                raise HTTPException(status_code=403, detail="handshake identity mismatch")
            expected = key_confirmation(
                pending.key, "robot-a", pending.transcript
            )
            if not hmac.compare_digest(req.confirmation, expected):
                del pending_sessions[req.session_id]
                raise HTTPException(status_code=401, detail="initiator key confirmation failed")
            sessions[req.session_id] = EstablishedSession(
                from_robot=pending.from_robot,
                key=pending.key,
            )
            del pending_sessions[req.session_id]

    metrics.log(
        MetricRecord(
            component="robot_b",
            event="key_confirmation",
            elapsed_ms=elapsed(),
            bytes_in=len(req.model_dump_json()),
            bytes_out=2,
            ok=True,
        )
    )
    return {"status": "confirmed"}


@app.post("/retrieve", response_model=RobotRetrieveResponse)
def retrieve(req: RobotRetrieveRequest) -> RobotRetrieveResponse:
    with measure() as elapsed:
        with httpx.Client(timeout=10.0) as client:
            response = client.post(
                f"{SERVER_URL}/objects/{req.object_id}/retrieve",
                headers={"Authorization": f"Bearer {req.token}"},
                json={
                    "robot_id": ROBOT_ID,
                    "expected_version": req.expected_version,
                    "timestamp": now_ts(),
                    "nonce": req.nonce,
                },
            )
        if response.status_code != 200:
            raise HTTPException(
                status_code=response.status_code,
                detail=f"storage retrieval failed: {response.text}",
            )
        package = response.json()
        try:
            plaintext = decrypt_envelope(
                storage_private_key,
                package["object_id"],
                package["version"],
                package["recipient_id"],
                package["encrypted_payload"],
                package["wrapped_key"],
            )
        except (InvalidTag, ValueError, TypeError) as exc:
            raise HTTPException(
                status_code=400, detail="stored envelope could not be decrypted"
            ) from exc
        result = RobotRetrieveResponse(
            object_id=package["object_id"],
            version=package["version"],
            payload=plaintext.decode("utf-8"),
        )

    metrics.log(
        MetricRecord(
            component="robot_b",
            event="object_retrieve_and_decrypt",
            elapsed_ms=elapsed(),
            bytes_in=len(response.content),
            bytes_out=len(result.model_dump_json()),
            ok=True,
        )
    )
    return result
