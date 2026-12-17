import base64
import hashlib
import hmac
import os
import uuid

import httpx
from fastapi import FastAPI, HTTPException

from common.crypto_utils import (
    derive_session_key,
    deserialize_pubkey,
    ecc_point_mult,
    encrypt_envelope,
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
    RegisterRequest,
    SessionRunRequest,
    SessionRunResponse,
    StoreRequest,
)

app = FastAPI(title="SecureIoRT POC Robot A")

SERVER_URL = os.getenv("SERVER_URL", "http://localhost:8000")
ROBOT_B_URL = os.getenv("ROBOT_B_URL", "http://localhost:8002")
ROBOT_ID = os.getenv("ROBOT_ID", "R_A")
LOG_DIR = os.getenv("LOG_DIR", "./logs")
ALLOWED_SKEW_SECONDS = int(os.getenv("ALLOWED_SKEW_SECONDS", "30"))
metrics = MetricLogger("robot_a", LOG_DIR)
sessions: dict[str, bytes] = {}


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "robot_a", "robot_id": ROBOT_ID}


@app.post("/register")
def register_robot(req: RegisterRequest) -> dict[str, str]:
    with measure() as elapsed:
        with httpx.Client(timeout=10.0) as client:
            response = client.post(f"{SERVER_URL}/register", json=req.model_dump())
        if response.status_code != 200:
            raise HTTPException(
                status_code=response.status_code,
                detail=f"registration failed: {response.text}",
            )
    metrics.log(
        MetricRecord(
            component="robot_a",
            event="register",
            elapsed_ms=elapsed(),
            bytes_in=len(req.model_dump_json()),
            bytes_out=len(response.content),
            ok=True,
        )
    )
    return response.json()


@app.post("/session-run", response_model=SessionRunResponse)
def run_session(req: SessionRunRequest) -> SessionRunResponse:
    with measure() as elapsed:
        if len(sessions) >= 10000:
            raise HTTPException(status_code=503, detail="session cache is full")
        session_id = str(uuid.uuid4())
        ephemeral_private_key, ephemeral_public_key = generate_ecc_keypair()
        ephemeral_public_bytes = serialize_pubkey(ephemeral_public_key)
        initiation = HandshakeInitiation(
            session_id=session_id,
            from_robot=ROBOT_ID,
            to_robot=req.target_robot,
            public_key=base64.b64encode(ephemeral_public_bytes).decode("ascii"),
            timestamp=now_ts(),
            nonce=fresh_nonce(),
        )
        with httpx.Client(timeout=10.0) as client:
            response = client.post(
                f"{ROBOT_B_URL}/handshake",
                json=initiation.model_dump(),
            )
        if response.status_code != 200:
            raise HTTPException(
                status_code=response.status_code,
                detail=f"robot handshake failed: {response.text}",
            )
        peer = response.json()
        if (
            peer["session_id"] != session_id
            or peer["from_robot"] != req.target_robot
            or peer["to_robot"] != ROBOT_ID
        ):
            raise HTTPException(status_code=401, detail="handshake identity mismatch")
        if abs(now_ts() - peer["timestamp"]) > ALLOWED_SKEW_SECONDS:
            raise HTTPException(status_code=408, detail="stale responder timestamp")
        try:
            responder_public_bytes = base64.b64decode(peer["public_key"], validate=True)
            responder_public_key = deserialize_pubkey(responder_public_bytes)
        except (ValueError, TypeError) as exc:
            raise HTTPException(status_code=400, detail="invalid responder public key") from exc

        transcript = handshake_transcript(
            session_id,
            ROBOT_ID,
            req.target_robot,
            ephemeral_public_bytes,
            responder_public_bytes,
            initiation.nonce,
            initiation.timestamp,
            peer["nonce"],
            peer["timestamp"],
        )
        session_key = derive_session_key(
            ecc_point_mult(ephemeral_private_key, responder_public_key),
            transcript,
        )
        expected_confirmation = key_confirmation(
            session_key, "robot-b", transcript
        )
        if not hmac.compare_digest(peer["confirmation"], expected_confirmation):
            raise HTTPException(status_code=401, detail="responder key confirmation failed")

        confirmation = HandshakeConfirmation(
            session_id=session_id,
            from_robot=ROBOT_ID,
            to_robot=req.target_robot,
            confirmation=key_confirmation(session_key, "robot-a", transcript),
        )
        with httpx.Client(timeout=10.0) as client:
            confirmed = client.post(
                f"{ROBOT_B_URL}/handshake/confirm",
                json=confirmation.model_dump(),
            )
        if confirmed.status_code != 200:
            raise HTTPException(
                status_code=confirmed.status_code,
                detail=f"initiator confirmation failed: {confirmed.text}",
            )
        sessions[session_id] = session_key
        result = SessionRunResponse(
            session_id=session_id,
            accepted=True,
            reason="ECDH key agreement and bilateral key confirmation succeeded",
            key_fingerprint=key_fingerprint(session_key),
            initiation_message=initiation,
        )

    metrics.log(
        MetricRecord(
            component="robot_a",
            event="session_run",
            elapsed_ms=elapsed(),
            bytes_in=len(response.content) + len(confirmed.content),
            bytes_out=len(initiation.model_dump_json()) + len(result.model_dump_json()),
            ok=True,
        )
    )
    return result


@app.post("/store")
def store_object(req: StoreRequest) -> dict[str, object]:
    with measure() as elapsed:
        with httpx.Client(timeout=10.0) as client:
            public_response = client.get(f"{ROBOT_B_URL}/public-key")
        if public_response.status_code != 200:
            raise HTTPException(
                status_code=public_response.status_code,
                detail=f"recipient key lookup failed: {public_response.text}",
            )
        recipient_info = public_response.json()
        if recipient_info["robot_id"] != req.recipient_id:
            raise HTTPException(status_code=403, detail="recipient identity mismatch")
        try:
            recipient_public_bytes = base64.b64decode(
                recipient_info["public_key"], validate=True
            )
            recipient_public_key = deserialize_pubkey(recipient_public_bytes)
        except (ValueError, TypeError) as exc:
            raise HTTPException(status_code=400, detail="invalid recipient public key") from exc

        encrypted_payload, wrapped_key = encrypt_envelope(
            recipient_public_key,
            req.object_id,
            req.version,
            req.recipient_id,
            req.payload.encode("utf-8"),
        )
        digest = hashlib.sha256(
            encrypted_payload.encode("ascii") + b"." + wrapped_key.encode("ascii")
        ).hexdigest()
        upload = {
            "robot_id": ROBOT_ID,
            "recipient_id": req.recipient_id,
            "version": req.version,
            "timestamp": now_ts(),
            "nonce": req.nonce,
            "encrypted_payload": encrypted_payload,
            "wrapped_key": wrapped_key,
            "digest": digest,
        }
        with httpx.Client(timeout=10.0) as client:
            response = client.put(
                f"{SERVER_URL}/objects/{req.object_id}",
                headers={"Authorization": f"Bearer {req.token}"},
                json=upload,
            )
        if response.status_code != 200:
            raise HTTPException(
                status_code=response.status_code,
                detail=f"storage upload failed: {response.text}",
            )
        stored = response.json()

    metrics.log(
        MetricRecord(
            component="robot_a",
            event="object_encrypt_and_upload",
            elapsed_ms=elapsed(),
            bytes_in=len(req.payload.encode("utf-8")),
            bytes_out=len(response.content),
            ok=True,
        )
    )
    return {
        "object_id": stored["object_id"],
        "recipient_id": stored["recipient_id"],
        "version": stored["version"],
        "digest": stored["digest"],
    }
