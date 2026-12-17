import base64
import hashlib
import hmac
import os
import secrets
import threading
from typing import Any

from fastapi import FastAPI, Header, HTTPException

from common.crypto_utils import (
    issue_access_token,
    now_ts,
    verify_access_token,
)
from common.metrics import MetricLogger, MetricRecord, measure
from common.models import (
    AccessTokenRequest,
    AccessTokenResponse,
    ObjectRetrieveRequest,
    ObjectUpload,
    RegisterRequest,
    RegisterResponse,
    StoredObject,
)

app = FastAPI(title="SecureIoRT POC Storage and Policy Service")

ALLOWED_SKEW_SECONDS = int(os.getenv("ALLOWED_SKEW_SECONDS", "30"))
TOKEN_TTL_SECONDS = int(os.getenv("TOKEN_TTL_SECONDS", "300"))
LOG_DIR = os.getenv("LOG_DIR", "./logs")
ADMIN_TOKEN = os.getenv("POC_ADMIN_TOKEN", "")
TOKEN_SECRET = os.getenv("POC_TOKEN_SECRET", "")
token_secret = TOKEN_SECRET.encode("utf-8") if TOKEN_SECRET else secrets.token_bytes(32)
metrics = MetricLogger("server", LOG_DIR)

registry: dict[str, dict[str, Any]] = {}
objects: dict[str, StoredObject] = {}
used_nonces: dict[tuple[str, str], int] = {}
state_lock = threading.RLock()


def _bearer_claims(authorization: str | None) -> dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="bearer access token required")
    try:
        return verify_access_token(token_secret, authorization[7:])
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


def _require_scope(
    claims: dict[str, Any], robot_id: str, object_id: str, role: str
) -> None:
    if (
        claims.get("sub") != robot_id
        or claims.get("object_id") != object_id
        or claims.get("role") != role
    ):
        raise HTTPException(status_code=403, detail="access token scope mismatch")


def _check_freshness(timestamp: int) -> None:
    if abs(now_ts() - timestamp) > ALLOWED_SKEW_SECONDS:
        raise HTTPException(status_code=408, detail="request timestamp is stale")


def _consume_nonce(robot_id: str, nonce: str) -> None:
    now = now_ts()
    with state_lock:
        expired = [key for key, expiry in used_nonces.items() if expiry <= now]
        for key in expired:
            del used_nonces[key]
        key = (robot_id, nonce)
        if key in used_nonces:
            raise HTTPException(status_code=409, detail="request nonce was already used")
        if len(used_nonces) >= 10000:
            raise HTTPException(status_code=503, detail="nonce cache is full")
        used_nonces[key] = now + (2 * ALLOWED_SKEW_SECONDS) + 1


def _object_digest(encrypted_payload: str, wrapped_key: str) -> str:
    content = encrypted_payload.encode("ascii") + b"." + wrapped_key.encode("ascii")
    return hashlib.sha256(content).hexdigest()


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "server"}


@app.post("/register", response_model=RegisterResponse)
def register(req: RegisterRequest) -> RegisterResponse:
    with measure() as elapsed:
        registry[req.robot_id] = {
            "attributes": req.attributes,
            "status": "registered",
        }
    metrics.log(
        MetricRecord(
            component="server",
            event="register",
            elapsed_ms=elapsed(),
            bytes_in=len(req.model_dump_json()),
            bytes_out=64,
            ok=True,
        )
    )
    return RegisterResponse(robot_id=req.robot_id, status="registered")


@app.post("/tokens", response_model=AccessTokenResponse)
def create_token(
    req: AccessTokenRequest,
    x_admin_token: str | None = Header(default=None),
) -> AccessTokenResponse:
    if not ADMIN_TOKEN:
        raise HTTPException(status_code=503, detail="KPA administrator token is not configured")
    if not x_admin_token or not hmac.compare_digest(
        x_admin_token.encode("utf-8"), ADMIN_TOKEN.encode("utf-8")
    ):
        raise HTTPException(status_code=401, detail="KPA administrator token required")
    if req.robot_id not in registry:
        raise HTTPException(status_code=404, detail="robot is not registered")
    with measure() as elapsed:
        token = issue_access_token(
            token_secret,
            req.robot_id,
            req.object_id,
            req.role,
            TOKEN_TTL_SECONDS,
        )
    metrics.log(
        MetricRecord(
            component="server",
            event="issue_token",
            elapsed_ms=elapsed(),
            bytes_in=len(req.model_dump_json()),
            bytes_out=len(token),
            ok=True,
        )
    )
    return AccessTokenResponse(token=token, expires_in_seconds=TOKEN_TTL_SECONDS)


@app.put("/objects/{object_id}", response_model=StoredObject)
def upload_object(
    object_id: str,
    req: ObjectUpload,
    authorization: str | None = Header(default=None),
) -> StoredObject:
    raw_in = req.model_dump_json()
    with measure() as elapsed:
        if req.robot_id not in registry or req.recipient_id not in registry:
            raise HTTPException(status_code=403, detail="robot is not registered")
        claims = _bearer_claims(authorization)
        _require_scope(claims, req.robot_id, object_id, "writer")
        _check_freshness(req.timestamp)
        _consume_nonce(req.robot_id, req.nonce)
        if not hmac.compare_digest(
            req.digest, _object_digest(req.encrypted_payload, req.wrapped_key)
        ):
            raise HTTPException(status_code=400, detail="ciphertext digest mismatch")
        try:
            base64.b64decode(req.encrypted_payload, validate=True)
            base64.b64decode(req.wrapped_key, validate=True)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="invalid base64 ciphertext") from exc
        with state_lock:
            previous = objects.get(object_id)
            expected_version = 1 if previous is None else previous.version + 1
            if req.version != expected_version:
                raise HTTPException(
                    status_code=409,
                    detail=f"version must be the next version ({expected_version})",
                )
            stored = StoredObject(
                object_id=object_id,
                recipient_id=req.recipient_id,
                version=req.version,
                encrypted_payload=req.encrypted_payload,
                wrapped_key=req.wrapped_key,
                digest=req.digest,
            )
            objects[object_id] = stored

    metrics.log(
        MetricRecord(
            component="server",
            event="object_upload",
            elapsed_ms=elapsed(),
            bytes_in=len(raw_in),
            bytes_out=len(stored.model_dump_json()),
            ok=True,
        )
    )
    return stored


@app.post("/objects/{object_id}/retrieve", response_model=StoredObject)
def retrieve_object(
    object_id: str,
    req: ObjectRetrieveRequest,
    authorization: str | None = Header(default=None),
) -> StoredObject:
    raw_in = req.model_dump_json()
    with measure() as elapsed:
        if req.robot_id not in registry:
            raise HTTPException(status_code=403, detail="robot is not registered")
        claims = _bearer_claims(authorization)
        _require_scope(claims, req.robot_id, object_id, "reader")
        _check_freshness(req.timestamp)
        stored = objects.get(object_id)
        if stored is None:
            raise HTTPException(status_code=404, detail="object not found")
        if stored.recipient_id != req.robot_id:
            raise HTTPException(status_code=403, detail="object is assigned to another robot")
        if req.expected_version != stored.version:
            raise HTTPException(status_code=409, detail="requested object version is not current")
        if not hmac.compare_digest(
            stored.digest, _object_digest(stored.encrypted_payload, stored.wrapped_key)
        ):
            raise HTTPException(status_code=500, detail="stored ciphertext integrity check failed")
        _consume_nonce(req.robot_id, req.nonce)

    metrics.log(
        MetricRecord(
            component="server",
            event="object_retrieve",
            elapsed_ms=elapsed(),
            bytes_in=len(raw_in),
            bytes_out=len(stored.model_dump_json()),
            ok=True,
        )
    )
    return stored
