from typing import Literal

from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    robot_id: str = Field(min_length=1, max_length=128)
    attributes: dict[str, str] = Field(default_factory=dict)


class RegisterResponse(BaseModel):
    robot_id: str
    status: str


class HandshakeInitiation(BaseModel):
    session_id: str
    from_robot: str
    to_robot: str
    public_key: str
    timestamp: int
    nonce: str


class HandshakeResponse(BaseModel):
    session_id: str
    from_robot: str
    to_robot: str
    public_key: str
    timestamp: int
    nonce: str
    confirmation: str
    key_fingerprint: str


class HandshakeConfirmation(BaseModel):
    session_id: str
    from_robot: str
    to_robot: str
    confirmation: str


class SessionRunRequest(BaseModel):
    target_robot: str = Field(default="R_B", min_length=1, max_length=128)
    attributes: dict[str, str] = Field(default_factory=dict)


class SessionRunResponse(BaseModel):
    session_id: str
    accepted: bool
    reason: str
    key_fingerprint: str | None = None
    initiation_message: HandshakeInitiation | None = None


class AccessTokenRequest(BaseModel):
    robot_id: str
    object_id: str
    role: Literal["writer", "reader"]


class AccessTokenResponse(BaseModel):
    token: str
    expires_in_seconds: int


class ObjectUpload(BaseModel):
    robot_id: str
    recipient_id: str
    version: int = Field(ge=1)
    timestamp: int
    nonce: str = Field(min_length=16, max_length=128)
    encrypted_payload: str
    wrapped_key: str
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")


class ObjectRetrieveRequest(BaseModel):
    robot_id: str
    expected_version: int = Field(ge=1)
    timestamp: int
    nonce: str = Field(min_length=16, max_length=128)


class StoredObject(BaseModel):
    object_id: str
    recipient_id: str
    version: int
    encrypted_payload: str
    wrapped_key: str
    digest: str


class StoreRequest(BaseModel):
    object_id: str = Field(min_length=1, max_length=128)
    recipient_id: str = Field(min_length=1, max_length=128)
    version: int = Field(ge=1)
    payload: str
    token: str
    nonce: str = Field(min_length=16, max_length=128)


class RobotRetrieveRequest(BaseModel):
    object_id: str = Field(min_length=1, max_length=128)
    expected_version: int = Field(ge=1)
    token: str
    nonce: str = Field(min_length=16, max_length=128)


class RobotRetrieveResponse(BaseModel):
    object_id: str
    version: int
    payload: str
