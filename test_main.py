import json
from datetime import datetime, timezone

from fastapi.testclient import TestClient
from jose import jwt

from main import app, key_manager, ALGORITHM, ISSUER, AUDIENCE

# Create a reusable test client for the FastAPI app
client = TestClient(app)


def test_root():
    """Root endpoint should return a basic running message."""
    resp = client.get("/")
    assert resp.status_code == 200
    assert "message" in resp.json()


def test_jwks_only_unexpired_keys():
    """JWKS endpoint should return only active (unexpired) RSA keys."""
    resp = client.get("/jwks")
    assert resp.status_code == 200
    data = resp.json()
    assert "keys" in data

    # Validate structure of each returned JWK
    for jwk in data["keys"]:
        assert jwk["kty"] == "RSA"
        assert jwk["alg"] == ALGORITHM
        assert "kid" in jwk


def test_auth_returns_valid_jwt():
    """POST /auth should return a valid, decodable JWT signed with an active key."""
    resp = client.post("/auth")
    assert resp.status_code == 200
    body = resp.json()
    assert "access_token" in body
    token = body["access_token"]

    # Retrieve JWKS to reconstruct the public key for verification
    jwks = key_manager.get_public_jwks()
    assert len(jwks["keys"]) > 0
    jwk = jwks["keys"][0]  # Use the first active key

    # Convert JWK components back into an RSA public key
    from jose.utils import base64url_decode
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization

    n = int.from_bytes(base64url_decode(jwk["n"].encode()), "big")
    e = int.from_bytes(base64url_decode(jwk["e"].encode()), "big")
    public_numbers = rsa.RSAPublicNumbers(e, n)
    public_key = public_numbers.public_key()

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    # Decode and validate the JWT
    decoded = jwt.decode(
        token,
        public_pem,
        algorithms=[ALGORITHM],
        audience=AUDIENCE,
        issuer=ISSUER,
    )
    assert decoded["sub"] == "fake-user"


def test_auth_includes_kid_header():
    """JWT returned by /auth must include a valid 'kid' header."""
    resp = client.post("/auth")
    assert resp.status_code == 200
    token = resp.json()["access_token"]

    header = jwt.get_unverified_header(token)
    assert "kid" in header
    assert header["alg"] == ALGORITHM


def test_auth_expired_true_uses_expired_key_and_exp():
    """
    When ?expired=true is passed:
    - JWT must be signed with an expired key
    - JWT 'exp' claim must be in the past
    """
    resp = client.post("/auth?expired=true")
    assert resp.status_code == 200
    token = resp.json()["access_token"]

    header = jwt.get_unverified_header(token)
    kid = header["kid"]

    # Ensure the key used is actually expired
    expired_keys = [k for k in key_manager.keys if k.kid == kid]
    assert len(expired_keys) == 1
    assert expired_keys[0].is_expired()

    # Ensure the token's exp claim is also expired
    decoded = jwt.get_unverified_claims(token)
    exp = decoded["exp"]
    assert exp < int(datetime.now(timezone.utc).timestamp())


def test_expired_keys_not_in_jwks():
    """Expired keys must never appear in the JWKS output."""
    resp = client.get("/jwks")
    assert resp.status_code == 200
    data = resp.json()

    active_kids = {k["kid"] for k in data["keys"]}

    for key in key_manager.keys:
        if key.is_expired():
            assert key.kid not in active_kids


def test_http_methods():
    """Ensure endpoints enforce correct HTTP methods."""
    # /jwks should not accept POST
    resp = client.post("/jwks")
    assert resp.status_code in (404, 405)

    # /auth should not accept GET
    resp = client.get("/auth")
    assert resp.status_code in (404, 405)