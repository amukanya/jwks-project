from datetime import datetime, timedelta, timezone
from typing import List, Dict, Any, Optional
import uuid

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse
from jose import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

# =========================
# Configuration constants
# =========================
# These define JWT behavior and key lifetimes.
ALGORITHM = "RS256"
ISSUER = "demo-jwks-server"
AUDIENCE = "demo-client"
ACCESS_TOKEN_LIFETIME_MINUTES = 15
KEY_LIFETIME_MINUTES = 30  # How long a key is considered valid

app = FastAPI(title="JWKS Demo Server")

# =========================
# Key store classes
# =========================

class KeyPair:
    """
    Represents a single RSA key pair with metadata.
    Stores:
    - kid: unique key identifier
    - private_key: RSA private key object
    - public_key_pem: PEM-encoded public key
    - expires_at: timestamp when the key becomes invalid
    """

    def __init__(self, kid: str, private_key, public_key_pem: bytes, expires_at: datetime):
        self.kid = kid
        self.private_key = private_key
        self.public_key_pem = public_key_pem
        self.expires_at = expires_at

    def is_expired(self) -> bool:
        """Return True if the key has passed its expiration time."""
        return datetime.now(timezone.utc) >= self.expires_at

    def to_jwk(self) -> Dict[str, Any]:
        """Convert the public key into JWK format for JWKS endpoint."""
        public_key = serialization.load_pem_public_key(self.public_key_pem)
        numbers = public_key.public_numbers()
        n_int = numbers.n
        e_int = numbers.e

        # Helper to convert integers to base64url format
        def int_to_base64url(n: int) -> str:
            import base64
            b = n.to_bytes((n.bit_length() + 7) // 8, "big")
            return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")

        return {
            "kty": "RSA",
            "use": "sig",
            "kid": self.kid,
            "alg": ALGORITHM,
            "n": int_to_base64url(n_int),
            "e": int_to_base64url(e_int),
        }


class KeyManager:
    """
    Manages all RSA keys used by the server.
    Handles:
    - generating new keys
    - storing active and expired keys
    - selecting correct key for JWT signing
    - producing JWKS output
    """

    def __init__(self):
        self.keys: List[KeyPair] = []
        self._init_keys()

    def _generate_key_pair(self, lifetime_minutes: int) -> KeyPair:
        """Generate a new RSA key pair with a given lifetime."""
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = private_key.public_key()

        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        kid = str(uuid.uuid4())
        expires_at = datetime.now(timezone.utc) + timedelta(minutes=lifetime_minutes)
        return KeyPair(kid=kid, private_key=private_key, public_key_pem=public_pem, expires_at=expires_at)

    def _init_keys(self):
        """Initialize the server with one active and one expired key."""
        active_key = self._generate_key_pair(KEY_LIFETIME_MINUTES)
        self.keys.append(active_key)

        expired_key = self._generate_key_pair(-KEY_LIFETIME_MINUTES)
        self.keys.append(expired_key)

    def get_active_key(self) -> KeyPair:
        """Return the newest non-expired key, generating one if needed."""
        active_keys = [k for k in self.keys if not k.is_expired()]
        if not active_keys:
            new_key = self._generate_key_pair(KEY_LIFETIME_MINUTES)
            self.keys.append(new_key)
            return new_key
        return sorted(active_keys, key=lambda k: k.expires_at, reverse=True)[0]

    def get_expired_key(self) -> KeyPair:
        """Return an expired key, generating one if none exist."""
        expired_keys = [k for k in self.keys if k.is_expired()]
        if not expired_keys:
            expired_key = self._generate_key_pair(-KEY_LIFETIME_MINUTES)
            self.keys.append(expired_key)
            return expired_key
        return expired_keys[0]

    def get_public_jwks(self) -> Dict[str, Any]:
        """Return JWKS containing only unexpired public keys."""
        keys = [k.to_jwk() for k in self.keys if not k.is_expired()]
        return {"keys": keys}


# Global key manager instance
key_manager = KeyManager()

# =========================
# JWT creation helpers
# =========================

def create_jwt_for_user(
    subject: str,
    key_pair: KeyPair,
    expired: bool = False,
) -> str:
    """
    Create a signed JWT for a user.
    If expired=True, the token's exp is set in the past.
    """
    now = datetime.now(timezone.utc)
    exp = now - timedelta(minutes=5) if expired else now + timedelta(minutes=ACCESS_TOKEN_LIFETIME_MINUTES)

    private_key_pem = key_pair.private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    headers = {"kid": key_pair.kid, "alg": ALGORITHM, "typ": "JWT"}

    payload = {
        "sub": subject,
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }

    token = jwt.encode(
        claims=payload,
        key=private_key_pem,
        algorithm=ALGORITHM,
        headers=headers,
    )
    return token

# =========================
# API Routes
# =========================

@app.get("/jwks", response_class=JSONResponse)
def get_jwks():
    """
    JWKS endpoint.
    Returns only unexpired public keys in JWKS format.
    """
    jwks = key_manager.get_public_jwks()
    return JSONResponse(content=jwks, status_code=200)


@app.post("/auth", response_class=JSONResponse)
def auth(expired: Optional[bool] = Query(default=False)):
    """
    Mock authentication endpoint.
    Returns a signed JWT.
    - If ?expired=true → returns a JWT signed with an expired key and expired exp.
    - Otherwise → returns a valid JWT signed with the active key.
    """
    if expired:
        key_pair = key_manager.get_expired_key()
        token = create_jwt_for_user("fake-user", key_pair, expired=True)
    else:
        key_pair = key_manager.get_active_key()
        token = create_jwt_for_user("fake-user", key_pair, expired=False)

    return JSONResponse(content={"access_token": token, "token_type": "bearer"}, status_code=200)


@app.get("/")
def root():
    """Simple health check endpoint."""
    return {"message": "JWKS demo server running"}

# For local running:
# uvicorn main:app --reload