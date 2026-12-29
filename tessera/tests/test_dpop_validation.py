import os
import jwt
import pytest
import uuid
import time
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization

from tessera.registry import TesseraRegistry
from tessera.token_generator import TokenGenerator


def _dpop_proof(private_key, url: str, method: str = "POST") -> str:
    pub = private_key.public_key().public_numbers()
    x = pub.x.to_bytes(32, "big")
    y = pub.y.to_bytes(32, "big")
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": jwt.utils.base64url_encode(x).decode("utf-8"),
        "y": jwt.utils.base64url_encode(y).decode("utf-8")
    }
    payload = {"htu": url, "htm": method, "iat": int(time.time()), "jti": uuid.uuid4().hex}
    headers = {"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk}
    return jwt.encode(payload, private_key, algorithm="ES256", headers=headers)


def _key_with_a_leading_zero():
    """About one key in 126 has a coordinate that starts with a zero byte."""
    while True:
        key = ec.generate_private_key(ec.SECP256R1())
        numbers = key.public_key().public_numbers()
        if min(numbers.x, numbers.y).bit_length() <= 248:
            return key


@pytest.mark.parametrize("make_key", [lambda: ec.generate_private_key(ec.SECP256R1()), _key_with_a_leading_zero])
def test_dpop_proof_validation(make_key):
    os.environ["TESSERA_SECRET_KEY"] = "z" * 64
    registry = TesseraRegistry()
    # generate_token() correctly refuses to issue a token for an
    # unregistered agent -- this test never registered "mock_test" itself.
    registry.register_agent("mock_test", owner="test_owner", allowed_tools=["read_csv"])
    token_gen = TokenGenerator(registry)

    private_key = make_key()
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")

    token = token_gen.generate_token(
        "mock_test",
        "read_csv",
        session_id="s1",
        memory_hash="deadbeef",
        client_public_key=public_key
    )
    payload = token_gen.validate_token(token.token)
    dpop = _dpop_proof(private_key, "https://tessera.local/tokens/validate")
    assert token_gen.validate_dpop_proof(dpop, payload["cnf"]["jkt"], expected_htu="https://tessera.local/tokens/validate", expected_htm="POST")
