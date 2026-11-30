"""On-demand trigger: the caller proves it holds the public key of SUMMARY_PRIVATE_KEY (Ed25519)."""
import base64
import binascii
import hmac

from .. import config


def _b64(s):
    s = "".join(s.split())
    return base64.urlsafe_b64decode(s.replace("+", "-").replace("/", "_") + "=" * (-len(s) % 4))


def _load_private(text):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    text = text.strip().replace("\\n", "\n")
    if "BEGIN" in text:
        k = serialization.load_pem_private_key(text.encode(), password=None)
        if not isinstance(k, Ed25519PrivateKey):
            raise ValueError("SUMMARY_PRIVATE_KEY는 Ed25519 키여야 합니다")
        return k
    raw = _b64(text)
    if len(raw) != 32:
        raise ValueError("SUMMARY_PRIVATE_KEY는 base64로 된 32바이트 Ed25519 키여야 합니다")
    return Ed25519PrivateKey.from_private_bytes(raw)


def _raw_public(key):
    from cryptography.hazmat.primitives import serialization
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def expected_public_key():
    """Raw 32-byte public key derived from SUMMARY_PRIVATE_KEY, or None when it is not set."""
    if not config.SUMMARY_PRIVATE_KEY:
        return None
    return _raw_public(_load_private(config.SUMMARY_PRIVATE_KEY))


def parse_public_key(text):
    """Accepts base64/base64url of the raw 32 bytes, or a PEM public key. Returns raw bytes or None."""
    text = (text or "").strip().replace("\\n", "\n")
    if not text or len(text) > 2000:
        return None
    try:
        if "BEGIN" in text:
            from cryptography.hazmat.primitives import serialization
            k = serialization.load_pem_public_key(text.encode())
            return k.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        raw = _b64(text)
        return raw if len(raw) == 32 else None
    except (ValueError, TypeError, binascii.Error):
        return None


def verify_public_key(text):
    want = expected_public_key()
    got = parse_public_key(text)
    return bool(want and got) and hmac.compare_digest(want, got)


def keygen():
    """New Ed25519 pair as base64: (private for .env, public for the POST body)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    k = Ed25519PrivateKey.generate()
    priv = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    return base64.b64encode(priv).decode(), base64.b64encode(_raw_public(k)).decode()
