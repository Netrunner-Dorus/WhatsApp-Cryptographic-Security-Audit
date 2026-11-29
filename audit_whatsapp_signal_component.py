import hashlib
import hmac
import secrets

from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def kdf_ratchet_step(chain_key: bytes) -> tuple[bytes, bytes]:
    """Demonstrate one symmetric-key ratchet step using HMAC-SHA-256."""
    message_key = hmac.new(chain_key, b"\x01", hashlib.sha256).digest()
    next_chain_key = hmac.new(chain_key, b"\x02", hashlib.sha256).digest()
    return next_chain_key, message_key


def derive_enc_mac_keys(message_key: bytes) -> tuple[bytes, bytes]:
    """Derive separate encryption and authentication keys for this demo."""
    enc_key = hmac.new(
        message_key, b"CP4-demo/encryption-key", hashlib.sha256
    ).digest()
    mac_key = hmac.new(
        message_key, b"CP4-demo/authentication-key", hashlib.sha256
    ).digest()
    return enc_key, mac_key


def encrypt_then_mac(
    message_key: bytes,
    plaintext: bytes,
    associated_data: bytes,
) -> tuple[bytes, bytes, bytes]:
    """Encrypt with AES-256-CBC and authenticate IV, ciphertext, and metadata."""
    enc_key, mac_key = derive_enc_mac_keys(message_key)
    iv = secrets.token_bytes(16)

    padder = sym_padding.PKCS7(128).padder()
    padded_plaintext = padder.update(plaintext) + padder.finalize()

    encryptor = Cipher(
        algorithms.AES(enc_key), modes.CBC(iv)
    ).encryptor()
    ciphertext = encryptor.update(padded_plaintext) + encryptor.finalize()

    tag = hmac.new(
        mac_key, associated_data + iv + ciphertext, hashlib.sha256
    ).digest()

    return iv, ciphertext, tag


def decrypt_and_verify(
    message_key: bytes,
    iv: bytes,
    ciphertext: bytes,
    tag: bytes,
    associated_data: bytes,
) -> bytes:
    """Verify the MAC before attempting AES-CBC decryption."""
    enc_key, mac_key = derive_enc_mac_keys(message_key)

    expected_tag = hmac.new(
        mac_key, associated_data + iv + ciphertext, hashlib.sha256
    ).digest()

    if not hmac.compare_digest(expected_tag, tag):
        raise ValueError(
            "HMAC verification failed: ciphertext, IV, or metadata was modified."
        )

    decryptor = Cipher(
        algorithms.AES(enc_key), modes.CBC(iv)
    ).decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = sym_padding.PKCS7(128).unpadder()
    return unpadder.update(padded_plaintext) + unpadder.finalize()


def print_section(title: str) -> None:
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


if __name__ == "__main__":
    messages = [
        b"Simulated confidential message number one.",
        b"Simulated confidential message number two.",
        b"Simulated confidential message number three.",
    ]

    records = []
    chain_key = secrets.token_bytes(32)

    print_section("AUDIT 1. SYMMETRIC-KEY RATCHET & ENCRYPT-THEN-MAC")

    for message_number, plaintext in enumerate(messages, start=1):
        chain_key, message_key = kdf_ratchet_step(chain_key)
        associated_data = f"chat=Alice-Bob|msg_no={message_number}".encode()

        iv, ciphertext, tag = encrypt_then_mac(
            message_key, plaintext, associated_data
        )

        records.append({
            "message_key": message_key,
            "iv": iv,
            "ciphertext": ciphertext,
            "tag": tag,
            "associated_data": associated_data,
        })

        print(
            f"[Message #{message_number}] "
            f"CK_next: {chain_key.hex()[:16]}... | "
            f"MK: {message_key.hex()[:16]}... | "
            f"HMAC tag: {tag.hex()[:16]}..."
        )

    assert len({record["message_key"] for record in records}) == len(messages)

    second = records[1]
    recovered_message = decrypt_and_verify(
        second["message_key"],
        second["iv"],
        second["ciphertext"],
        second["tag"],
        second["associated_data"],
    )
    print(f"\nLegitimate decryption of Message #2: {recovered_message.decode()}")

    print_section("AUDIT 2. SYMMETRIC RATCHET KEY-EVOLUTION ILLUSTRATION")

    # The current chain key is CK_3. A forward step produces the next message key,
    # not the earlier Message Key #1. This illustrates chain directionality; it is
    # not a formal proof of the complete Double Ratchet's security properties.
    _, next_message_key = kdf_ratchet_step(chain_key)
    earlier_key_not_reproduced = not hmac.compare_digest(
        next_message_key, records[0]["message_key"]
    )

    print(f"Current chain state: CK_3 = {chain_key.hex()[:24]}...")
    print(
        "Does a forward KDF step from CK_3 reproduce the earlier MK_1? "
        f"{not earlier_key_not_reproduced}"
    )
    print("Note: The script tests only the symmetric ratchet, not the DH ratchet or PCS.")

    print_section("AUDIT 3. CIPHERTEXT & ASSOCIATED-DATA TAMPERING")

    # Test 1: Flip one bit in the ciphertext.
    tampered_ciphertext = bytearray(second["ciphertext"])
    tampered_ciphertext[0] ^= 0x01

    try:
        decrypt_and_verify(
            second["message_key"],
            second["iv"],
            bytes(tampered_ciphertext),
            second["tag"],
            second["associated_data"],
        )
        ciphertext_tampering_rejected = False
    except ValueError:
        ciphertext_tampering_rejected = True

    print(
        "[Ciphertext Tampering] One-bit modification rejected: "
        f"{ciphertext_tampering_rejected}"
    )

    # Test 2: Change the message number included in associated data.
    modified_associated_data = b"chat=Alice-Bob|msg_no=99"

    try:
        decrypt_and_verify(
            second["message_key"],
            second["iv"],
            second["ciphertext"],
            second["tag"],
            modified_associated_data,
        )
        metadata_tampering_rejected = False
    except ValueError:
        metadata_tampering_rejected = True

    print(
        "[Associated-Data Tampering] Modified message number rejected: "
        f"{metadata_tampering_rejected}"
    )

    assert ciphertext_tampering_rejected
    assert metadata_tampering_rejected

    print_section("COMPLETED: ALL COMPONENT TESTS PASSED")
    print(
        "Scope: educational test of the symmetric-key ratchet and "
        "Encrypt-then-MAC pattern only."
    )
