# Vestigia: signed checkpoints (Ed25519)

The hash chain alone can be recomputed by anyone who can write the ledger, so a compromised writer could
rewrite history and still pass chain validation. Signed checkpoints close that gap.

## Isolated signer (production)

Run `vestigia/signer_service.py` as a separate process or container that holds the private key, which the ledger
process must not be able to read:

    VESTIGIA_SIGNER_KEY_PATH=/secrets/vestigia_signer.pem VESTIGIA_SIGNER_TOKEN=<token> \
        uvicorn signer_service:app --host 127.0.0.1 --port 8090

Point the ledger at it with `VESTIGIA_SIGNER_URL=http://127.0.0.1:8090` and the same `VESTIGIA_SIGNER_TOKEN`.

The signer is append-only:

- It refuses to re-sign an entry with a different hash.
- It accepts a new ledger segment only if that segment's genesis hash equals the last hash it signed, which is
  what a rotation produces.
- It signs only checkpoint-shaped payloads.

Even a writer holding the token can therefore sign new entries, but not a rewritten or freshly forged history.
Its record of signed entries is kept at `VESTIGIA_SIGNER_STATE_PATH`; back it up with the key.

## Local key (development only)

`VESTIGIA_SIGNER_KEY_PATH=/path/key.pem` produces signatures but no isolation, because the writer holds the key.

## Verify

Verification needs the public key only, no secret:

    python vestigia/validator.py ledger.json --pubkey signer.pub.pem
    python vestigia/validator.py export.json --pubkey signer.pub.pem   # exports embed their checkpoints

The validator reports rewritten, edited or truncated ledgers, a wrong key, and foreign segments. Signing never
blocks recording an event; if signing fails, the validator flags the unsigned tail.
