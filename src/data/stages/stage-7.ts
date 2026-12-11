import type { Technique } from "@/types/curriculum";

export const stage7Techniques: Technique[] = [
  {
    id: 91,
    slug: "91-aead-envelope-encryption",
    stageId: 7,
    title: "Authenticated Encryption (AES-256-GCM / AEAD) & Envelope Encryption",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Protecting confidentiality and integrity at the same time with unique nonces, and encrypting data keys with customer master keys (CMK/KEK) inside a KMS or HSM for cheap rotation.",
    mentalModel:
      "Encryption without authentication leaves ciphertext malleable: an attacker who flips bits, or exploits a CBC padding oracle, can forge plaintext without the key. AEAD (Authenticated Encryption with Associated Data) binds confidentiality, ciphertext integrity, and unencrypted context metadata (AAD) under one tag. Envelope encryption keeps high-throughput DEKs near the data and holds KEKs inside a remote KMS or HSM. DEK means Data Encryption Key; KEK means Key Encryption Key.",
    instantExamples: {
      small:
        "Encrypting a tax ID with `AES-256-GCM`, a fresh 12-byte `iv`, and `AAD={\"tenantId\":\"t1\"}` rejects any 1-bit flip or row swap with `InvalidTag` before releasing plaintext.",
      tricky:
        "Reusing one 96-bit `AES-256-GCM` nonce across two encryptions under the same DEK leaks `C1 ^ C2 = P1 ^ P2` and recovers the `GHASH` key `H`, letting an attacker forge valid tags for arbitrary ciphertexts.",
    },
    standards: [
      "OWASP ASVS 5.0 V11 (Cryptography)",
      "OWASP Top 10:2025 A04 (Cryptographic Failures)",
      "NIST SP 800-38D (GCM)",
      "RFC 8452 (AES-GCM-SIV) / RFC 8439 (ChaCha20-Poly1305)",
      "NIST SP 800-57 Part 1 Rev. 5 (Key Management)",
      "CWE-327 (Broken or Risky Crypto) / CWE-323 (Nonce Reuse) / CWE-329 (Predictable CBC IV)",
    ],
    subtopics: [
      {
        title: "AEAD Tag Verification and AAD Binding",
        explanation:
          "AES-256-GCM and ChaCha20-Poly1305 pair a stream-like cipher with a universal hash MAC (GHASH or Poly1305). Any change to ciphertext, IV, or Additional Authenticated Data (AAD) fails verification before the plaintext is released.",
        keyMechanism:
          "Put tenant_id, record_id, and key_version into AAD. This stops ciphertext swapping between rows or tenants that share a DEK.",
        example:
          "Copy an encrypted `tax_id` blob from `tenantId=\"acme\"` into `tenantId=\"beta\"`'s row: because `AAD` is recomputed with `\"beta\"`, `decipher.final()` throws `InvalidTag` even though the DEK and ciphertext bytes never changed.",
      },
      {
        title: "Nonce Uniqueness and Birthday Bounds",
        explanation:
          "AES-GCM uses a 96-bit nonce. Reusing a (key, nonce) pair once leaks the XOR of two plaintexts and lets the attacker compute the GHASH authentication key (the forbidden attack). Both confidentiality and integrity collapse.",
        keyMechanism:
          "Under NIST SP 800-38D, random 96-bit nonces hit the 2^-32 collision bound after 2^32 (about 4.29 billion) encryptions with one key. A 192-bit nonce (XChaCha20-Poly1305) or nonce-misuse-resistant AES-GCM-SIV extends safety margins much further.",
        example:
          "At 4.29 billion (`2^32`) encryptions under one DEK with random 96-bit nonces, `AES-256-GCM` hits the `2^-32` collision ceiling; switching to `XChaCha20-Poly1305` (192-bit nonce) raises that bound past `2^64` messages.",
      },
      {
        title: "Envelope Encryption (DEK / KEK Separation)",
        explanation:
          "Sending gigabytes of payload to a cloud KMS adds latency and API rate limits. Instead: generate a fresh 256-bit DEK locally per object or shard, encrypt the payload with AEAD, wrap the DEK with KMS Encrypt or GenerateDataKey, and store it next to the ciphertext.",
        keyMechanism:
          "Rotating the KEK means re-wrapping small DEKs (32 bytes each), or keeping old KEK versions for decryption. New DEKs use the active KEK.",
        example:
          "Call `kms:GenerateDataKey` (about 8 ms) to mint a fresh 32-byte DEK, encrypt a 2 GB backup locally with `AES-256-GCM`, and store only the small wrapped DEK header alongside the ciphertext instead of pushing 2 GB through KMS.",
      },
      {
        title: "Key Commitment and Multi-Key Ambiguity",
        explanation:
          "Standard AES-GCM and ChaCha20-Poly1305 tags are not key-committing: one ciphertext can decrypt to two different plaintexts under two different keys.",
        keyMechanism:
          "Derive two subkeys with HKDF from the DEK (`enc_key` and `commit_key`). Store `commitment = HMAC-SHA256(commit_key, nonce)` with the ciphertext, and check it in constant time before decrypting. AWS Encryption SDK 2.x does this by default with its committing suites (`REQUIRE_ENCRYPT_REQUIRE_DECRYPT`). This blocks invisible-salamander attacks.",
        example:
          "In an invisible-salamander attack, one `AES-256-GCM` ciphertext decrypts cleanly to a harmless invoice under key `K1` and a malicious payload under key `K2`; checking `HMAC-SHA256(commit_key, nonce)` first rejects the mismatch.",
      },
      {
        title: "Unauthenticated Modes: CBC Padding Oracles and CTR Bit-Flipping",
        explanation:
          "AES-CBC and AES-CTR give confidentiality only. If a server returns a different error, status code, or timing for bad padding versus bad content, an attacker can decrypt a CBC ciphertext byte by byte (Vaudenay 2002, later POODLE and Lucky13). In CTR or CBC, flipping a ciphertext bit flips a predictable plaintext bit.",
        keyMechanism:
          "Replace CBC/CTR with an AEAD mode. If a legacy format must keep CBC, use Encrypt-then-MAC (HMAC-SHA256 over IV || ciphertext with a separate key) and verify the MAC in constant time before any padding check. Tools like `padbuster` prove the oracle in a lab.",
        example:
          "An API returning HTTP `500` on invalid PKCS#7 padding vs. HTTP `400` on bad JSON lets `padbuster` recover a 16-byte `AES-256-CBC` block in at most `16 * 256 = 4,096` probes, while XORing 4 bytes of `AES-256-CTR` ciphertext flips `role=user` to `role=root`.",
      },
      {
        title: "KEK Rotation Semantics in Cloud KMS and Vault Transit",
        explanation:
          "Rotation in a KMS creates new key material under the same key ID and keeps old versions for decryption. It does not re-encrypt anything. If old key material is compromised, rotation alone does not protect DEKs already wrapped under it.",
        keyMechanism:
          "AWS KMS: `EnableKeyRotation` with `RotationPeriodInDays` (90-2560) or `RotateKeyOnDemand`; use `ReEncrypt` to re-wrap DEKs without exposing plaintext. Vault Transit: `vault write -f transit/keys/app/rotate`, then `transit/rewrap/app` and raise `min_decryption_version` to retire old versions. GCP KMS: set a rotation period and disable or destroy old versions only after re-wrapping.",
        example:
          "Running `vault write -f transit/keys/app/rotate` creates key version `v2` for new encryptions while `v1` still decrypts old blobs; you must run `transit/rewrap/app` on stored DEKs before raising `min_decryption_version=2`.",
      },
    ],
    practicalExample: {
      title: "Encrypting Multi-Tenant PII with AES-256-GCM Envelope Encryption and AAD Binding",
      scenario:
        "A SaaS billing service encrypts stored tax IDs. A legacy build uses AES-256-CBC with a static IV, a global env key, no auth tag, and no tenant binding.",
      vulnerableOrAttack: {
        language: "typescript",
        filename: "vulnerable-crypto.ts",
        code: `import crypto from "node:crypto";

const GLOBAL_KEY = Buffer.from(process.env.APP_AES_KEY_HEX!, "hex");
const STATIC_IV = Buffer.alloc(16, 0);

export function encryptTaxId(taxId: string): string {
  // Flaw 1: Unauthenticated CBC is vulnerable to bit-flipping/padding oracles
  // Flaw 2: Static zero IV makes identical tax IDs produce identical ciphertexts
  // Flaw 3: No AAD binds ciphertext to tenantId or recordId
  const cipher = crypto.createCipheriv("aes-256-cbc", GLOBAL_KEY, STATIC_IV);
  const enc = Buffer.concat([cipher.update(taxId, "utf8"), cipher.final()]);
  return enc.toString("base64");
}`,
        annotation:
          "A static IV leaks equality, raw CBC has no integrity check, and one global key cannot rotate cleanly or scope per tenant.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "envelope-aead.ts",
        code: `import crypto from "node:crypto";
import { KMSClient, GenerateDataKeyCommand, DecryptCommand } from "@aws-sdk/client-kms";

const kms = new KMSClient({});
const KEK_ARN = process.env.KMS_KEK_ARN ?? "";
if (!KEK_ARN) throw new Error("KMS_KEK_ARN is not configured");
const ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

export interface EncryptedEnvelope {
  v: 1;
  wrappedDek: string;
  iv: string;
  tag: string;
  ciphertext: string;
}

function aadFor(tenantId: string, recordId: string): Buffer {
  if (!ID_PATTERN.test(tenantId) || !ID_PATTERN.test(recordId)) {
    throw new Error("Invalid tenantId or recordId");
  }
  return Buffer.from(JSON.stringify({ v: 1, tenantId, recordId, purpose: "tax_id" }), "utf8");
}

export async function encryptTaxId(
  taxId: string,
  tenantId: string,
  recordId: string
): Promise<EncryptedEnvelope> {
  const aad = aadFor(tenantId, recordId);
  const { Plaintext: dek, CiphertextBlob: wrappedDek } = await kms.send(
    new GenerateDataKeyCommand({
      KeyId: KEK_ARN,
      KeySpec: "AES_256",
      EncryptionContext: { tenantId, purpose: "tax_id" },
    })
  );
  if (!dek || !wrappedDek) throw new Error("KMS GenerateDataKey failed");

  try {
    const iv = crypto.randomBytes(12); // fresh 96-bit nonce; each DEK encrypts one record
    const cipher = crypto.createCipheriv("aes-256-gcm", dek, iv, { authTagLength: 16 });
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(taxId, "utf8"), cipher.final()]);
    return {
      v: 1,
      wrappedDek: Buffer.from(wrappedDek).toString("base64"),
      iv: iv.toString("base64"),
      tag: cipher.getAuthTag().toString("base64"),
      ciphertext: ciphertext.toString("base64"),
    };
  } finally {
    dek.fill(0); // zero the SDK buffer itself; Buffer.from(dek).fill(0) only zeroes a copy
  }
}

export async function decryptTaxId(
  env: EncryptedEnvelope,
  tenantId: string,
  recordId: string
): Promise<string> {
  if (env.v !== 1) throw new Error("Unsupported envelope version");
  const aad = aadFor(tenantId, recordId);
  const iv = Buffer.from(env.iv, "base64");
  const tag = Buffer.from(env.tag, "base64");
  if (iv.length !== 12 || tag.length !== 16) throw new Error("Malformed envelope");

  const { Plaintext: dek } = await kms.send(
    new DecryptCommand({
      KeyId: KEK_ARN, // pin the KEK so a forged blob cannot point at an attacker-owned key
      CiphertextBlob: Buffer.from(env.wrappedDek, "base64"),
      EncryptionContext: { tenantId, purpose: "tax_id" },
    })
  );
  if (!dek) throw new Error("KMS Decrypt failed");

  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", dek, iv, { authTagLength: 16 });
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    // final() throws before any plaintext is returned if ciphertext, IV, AAD or tag changed
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(env.ciphertext, "base64")),
      decipher.final(),
    ]);
    return plaintext.toString("utf8");
  } finally {
    dek.fill(0);
  }
}`,
        annotation:
          "Each record gets a fresh KMS-generated DEK and a random 96-bit nonce. AES-256-GCM authenticates the ciphertext and binds tenantId, recordId, and purpose through AAD. KMS EncryptionContext binds the wrapped DEK to the tenant. Decrypt pins the KEK ARN, checks IV and tag lengths, and zeroes the real DEK buffer.",
      },
      walkthrough: [
        "KMS GenerateDataKey validates the input IDs, then returns a fresh 256-bit DEK in plaintext (for local use) and wrapped under the non-exportable KEK with an EncryptionContext.",
        "AES-256-GCM encrypts the tax ID with a random 12-byte IV and binds tenantId and recordId through `setAAD()`. A ciphertext copied to another tenant or row fails tag verification.",
        "The `finally` block zeroes the SDK-owned DEK buffer. `Buffer.from(dek)` would allocate a copy and leave the real key bytes in memory.",
        "On decrypt, the envelope version and IV/tag lengths are checked, KMS Decrypt runs with an explicit `KeyId` and the same EncryptionContext, and `decipher.final()` throws if any bit of ciphertext, IV, AAD, or tag changed.",
        "After KEK rotation, old records stay readable because KMS keeps prior key versions. A compromise response re-wraps DEKs with `ReEncrypt`.",
      ],
    },
    caveats: [
      {
        title: "DEK Caching vs. Per-Record KMS Cost",
        detail:
          "Calling KMS GenerateDataKey on every row works for low-volume PII but adds about 5-20 ms and API cost at high throughput. Use a short-lived local Data Key Cache (e.g., AWS Encryption SDK Caching CMM) bounded by TTL (minutes) and max messages (< 2^32, typically <= 100,000), or derive a per-message subkey with HKDF.",
        example:
          "Encrypting 5,000 events/sec with uncached `kms:GenerateDataKey` hits AWS KMS `ThrottlingException` and high daily API bills, whereas a 5-minute cache capped at `100,000` messages cuts KMS calls by 99.9%.",
      },
      {
        title: "Streaming Decryption Releases Unverified Plaintext",
        detail:
          "In AES-GCM, the tag is verified only at decipher.final(). Never stream decrypted chunks to a client or parser before final() succeeds, or attackers can exploit unauthenticated partial plaintext.",
        example:
          "Piping `decipher.update(chunk)` straight into `res.write()` delivers attacker-modified JSON bytes to the browser before `decipher.final()` raises `InvalidTag` at EOF.",
      },
      {
        title: "Ciphertext Length Still Leaks Metadata",
        detail:
          "AEAD hides plaintext content, not plaintext length. For sensitive fixed-domain values (passwords, boolean flags, short IDs), pad plaintexts to fixed buckets before encryption to block traffic analysis or record-type guessing. Padding means adding bytes so all values reach the same length.",
        example:
          "Without bucketing, an `AES-256-GCM` column storing `\"true\"` (4 bytes) vs. `\"false\"` (5 bytes) reveals the exact boolean value from ciphertext length alone.",
      },
    ],
    edgeCases: [
      {
        title: "AES-GCM 96-Bit Random Nonce Birthday Bound at High Volume",
        scenario:
          "A high-throughput telemetry pipeline encrypts 500,000 events/sec with one shared DEK and random 96-bit AES-GCM nonces. Within about 2.4 hours it crosses 2^32 messages, and a nonce collision becomes likely.",
        mitigation:
          "Switch to XChaCha20-Poly1305 (192-bit nonce, safe up to about 2^64 random messages) or AES-GCM-SIV (RFC 8452, nonce-misuse-resistant). Or use deterministic monotonic 96-bit counters, or HKDF per-message keys with hard re-key thresholds well below 2^32.",
        example:
          "One cached DEK encrypting `500,000` rows/sec with `crypto.randomBytes(12)` crosses `2^32` messages in 2.4 hours, where a duplicate `(DEK, nonce)` pair leaks plaintext XORs and the `GHASH` key.",
      },
      {
        title: "VM Snapshot Rollback or Container Clone Replaying Nonces",
        scenario:
          "An application uses a deterministic counter nonce saved in memory or on disk. A VM snapshot restore rolls the counter back, the same DEK stays in use, and identical (key, nonce) pairs repeat.",
        mitigation:
          "Never rely on software counters alone across stateful snapshots. Rotate the key on boot, or mix a fresh 96-bit CSPRNG salt per boot with HKDF key derivation so each restart gets a unique subkey.",
        example:
          "Restoring a VM snapshot rewinds an `AES-256-GCM` counter from `0x000010A0` back to `0x00000400` under the same DEK, replaying identical `(key, nonce)` pairs for the next 3,232 writes.",
      },
      {
        title: "Truncated GCM Authentication Tags",
        scenario:
          "A developer sets `authTagLength` to 4 or 8 bytes to save database space. This allows online forgery trials at 1 in 2^32 and can expose GHASH key weaknesses.",
        mitigation:
          "Always require full 128-bit (16-byte) authentication tags for AES-GCM and Poly1305.",
        example:
          "Setting `{ authTagLength: 4 }` shrinks tag space to `2^32`, letting a high-speed online attacker forge valid ciphertexts or recover the `GHASH` authentication key across repeated retries.",
      },
    ],
    detection: [
      {
        source: "Cloud KMS / HSM audit logs",
        signal:
          "Alerts on `Decrypt` calls with unexpected `EncryptionContext` mismatches, abnormal `GenerateDataKey` spikes, or key policy changes that grant wildcard principals.",
        example:
          "CloudTrail `eventName: \"Decrypt\"` returns `errorCode: \"InvalidCiphertextException\"` with `encryptionContext.tenantId: \"t2\"` against a DEK wrapped for `\"t1\"`, flagging cross-tenant blob replay.",
      },
      {
        source: "Application & crypto telemetry",
        signal:
          "Elevated AEAD `InvalidTag` failures (ciphertext tampering, AAD tenant mismatch, or key-version drift) or cached DEK counters near re-key limits.",
        example:
          "App metrics log `crypto.aead.decrypt_error{reason=\"InvalidTag\",key_version=\"v3\"}` spiking from 0 to 42/min on `POST /billing/tax-id` after a client mutates stored envelopes.",
      },
      {
        source: "SAST / CI pipeline logs",
        signal:
          "Build policy alerts on unauthenticated cipher modes (`aes-*-cbc`, `aes-*-ctr`, `aes-*-ecb`), static IVs, or truncated GCM tags (< 16 bytes).",
        example:
          "Semgrep rule `node.crypto.insecure-cipher-mode` blocks a PR containing `crypto.createCipheriv(\"aes-256-cbc\", key, Buffer.alloc(16, 0))` or `{ authTagLength: 8 }`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Implement a small envelope-encryption CLI on `localhost` in Python (with `cryptography` `AESGCM` and a simulated KMS key wrapper). Test that flipping 1 bit in ciphertext, or swapping `tenantId` in AAD, triggers `InvalidTag` before any plaintext is returned.",
      tools: [
        "Python cryptography (AESGCM / AESGCMSIV)",
        "Node.js node:crypto",
        "AWS Encryption SDK CLI",
        "OpenSSL 3.x",
      ],
      verificationSteps: [
        "Encrypt two identical plaintexts under the same DEK. Confirm the ciphertexts and 12-byte nonces differ.",
        "Mutate one byte in the stored AAD JSON (e.g., `tenantId`). Confirm decryption throws `InvalidTag` and returns zero bytes.",
        "Flip one bit in the ciphertext or the 16-byte auth tag. Confirm decryption fails before releasing any plaintext bytes.",
        "Confirm the plaintext DEK buffer is zeroed after wrapping, and that a DEK re-wrapped under a rotated KEK still decrypts the original ciphertext without re-encrypting the payload.",
      ],
    },
    relatedIds: [92, 94, 95, 18],
  },
  {
    id: 92,
    slug: "92-hashing-hmac-digital-signatures",
    stageId: 7,
    title: "Cryptographic Hashing, HMACs & Digital Signatures (ES256 / EdDSA)",
    type: "Defensive",
    difficulty: "Foundation",
    summary:
      "Verifying file and message integrity and authenticity with collision-resistant hashes (SHA-256 and up), keyed MACs, and modern asymmetric signatures, while retiring MD5, SHA-1, DES, and RC4.",
    mentalModel:
      "Hashing, MACs, and digital signatures solve three separate trust problems. Unkeyed hashes (SHA-256, SHA-3) detect accidental change against a known digest. MACs prove symmetric authenticity between parties that share a secret key, without length-extension flaws. Asymmetric signatures (Ed25519, ECDSA P-256) give non-repudiable verification to anyone holding only a public key. A MAC is a keyed hash: it needs a secret key.",
    instantExamples: {
      small:
        "Signing a webhook with `HMAC-SHA256(secret, ts + \".\" + raw_body)` and checking it with `hmac.compare_digest()` defeats length extension, replay, and timing side channels in three lines.",
      tricky:
        "Two `ECDSA` (`ES256`) signatures sharing one random nonce `k` reveal `k = (z1 - z2) / (s1 - s2) mod n` and immediately recover the private key `d` (the Sony PS3 signing bug).",
    },
    standards: [
      "FIPS 180-4 / FIPS 202 (SHA-2 / SHA-3)",
      "FIPS 198-1 (HMAC)",
      "FIPS 186-5 / RFC 8032 (EdDSA / ECDSA)",
      "OWASP ASVS 5.0 V11.4",
      "CWE-328 (Weak Hash) / CWE-208 (Observable Timing Discrepancy)",
    ],
    subtopics: [
      {
        title: "Unkeyed Hashing vs. Length-Extension Attacks",
        explanation:
          "Merkle-Damgard hashes (MD5, SHA-1, SHA-256, SHA-512) process input in blocks and output their internal compression state. Naive builds like SHA256(secret || message) let attackers compute SHA256(secret || message || padding || extra) without the secret.",
        keyMechanism:
          "HMAC-SHA256 applies nested inner and outer padded keys (H((K ^ opad) || H((K ^ ipad) || m))) to defeat length extension. SHA-3 (Keccak sponge) and BLAKE3 are also immune to length extension.",
        example:
          "Given `SHA256(secret || \"user=bob\")` and the secret's length, `hash_extender` computes a valid digest for `\"user=bob\\x80...&admin=true\"` without knowing `secret`; `HMAC-SHA256` blocks this via its outer keyed pass.",
      },
      {
        title: "Constant-Time MAC Verification",
        explanation:
          "Comparing two HMAC digests with == or === stops at the first mismatched byte. Over low-jitter local links or repeated webhook probes, attackers can measure nanosecond timing differences and forge a valid MAC byte by byte.",
        keyMechanism:
          "Always validate fixed-length MAC buffers with constant-time equality primitives such as Python hmac.compare_digest() or Node.js crypto.timingSafeEqual(), after checking equal byte lengths.",
        example:
          "Comparing a 64-hex-char MAC with `provided == expected` exits nanoseconds earlier on byte 0 mismatch than byte 31, enabling byte-by-byte forgery; `hmac.compare_digest()` checks all 32 bytes in fixed time.",
      },
      {
        title: "Password Hashing vs. Fast Cryptographic Hashes",
        explanation:
          "SHA-256 and HMAC-SHA256 support maximum hardware speed (billions of hashes/sec on GPUs). They are unsafe for low-entropy user passwords, even with per-user salts.",
        keyMechanism:
          "Use memory-hard Key Derivation Functions (Argon2id per OWASP ASVS 5.0, or scrypt/bcrypt where FIPS compatibility dictates PBKDF2-HMAC-SHA256 with high iteration counts) for passwords, reserving SHA-256/HKDF for high-entropy secrets and data integrity.",
        example:
          "One RTX 4090 hashes `SHA-256` at >20 billion guesses/sec (cracking 8-char passwords in hours), whereas `Argon2id` (`m=64MiB, t=3, p=1`) slows GPU cracking to hundreds of guesses/sec.",
      },
      {
        title: "Modern Asymmetric Signatures (Ed25519 vs. ECDSA ES256)",
        explanation:
          "ECDSA (ES256 on P-256) requires a fresh, unpredictable per-signature random nonce k; reusing k or leaking a few bits of k across signatures allows lattice-based private-key recovery. Ed25519 (EdDSA) derives its nonce deterministically via SHA-512 over the private key prefix and message.",
        keyMechanism:
          "Prefer Ed25519 (RFC 8032) for new signing protocols, or deterministic RFC 6979 ECDSA where P-256/FIPS 186-5 compliance is mandatory.",
        example:
          "A broken container RNG repeating `k` across two `ES256` JWT signs leaks the P-256 private key immediately, whereas `Ed25519` derives its nonce deterministically from `SHA-512(private_prefix || message)`.",
      },
    ],
    practicalExample: {
      title: "Fixing Webhook Length-Extension and Timing Side-Channel Flaws",
      scenario:
        "An API verifies incoming `application/x-www-form-urlencoded` partner webhook payloads using a raw SHA-256 prefix MAC and standard string equality, leaving it exposed to length extension (appending `&admin=true` after Merkle-Damgard padding) and signature timing leaks.",
      vulnerableOrAttack: {
        language: "python",
        filename: "vulnerable_webhook.py",
        code: `import hashlib

WEBHOOK_SECRET = b"prod-partner-secret-9f2a"

def verify_webhook(raw_body: bytes, provided_sig_hex: str) -> bool:
    # Flaw 1: SHA-256(secret || body) is vulnerable to length-extension attacks
    # Attacker can append &admin=true (with MD padding) and forge a valid digest
    expected = hashlib.sha256(WEBHOOK_SECRET + raw_body).hexdigest()

    # Flaw 2: Non-constant-time == leaks matching prefix bytes via timing
    return expected == provided_sig_hex.lower()`,
        annotation:
          "Raw SHA-256(secret || body) enables length-extension forgery, and string == introduces timing leakage.",
      },
      hardenedOrDefense: {
        language: "python",
        filename: "hardened_webhook.py",
        code: `import hashlib
import hmac
import time

WEBHOOK_SECRET = b"prod-partner-secret-9f2a"
MAX_SKEW_SECONDS = 300

def verify_webhook(
    raw_body: bytes,
    timestamp_header: str,
    provided_sig_hex: str,
) -> bool:
    try:
        ts = int(timestamp_header)
    except ValueError:
        return False

    if abs(int(time.time()) - ts) > MAX_SKEW_SECONDS:
        return False

    # Bind timestamp and exact raw payload bytes to prevent replay and extension
    signed_payload = f"{ts}.".encode("utf-8") + raw_body
    expected_mac = hmac.new(WEBHOOK_SECRET, signed_payload, hashlib.sha256).digest()

    try:
        provided_mac = bytes.fromhex(provided_sig_hex.strip())
    except ValueError:
        return False

    # Fixed-length constant-time comparison
    if len(provided_mac) != len(expected_mac):
        return False
    return hmac.compare_digest(expected_mac, provided_mac)`,
        annotation:
          "HMAC-SHA256 eliminates length extension, timestamp binding blocks replay, and hmac.compare_digest() removes byte-by-byte timing leaks.",
      },
      walkthrough: [
        "The verifier parses the integer timestamp header and rejects stale or far-future requests outside a 300-second replay window.",
        "Instead of hashing secret || body directly, hmac.new(..., hashlib.sha256) wraps the timestamp-prefixed raw payload inside the nested HMAC construction.",
        "The hex signature is decoded strictly into raw bytes and length-checked against the 32-byte SHA-256 digest.",
        "hmac.compare_digest() executes in constant time regardless of where the first differing byte occurs.",
      ],
    },
    caveats: [
      {
        title: "JWT Algorithm Confusion and Unverified Headers",
        detail:
          "When verifying asymmetric JWS tokens (ES256/EdDSA), never read the alg header to choose between HMAC and asymmetric verification; an attacker can set alg=HS256 and sign using the server's public RSA/EC key.",
        example:
          "Passing an `RS256` PEM public key into `jwt.verify(token, pubKey)` without `algorithms: [\"RS256\"]` lets an attacker forge `{\"alg\":\"HS256\",\"role\":\"admin\"}` signed with the public key's raw bytes as an HMAC secret.",
      },
      {
        title: "Canonicalization Gaps in Signed JSON",
        detail:
          "Verifying an HMAC over re-serialized JSON instead of the exact raw HTTP request bytes allows whitespace, key ordering, or duplicate-key parser differentials to bypass validation.",
        example:
          "Verifying an HMAC over `JSON.stringify(req.body)` instead of raw HTTP bytes lets an attacker send `{\"amount\":10,\"amount\":9999}` so the signature check and payment handler read different values.",
      },
      {
        title: "ECDSA Signature Malleability (s vs. n - s)",
        detail:
          "In ECDSA, both (r, s) and (r, n - s) are mathematically valid signatures for the same message. Protocols that deduplicate by signature bytes must enforce low-S canonical form (as required in blockchain and strict auth systems).",
        example:
          "An attacker replaces `s` with `n - s` in a valid `ES256` signature `(r, s)`, bypassing a replay cache keyed on `SHA-256(signature_bytes)` while still passing verification.",
      },
    ],
    edgeCases: [
      {
        title: "Timing Leak in Variable-Length Compare or Pre-Compare Hashing",
        scenario:
          "A developer calls crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b)) where attacker-controlled b has a different length; Node.js throws RangeError immediately, leaking expected MAC length or crashing the request handler.",
        mitigation:
          "Check exact byte lengths before calling timingSafeEqual, or compare SHA-256 digests of both values if variable-length secrets must be compared.",
        example:
          "Sending a 10-byte `X-Signature` header into `crypto.timingSafeEqual(expected32, provided10)` throws `RangeError: Input buffers must have the same byte length`, returning HTTP `500` and leaking the 32-byte digest length.",
      },
      {
        title: "Ed25519 Context Separation and ZIP-215 / Cofactor Ambiguity",
        scenario:
          "A distributed consensus or multi-tenant protocol checks Ed25519 signatures across two libraries with different strictness on small-order public keys, cofactored vs. cofactorless equations, or non-canonical `R`/`S` encodings, causing split validation outcomes.",
        mitigation:
          "Use `Ed25519ctx` or explicit domain-separation prefixes for distinct message types, and standardize every verifier on one strict validation profile (either uniform cofactored ZIP-215/FIPS 186-5 verification or strict canonical `R`/`A` with `S < L` and small-order key rejection).",
        example:
          "Validator A (strict `ed25519-dalek`) rejects a non-canonical `S >= L` or small-order key `A`, while Validator B (lenient cofactor check) accepts the same `Ed25519` signature, splitting cluster consensus.",
      },
      {
        title: "Collision Attacks Against Legacy SHA-1 / MD5 Cache Keys",
        scenario:
          "An artifact store or deduplication engine still keys immutable blobs by SHA-1 or MD5, allowing chosen-prefix collision attacks (SHAttered / SHA-1 is a Shambles) to swap benign files with malicious ones.",
        mitigation:
          "Migrate all content-addressable storage, integrity manifests, and certificate digests to SHA-256, SHA-384, or BLAKE3, keeping MD5/SHA-1 strictly disallowed for security checks.",
        example:
          "Two distinct PDFs crafted via a chosen-prefix `SHA-1` collision (SHAttered) produce the exact same 40-hex-char digest, letting a malicious artifact overwrite a benign entry in a `SHA-1`-keyed cache.",
      },
    ],
    detection: [
      {
        source: "API gateway / webhook verification logs",
        signal:
          "Sustained spike in HTTP `401` signature mismatches, repeated timestamp-skew rejections, or unusual binary/null-byte padding sequences in signed form bodies.",
        example:
          "API gateway logs show `POST /webhooks/partner 401 reason=sig_mismatch` paired with raw form bodies containing `\\x80\\x00\\x00` padding bytes right before `&role=admin`.",
      },
      {
        source: "SAST / CI pipeline logs",
        signal:
          "Alerts on deprecated primitives (`md5`, `sha1`, `des`, `rc4`), raw `SHA256(secret + msg)` MACs, non-constant-time digest comparisons (`==`/`===`), or unpinned JWT `alg` headers.",
        example:
          "Semgrep blocks a PR with `CWE-328`/`CWE-208` alerts on `hashlib.sha256(SECRET + body).hexdigest() == sig` and `jwt.decode(tok, key, algorithms=None)`.",
      },
      {
        source: "CI/CD artifact & signing telemetry",
        signal:
          "Alerts on unsigned release artifacts, signature verification failures against pinned public keys, or signing key invocations outside authorized build workflows.",
        example:
          "Admission controller logs `signature_verify_failed artifact=api@sha256:9f2a... reason=\"no matching signature for pinned Ed25519 key\"` before pod creation.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Stand up a `localhost` Python webhook verifier using naive `SHA-256(secret || form_body)` to observe length-extension forgery on form-encoded inputs, then upgrade it to `HMAC-SHA256`, timestamp binding, and `hmac.compare_digest()`.",
      tools: [
        "Python hmac / hashlib",
        "OpenSSL dgst / pkeyutl",
        "hash_extender",
        "CyberChef",
      ],
      verificationSteps: [
        "Verify a baseline valid form payload against the naive `SHA-256(secret || body)` verifier, then test an extended payload containing Merkle-Damgard padding plus `&role=admin` to confirm the forgery succeeds on the vulnerable handler.",
        "Switch the handler to `HMAC-SHA256` with timestamp binding and confirm the extended payload returns HTTP `401`.",
        "Replay a validly signed request with a timestamp older than 300 seconds and confirm the verifier rejects it.",
        "Verify Ed25519 signing and verification via `openssl pkeyutl` and confirm a 1-byte payload mutation fails verification.",
      ],
    },
    relatedIds: [91, 94, 28, 89],
  },
  {
    id: 93,
    slug: "93-pki-tls13-mtls-ocsp-stapling",
    stageId: 7,
    title: "PKI, TLS 1.3, mTLS & OCSP Stapling",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Securing data in transit with mutual certificate authentication between microservices (mTLS) and validating certificate revocation efficiently via OCSP stapling and CRLs.",
    mentalModel:
      "Public Key Infrastructure binds a cryptographic key to an identity through a signed chain of trust anchored in a root CA, while TLS 1.3 turns that identity check into forward-secret encrypted transport in a single round trip. Without mutual authentication (mTLS) or reliable revocation checks (OCSP stapling / short-lived certs), stolen bearer tokens and compromised certificates remain valid until natural expiration.",
    instantExamples: {
      small:
        "Enforcing `TLSv1_3` with `require_client_certificate: true` and SAN pinning `spiffe://prod/ns/orders/sa/billing` ensures only the billing workload can connect and stolen keys cannot decrypt past captures.",
      tricky:
        "If an edge proxy terminates mTLS but fails to strip incoming `X-Forwarded-Client-Cert` headers, an external caller with no client cert can inject `URI=spiffe://prod/sa/admin` and spoof any internal service.",
    },
    standards: [
      "RFC 8446 (TLS 1.3)",
      "RFC 6066 / RFC 7633 (OCSP Stapling & Must-Staple)",
      "NIST SP 800-52r2",
      "OWASP ASVS 5.0 V12 (Secure Communication)",
    ],
    subtopics: [
      {
        title: "TLS 1.3 Forward Secrecy and Downgrade Elimination",
        explanation:
          "TLS 1.3 removes static RSA key transport, CBC-mode ciphers, SHA-1, and renegotiation, mandating ephemeral Diffie-Hellman (ECDHE) with AEAD ciphers (AES-GCM, ChaCha20-Poly1305) and signing the entire handshake transcript.",
        keyMechanism:
          "Even if a server's long-term TLS private key is stolen later, recorded past traffic cannot be decrypted because session keys depend on ephemeral handshake secrets.",
        example:
          "Recording a `TLS 1.2` `AES256-SHA256` session lets an attacker decrypt years of traffic once `server.key` leaks; under `TLS 1.3` (`ECDHE` + `AES-256-GCM`), leaking `server.key` later reveals zero past plaintext.",
      },
      {
        title: "Mutual TLS (mTLS) and SAN-Based Identity Binding",
        explanation:
          "Standard TLS authenticates only the server. In mTLS, the server sends a CertificateRequest message so the client presents its own X.509 certificate and signs the handshake transcript via CertificateVerify.",
        keyMechanism:
          "Authorization layers must inspect validated Subject Alternative Name (SAN) URI/DNS entries (such as SPIFFE IDs spiffe://prod.corp/ns/payments/sa/checkout) and Extended Key Usage (clientAuth) rather than deprecated Common Name strings or trusting any cert signed by a shared CA.",
        example:
          "Envoy verifies the client's `CertificateVerify` signature and checks `SAN URI == spiffe://prod.corp/ns/payments/sa/checkout` plus `EKU: clientAuth`, rejecting a valid cert issued to `sa/reporting` by the same CA.",
      },
      {
        title: "OCSP Stapling, Privacy, and Revocation Reality",
        explanation:
          "Client-initiated OCSP queries leak destinations to the CA, add handshake latency, and routinely soft-fail on timeout. OCSP stapling caches a signed CA response in the TLS handshake, while major public CAs (including Let's Encrypt in 2025) are retiring OCSP altogether in favor of CRLs and short-lived certificates.",
        keyMechanism:
          "Combine OCSP Must-Staple (where the issuing CA supports OCSP) or automated CRL distribution with short-lived certificates (24-72 hours via ACME or SPIRE) to eliminate soft-fail revocation windows.",
        example:
          "When an external OCSP responder times out after 2 seconds, clients soft-fail and trust a revoked cert; stapling a CA-signed OCSP response (or issuing 24-hour `step-ca`/ACME certs) eliminates that blind window.",
      },
      {
        title: "Internal PKI Hierarchy and EKU Isolation",
        explanation:
          "Flat internal CAs where one root issues certs for both web servers, VPNs, and code signing turn any compromised leaf service into a broad impersonation risk.",
        keyMechanism:
          "Separate offline Root CAs from online Intermediate CAs scoped with Name Constraints (permitted DNS/URI suffixes) and strict Extended Key Usage (serverAuth vs. clientAuth vs. codeSigning).",
        example:
          "Scoping `dev-intermediate.crt` with X.509 `Name Constraints: permitted;DNS:.dev.internal` and `EKU: serverAuth` forces TLS clients to reject any leaf cert it tries to mint for `payments.prod.internal`.",
      },
    ],
    practicalExample: {
      title: "Hardening Nginx/Envoy Service Termination for TLS 1.3 mTLS with OCSP Stapling",
      scenario:
        "An internal payments gateway accepts TLS 1.2 RSA ciphers, skips client certificate verification, and forces clients to poll external OCSP responders that silently fail open during outages.",
      vulnerableOrAttack: {
        language: "bash",
        filename: "insecure-tls-check.sh",
        code: `# Auditing a legacy gateway reveals TLS 1.2 static RSA (no PFS),
# no OCSP stapling, and unauthenticated backend HTTP calls.
openssl s_client -connect payments-api.internal:443 -tls1_2 -cipher AES256-SHA256 -status <<'EOF'
GET /health HTTP/1.1
Host: payments-api.internal

EOF
# Output shows:
# Cipher    : AES256-SHA256 (lacks Forward Secrecy)
# OCSP response: no response sent
# No client certificate CA names sent (mTLS not requested)`,
        annotation:
          "Legacy TLS 1.2 static cipher suites allow passive decryption if the server private key leaks, while missing OCSP stapling and absent client certificate CA requests leave revocation and caller identity unverified.",
      },
      hardenedOrDefense: {
        language: "yaml",
        filename: "envoy-mtls-tls13.yaml",
        code: `static_resources:
  listeners:
    - name: payments_mtls_listener
      address:
        socket_address: { address: 0.0.0.0, port_value: 8443 }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
              ocsp_staple_policy: MUST_STAPLE
              common_tls_context:
                tls_params:
                  tls_minimum_protocol_version: TLSv1_3
                  tls_maximum_protocol_version: TLSv1_3
                tls_certificates:
                  - certificate_chain: { filename: "/etc/certs/server.crt" }
                    private_key: { filename: "/etc/certs/server.key" }
                    ocsp_staple: { filename: "/etc/certs/server.ocsp" }
                validation_context:
                  trusted_ca: { filename: "/etc/certs/workload-ca.crt" }
                  crl: { filename: "/etc/certs/workload-ca.crl" }
                  match_typed_subject_alt_names:
                    - san_type: URI
                      matcher:
                        exact: "spiffe://prod.payments.internal/ns/orders/sa/billing-worker"`,
        annotation:
          "Enforces TLS 1.3 only, mandatory mTLS client certificates with CRL checking, OCSP Must-Staple, and exact SPIFFE SAN URI pinning instead of trusting any cert from the CA.",
      },
      walkthrough: [
        "Setting `tls_minimum_protocol_version` to `TLSv1_3` guarantees forward-secret ECDHE + AEAD cipher suites and removes legacy RSA key transport.",
        "`require_client_certificate: true` forces every connecting microservice to complete `CertificateVerify` with its own private key, checked against the local `crl` file.",
        "`match_typed_subject_alt_names` pins the exact authorized caller SPIFFE URI so a compromised unrelated workload signed by the same CA cannot call the billing endpoint.",
        "`ocsp_staple_policy: MUST_STAPLE` serves a pre-fetched signed CA OCSP response inside the TLS handshake and fails closed if the staple expires.",
      ],
    },
    caveats: [
      {
        title: "TLS 1.3 0-RTT Early Data Replay Hazard",
        detail:
          "TLS 1.3 0-RTT early data lacks replay protection at the transport layer. Never enable 0-RTT on state-changing HTTP methods (POST/PUT/DELETE) or authentication endpoints without an application-level single-use anti-replay token.",
        example:
          "An on-path attacker captures a `TLS 1.3` `0-RTT` `POST /v1/transfer?amount=500` packet and replays it three times, executing duplicate transfers before the full handshake completes.",
      },
      {
        title: "CA-Trust-Only mTLS Acts as Shared Secret",
        detail:
          "Checking only that a client certificate chains to your internal CA lets any service with an internal cert impersonate any other service. Always authorize against explicit SAN URI/DNS allowlists.",
        example:
          "Setting `ssl_verify_client on;` in Nginx without checking the client cert's SAN URI or `$ssl_client_s_dn` lets a compromised office printer cert signed by the corporate CA call `/internal/payouts`.",
      },
      {
        title: "Reverse Proxy Terminating mTLS Without Stripping Client Headers",
        detail:
          "If an edge proxy passes X-Client-Cert-DN or X-Forwarded-Client-Cert downstream without stripping incoming untrusted copies of that header, callers can spoof peer identities.",
        example:
          "Sending `curl -H 'X-Forwarded-Client-Cert: URI=spiffe://prod/sa/billing' https://edge.corp/pay` passes straight through a misconfigured ingress and impersonates `billing` to the upstream API.",
      },
    ],
    edgeCases: [
      {
        title: "OCSP Responder Outage Breaking Must-Staple Services",
        scenario:
          "An upstream CA OCSP responder suffers an outage longer than the stapled response validity window (typically 4-7 days), causing MUST_STAPLE servers to fail closed for all clients.",
        mitigation:
          "Fetch and cache fresh OCSP staples aggressively (refresh at 50% lifetime with monitoring alerts), or migrate internal mTLS and ACME workloads to short-lived certificates (<= 24-48 hours) that eliminate OCSP runtime dependency.",
        example:
          "A CA's OCSP responder stays down for 5 days, the cached staple expires, and Envoy with `ocsp_staple_policy: MUST_STAPLE` aborts 100% of TLS handshakes until a fresh staple is fetched.",
      },
      {
        title: "SAN Wildcards and Proxy/CDN Intermediate Hijack",
        scenario:
          "An internal CA issues a certificate without Name Constraints, allowing a compromised team intermediate CA to mint a valid leaf certificate for *.corp.internal or production payment domains.",
        mitigation:
          "Apply X.509 Name Constraints (permittedSubtrees) on every Intermediate CA certificate and monitor Certificate Transparency (CT) logs for public domains.",
        example:
          "A compromised staging Intermediate CA lacking `Name Constraints` signs a valid leaf cert for `*.payments.corp`, which every service trusting the shared Root CA accepts without error.",
      },
      {
        title: "Client Certificate CRL/OCSP Check Skipped on Server Side",
        scenario:
          "A server verifies client certificate signatures and expiry during mTLS but never checks whether a terminated employee or stolen device certificate was revoked.",
        mitigation:
          "Feed automated CRL/OCSP updates from the internal CA to ingress proxies (Envoy `crl` / Nginx `ssl_crl`) or enforce short-lived workload certs (<= 1 hour) via SPIFFE/SPIRE.",
        example:
          "A departing engineer's client cert is revoked in `step-ca`, yet because Envoy omits `crl: /etc/certs/workload-ca.crl`, the stolen laptop cert keeps passing mTLS until natural expiry.",
      },
    ],
    detection: [
      {
        source: "Reverse proxy / service mesh TLS telemetry",
        signal:
          "Alerts on TLS protocol versions below 1.3, mTLS SAN allowlist rejections, missing client certificates, or expired/un-stapled OCSP responses.",
        example:
          "Envoy TLS logs record `tls_version=\"TLSv1.2\"`, `downstream_transport_failure_reason=\"CERTIFICATE_VERIFY_FAILED:SAN_MISMATCH\"`, or `ocsp_staple_status=\"EXPIRED\"` on `payments_mtls_listener`.",
      },
      {
        source: "PKI / Certificate Transparency (CT) logs",
        signal:
          "Monitor public CT logs and internal CA issuance audit trails for unauthorized SANs, missing Name Constraints, or certificates exceeding maximum TTL policy.",
        example:
          "CertStream alert fires on a newly logged CT precertificate for `payments.example.com` issued by an unauthorized CA outside the domain's `CAA` record.",
      },
      {
        source: "Continuous TLS configuration scanner",
        signal:
          "Scheduled scans flagging weak cipher suites, stale CRL files on ingress proxies, or unstripped `X-Forwarded-Client-Cert` headers.",
        example:
          "Nightly `testssl.sh --json` scan flags `TLS_RSA_WITH_AES_256_CBC_SHA256` on port `443` and `crl_nextUpdate` stale by 36 hours on `ingress-eu-1`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Stand up a local `step-ca` instance on `localhost`, issue short-lived server and client certificates with SPIFFE SANs, configure Envoy for TLS 1.3 mTLS with a CRL, and verify rejection of mismatched SANs and revoked client certificates.",
      tools: [
        "step-ca / step CLI",
        "testssl.sh",
        "OpenSSL 3.x (s_client)",
        "Envoy Proxy",
      ],
      verificationSteps: [
        "Run `testssl.sh` against the listener and verify TLS 1.0/1.1/1.2 are disabled and only TLS 1.3 AEAD ciphers are offered.",
        "Connect with `openssl s_client` using a valid cert from the same CA whose SAN does not match the allowlist and confirm handshake rejection.",
        "Inspect the handshake with `openssl s_client -status` to confirm a valid OCSP staple (when enabled) or verify short-lived certificate TTLs under 24 hours.",
        "Revoke an authorized test client certificate, update the proxy CRL file, and confirm subsequent mTLS connections with that certificate fail.",
      ],
    },
    relatedIds: [94, 96, 65, 66],
  },
  {
    id: 94,
    slug: "94-secrets-vaulting-kms-jwks-rotation",
    stageId: 7,
    title: "Secrets Vaulting, Non-Exportable KMS/HSM Keys & JWKS Key Rotation",
    type: "Defensive",
    difficulty: "Intermediate",
    summary:
      "Storing API keys and signing keys inside dedicated vaults/HSMs (never in Git, images, or plaintext env vars), segregating keys per environment, and rotating signing keys safely via JWKS kid overlap windows.",
    mentalModel:
      "A secret in source code, a container image layer, or a long-lived static environment variable has an uncontrolled blast radius: anyone with read access to logs, crash dumps, or CI artifacts owns the credential indefinitely. Moving root signing keys into non-exportable HSM/KMS hardware ensures private keys never enter application RAM, while dynamic vault leases and overlapping JWKS key IDs (kid) turn rotation from a risky outage into a routine background operation.",
    instantExamples: {
      small:
        "Publishing `kid_2` in `/.well-known/jwks.json` 10 minutes before signing with it (past the 5-minute `Cache-Control` TTL) and keeping `kid_1` until old JWTs expire rotates signing keys with zero `401` errors.",
      tricky:
        "Signing a JWT with `{\"alg\":\"ES256\",\"jku\":\"https://evil.test/jwks.json\"}` tricks an unpinned verifier into fetching the attacker's public key and accepting forged admin tokens.",
    },
    standards: [
      "OWASP ASVS 5.0 V13 / V11",
      "RFC 7517 (JWK / JWKS)",
      "NIST SP 800-57 Part 1 (Key Management)",
      "CWE-798 (Hardcoded Credentials)",
    ],
    subtopics: [
      {
        title: "Non-Exportable KMS/HSM Signing Keys",
        explanation:
          "Instead of downloading a PEM private key into an auth server's memory (where Heartbleed-style reads, heap dumps, or SSRF file reads expose it), the auth service calls KMS Sign or PKCS#11 inside an HSM.",
        keyMechanism:
          "The private key never leaves FIPS 140-3 validated hardware boundaries; IAM/policy logs capture every sign operation, and key compromise requires live API access rather than passive file exfiltration.",
        example:
          "Even if SSRF or a heap dump reads all Node.js process memory, an attacker cannot extract the `ES256` signing key because the service only holds `kmsKeyId` and invokes `kms:Sign` inside FIPS 140-3 HSM hardware.",
      },
      {
        title: "Dynamic Secrets and Ephemeral Leases",
        explanation:
          "Static database passwords shared across pods force manual rotation and shared blast radius. Secrets engines (HashiCorp Vault, AWS Secrets Manager) mint per-instance credentials with short TTLs tied to workload identity (OIDC/IAM/SPIFFE).",
        keyMechanism:
          "Every pod gets unique database credentials with automatic lease renewal and immediate revocation on pod termination or compromise.",
        example:
          "Vault's PostgreSQL engine mints `v-k8s-app-9f2a` with a 1-hour TTL for pod `billing-7c9d`; on compromise, `vault lease revoke` drops that exact DB role immediately without disrupting sibling pods.",
      },
      {
        title: "JWKS kid Rotation Overlap Windows",
        explanation:
          "Rotating a JWT signing key abruptly breaks every in-flight token issued seconds earlier unless verifiers still recognize the previous public key.",
        keyMechanism:
          "Zero-downtime JWKS rotation follows a 4-phase overlap: (1) publish new public key kid_2 alongside kid_1 in /.well-known/jwks.json and wait > cache TTL; (2) switch signer to sign new tokens with kid_2; (3) wait > max token TTL + clock skew; (4) retire kid_1.",
        example:
          "With `Cache-Control: max-age=300` and 15-minute JWTs: publish `kid_2` at `T+0`, switch active signing to `kid_2` at `T+10m`, and retire `kid_1` at `T+30m` so zero cached gateways or active users fail.",
      },
      {
        title: "Environment Segregation and Secret Zero Removal",
        explanation:
          "Sharing KMS keys, vault namespaces, or signing keys between staging and production lets a lower-trust staging compromise mint production tokens.",
        keyMechanism:
          "Isolate vaults, KMS key policies, and JWKS issuers strictly per environment, and authenticate workloads using platform OIDC/IAM attestation rather than static bootstrap tokens.",
        example:
          "A pod exchanges its Kubernetes projected OIDC JWT via `sts:AssumeRoleWithWebIdentity` for staging-only KMS permissions, so a staging compromise cannot call `kms:Sign` on the production IdP key.",
      },
    ],
    practicalExample: {
      title: "Zero-Downtime JWKS Signing Key Rotation Backed by Non-Exportable KMS",
      scenario:
        "An identity service stores a single ES256 private key PEM in an environment variable and overwrites the single entry in its JWKS endpoint during rotation, causing 500/401 outages for active users and caching mismatches across API gateways.",
      vulnerableOrAttack: {
        language: "json",
        filename: "broken-jwks-rotation.json",
        code: `{
  "comment": "Anti-pattern: single static key overwritten in place without overlap or cache awareness",
  "signing_private_key_env": "-----BEGIN EC PRIVATE KEY-----\\nMHcCAQEEI...EXPOSED_IN_ENV",
  "jwks_response_at_rotation": {
    "keys": [
      {
        "kty": "EC",
        "crv": "P-256",
        "kid": "static-key",
        "use": "sig",
        "alg": "ES256",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
      }
    ]
  },
  "cache_control": "public, max-age=86400"
}`,
        annotation:
          "Extracting the private key from env vars exposes all past/future signing, reusing a static kid confuses caches, and a 24h Cache-Control header breaks rotated tokens for a full day.",
      },
      hardenedOrDefense: {
        language: "typescript",
        filename: "kms-jwks-rotator.ts",
        code: `import { KMSClient, SignCommand, GetPublicKeyCommand } from "@aws-sdk/client-kms";
import crypto from "node:crypto";

const kms = new KMSClient({});

interface KeySlot {
  kid: string;
  kmsKeyId: string;
  status: "next" | "active" | "retiring";
  expiresAtEpoch: number;
}

// Phases: publish 'next' in JWKS > cache TTL (e.g. 5m) before promoting to 'active';
// keep 'retiring' in JWKS for > maxJwtLifetime (e.g. 15m) + skew before deleting.
export async function buildJwksDocument(slots: KeySlot[]) {
  const nowEpoch = Math.floor(Date.now() / 1000);
  const validSlots = slots.filter((slot) => slot.expiresAtEpoch > nowEpoch);
  const keys = await Promise.all(
    validSlots.map(async (slot) => {
      const res = await kms.send(new GetPublicKeyCommand({ KeyId: slot.kmsKeyId }));
      if (!res.PublicKey) throw new Error(\`KMS GetPublicKey failed for \${slot.kid}\`);
      const spkiDer = Buffer.from(res.PublicKey);
      const keyObj = crypto.createPublicKey({ key: spkiDer, format: "der", type: "spki" });
      const jwk = keyObj.export({ format: "jwk" });
      return {
        ...jwk,
        kid: slot.kid,
        use: "sig",
        alg: "ES256",
      };
    })
  );
  return {
    headers: { "Cache-Control": "public, max-age=300, must-revalidate" },
    body: { keys },
  };
}

export async function signJwtHeaderPayload(
  signingInput: string,
  activeSlot: KeySlot
): Promise<string> {
  const digest = crypto.createHash("sha256").update(signingInput, "utf8").digest();
  const { Signature } = await kms.send(
    new SignCommand({
      KeyId: activeSlot.kmsKeyId,
      Message: digest,
      MessageType: "DIGEST",
      SigningAlgorithm: "ECDSA_SHA_256",
    })
  );
  if (!Signature) throw new Error("KMS signing failed");
  // Convert DER-encoded ECDSA signature to JOSE raw (R || S) 64-byte format
  const rawSig = derEcdsaToJoseP256(Buffer.from(Signature));
  return rawSig.toString("base64url");
}

function derEcdsaToJoseP256(der: Buffer): Buffer {
  // ASN.1 SEQUENCE { INTEGER r, INTEGER s } -> fixed 32+32 bytes
  if (der.length < 8 || der[0] !== 0x30) throw new Error("Invalid DER ECDSA signature");
  let offset = 2;
  if (der[1]! > 0x80) offset += der[1]! - 0x80;
  if (der[offset] !== 0x02) throw new Error("Invalid DER INTEGER tag for r");
  const rLen = der[offset + 1]!;
  const r = der.subarray(offset + 2, offset + 2 + rLen);
  const sStart = offset + 2 + rLen;
  if (der[sStart] !== 0x02) throw new Error("Invalid DER INTEGER tag for s");
  const sLen = der[sStart + 1]!;
  const s = der.subarray(sStart + 2, sStart + 2 + sLen);
  if (rLen === 0 || sLen === 0 || rLen > 33 || sLen > 33 || sStart + 2 + sLen !== der.length) {
    throw new Error("Malformed P-256 DER coordinate length");
  }
  const out = Buffer.alloc(64, 0);
  r.subarray(Math.max(0, r.length - 32)).copy(out, 32 - Math.min(32, r.length));
  s.subarray(Math.max(0, s.length - 32)).copy(out, 64 - Math.min(32, s.length));
  return out;
}`,
        annotation:
          "Signing stays inside non-exportable KMS hardware, JWKS exposes next/active/retiring kids with a bounded 5-minute cache TTL, and DER signatures normalize cleanly to JOSE raw R||S.",
      },
      walkthrough: [
        "buildJwksDocument fetches only public SPKI keys from KMS, converts them to JWK format with unique kid values, and serves a 300-second Cache-Control TTL.",
        "Before switching active signing to a new KMS key, the new public key sits in the JWKS response in 'next' status longer than the 300-second cache TTL so every verifier learns kid_2 ahead of time.",
        "signJwtHeaderPayload hashes header.payload locally and invokes KMS SignCommand with ECDSA_SHA_256 so the private key never leaves KMS.",
        "After promoting kid_2 to active, kid_1 remains published in 'retiring' status for longer than the maximum JWT lifetime plus clock skew before removal.",
      ],
    },
    caveats: [
      {
        title: "JWKS Cache Stampede and Unbounded Unknown-kid Refetches",
        detail:
          "If verifiers immediately query the JWKS endpoint whenever an attacker sends a random unknown kid header, attackers can trigger a DoS against the IdP. Rate-limit out-of-band JWKS refreshes (e.g., max once per 30 seconds) and reject unknown kids cleanly.",
        example:
          "Flooding an API with 10,000 requests carrying random `kid: \"rand-<uuid>\"` headers without a 30-second refetch cooldown causes every gateway worker to hammer `/.well-known/jwks.json` and exhaust the IdP.",
      },
      {
        title: "Environment Variables Leak via Diagnostics and Child Processes",
        detail:
          "Putting vault tokens or long-lived API keys into process.env leaks them via /proc/<pid>/environ, crash reporters, and spawned subprocesses. Mount short-lived tmpfs files or pull credentials via in-memory SDKs with tight scopes.",
        example:
          "An LFI reading `/proc/self/environ` or an unhandled crash dump captures `VAULT_TOKEN=hvs.CAES...` exported in `process.env`, handing out full vault access outside the container.",
      },
      {
        title: "Inline JWK / jku Header Injection",
        detail:
          "Never allow a JWT verifier to trust an attacker-supplied jwk embedded in the token header or fetch an arbitrary jku URL. Always pin JWKS retrieval to a trusted, hardcoded issuer URL.",
        example:
          "Sending a JWT header with `\"jwk\": {\"kty\":\"EC\",\"crv\":\"P-256\",...}` generated by `jwt_tool` bypasses auth completely if the verifier trusts embedded keys instead of a hardcoded issuer JWKS URL.",
      },
    ],
    edgeCases: [
      {
        title: "JWKS Cache TTL Longer Than Rotation Overlap Window",
        scenario:
          "An IdP sets Cache-Control: max-age=3600 on /.well-known/jwks.json, publishes kid_2, and immediately starts signing with kid_2 two minutes later; API gateways with stale cached JWKS reject valid user tokens with 401 for up to 58 minutes.",
        mitigation:
          "Enforce a strict invariant: pre-publish overlap_pre >= jwks_cache_ttl + cdn_propagation_delay, and post-rotation retention overlap_post >= max_token_ttl + max_clock_skew (plus throttled on-miss JWKS refresh).",
        example:
          "The CDN caches `/.well-known/jwks.json` with `max-age=3600`, yet ops promotes `kid_2` 2 minutes after publish, causing gateways to reject every newly minted `kid_2` JWT with HTTP `401` for 58 minutes.",
      },
      {
        title: "Emergency Key Compromise Revocation vs. Graceful Overlap",
        scenario:
          "A signing key is suspected compromised, so retaining it in the 'retiring' JWKS window allows an attacker with the stolen key to keep minting tokens for 15-60 minutes.",
        mitigation:
          "Maintain an emergency break-glass rotation runbook that removes the compromised kid from JWKS immediately and flushes edge caches, trading brief re-login prompts for instant token invalidation.",
        example:
          "Leaving a leaked signing key `kid_1` in `retiring` status for a 60-minute grace window lets the attacker mint fresh `admin` tokens for a full hour; break-glass rotation purges `kid_1` and flushes CDN caches immediately.",
      },
      {
        title: "DER vs. Raw R||S Signature Encoding Mismatch",
        scenario:
          "AWS KMS and Cloud HSM return ASN.1 DER-encoded ECDSA signatures (70-72 bytes), whereas RFC 7515 JWT ES256 requires fixed 64-byte raw (R || S); occasional 31-byte or 33-byte signed integers cause intermittent signature failures.",
        mitigation:
          "Use tested JOSE adapters (or explicit ASN.1 tag validation plus leading-zero strip/left-pad to 32 bytes per coordinate) and unit-test 1,000+ signatures to hit short/long R and S cases.",
        example:
          "About 1 in 256 `ECDSA_SHA_256` signatures from `kms:Sign` has a 31-byte `r` coordinate (and ~50% have a 33-byte leading `0x00` sign byte), so naive DER slicing fails JOSE `ES256` 64-byte `R||S` verification intermittently.",
      },
    ],
    detection: [
      {
        source: "Secret scanning / Git & CI pipeline logs",
        signal:
          "Pre-commit and CI scanners alert on committed PEM private keys, cloud tokens, or static vault credentials in commits, logs, and container image layers.",
        example:
          "Gitleaks CI step fails with `RuleID: private-key` on commit `a4c91f` matching `-----BEGIN EC PRIVATE KEY-----` inside `deploy/env.yaml`.",
      },
      {
        source: "Cloud KMS / HSM & Vault audit logs",
        signal:
          "Alerts on anomalous `Sign` call bursts, unexpected caller IAM principals, attempted key-export calls, or cross-environment key access.",
        example:
          "CloudTrail logs `eventName: \"Sign\"` on `prod-jwt-key` from `assumed-role/staging-ci` (cross-environment principal), or Vault logs HTTP `403` on `transit/export/signing-key/jwt`.",
      },
      {
        source: "API gateway / IdP verification telemetry",
        signal:
          "Spike in unknown-`kid` JWT rejections or excessive JWKS endpoint refetch rates indicating rotation cache-TTL mismatches or cache-stampede abuse.",
        example:
          "Gateway metrics spike on `jwt_verify_failed{reason=\"unknown_kid\",kid=\"key-2026-04\"}` (850/min) alongside `jwks_refetch_rate` jumping 40x above baseline.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Deploy HashiCorp Vault in local dev mode (`localhost`) with the Transit and Database secrets engines, configure dynamic PostgreSQL role leases, and run a 2-key JWKS rotation in a local verifier confirming zero dropped requests.",
      tools: [
        "HashiCorp Vault (Transit & DB engines)",
        "jose / PyJWT",
        "aws-kms / LocalStack",
        "jwt_tool",
      ],
      verificationSteps: [
        "Verify a Vault Transit key marked `exportable=false` rejects key-export API calls even for an admin token without explicit export policy.",
        "Run an integration loop validating continuous JWTs while rotating from `kid-1` to `kid-2` across pre-publish, active, and retiring phases with zero HTTP `401` errors.",
        "Revoke a dynamic database lease mid-test and confirm the app's old DB credentials immediately fail authentication.",
        "Send a forged JWT containing an inline `jwk` or external `jku` header and confirm the pinned JWKS verifier rejects it with HTTP `401`.",
      ],
    },
    relatedIds: [91, 93, 28, 66],
  },
  {
    id: 95,
    slug: "95-cbom-cryptographic-agility",
    stageId: 7,
    title: "Cryptographic Inventory (CBOM / QBOM) & Cryptographic Agility",
    type: "Defensive",
    difficulty: "Advanced",
    summary:
      "Discovering every RSA/ECC dependency across codebases and certificates (e.g., CycloneDX CBOM) and architecting systems so algorithms can be swapped via config/certificates without code rewrites.",
    mentalModel:
      "You cannot migrate algorithms you cannot locate. Most organizations do not know where RSA-2048 keys, SHA-1 hashes, TLS 1.2 listeners, or hardcoded key-size assumptions hide across binaries, vendor appliances, and certificates. A Cryptography Bill of Materials (CBOM) treats cryptographic primitives as trackable supply-chain dependencies, while cryptographic agility decouples application code from algorithm-specific formats and buffer sizes so deprecations like NIST IR 8547 (2030/2035) happen via configuration rather than emergency rewrites.",
    instantExamples: {
      small:
        "Generating a CycloneDX 1.6 `CBOM` in CI flags `MD5` and `RSA-1024` across source and binaries, while an OPA gate fails the build before quantum-vulnerable primitives ship.",
      tricky:
        "A service's source code passes static `CBOM` scans cleanly, yet a vendored Go/C PDF dependency ships a statically linked OpenSSL 1.1.1 binary signing documents with `SHA-1` and `RSA-2048`.",
    },
    standards: [
      "NIST IR 8547 (PQC Transition, Oct 2026)",
      "CycloneDX 1.6+ CBOM",
      "NIST SP 1800-38 (Migration to PQC)",
      "OMB M-23-02 (Cryptographic Inventory)",
    ],
    subtopics: [
      {
        title: "Source, Binary, and Network Crypto Discovery (CBOM)",
        explanation:
          "Static AST scanners catch crypto APIs in source code, while runtime/network scanners (TLS probes, eBPF/OpenSSL hooks, container filesystem scanners) uncover compiled C/Go/Rust binaries, HSM configs, and third-party vendor appliances.",
        keyMechanism:
          "CycloneDX CBOM extends standard SBOMs with cryptoProperties (algorithm, keySize, mode, padding, OID, executionEnvironment, and quantum-safety level) for automated policy gating.",
        example:
          "AST scanning finds `crypto.createHash(\"sha256\")` in TypeScript, while `cbomkit` binary inspection and live `testssl.sh` probes uncover an Nginx sidecar still serving `TLS 1.2` with `RSA-2048` certs.",
      },
      {
        title: "Prioritizing HNDL Exposure (Mosca's Theorem)",
        explanation:
          "If X (shelf-life confidentiality requirement of data) + Y (time to migrate systems) > Z (time until a cryptographically relevant quantum computer arrives), data captured today is already at risk from Harvest Now, Decrypt Later (HNDL).",
        keyMechanism:
          "Rank CBOM assets by data retention horizon and external exposure first: internet-facing key exchange and long-lived archives migrate before ephemeral internal signatures.",
        example:
          "Health records needing 15 years of confidentiality (`X=15`) on a platform taking 3 years to migrate (`Y=3`) already breach `X + Y > Z` if quantum decryption arrives within 18 years, so public TLS ingress migrates first.",
      },
      {
        title: "Decoupled Crypto Abstractions and Agility Anti-Patterns",
        explanation:
          "Hardcoding algorithm names ('RSA-2048'), fixed database column sizes (e.g., VARCHAR(512) for signatures), or raw key-byte parsing couples business logic to today's math.",
        keyMechanism:
          "Agile systems reference abstract key-purpose handles (e.g., 'session_kex', 'artifact_signing'), store versioned envelopes (alg_id + key_id + variable-length payload), and validate capability negotiation cleanly.",
        example:
          "Calling `signer.sign(\"artifact_signing\", payload)` and storing `{ algId, keyId, sigBytes }` in a `BYTEA` column swaps `ES256` (64 B) for `ML-DSA-65` (3,309 B) via config, whereas `VARCHAR(512)` crashes on rollout.",
      },
      {
        title: "NIST IR 8547 Transition Milestones (2030 / 2035)",
        explanation:
          "NIST IR 8547 (October 2026) establishes concrete phase-out dates: deprecating classical asymmetric algorithms (RSA, ECDSA, ECDH, DH) after 2030 and disallowing them after 2035 (with specific high-risk exemptions).",
        keyMechanism:
          "Embedding CBOM checks into CI/CD and vendor procurement today prevents new systems from launching with quantum-vulnerable algorithms whose lifetime extends past 2030.",
        example:
          "An OPA Rego gate rejects a new 10-year root CA provisioning `RSA-2048` in 2026 because its 2036 expiry crosses `NIST IR 8547`'s 2030 deprecation and 2035 disallowance cutoffs.",
      },
    ],
    practicalExample: {
      title: "Generating and Gating a CycloneDX CBOM Against NIST IR 8547 Policy",
      scenario:
        "A security platform team wants CI/CD to inventory every cryptographic primitive across repositories and block new deployments introducing deprecated hashes (MD5/SHA-1) or non-agile hardcoded RSA-1024/2048 configurations.",
      vulnerableOrAttack: {
        language: "json",
        filename: "untracked-legacy-crypto.json",
        code: `{
  "service": "ledger-sync",
  "crypto_inventory": "unknown (managed ad-hoc in code)",
  "observed_usage": {
    "tls_termination": "RSA-2048 key hardcoded in Terraform + TLS 1.2 allowed",
    "document_signature_column": "VARCHAR(512) -- breaks when ML-DSA-65 (~3309B) is enabled",
    "cache_digest": "MD5",
    "token_signing": "HS256 with inline algorithm string"
  }
}`,
        annotation:
          "Without a CBOM and agile schema sizing, deprecated primitives linger unnoticed and fixed 512-byte columns break PQC signature rollouts.",
      },
      hardenedOrDefense: {
        language: "json",
        filename: "cyclonedx-cbom-policy.json",
        code: `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "metadata": {
    "component": { "name": "ledger-sync", "version": "2.4.0", "type": "application" }
  },
  "components": [
    {
      "type": "cryptographic-asset",
      "name": "TLS Key Exchange Profile",
      "bom-ref": "crypto-tls-kex",
      "cryptoProperties": {
        "assetType": "protocol",
        "protocolProperties": {
          "type": "tls",
          "version": "1.3",
          "cipherSuites": [
            { "name": "TLS_AES_256_GCM_SHA384", "identifiers": ["0x13", "0x02"] }
          ]
        }
      },
      "properties": [
        { "name": "pqc:hybrid-group", "value": "X25519MLKEM768" },
        { "name": "nist-ir-8547:status", "value": "quantum-ready" }
      ]
    },
    {
      "type": "cryptographic-asset",
      "name": "Artifact Signing Key",
      "bom-ref": "crypto-ml-dsa-65",
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "signature",
          "parameterSetIdentifier": "ML-DSA-65",
          "executionEnvironment": "hsm",
          "nistQuantumSecurityLevel": 3
        },
        "oid": "2.16.840.1.101.3.4.3.18"
      }
    }
  ]
}`,
        annotation:
          "A machine-readable CycloneDX 1.6 CBOM records TLS 1.3 cipher identifiers, hybrid group metadata, HSM execution environment, and the finalized NIST CSOR OID (`2.16.840.1.101.3.4.3.18`) for ML-DSA-65.",
      },
      walkthrough: [
        "Build pipelines run source and binary scanners (such as IBM cbomkit / Sonar / Syft+CBOM plugins) to emit a CycloneDX 1.6 cryptographic-asset inventory.",
        "Each asset records concrete metadata: primitive type, parameter set (e.g., ML-DSA-65, X25519MLKEM768), OID, and execution environment (software vs. HSM).",
        "Policy gates (OPA/Conftest) reject PRs introducing banned primitives (MD5, SHA-1, RC4, RSA < 2048) and flag quantum-vulnerable public-key usage on long-retention data.",
        "Database schemas and envelope headers allocate variable-length byte/TEXT fields with explicit versioned algorithm identifiers so algorithms swap via config without schema migrations.",
      ],
    },
    caveats: [
      {
        title: "CBOM Blind Spots in Vendored and Compiled Dependencies",
        detail:
          "Source-only regex or AST scanners miss cryptographic algorithms compiled into Go/Rust dependencies, OpenSSL/BoringSSL shared libraries, or container tools like curl. Pair source scanning with binary symbol/OID inspection and live TLS scanning.",
        example:
          "Running Semgrep on Python source reports 100% `AES-256-GCM`, completely missing a vendored `libcrypto.so.1.1` wheel that still negotiates `TLS 1.2` `3DES`.",
      },
      {
        title: "Agility Complexity Can Introduce Downgrade Attacks",
        detail:
          "Making protocols overly agile via unauthenticated algorithm negotiation lets active attackers force endpoints down to the weakest supported cipher. Always pair agility with authenticated handshake negotiation and explicit minimum policy floors.",
        example:
          "An unauthenticated `X-Crypto-Alg` negotiation header lets a MITM rewrite `X25519MLKEM768` down to `RSA-1024` unless the handshake transcript is signed and legacy modes are removed.",
      },
      {
        title: "Database Column and Header Truncation",
        detail:
          "Legacy systems storing signatures in fixed VARCHAR(256) or 4 KB cookie/HTTP header slots silently fail when migrating from 64-byte ECDSA signatures to 2.4-4.6 KB ML-DSA signatures.",
        example:
          "Switching a signing service from 64-byte `ECDSA` to 3,309-byte `ML-DSA-65` triggers PostgreSQL `ERROR: value too long for type character varying(512)` and drops every signed invoice.",
      },
    ],
    edgeCases: [
      {
        title: "Hardcoded OIDs and ASN.1 Parsers Rejecting Unknown PQC Algorithms",
        scenario:
          "An API gateway or legacy Java/Go TLS library uses an allowlist of known X.509 OIDs or fixed signature buffer sizes, crashing or dropping connections when an internal CA issues a hybrid or ML-DSA certificate.",
        mitigation:
          "Test certificate parsing pipelines with synthetic ML-DSA and hybrid X.509 profiles in staging before rotating CAs, and upgrade TLS/crypto toolkits (OpenSSL 3.5+, BoringSSL, Go crypto/mlkem) early.",
        example:
          "A legacy Java gateway with a hardcoded OID allowlist throws `NoSuchAlgorithmException: 2.16.840.1.101.3.4.3.18` the moment an internal CA issues an `ML-DSA-65` leaf certificate.",
      },
      {
        title: "Third-Party SaaS/Vendor Libraries Bundling Stale Crypto",
        scenario:
          "Your first-party code is quantum-ready, but a payment SDK or PDF signing dependency embeds an outdated OpenSSL 1.1.1 binary using RSA-1024 or SHA-1.",
        mitigation:
          "Require CycloneDX CBOMs in vendor security questionnaires, scan container layers with binary CBOM extractors, and isolate legacy dependencies behind updated TLS-terminating proxies.",
        example:
          "Container layer scanning uncovers a vendor payment SDK bundling a static OpenSSL 1.1.1 binary signing receipts with `SHA-1` even though the host app runs OpenSSL 3.5.",
      },
      {
        title: "Long-Lived Archives Encrypted Before PQC Migration",
        scenario:
          "Backups encrypted years ago under classical RSA-2048 key wrapping sit in cold storage; even after upgrading live TLS, those archived DEKs remain vulnerable if RSA is ever broken.",
        mitigation:
          "Re-wrap long-retention archival DEKs using symmetric KEKs or PQC-capable KMS keys and prioritize re-encryption based on data classification and retention horizon.",
        example:
          "Upgrading live HTTPS to `X25519MLKEM768` leaves 2022 S3 Glacier backups whose DEKs were wrapped with `RSA-2048` exposed until those DEKs are re-wrapped under symmetric or PQC KMS keys.",
      },
    ],
    detection: [
      {
        source: "CI/CD CBOM & policy gate logs",
        signal:
          "Policy gate failure when generated CycloneDX 1.6 CBOMs introduce banned primitives (`MD5`, `SHA-1`, `RC4`, `RSA < 2048`) or quantum-vulnerable asymmetric keys on long-retention workloads.",
        example:
          "Conftest fails PR #412 with `FAIL - cbom.json - component \"cache-digest\" uses banned primitive MD5 (nist-ir-8547: disallowed)`.",
      },
      {
        source: "Container / binary SBOM-CBOM scanner",
        signal:
          "Inventory drift alert when vendored binaries or base images ship legacy crypto symbols/OIDs absent from source-level CBOM records.",
        example:
          "Binary CBOM diff flags `cryptoProperties.oid=\"1.2.840.113549.1.1.5\"` (`sha1WithRSAEncryption`) inside `/usr/local/lib/libvendor-pdf.so`, missing from the source CBOM.",
      },
      {
        source: "Network TLS / certificate telemetry",
        signal:
          "Passive handshake monitoring or scheduled scans flagging active endpoints still serving classical-only key exchange or deprecated signature algorithms past transition targets.",
        example:
          "Scheduled TLS inventory reports `api-legacy.corp:443` still negotiating `TLS 1.2` with classical `prime256v1` and an `RSA-2048` leaf cert expiring in 2032.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Run a CBOM scanner (`cbomkit` or a Semgrep + `testssl.sh` script) against a local multi-service sample repo and enforce an OPA/Conftest Rego policy blocking `MD5`, `SHA-1`, or `RSA < 3072` on new services.",
      tools: [
        "IBM cbomkit / cbomkit-theia",
        "CycloneDX CLI",
        "Semgrep",
        "OPA / Conftest",
      ],
      verificationSteps: [
        "Generate a CycloneDX 1.6 CBOM JSON file and confirm it lists both source-level crypto calls and TLS listener cipher suites.",
        "Run an OPA policy check verifying banned primitives (`MD5`, `SHA-1`, ECB mode) trigger a non-zero exit code.",
        "Confirm database and token envelope schemas accommodate >= 8 KB signature blobs without truncation.",
        "Swap an algorithm profile via configuration (without modifying application source code) and confirm the regenerated CBOM reflects the updated OID and parameter set.",
      ],
    },
    relatedIds: [96, 97, 88, 91],
  },
  {
    id: 96,
    slug: "96-post-quantum-ml-kem-hybrid-tls",
    stageId: 7,
    title: "Post-Quantum Key Exchange (FIPS 203 ML-KEM / HQC) & Hybrid TLS 1.3",
    type: "Defensive",
    difficulty: "Advanced",
    summary:
      "Defeating \"harvest now, decrypt later\" collection by deploying lattice-based ML-KEM (512/768/1024) in hybrid TLS 1.3 combinations (X25519MLKEM768, SecP384r1MLKEM1024 per RFC 10024) alongside classical ECDH.",
    mentalModel:
      "Shor's algorithm on a future cryptographically relevant quantum computer breaks RSA, ECDH, and DH retroactively if an adversary records encrypted handshakes today (Harvest Now, Decrypt Later). A hybrid Key Encapsulation Mechanism (KEM) combines a classical ECDH shared secret with a post-quantum ML-KEM shared secret through a key-derivation combiner: even if a mathematical breakthrough invalidates one component, the derived session key remains secure as long as the other holds.",
    instantExamples: {
      small:
        "Setting `ssl_ecdh_curve X25519MLKEM768:X25519` in Nginx 1.27+/OpenSSL 3.5+ negotiates a hybrid `TLS 1.3` session in 1 RTT so recorded traffic stays unreadable even if Shor's algorithm later breaks `X25519`.",
      tricky:
        "Adding a 1,184-byte `ML-KEM-768` key share pushes the `TLS 1.3` `ClientHello` to ~1,700 bytes across two TCP segments, causing legacy DPI firewalls that only inspect packet #1 to silently drop or RST the handshake.",
    },
    standards: [
      "FIPS 203 (ML-KEM)",
      "RFC 10024 / IETF Hybrid Key Exchange in TLS 1.3",
      "NIST Selected Backup: HQC (March 2025)",
      "NIST IR 8547",
    ],
    subtopics: [
      {
        title: "ML-KEM (Module-Lattice KEM) vs. Diffie-Hellman",
        explanation:
          "Unlike ECDH where both sides exchange public shares and multiply scalars, ML-KEM (standardized in FIPS 203 from Kyber at 512/768/1024 parameter sets) is a Key Encapsulation Mechanism: the client sends an encapsulation key, and the server encapsulates a random shared secret into a ciphertext returned to the client.",
        keyMechanism:
          "ML-KEM-768 (NIST Category 3) uses a 1,184-byte public encapsulation key and a 1,088-byte ciphertext while executing in tens of microseconds.",
        example:
          "The client sends a 1,184-byte `ML-KEM-768` encapsulation key in `ClientHello`; the server runs `ML-KEM.Encaps()` in ~30 microseconds and returns a 1,088-byte ciphertext in `ServerHello` so both derive the same 32-byte secret.",
      },
      {
        title: "Hybrid TLS 1.3 Combiners (X25519MLKEM768)",
        explanation:
          "Transitioning directly to standalone PQC creates risk if an unforeseen classical attack hits lattice assumptions. Hybrid named groups such as `X25519MLKEM768` (and `SecP256r1MLKEM768` / `SecP384r1MLKEM1024`) concatenate both key shares in TLS 1.3 `key_share` extensions.",
        keyMechanism:
          "Both shared secrets are concatenated and fed into the TLS 1.3 HKDF key schedule (e.g., `SS = SS_MLKEM768 || SS_X25519` for `X25519MLKEM768`, while `SecP*MLKEM*` groups place ECDH first), guaranteeing confidentiality if either component remains unbroken.",
        example:
          "In `X25519MLKEM768` (`0x11EC`), the `key_share` sends 1,216 bytes (`1,184B ML-KEM-768 || 32B X25519`) and TLS 1.3 feeds `SS_MLKEM768 || SS_X25519` into `HKDF-Extract`, keeping sessions confidential if either primitive survives.",
      },
      {
        title: "HQC as Code-Based Diversity Backup",
        explanation:
          "Because ML-KEM and ML-DSA both rely on structured module lattices, a single lattice breakthrough could affect both key exchange and signatures. In March 2025, NIST selected Hamming Quasi-Cyclic (HQC) as a code-based KEM backup.",
        keyMechanism:
          "Tracking HQC alongside ML-KEM ensures organizations maintain non-lattice mathematical diversity in their crypto-agility roadmap.",
        example:
          "If a cryptanalytic breakthrough weakens module lattices (hitting both `ML-KEM` and `ML-DSA`), switching the KEM profile to NIST's code-based backup `HQC` preserves post-quantum confidentiality using error-correcting codes.",
      },
      {
        title: "ClientHello MTU Expansion and Middlebox Behavior",
        explanation:
          "A classical X25519 key share is 32 bytes; adding ML-KEM-768 adds 1,184 bytes, pushing a typical TLS 1.3 ClientHello from ~500 bytes to ~1,700+ bytes across two TCP segments.",
        keyMechanism:
          "Stateful firewalls, legacy load balancers, or DPI boxes that assume a ClientHello always fits inside a single ~1,460-byte TCP MSS packet can drop or stall hybrid connections if not tested.",
        example:
          "A classical `X25519` `ClientHello` is ~512 bytes (one Ethernet frame), whereas an `X25519MLKEM768` `ClientHello` is ~1,720 bytes (crossing the 1,460-byte TCP MSS) and stalls legacy proxies that never reassemble fragmented handshakes.",
      },
    ],
    practicalExample: {
      title: "Enabling and Verifying X25519MLKEM768 Hybrid TLS 1.3 Negotiation",
      scenario:
        "An edge ingress server terminates TLS 1.3 using only classical X25519 and P-256 ECDH groups, leaving recorded sessions exposed to Harvest Now, Decrypt Later collection.",
      vulnerableOrAttack: {
        language: "bash",
        filename: "classical-only-tls-check.sh",
        code: `# Legacy Nginx TLS 1.3 config offering only classical ECDH groups:
# ssl_protocols TLSv1.3;
# ssl_ecdh_curve X25519:prime256v1;

# Probing server supported groups reveals fallback to classical ECDH:
openssl s_client -connect api.example.internal:443 -tls1_3 \\
  -groups X25519MLKEM768:X25519 </dev/null 2>/dev/null \\
  | grep -E "Server Temp Key|Negotiated TLS1.3 group"

# Output on classical-only server:
# Negotiated TLS1.3 group: X25519
# (Client offered X25519MLKEM768, server fell back to quantum-vulnerable classical X25519)`,
        annotation:
          "The server omits hybrid PQC named groups and silently falls back to classical X25519, exposing recorded sessions to Harvest Now, Decrypt Later decryption.",
      },
      hardenedOrDefense: {
        language: "bash",
        filename: "enable-hybrid-pqc-tls.sh",
        code: `# OpenSSL 3.5+ / Nginx 1.27+ configuration snippet for hybrid PQC key exchange:
# ssl_protocols TLSv1.3;
# ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:X25519:prime256v1;

# Verify server prioritizes X25519MLKEM768 and does not trigger HelloRetryRequest:
openssl s_client -connect api.example.internal:443 -tls1_3 \\
  -groups X25519MLKEM768:X25519 \\
  -msg </dev/null 2>/dev/null \\
  | grep -E "Negotiated TLS1.3 group|HelloRetryRequest|Server Temp Key"

# Expected output:
# Negotiated TLS1.3 group: X25519MLKEM768
# (Zero HelloRetryRequest round-trips; hybrid secret fed into TLS 1.3 HKDF)`,
        annotation:
          "Prioritizing X25519MLKEM768 establishes a quantum-resistant hybrid TLS 1.3 session in 1-RTT while preserving fallback compatibility for legacy clients.",
      },
      walkthrough: [
        "OpenSSL 3.5+ (or BoringSSL / Go 1.24+) exposes standardized FIPS 203 hybrid groups such as X25519MLKEM768 and SecP384r1MLKEM1024.",
        "Listing X25519MLKEM768 first in ssl_ecdh_curve tells the server to prefer hybrid key exchange whenever modern browsers or clients offer it in their initial ClientHello key_share.",
        "Testing with openssl s_client -msg verifies both that X25519MLKEM768 is negotiated and that no unexpected HelloRetryRequest adds a second round trip.",
        "Session traffic remains protected by both X25519 ECDH and ML-KEM-768 inside the TLS 1.3 HKDF schedule.",
      ],
    },
    caveats: [
      {
        title: "TLS 1.3 Key Exchange Is Quantum-Safe, Not Authentication",
        detail:
          "Deploying X25519MLKEM768 protects traffic confidentiality against Harvest Now, Decrypt Later, but server certificates may still use RSA/ECDSA signatures until ML-DSA PKI ecosystems mature. Signature authenticity only needs to hold at connection time rather than decades later.",
        example:
          "Negotiating `X25519MLKEM768` stops Harvest Now, Decrypt Later on recorded sessions even while the server certificate still uses `ECDSA P-256`, because a future quantum computer cannot retroactively spoof a past handshake.",
      },
      {
        title: "HelloRetryRequest (HRR) Latency Penalty",
        detail:
          "If a client predicts X25519 in its initial ClientHello key_share while the server strictly requires X25519MLKEM768, the server emits a HelloRetryRequest forcing an extra round trip and sending 1.2 KB again.",
        example:
          "When a client offers only an `X25519` `key_share` while the server mandates `X25519MLKEM768`, the server replies with `HelloRetryRequest`, adding a full extra RTT (~80 ms on WAN) and resending the ~1.7 KB `ClientHello`.",
      },
      {
        title: "FIPS 203 ML-KEM Input Validation Rules",
        detail:
          "FIPS 203 mandates strict encapsulation-key modulus checks and implicit rejection on invalid ciphertexts to stop Chosen-Ciphertext (IND-CCA2) oracle attacks. Never roll custom Kyber wrappers that skip modulus validation.",
        example:
          "Skipping the `FIPS 203` encapsulation-key modulus check (`coefficients < q = 3329`) or returning explicit decapsulation errors instead of implicit rejection creates an IND-CCA2 oracle that leaks the static decapsulation key.",
      },
    ],
    edgeCases: [
      {
        title: "ClientHello TCP Fragmentation Dropped by Legacy Middleboxes",
        scenario:
          "When Chrome, curl, or an SDK enables X25519MLKEM768, the ClientHello expands past 1,460 bytes into two TCP segments. Legacy firewalls, WAFs, or TLS inspection appliances expecting the entire ClientHello in packet #1 reset or hang the connection (TLS middlebox ossification).",
        mitigation:
          "Run canary rollouts across representative customer networks and corporate proxies before global enforcement, update middlebox firmware/WAF parsers to reassemble multi-segment TLS ClientHello records, and support client-side Happy Eyeballs/fallback telemetry.",
        example:
          "Enabling `X25519MLKEM768` in Chrome causes an outdated corporate TLS inspection appliance to emit `TCP RST` after parsing only the first 1,460 bytes of the two-segment `ClientHello`.",
      },
      {
        title: "UDP / QUIC Initial Packet Amplification Limits",
        scenario:
          "QUIC/HTTP/3 limits unvalidated server responses to 3x the size of the client's Initial datagram and faces strict path MTU limits (1,200 bytes), causing ML-KEM-768 ServerHello or certificate flights to split across multiple Initial/Handshake packets.",
        mitigation:
          "Ensure QUIC stacks pad Initial packets appropriately, support multi-packet CRYPTO frames in Handshake packets, and monitor QUIC handshake retry/drop metrics during PQC enablement.",
        example:
          "Over `HTTP/3` (`QUIC`), a 1,088-byte `ML-KEM-768` ciphertext plus certificate chain exceeds the 1,200-byte UDP MTU and stalls against the 3x amplification cap unless the client pads its Initial datagram and handles multi-packet `CRYPTO` frames.",
      },
      {
        title: "Outdated Kyber Draft Identifiers vs. Final FIPS 203",
        scenario:
          "Pre-2024 libraries negotiated draft `X25519Kyber768Draft00` (`0x6399`), which is wire-incompatible with finalized FIPS 203 `X25519MLKEM768` (`0x11EC`) due to domain-separation padding changes.",
        mitigation:
          "Upgrade clients and edges to finalized FIPS 203 / RFC 10024 codepoints (`0x11EC` for `X25519MLKEM768`) and retire draft Kyber groups.",
        example:
          "An older client advertising `X25519Kyber768Draft00` (`0x6399`) connects to an OpenSSL 3.5 edge configured only for finalized `X25519MLKEM768` (`0x11EC`), silently falling back to quantum-vulnerable classical `X25519`.",
      },
    ],
    detection: [
      {
        source: "Edge TLS / CDN & ingress logs",
        signal:
          "Track TLS 1.3 negotiated named-group share; alert on unexpected drops in `X25519MLKEM768` negotiation or silent fallback to classical groups from PQC-capable clients.",
        example:
          "Ingress TLS telemetry logs `tls_group=\"X25519\"` on 35% of Chrome 131+ requests (which advertise `0x11EC`), alerting on silent hybrid fallback after an upstream proxy config push.",
      },
      {
        source: "Network / middlebox telemetry",
        signal:
          "Spike in TCP resets, handshake timeouts, or `HelloRetryRequest` rates correlated with >1,460-byte multi-segment `ClientHello` packets during canary rollout.",
        example:
          "Packet telemetry correlates a 12% jump in `TCP RST` and `tls_hrr_total` exclusively on flows where `clienthello_bytes > 1460` from one enterprise ASN during canary rollout.",
      },
      {
        source: "QUIC / HTTP/3 transport metrics",
        signal:
          "Elevated Initial packet retries, MTU black-holing, or handshake completion drops after enabling hybrid ML-KEM groups on UDP listeners.",
        example:
          "Edge `HTTP/3` metrics flag `quic_handshake_timeout_rate` jumping from 0.2% to 4.8% alongside `initial_packet_retransmits` right after enabling `X25519MLKEM768` on UDP `443`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Launch a local Nginx or Caddy TLS 1.3 test server (`localhost`) built with OpenSSL 3.5+ / BoringSSL, capture a hybrid `X25519MLKEM768` handshake in Wireshark, and observe the multi-segment `ClientHello` and `key_share` lengths.",
      tools: [
        "OpenSSL 3.5+",
        "Wireshark 4.4+",
        "oqs-provider / BoringSSL bssl",
        "testssl.sh",
      ],
      verificationSteps: [
        "Run `openssl s_client -groups X25519MLKEM768` and confirm the output prints `Negotiated TLS1.3 group: X25519MLKEM768`.",
        "Pass `-msg` to `openssl s_client` and confirm zero `HelloRetryRequest` messages occur when the client offers `X25519MLKEM768` first.",
        "Inspect the Wireshark PCAP and measure the `ClientHello` total byte length (>1,500 bytes) across two TCP segments.",
        "Test a legacy client offering only `X25519` and confirm clean fallback without dropping connections during the transition window.",
      ],
    },
    relatedIds: [93, 95, 97, 48],
  },
  {
    id: 97,
    slug: "97-post-quantum-ml-dsa-slh-dsa",
    stageId: 7,
    title: "Post-Quantum Digital Signatures (FIPS 204 ML-DSA & FIPS 205 SLH-DSA)",
    type: "Defensive",
    difficulty: "Expert",
    summary:
      "Replacing quantum-vulnerable RSA/ECDSA signatures with lattice-based ML-DSA (for general certificates/signing) and stateless hash-based SLH-DSA (as an independent mathematical hedge for long-lived firmware and root anchors).",
    mentalModel:
      "Unlike encryption, signature forgery cannot be exploited retroactively against past handshakes, yet long-lived trust anchors - root CAs, hardware firmware roots of trust, and SBOM/code-signing pipelines - have multi-decade lifetimes that overlap quantum threat timelines. FIPS 204 (ML-DSA) delivers fast, compact-enough lattice signatures for everyday PKI and API signing, while FIPS 205 (SLH-DSA) provides a conservative hash-only mathematical fallback immune to any future lattice cryptanalysis.",
    instantExamples: {
      small:
        "Use `SLH-DSA-SHA2-128s` (32-byte public key, hash-only math) in hardware eFuses for 15-year firmware roots, and `ML-DSA-65` (sub-ms signing) for online X.509 CAs and CI artifact signatures.",
      tricky:
        "Putting even the smallest `ML-DSA-44` signature (2,420 bytes -> ~3,227 base64url chars) inside a browser cookie pushes the JWT past the 4,096-byte cookie limit, causing browsers to silently drop the session.",
    },
    standards: [
      "FIPS 204 (ML-DSA)",
      "FIPS 205 (SLH-DSA)",
      "NIST IR 8547 (PQC Transition)",
      "CNSA 2.0 (Firmware & Software Signing)",
    ],
    subtopics: [
      {
        title: "FIPS 204 ML-DSA (Module-Lattice Digital Signature Algorithm)",
        explanation:
          "Derived from CRYSTALS-Dilithium, ML-DSA comes in ML-DSA-44 (Cat 2), ML-DSA-65 (Cat 3), and ML-DSA-87 (Cat 5). It signs and verifies in sub-millisecond software time, making it the primary replacement for RSA and ECDSA in X.509 leaf/intermediate CAs and artifact signing.",
        keyMechanism:
          "ML-DSA-65 produces a 1,952-byte public key and a 3,309-byte signature - roughly 50x larger than ECDSA P-256 (64 bytes) - requiring protocol size budgeting.",
        example:
          "Signing a release manifest with `ML-DSA-65` takes ~0.3 ms on a laptop CPU, yet its 1,952-byte public key and 3,309-byte signature are ~50x larger than 64-byte `ECDSA P-256`.",
      },
      {
        title: "FIPS 205 SLH-DSA (Stateless Hash-Based Signatures)",
        explanation:
          "Derived from SPHINCS+, SLH-DSA bases security solely on collision/preimage resistance of SHA-2 or SHAKE256 with zero lattice or number-theoretic assumptions, and unlike LMS/XMSS requires no mutable signature state counter.",
        keyMechanism:
          "SLH-DSA parameter sets trade size for speed ('s' small vs. 'f' fast): e.g., SLH-DSA-SHA2-128s yields 7,856-byte signatures (slow signing) whereas 128f yields 17,088-byte signatures (faster signing), making SLH-DSA ideal for offline root CAs and firmware verification.",
        example:
          "An offline root CA signs a quarterly CRL with `SLH-DSA-SHA2-128s` (32-byte public key, 7,856-byte signature, ~500 ms sign time), anchoring trust purely in `SHA-256` with zero lattice exposure.",
      },
      {
        title: "Pure vs. HashML-DSA / Pre-Hash Modes",
        explanation:
          "FIPS 204 and FIPS 205 default to Pure mode (signing the raw message with domain separation) and also define HashML-DSA / HashSLH-DSA (pre-hashing large streams before signing).",
        keyMechanism:
          "Use Pure mode for small payloads/certificates and Pre-Hash mode (with explicit context strings) for large firmware binaries or HSMs with small payload buffers, never mixing modes across signers and verifiers.",
        example:
          "Signing a 1.5 GB firmware image with `HashML-DSA-65` (`SHA-512` pre-hash + `ctx=\"fw-v1\"`) lets a memory-bounded HSM sign a 64-byte digest, while verifying it under Pure `ML-DSA-65` fails because domain prefixes differ.",
      },
      {
        title: "Stateful Hash-Based Signatures (LMS / XMSS) Caution",
        explanation:
          "NIST SP 800-208 stateful schemes (LMS, XMSS) offer much smaller signatures (~2.5 KB) and very fast verification, which is why CNSA 2.0 permits them for firmware, but reusing a one-time-signature leaf index once destroys the private key.",
        keyMechanism:
          "Unless hardware monotonic counters inside a dedicated HSM/secure element guarantee zero state rollback across backups and VM clones, prefer stateless SLH-DSA or ML-DSA.",
        example:
          "Cloning an `XMSS` signing VM restores leaf index `#42` and signs two different binaries with the same Winternitz one-time key, leaking enough secret hash chains to forge arbitrary future firmware signatures.",
      },
    ],
    practicalExample: {
      title: "Choosing Between ML-DSA-65 and SLH-DSA-128s for Firmware vs. Service Certificates",
      scenario:
        "A hardware vendor designs a 15-year firmware root-of-trust and high-volume microservice JWT/mTLS certificate chain. Attempting to put SLH-DSA-128f everywhere explodes TLS handshake and HTTP header sizes, while relying solely on ML-DSA leaves root anchors without a non-lattice hedge.",
      vulnerableOrAttack: {
        language: "python",
        filename: "naive_pqc_selection.py",
        code: `# Anti-pattern 1: Using SLH-DSA-256f (~49.8 KB sig) for per-request API JWTs
# -> JWT exceeds 68 KB, blowing past 4 KB browser cookies and 8 KB HTTP header limits!

# Anti-pattern 2: Using stateful XMSS without hardware monotonic counters
# -> Restoring a VM backup resets the OTS leaf index and leaks the signing key!

def pick_algorithm_naively(use_case: str) -> dict:
    return {
        "api_jwt": {"alg": "SLH-DSA-SHA2-256f", "sig_bytes": 49856},
        "root_firmware": {"alg": "ECDSA-P256", "sig_bytes": 64},  # Quantum-vulnerable past 2035
    }`,
        annotation:
          "Applying SLH-DSA to high-frequency HTTP tokens breaks transport limits, while leaving 15-year firmware roots on ECDSA violates long-term quantum safety.",
      },
      hardenedOrDefense: {
        language: "python",
        filename: "pqc_signature_profile.py",
        code: `from dataclasses import dataclass
from typing import Literal

UseCase = Literal["root_firmware", "intermediate_ca", "service_jwt"]

@dataclass(frozen=True)
class SignatureProfile:
    algorithm: str
    public_key_bytes: int
    signature_bytes: int
    context: bytes
    rationale: str

PQC_PROFILES: dict[UseCase, SignatureProfile] = {
    "root_firmware": SignatureProfile(
        algorithm="SLH-DSA-SHA2-128s",
        public_key_bytes=32,
        signature_bytes=7856,
        context=b"corp-firmware-root-v1",
        rationale=(
            "Stateless hash-only trust anchor for 15+ year devices; tiny 32B public key "
            "fits OTP/eFuse storage and signs infrequently offline."
        ),
    ),
    "intermediate_ca": SignatureProfile(
        algorithm="ML-DSA-65",
        public_key_bytes=1952,
        signature_bytes=3309,
        context=b"corp-x509-ca-v1",
        rationale=(
            "NIST Category 3 fast lattice signature for leaf/intermediate X.509 issuance "
            "and CI/CD artifact attestations."
        ),
    ),
    "service_jwt": SignatureProfile(
        algorithm="ML-DSA-44",
        public_key_bytes=1312,
        signature_bytes=2420,
        context=b"corp-service-jwt-v1",
        rationale=(
            "Compact Category 2 PQC signature for server-to-server tokens sent in "
            "Authorization headers (kept below 8 KB gateway limits; never stored in 4 KB cookies)."
        ),
    ),
}

def select_profile(use_case: UseCase, max_sig_bytes: int) -> SignatureProfile:
    profile = PQC_PROFILES[use_case]
    if profile.signature_bytes > max_sig_bytes:
        raise ValueError(f"{profile.algorithm} exceeds transport budget ({max_sig_bytes}B)")
    if len(profile.context) > 255:
        raise ValueError("FIPS 204/205 context string must be <= 255 bytes")
    return profile`,
        annotation:
          "Pairs tiny-pubkey stateless SLH-DSA for long-lived firmware/root anchors with fast ML-DSA-65/44 for operational CAs and backend tokens, enforcing transport byte budgets and domain-separation context strings.",
      },
      walkthrough: [
        "Root firmware verification uses `SLH-DSA-SHA2-128s`: its 32-byte public key fits into tiny hardware OTP/eFuse fuses, signing happens rarely offline, and security rests purely on SHA-256.",
        "Intermediate CAs and CI artifact signing use `ML-DSA-65` (FIPS 204) for sub-millisecond signing and manageable ~3.3 KB signatures.",
        "High-frequency backend service tokens use `ML-DSA-44` in `Authorization` headers (not 4 KB cookies), keeping total header size safely under reverse-proxy limits.",
        "`select_profile()` enforces explicit transport byte budgets and FIPS 204/205 context strings (`<= 255` bytes) while avoiding stateful OTS index rollback hazards entirely.",
      ],
    },
    caveats: [
      {
        title: "X.509 Certificate Chain Bloat in TLS Handshakes",
        detail:
          "A 3-certificate ML-DSA-65 chain (leaf + intermediate + CA) plus handshake signatures adds ~15-20 KB to the TLS ServerHello flight, increasing initial congestion window round-trips on lossy mobile links. Keep chains shallow (2 certs sent) and omit root certs from the wire.",
        example:
          "Sending a 3-cert `ML-DSA-65` chain plus handshake signature (~18 KB) overflows the ~14 KB TCP initial congestion window (`IW10`), adding an extra round trip on lossy mobile links unless the root cert is omitted.",
      },
      {
        title: "4 KB Cookie Limits Break PQC JWTs",
        detail:
          "Even the smallest ML-DSA-44 signature (2,420 bytes) base64url-encodes to ~3,227 characters, leaving little room for claims inside a 4,096-byte browser cookie. Store opaque session IDs in browser cookies and keep PQC JWTs for backend-to-backend Authorization headers.",
        example:
          "A JWT holding 1 KB of OIDC claims plus a base64url `ML-DSA-44` signature (~3,227 chars) totals ~4.6 KB, so Chrome silently drops the `Set-Cookie` header and traps users in a login loop.",
      },
      {
        title: "Deterministic vs. Hedged Signing Side Channels",
        detail:
          "FIPS 204 supports both hedged (randomized) and deterministic signing. Hedged mode (mixing fresh OS CSPRNG entropy into signing) is the recommended default to harden implementations against fault injection and power/timing side-channel attacks.",
        example:
          "Running `ML-DSA` in deterministic mode on an embedded MCU lets an attacker inject a voltage glitch across two identical signatures to extract secret lattice vectors; hedged mode mixes 32 bytes of fresh OS entropy per sign.",
      },
    ],
    edgeCases: [
      {
        title: "SLH-DSA Signing Latency Starving Online Servers",
        scenario:
          "A developer deploys SLH-DSA-SHA2-128s for live ACME/short-lived certificate issuance; signing takes tens to hundreds of milliseconds per call on CPU, exhausting worker pools under load.",
        mitigation:
          "Reserve SLH-DSA ('s' or 'f') for offline roots, firmware releases, and rare root-key ceremonies; use ML-DSA-65 for online certificate authorities and high-throughput signing.",
        example:
          "Issuing short-lived mTLS leaf certs online with `SLH-DSA-SHA2-128s` (~400 ms CPU per sign) caps an 8-core CA at ~20 certs/sec, causing a burst of pod restarts to queue up and time out.",
      },
      {
        title: "Context String Collision Between Protocols",
        scenario:
          "The same ML-DSA key signs both software manifests and administrative API approvals without domain-separation context strings, allowing cross-protocol signature replay if message formats overlap.",
        mitigation:
          "Always supply explicit FIPS 204/205 context strings (ctx <= 255 bytes, e.g., b'corp-firmware-v1' vs. b'corp-release-attestation-v1') so signatures are cryptographically bound to one domain.",
        example:
          "Reusing one `ML-DSA-65` key without `ctx` lets a signed JSON release blob replay as an admin approval payload across services; binding `ctx=b\"release-v1\"` vs. `ctx=b\"approval-v1\"` isolates them.",
      },
      {
        title: "Proxy Header Size Limits Rejecting ML-DSA Bearer Tokens",
        scenario:
          "An Nginx or Envoy ingress enforces a default 4 KB or 8 KB `large_client_header_buffers` limit; adding an `ML-DSA-65` or `ML-DSA-87` (4,627-byte) token alongside cookies triggers HTTP `400`/`431` Request Header Fields Too Large.",
        mitigation:
          "Benchmark total `Authorization` header + cookie budgets in staging, prefer opaque reference tokens at the browser edge, and tune proxy header buffer limits before enabling PQC JWTs.",
        example:
          "An `ML-DSA-87` signature (4,627 bytes -> ~6,170 base64url chars) in `Authorization: Bearer ...` plus 2.5 KB of cookies exceeds Nginx's default 8 KB `large_client_header_buffers` limit and returns HTTP `431`.",
      },
    ],
    detection: [
      {
        source: "Ingress / reverse proxy error logs",
        signal:
          "Spike in HTTP `400`/`431` (`Request Header Fields Too Large`) responses or truncated cookie errors after deploying ML-DSA tokens or large PQC certificate chains.",
        example:
          "Nginx logs `client sent too large header line` with HTTP `400`/`431` on `/api/v2/*` immediately after switching service JWTs from `ES256` to `ML-DSA-65`.",
      },
      {
        source: "CA / HSM signing audit logs",
        signal:
          "Alerts on missing or mismatched FIPS 204/205 context strings (`ctx`), unexpected Pure vs. Pre-Hash mode switches, or SLH-DSA signing latency spikes saturating online workers.",
        example:
          "HSM audit logs record `alg=\"SLH-DSA-SHA2-128s\" latency_ms=480 queue_depth=140` on an online CA or `verify_failed reason=\"ctx_mismatch\" expected=\"corp-firmware-root-v1\"`.",
      },
      {
        source: "Firmware / artifact verification telemetry",
        signal:
          "Signature verification failures at boot or deployment gates, or policy drift alerts when long-lived trust anchors still enroll classical RSA/ECDSA keys past NIST IR 8547 milestones.",
        example:
          "Secure-boot telemetry emits `image_sig_verify_failed alg=\"ML-DSA-65\"` or CBOM policy flags `root_ca_alg=\"RSA-2048\" notAfter=\"2038-01-01\"` violating `NIST IR 8547`.",
      },
    ],
    handsOnPractice: {
      labIdea:
        "Use OpenSSL 3.5+ (or `liboqs-python`) in a local lab to generate `ML-DSA-65` and `SLH-DSA-SHA2-128s` keypairs, benchmark signing/verification latency and signature sizes across 100 iterations, and sign a test release manifest with an explicit context string.",
      tools: [
        "OpenSSL 3.5+",
        "liboqs / liboqs-python",
        "Sigstore Cosign (PQC experimental/plugin)",
        "Python timeit",
      ],
      verificationSteps: [
        "Generate an `ML-DSA-65` and `SLH-DSA-SHA2-128s` keypair and confirm public key and signature byte lengths match FIPS 204/205 tables.",
        "Measure average sign vs. verify latency over 100 runs and verify `SLH-DSA` signing is orders of magnitude slower than `ML-DSA` while verification remains fast.",
        "Sign a file with a specific context string (e.g., `prod-firmware-v1`) and confirm verification fails if a different context string is supplied.",
        "Base64url-encode an `ML-DSA-44` signed JWT with realistic claims and confirm its total byte length approaches or exceeds a 4 KB browser cookie budget while fitting within an 8 KB `Authorization` header.",
      ],
    },
    relatedIds: [96, 95, 89, 92],
  },
];
