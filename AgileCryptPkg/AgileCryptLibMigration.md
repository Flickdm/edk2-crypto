# AgileCryptLib migration map

[AgileCryptLib.h](Include/Library/AgileCryptLib.h) defines a draft AgileCryptPkg
library class independent of how the implementation is delivered.
[BaseCryptLib.h](../CryptoPkg/Include/Library/BaseCryptLib.h) and the stock OpenSSL library
remain available for legacy consumers. Nothing in this map has been migrated
yet. The examples come from the stock edk2
[consumer tree at `09876a7a36`](https://github.com/tianocore/edk2/tree/09876a7a36445b4ee292264c069fb64ec8590a70).

## Deployment models

Both planned models use the same `AgileCryptLib` calls. The platform selects
the library instance in its DSC.

- **Source (submodule):** Pin edk2-crypto as a submodule and build the
  OpenSSL-backed CryptoPkg instance from source. Validate the implementation
  with host-based unit tests before integrating OneCrypto.
- **Binary (recommended):** Link that same implementation into OneCryptoBin.
  Firmware callers use `AgileCryptLibOnOneCrypto` to reach the binary through
  the later OneCrypto v2 protocol. This header does not define that ABI.

The [source prototype](../CryptoPkg/Library/AgileCryptLib/Readme.md) supports hash operations
and CMS and Authenticode verification in host tests. It does not provide a
production library instance, add OneCrypto, or change existing firmware
library bindings.

## Inspecting the provider

Because the implementation is opaque, callers can query it:

- `AgileCryptGetProviderVersionString` returns a diagnostic identification
  string. Do not base policy on it.
- `AgileCryptGetOperations` returns an `AGILE_CRYPT_OP_*` bitmask of available
  operations. A set bit does not mean every algorithm or signature profile is
  accepted, and individual calls can still return `EFI_UNSUPPORTED`.
- `AgileCryptGetOperationCapabilities` returns the OID set for one operation.
  The OIDs are unordered and do not describe combinations of algorithms or
  replace platform policy.
- `AgileCryptGetHashAlgorithms` enumerates the hash GUIDs accepted by the hash
  APIs, using `EFI_BUFFER_TOO_SMALL` sizing.

Use these to fail early or report diagnostics, not in place of platform policy.
For Authenticode, use `AgileCryptAuthenticodeVerify`: it validates the image
digest before invoking CMS verification. `AgileCryptCmsGetCertificateByTbsDigest`
resolves certificate-hash database entries to embedded certificates; the
returned certificate still must be verified against the supplied trust anchor.

## Reading the migration map

A **call change** keeps the existing format or protocol. A **format change**
requires agreement between whoever produces the artifact and whoever consumes
it. A **gap** means the draft cannot yet preserve the caller's behavior.

## Signatures and certificates

| Legacy calls or workflow | Proposed replacement | Migration boundary |
| --- | --- | --- |
| `Pkcs7Verify` on CMS-compatible SignedData, e.g. [PKCS#7 FMP capsule authentication](https://github.com/tianocore/edk2/blob/09876a7a36445b4ee292264c069fb64ec8590a70/SecurityPkg/Library/FmpAuthenticationLibPkcs7/FmpAuthenticationLibPkcs7.c#L96) | `AgileCryptCmsVerify` | Call change for supported inputs. Pass the same signed bytes and trust anchors. Check accepted encodings, signer counts, and trust behavior before switching. |
| `Pkcs7GetSigners` / `Pkcs7FreeSigners` | `AgileCryptCmsVerify` with `SignerChain`, then `AgileCryptFreeCertificateChain` | Call change **after** trust anchors are known. Gap for callers that inspect embedded certificates first to choose trust, such as parts of [authenticated-variable verification](https://github.com/tianocore/edk2/blob/09876a7a36445b4ee292264c069fb64ec8590a70/SecurityPkg/Library/AuthVariableLib/AuthService.c#L2265). A verified chain is not a list of certificates claimed by the message. |
| `Pkcs7GetAttachedContent` | `AgileCryptCmsVerify` with `AttachedContent`, then `AgileCryptFree` | Call change for consumers that need verified attached content. The draft intentionally doesn't return unverified content. |
| `RsaNew` / `RsaSetKey` / `RsaPkcs1Verify` / `RsaFree` on a raw RSA-2048/SHA-256 signature, as in [RSA FMP capsules](https://github.com/tianocore/edk2/blob/09876a7a36445b4ee292264c069fb64ec8590a70/SecurityPkg/Library/FmpAuthenticationLibRsa2048Sha256/FmpAuthenticationLibRsa2048Sha256.c#L226) and [PEI](https://github.com/tianocore/edk2/blob/09876a7a36445b4ee292264c069fb64ec8590a70/SecurityPkg/Library/PeiRsa2048Sha256GuidedSectionExtractLib/PeiRsa2048Sha256GuidedSectionExtractLib.c#L344)/[DXE](https://github.com/tianocore/edk2/blob/09876a7a36445b4ee292264c069fb64ec8590a70/SecurityPkg/Library/DxeRsa2048Sha256GuidedSectionExtractLib/DxeRsa2048Sha256GuidedSectionExtractLib.c#L360) guided sections | CMS SignedData and `AgileCryptCmsVerify` | Format change. Keep the existing RSA format on the legacy path. Adopt a CMS format supported by both sides or define a new version/type; preserve the data and metadata the signature binds. Never retry under a weaker policy after a CMS verification failure. |
| Hard-coded Authenticode image-digest OID table and `AuthenticodeVerify` | `AgileCryptAuthenticodeGetHashAlgorithm`, hash the PE image with that algorithm, then `AgileCryptAuthenticodeVerify` | Call change for [image verification](https://github.com/tianocore/edk2/blob/09876a7a36445b4ee292264c069fb64ec8590a70/SecurityPkg/Library/DxeImageVerificationLib/DxeImageVerificationLib.c#L1659). Keep PE image hashing rules and Secure Boot `db`/`dbx` decisions; the optional verified chain is available for revocation checks. The extracted algorithm alone does not authenticate the image. |
| `ImageTimestampVerify` | `AgileCryptAuthenticodeVerifyTimestamp` | Call change. Supply timestamp-authority anchors and keep the caller's time-based revocation decision. |
| `X509GetTBSCert` followed by a hash | `AgileCryptX509GetTbsDigest` | Call change. Preserve the hash chosen by the revocation record or certificate database and verify that the digest bytes match. |
| `X509GetCommonName` | `AgileCryptX509GetCommonName` | Call change where a caller needs the same subject field, such as Secure Boot configuration or authenticated-variable bookkeeping. |
| `RsaGetPublicKeyFromX509` used only to test whether a certificate key is usable | `AgileCryptX509CheckPublicKey` | Call change for provider support checks, not a trust or strength check. [Secure Boot enrollment](https://github.com/tianocore/edk2/blob/09876a7a36445b4ee292264c069fb64ec8590a70/SecurityPkg/VariableAuthenticated/SecureBootConfigDxe/SecureBootConfigImpl.c#L368) also uses `RsaGetKey` to enforce an RSA modulus minimum; that needs an equivalent strength policy before migrating. |
| `Pkcs7Sign` | No replacement in the draft | Keep signing in the artifact producer unless a firmware signing consumer is identified. A verification migration does not require a signing API in firmware. |

The current CMS draft accepts exactly one signer, has no per-call algorithm
allow-list, and does not check certificate validity periods or key-usage
purposes. Audit those differences against each feature's policy. In particular,
[Pkcs7VerifyDxe](https://github.com/tianocore/edk2/blob/09876a7a36445b4ee292264c069fb64ec8590a70/SecurityPkg/Pkcs7Verify/Pkcs7VerifyDxe/Pkcs7VerifyDxe.c#L1216) and authenticated variables are not global
search-and-replace migrations: preserve their trust, revocation, and format
handling at the call site.

## Encryption

| Legacy calls or workflow | Proposed replacement | Migration boundary |
| --- | --- | --- |
| `Pkcs7Encrypt`, `Pkcs1v2Encrypt` / `Pkcs1v2Decrypt`, `RsaOaepEncrypt` / `RsaOaepDecrypt`, or a custom public-key encryption envelope | `AgileCryptCmsEncrypt` / `AgileCryptCmsDecrypt` | Format change unless both ends already support the same CMS profile. The encryption draft produces CMS AuthEnvelopedData; raw ciphertext is not a CMS message. Agree on recipient credentials, permitted algorithms, message format, and downgrade behavior. |
| `AeadAesGcmEncrypt` / `AeadAesGcmDecrypt` inside a protocol that already owns the key and wire format | `AgileCryptAeadEncrypt` / `AgileCryptAeadDecrypt` with the corresponding AES-GCM GUID | Call change if key, nonce, tag, and associated-data semantics match. A GUID-selected primitive does not make a fixed-suite protocol agile; do not wrap its packets in CMS unilaterally. |

The stock call-site scan did not identify an outside-CryptoPkg firmware
consumer of the standalone `Pkcs7Encrypt`, `Pkcs1v2*`, or `RsaOaep*` APIs.
The CMS envelope is the proposed route for such features, not a claim that a
stock consumer already uses it. The decrypt draft also accepts unauthenticated
EnvelopedData; successful decryption of that format is not proof of integrity
or sender identity.

## Digests, MACs, key derivation, and randomness

| Legacy calls or workflow | Proposed replacement | Migration boundary |
| --- | --- | --- |
| `Sha*HashAll` / `HashApiHashAll` | `AgileCryptHashAll` | Call change. Pass the existing algorithm's GUID and preserve the digest used in the artifact or measurement. |
| `Sha*` / `Sm3*` / `HashApi*` streaming calls | `GetContextSize` + allocation + `Init` → `AgileCryptHashNew`; `Duplicate` → `AgileCryptHashDuplicate`; `Update` → `AgileCryptHashUpdate`; `Final` → `AgileCryptHashFinal`; caller cleanup → `AgileCryptHashFree` | Call change. The provider owns the opaque context; `AgileCryptHashGetDigestSize` sizes the digest, **not** the context. For TCG/TPM, keep the algorithm bound to the PCR bank and event format. |
| `HmacSha*New` / `SetKey` / `Duplicate` / `Update` / `Final` / `Free` / `All` | `AgileCryptHmacNew` with the hash GUID and key; `AgileCryptHmacDuplicate`, `AgileCryptHmacUpdate`, `AgileCryptHmacFinal`, and `AgileCryptHmacFree` | Call change. Start a fresh context to change keys. For a one-shot MAC, use new/update/final/free; there is no `HmacAll` function in the draft. |
| `HkdfSha*ExtractAndExpand` | `AgileCryptHkdf` with the same hash GUID, salt, info, and output size | Call change when the protocol needs extract-and-expand. Gap for callers that need standalone `Extract` or `Expand` (e.g. a staged key schedule). |
| `Pkcs5HashPassword` in PBKDF2 use | `AgileCryptPbkdf2` with the matching underlying HMAC hash and parameters | Call change for equivalent PBKDF2 profiles. |
| [HddPasswordDxe](https://github.com/tianocore/edk2/blob/09876a7a36445b4ee292264c069fb64ec8590a70/SecurityPkg/HddPassword/HddPasswordDxe.c#L585) salted SHA-256 password records | `AgileCryptPbkdf2` for a new password-record format | Format change, not a hash substitution. Existing records need a version and an explicit compatibility or upgrade path. |
| `RandomSeed` / `RandomBytes` | `AgileCryptGetRandomBytes` | Call change for consumers that only need random bytes. Seeding moves to the provider; entropy availability must be confirmed in each consuming firmware phase. |

Reuse existing MdePkg hash GUIDs where defined. The draft
[AgileCryptAlgorithm.h](Include/Guid/AgileCryptAlgorithm.h) supplies IDs for
SM3 and AES-128/256-GCM. Algorithm IDs select an operation's implementation;
they do not by themselves renegotiate a protocol or change a stored format.

## Usage examples

These sketches show the calling pattern for each operation family. They omit
logging and feature-specific policy. They illustrate the draft interface and
do not imply that a library instance implements every operation.

### Hash a buffer in one call

Before:

```c
UINT8  Digest[SHA256_DIGEST_SIZE];

if (!Sha256HashAll (Data, DataSize, Digest)) {
  return EFI_DEVICE_ERROR;
}
```

After — the algorithm is a parameter, so a SHA-384 or SHA-512 caller differs
only in the GUID:

```c
EFI_STATUS
HashBuffer (
  IN  CONST EFI_GUID  *HashAlgorithm,
  IN  CONST VOID      *Data,
  IN  UINTN           DataSize,
  OUT UINT8           *Digest,
  IN OUT UINTN        *DigestSize
  )
{
  return AgileCryptHashAll (HashAlgorithm, Data, DataSize, Digest, DigestSize);
}
```

### Streaming hash

Replaces the `GetContextSize` → `AllocatePool` → `Init` → `Update` → `Final`
sequence. The provider owns the context.

```c
EFI_STATUS
HashTwoRegions (
  IN  CONST EFI_GUID  *HashAlgorithm,
  IN  CONST VOID      *Header,
  IN  UINTN           HeaderSize,
  IN  CONST VOID      *Body,
  IN  UINTN           BodySize,
  OUT UINT8           *Digest,
  IN OUT UINTN        *DigestSize
  )
{
  EFI_STATUS                Status;
  AGILE_CRYPT_HASH_CONTEXT  *Context;

  Status = AgileCryptHashNew (HashAlgorithm, &Context);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = AgileCryptHashUpdate (Context, Header, HeaderSize);
  if (!EFI_ERROR (Status)) {
    Status = AgileCryptHashUpdate (Context, Body, BodySize);
  }

  if (!EFI_ERROR (Status)) {
    Status = AgileCryptHashFinal (Context, Digest, DigestSize);
  }

  AgileCryptHashFree (Context);
  return Status;
}
```

To size the output buffer first, call `AgileCryptHashGetDigestSize`.

### Verify a CMS-signed payload (for example an FMP capsule)

Before, the result was a `BOOLEAN` and an unsupported algorithm looked the
same as a forged signature:

```c
if (!Pkcs7Verify (CertData, CertDataSize, TrustedCert, TrustedCertSize,
                  Content, ContentSize)) {
  return RETURN_SECURITY_VIOLATION;
}
```

After:

```c
EFI_STATUS
VerifySignedPayload (
  IN CONST VOID   *SignedData,
  IN UINTN        SignedDataSize,
  IN CONST VOID   *Content,
  IN UINTN        ContentSize,
  IN CONST UINT8  *TrustedCert,
  IN UINTN        TrustedCertSize
  )
{
  AGILE_CRYPT_CERTIFICATE     Anchor;
  AGILE_CRYPT_VERIFY_OPTIONS  Options;

  Anchor.Data = TrustedCert;
  Anchor.Size = TrustedCertSize;

  Options.Revision         = AGILE_CRYPT_VERIFY_OPTIONS_REVISION;
  Options.TrustAnchors     = &Anchor;
  Options.TrustAnchorCount = 1;

  //
  // EFI_UNSUPPORTED: the signer used an algorithm this provider lacks.
  // EFI_SECURITY_VIOLATION: the signature or trust check failed.
  // Both must be treated as rejection.
  //
  return AgileCryptCmsVerify (
           SignedData,
           SignedDataSize,
           Content,
           ContentSize,
           &Options,
           NULL,
           NULL,
           NULL
           );
}
```

### Verify attached CMS content and inspect the signer

Replaces `Pkcs7GetAttachedContent` plus `Pkcs7GetSigners`. Content and chain
are returned only after verification succeeds.

```c
EFI_STATUS
VerifyAttachedAndGetSignerName (
  IN  CONST VOID                        *SignedData,
  IN  UINTN                             SignedDataSize,
  IN  CONST AGILE_CRYPT_VERIFY_OPTIONS  *Options,
  OUT CHAR8                             *SignerName,
  IN OUT UINTN                          *SignerNameSize
  )
{
  EFI_STATUS                     Status;
  VOID                           *Content;
  UINTN                          ContentSize;
  AGILE_CRYPT_CERTIFICATE_CHAIN  *Chain;

  Status = AgileCryptCmsVerify (
             SignedData,
             SignedDataSize,
             NULL,
             0,
             Options,
             &Content,
             &ContentSize,
             &Chain
             );
  if (EFI_ERROR (Status)) {
    return Status;
  }

  //
  // Chain->Certificates[0] is the signer; the last entry is the trust anchor.
  //
  Status = AgileCryptX509GetCommonName (
             &Chain->Certificates[0],
             SignerName,
             SignerNameSize
             );

  //
  // ... consume Content / ContentSize ...
  //

  AgileCryptFree (Content);
  AgileCryptFreeCertificateChain (Chain);
  return Status;
}
```

### Verify an Authenticode-signed PE image

The signature names its digest algorithm; the caller hashes the image with it.
This replaces the hard-coded OID table in `DxeImageVerificationLib`.

```c
EFI_STATUS
HashPeImage (
  IN     CONST EFI_GUID  *HashAlgorithm,
  IN     CONST VOID      *Image,
  IN     UINTN           ImageSize,
  OUT    UINT8           *Digest,
  IN OUT UINTN           *DigestSize
  );

EFI_STATUS
VerifyImage (
  IN CONST VOID                        *Image,
  IN UINTN                             ImageSize,
  IN CONST VOID                        *AuthData,
  IN UINTN                             AuthDataSize,
  IN CONST AGILE_CRYPT_VERIFY_OPTIONS  *DbOptions
  )
{
  EFI_STATUS                     Status;
  EFI_GUID                       HashAlgorithm;
  UINT8                          ImageDigest[64];
  UINTN                          ImageDigestSize;
  AGILE_CRYPT_CERTIFICATE_CHAIN  *Chain;
  UINTN                          Index;

  Status = AgileCryptAuthenticodeGetHashAlgorithm (AuthData, AuthDataSize, &HashAlgorithm);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  ImageDigestSize = sizeof (ImageDigest);
  Status          = HashPeImage (&HashAlgorithm, Image, ImageSize, ImageDigest, &ImageDigestSize);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = AgileCryptAuthenticodeVerify (
             AuthData,
             AuthDataSize,
             ImageDigest,
             ImageDigestSize,
             DbOptions,
             &Chain
             );
  if (EFI_ERROR (Status)) {
    return Status;
  }

  //
  // dbx stays the caller's decision: check each certificate in the verified
  // chain, for example by TBS digest (see the next example).
  //
  for (Index = 0; Index < Chain->CertificateCount; Index++) {
    // IsCertificateRevoked (&Chain->Certificates[Index]) ...
  }

  AgileCryptFreeCertificateChain (Chain);
  return Status;
}
```

`HashPeImage` is the caller's existing PE hashing routine, switched to the
streaming hash API above. If a timestamp must be honored for a revoked
certificate, call `AgileCryptAuthenticodeVerifyTimestamp` with the
timestamp-authority anchors and compare the returned `EFI_TIME` with the
revocation time.

### Match a certificate against an `EFI_CERT_X509_SHA*` dbx entry

```c
BOOLEAN
TbsDigestMatches (
  IN CONST AGILE_CRYPT_CERTIFICATE  *Certificate,
  IN CONST EFI_GUID                 *HashAlgorithm,
  IN CONST UINT8                    *RevokedDigest,
  IN UINTN                          RevokedDigestSize
  )
{
  UINT8  Digest[64];
  UINTN  DigestSize;

  DigestSize = sizeof (Digest);
  if (EFI_ERROR (AgileCryptX509GetTbsDigest (Certificate, HashAlgorithm, Digest, &DigestSize))) {
    return FALSE;
  }

  return (DigestSize == RevokedDigestSize) &&
         (CompareMem (Digest, RevokedDigest, DigestSize) == 0);
}
```

A `FALSE` from a failed digest means "no match"; a caller that must fail closed
should propagate the error instead.

### Check a certificate before enrolling it

Replaces calling `RsaGetPublicKeyFromX509` only to see whether parsing
succeeds:

```c
EFI_STATUS
CheckEnrollableCertificate (
  IN CONST UINT8  *CertData,
  IN UINTN        CertSize
  )
{
  AGILE_CRYPT_CERTIFICATE  Certificate;

  Certificate.Data = CertData;
  Certificate.Size = CertSize;

  //
  // EFI_UNSUPPORTED means the provider cannot verify with this key type.
  // Any minimum-strength policy is still the caller's responsibility.
  //
  return AgileCryptX509CheckPublicKey (&Certificate);
}
```

### Encrypt to a recipient certificate and decrypt

Replaces direct RSA-OAEP or ECDH-based encryption. The recipient's key type
(RSA, EC, or ML-KEM) selects how the content key is wrapped.

```c
EFI_STATUS
SealForRecipient (
  IN  CONST AGILE_CRYPT_CERTIFICATE  *Recipient,
  IN  CONST VOID                     *Secret,
  IN  UINTN                          SecretSize,
  OUT VOID                           **Envelope,
  OUT UINTN                          *EnvelopeSize
  )
{
  //
  // NULL content encryption selects the provider default. The caller
  // releases *Envelope with AgileCryptFree.
  //
  return AgileCryptCmsEncrypt (Recipient, 1, NULL, Secret, SecretSize, Envelope, EnvelopeSize);
}

EFI_STATUS
OpenAsRecipient (
  IN  CONST VOID                     *Envelope,
  IN  UINTN                          EnvelopeSize,
  IN  CONST AGILE_CRYPT_CERTIFICATE  *Recipient,
  IN  CONST VOID                     *Pkcs8PrivateKey,
  IN  UINTN                          Pkcs8PrivateKeySize,
  OUT VOID                           **Secret,
  OUT UINTN                          *SecretSize
  )
{
  return AgileCryptCmsDecrypt (
           Envelope,
           EnvelopeSize,
           Recipient,
           Pkcs8PrivateKey,
           Pkcs8PrivateKeySize,
           Secret,
           SecretSize
           );
}
```

### HMAC

```c
EFI_STATUS
ComputeMac (
  IN     CONST EFI_GUID  *HashAlgorithm,
  IN     CONST VOID      *Key,
  IN     UINTN           KeySize,
  IN     CONST VOID      *Data,
  IN     UINTN           DataSize,
  OUT    UINT8           *Mac,
  IN OUT UINTN           *MacSize
  )
{
  EFI_STATUS                Status;
  AGILE_CRYPT_HMAC_CONTEXT  *Context;

  Status = AgileCryptHmacNew (HashAlgorithm, Key, KeySize, &Context);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = AgileCryptHmacUpdate (Context, Data, DataSize);
  if (!EFI_ERROR (Status)) {
    Status = AgileCryptHmacFinal (Context, Mac, MacSize);
  }

  AgileCryptHmacFree (Context);
  return Status;
}
```

### HKDF and AEAD

```c
EFI_STATUS
DeriveKeyAndEncrypt (
  IN  CONST VOID  *SharedSecret,
  IN  UINTN       SharedSecretSize,
  IN  CONST VOID  *Nonce,
  IN  CONST VOID  *Plaintext,
  IN  UINTN       PlaintextSize,
  OUT VOID        *Ciphertext,
  OUT UINT8       *Tag
  )
{
  EFI_STATUS   Status;
  UINT8        Key[32];
  CONST CHAR8  Info[] = "example-key";

  Status = AgileCryptHkdf (
             &gEfiHashAlgorithmSha384Guid,
             SharedSecret,
             SharedSecretSize,
             NULL,
             0,
             Info,
             sizeof (Info) - 1,
             Key,
             sizeof (Key)
             );
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = AgileCryptAeadEncrypt (
             &gAgileCryptAeadAlgorithmAes256GcmGuid,
             Key,
             sizeof (Key),
             Nonce,
             12,
             NULL,
             0,
             Plaintext,
             PlaintextSize,
             Ciphertext,
             Tag,
             16
             );

  ZeroMem (Key, sizeof (Key));
  return Status;
}
```

`AgileCryptAeadDecrypt` takes the same parameters plus the received tag and
returns `EFI_SECURITY_VIOLATION`, writing no plaintext, if the tag does not
verify.

### Password verifier with PBKDF2

```c
#define PASSWORD_SALT_SIZE    32
#define PASSWORD_ITERATIONS   600000
#define PASSWORD_HASH_SIZE    64

EFI_STATUS
CreatePasswordRecord (
  IN  CONST CHAR8  *Password,
  IN  UINTN        PasswordSize,
  OUT UINT8        Salt[PASSWORD_SALT_SIZE],
  OUT UINT8        Verifier[PASSWORD_HASH_SIZE]
  )
{
  EFI_STATUS  Status;

  Status = AgileCryptGetRandomBytes (Salt, PASSWORD_SALT_SIZE);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  return AgileCryptPbkdf2 (
           &gEfiHashAlgorithmSha512Guid,
           Password,
           PasswordSize,
           Salt,
           PASSWORD_SALT_SIZE,
           PASSWORD_ITERATIONS,
           Verifier,
           PASSWORD_HASH_SIZE
           );
}
```

Store the hash algorithm and iteration count with the record so existing
verifiers can be checked and upgraded later. The iteration count shown is
illustrative, not a recommendation for a particular platform.

## Remain on the current interface

| Consumer | Why CMS or another draft API is not a drop-in replacement |
| --- | --- |
| [SPDM crypto adapter](https://github.com/tianocore/edk2/blob/09876a7a36445b4ee292264c069fb64ec8590a70/SecurityPkg/DeviceSecurity/OsStub/CryptlibWrapper/CryptlibWrapper.c) | Signatures, key exchange, and key scheduling follow SPDM's negotiated suites and transcript format. Moving its raw RSA/ECDSA calls to CMS would change the wire format. Keep the existing adapter until a compatible migration is designed. |
| [Arm CCA Boot Sync](https://github.com/tianocore/edk2/blob/09876a7a36445b4ee292264c069fb64ec8590a70/ArmVirtPkg/Library/ArmCcaBootSyncCryptoLib/ArmCcaBootSyncCryptoLib.c) | ECDH establishes a shared secret for a protocol-specific HKDF/AEAD flow. HKDF or AEAD calls could migrate individually without changing the format, but CMS is not a replacement for that key-exchange protocol. |
| [TPM reference implementation](https://github.com/tianocore/edk2/blob/09876a7a36445b4ee292264c069fb64ec8590a70/TcgTpmPkg/Library/TpmLib/Ossl/BnToOsslMath.c) | Bignum and EC point arithmetic implement TPM operations internally. They are not feature-level cryptographic operations and are not exposed by the agile header. |
| [TLS driver](https://github.com/tianocore/edk2/blob/09876a7a36445b4ee292264c069fb64ec8590a70/NetworkPkg/TlsDxe/TlsDxe.inf) | TLS already negotiates algorithms and keeps using `TlsLib`, not CMS or `AgileCryptLib`. |
