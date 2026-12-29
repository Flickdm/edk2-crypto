/** @file
  Algorithm-agile cryptographic operations.

  AgileCryptLib is the crypto-agile replacement for BaseCryptLib. Callers name
  an algorithm by GUID, or pass self-describing data (CMS, Authenticode, X.509)
  that carries its own algorithm identifiers. No function is specific to RSA,
  ECDSA, ML-DSA, or any other signature or key-establishment scheme, so adding
  an algorithm to the provider does not change this interface or its callers.

  This header defines a library class, not a binary protocol ABI. Platforms
  select a library instance at build time. Callers use the same interface
  whether that instance implements the operations or forwards them to a
  binary provider.

  BaseCryptLib remains the legacy interface. Formats that hard-code an
  algorithm, such as EFI_CERT_TYPE_RSA2048_SHA256_GUID, stay on BaseCryptLib;
  the agile replacement is a CMS-signed format verified with AgileCryptCmsVerify.

  Conventions:
  - All library instances supply all entry points. For an unavailable
    operation, status-returning calls return EFI_UNSUPPORTED, set allocated
    output pointers to NULL and output lengths to zero, and do not modify
    caller-owned data buffers. Freeing a NULL context is always safe.
  - EFI_UNSUPPORTED means the algorithm or encoding is not supported by this
    implementation. It is never used for a failed verification.
  - EFI_SECURITY_VIOLATION means a signature, MAC tag, or trust check failed.
  - Contexts are opaque and allocated by the library. Callers never size them.
  - Buffers returned through a double pointer are allocated by the library
    and released with the matching AgileCryptFree* function.
  - A size parameter that is IN OUT is the buffer size on input and the
    required or written size on output. EFI_BUFFER_TOO_SMALL reports the
    required size.

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#ifndef AGILE_CRYPT_LIB_H_
#define AGILE_CRYPT_LIB_H_

#include <Uefi/UefiBaseType.h>

// =============================================================================
// Common types
// =============================================================================

///
/// A DER-encoded X.509 certificate.
///
typedef struct {
  CONST UINT8    *Data;
  UINTN          Size;
} AGILE_CRYPT_CERTIFICATE;

///
/// A certificate chain ordered from the signer certificate to the trust anchor.
/// Returned by verification functions and released with
/// AgileCryptFreeCertificateChain.
///
typedef struct {
  UINTN                      CertificateCount;
  AGILE_CRYPT_CERTIFICATE    Certificates[1];
} AGILE_CRYPT_CERTIFICATE_CHAIN;

#define AGILE_CRYPT_VERIFY_OPTIONS_REVISION  1

///
/// Trust policy for signature verification.
///
/// Fields may only be appended. A caller sets Revision to the value it was
/// built with, and an implementation treats fields beyond that revision as
/// absent.
///
typedef struct {
  UINT32                           Revision;
  ///
  /// Trusted certificates. A trust anchor need not be self-signed.
  /// Certificates embedded in the signed data are treated only as untrusted
  /// intermediates.
  ///
  CONST AGILE_CRYPT_CERTIFICATE    *TrustAnchors;
  UINTN                            TrustAnchorCount;
} AGILE_CRYPT_VERIFY_OPTIONS;

///
/// Opaque streaming hash context.
///
typedef struct _AGILE_CRYPT_HASH_CONTEXT AGILE_CRYPT_HASH_CONTEXT;

///
/// Opaque streaming HMAC context.
///
typedef struct _AGILE_CRYPT_HMAC_CONTEXT AGILE_CRYPT_HMAC_CONTEXT;

///
/// Opaque cache for certificate lookups within one immutable SignedData object.
///
typedef struct _AGILE_CRYPT_CERTIFICATE_CACHE AGILE_CRYPT_CERTIFICATE_CACHE;

// =============================================================================
// Provider information
// =============================================================================

#define AGILE_CRYPT_OP_HASH                           BIT0
#define AGILE_CRYPT_OP_HMAC                           BIT1
#define AGILE_CRYPT_OP_HKDF                           BIT2
#define AGILE_CRYPT_OP_PBKDF2                         BIT3
#define AGILE_CRYPT_OP_RANDOM                         BIT4
#define AGILE_CRYPT_OP_AEAD_ENCRYPT                   BIT5
#define AGILE_CRYPT_OP_AEAD_DECRYPT                   BIT6
#define AGILE_CRYPT_OP_CMS_VERIFY                     BIT7
#define AGILE_CRYPT_OP_CMS_ENCRYPT                    BIT8
#define AGILE_CRYPT_OP_CMS_DECRYPT                    BIT9
#define AGILE_CRYPT_OP_AUTHENTICODE_GET_HASH          BIT10
#define AGILE_CRYPT_OP_AUTHENTICODE_VERIFY            BIT11
#define AGILE_CRYPT_OP_AUTHENTICODE_VERIFY_TIMESTAMP  BIT12
#define AGILE_CRYPT_OP_X509_GET_TBS_DIGEST            BIT13
#define AGILE_CRYPT_OP_X509_GET_COMMON_NAME            BIT14
#define AGILE_CRYPT_OP_X509_CHECK_PUBLIC_KEY           BIT15

/**
  Copy the active provider's NUL-terminated ASCII identification and version.

  This string is for diagnostics, not capability or policy decisions.

  @param[out]    Buffer      Receives the string. NULL queries its size.
  @param[in,out] BufferSize  Input capacity and output size in bytes, including
                             the NUL terminator. Input is ignored if Buffer is NULL.

  @retval EFI_SUCCESS            The string was copied.
  @retval EFI_BUFFER_TOO_SMALL   Buffer is NULL or too small. The required
                                 size was returned; no bytes were copied.
  @retval EFI_INVALID_PARAMETER  BufferSize is NULL.
**/
EFI_STATUS
EFIAPI
AgileCryptGetProviderVersionString (
  OUT    CHAR8  *Buffer OPTIONAL,
  IN OUT UINTN  *BufferSize
  );

/**
  Report the operations available in the active AgileCryptLib instance.

  A set bit means the operation is available, not that it accepts every
  algorithm, profile, or input. This does not express platform policy.
  Callers must ignore bits they do not recognize.

  @param[out] Operations  Receives the AGILE_CRYPT_OP_* bitmask.

  @retval EFI_SUCCESS            The bitmask was returned.
  @retval EFI_INVALID_PARAMETER  Operations is NULL.
**/
EFI_STATUS
EFIAPI
AgileCryptGetOperations (
  OUT UINT64  *Operations
  );

///
/// Provider algorithm identifier returned by AgileCryptGetOperationCapabilities.
///
typedef struct {
  CONST CHAR8    *AlgorithmOid;
  UINTN          AlgorithmOidSize;
} AGILE_CRYPT_OP_CAPABILITY;

/**
  Enumerate the algorithm OIDs accepted by a supported operation.

  The result is allocated by the provider and released with AgileCryptFree.
  The OID order is unspecified. A set of OIDs describes the provider, not
  platform policy or combinations of multiple algorithms.

  @param[in]  Operation         One AGILE_CRYPT_OP_* value.
  @param[out] Capabilities      Receives the allocated capability array.
  @param[out] CapabilityCount   Receives the number of array entries.

  @retval EFI_SUCCESS            The array was returned; it may be empty.
  @retval EFI_INVALID_PARAMETER  A required pointer is NULL or Operation is
                                 not a single supported operation.
  @retval EFI_UNSUPPORTED        Operation does not have algorithm OIDs.
  @retval EFI_OUT_OF_RESOURCES   Allocation failed.
**/
EFI_STATUS
EFIAPI
AgileCryptGetOperationCapabilities (
  IN  UINT64                     Operation,
  OUT AGILE_CRYPT_OP_CAPABILITY  **Capabilities,
  OUT UINTN                      *CapabilityCount
  );

/**
  Enumerate the algorithms available to the streaming and one-shot hash APIs.

  The list is unordered and does not imply use by CMS or Authenticode, or
  approval by platform policy.

  @param[out]    Algorithms      Receives the hash GUIDs. NULL queries the count.
  @param[in,out] AlgorithmCount Input capacity and output count in GUIDs.
                                 Input is ignored if Algorithms is NULL.

  @retval EFI_SUCCESS            The GUIDs were returned, or none are available.
  @retval EFI_BUFFER_TOO_SMALL   GUIDs are available, but Algorithms is NULL or
                                 too small. The required count was returned.
  @retval EFI_INVALID_PARAMETER  AlgorithmCount is NULL.
**/
EFI_STATUS
EFIAPI
AgileCryptGetHashAlgorithms (
  OUT    EFI_GUID  *Algorithms OPTIONAL,
  IN OUT UINTN     *AlgorithmCount
  );

// =============================================================================
// Hash
//
// Replaces: Sha1*, Sha256*, Sha384*, Sha512*, Sm3*, HashApiLib, HashAllByGuid.
// Callers: TCG/TPM measurement and HashInstanceLib*, AuthVariableLib,
//          DxeImageVerificationLib, SecureBootConfigDxe, Pkcs7VerifyDxe,
//          FmpDxe, OvmfPkg/ArmVirtPkg blob verifiers, TdxMeasurementLib.
// =============================================================================

/**
  Get the digest size of a hash algorithm.

  @param[in]  HashAlgorithm  Hash algorithm GUID, such as
                             gEfiHashAlgorithmSha256Guid.
  @param[out] DigestSize     Digest size in bytes.

  @retval EFI_SUCCESS            DigestSize was returned.
  @retval EFI_INVALID_PARAMETER  HashAlgorithm or DigestSize is NULL.
  @retval EFI_UNSUPPORTED        HashAlgorithm is not supported.
**/
EFI_STATUS
EFIAPI
AgileCryptHashGetDigestSize (
  IN  CONST EFI_GUID  *HashAlgorithm,
  OUT UINTN           *DigestSize
  );

/**
  Start a streaming hash.

  @param[in]  HashAlgorithm  Hash algorithm GUID.
  @param[out] Context        Receives a new context. Release it with
                             AgileCryptHashFree.

  @retval EFI_SUCCESS            Context was created.
  @retval EFI_INVALID_PARAMETER  HashAlgorithm or Context is NULL.
  @retval EFI_UNSUPPORTED        HashAlgorithm is not supported.
  @retval EFI_OUT_OF_RESOURCES   Memory allocation failed.
**/
EFI_STATUS
EFIAPI
AgileCryptHashNew (
  IN  CONST EFI_GUID            *HashAlgorithm,
  OUT AGILE_CRYPT_HASH_CONTEXT  **Context
  );

/**
  Copy a streaming hash, for example to finalize an intermediate digest.

  @param[in]  Context     Context to copy.
  @param[out] NewContext  Receives the copy. Release it with
                          AgileCryptHashFree.

  @retval EFI_SUCCESS            The copy was created.
  @retval EFI_INVALID_PARAMETER  Context or NewContext is NULL.
  @retval EFI_OUT_OF_RESOURCES   Memory allocation failed.
**/
EFI_STATUS
EFIAPI
AgileCryptHashDuplicate (
  IN  CONST AGILE_CRYPT_HASH_CONTEXT  *Context,
  OUT AGILE_CRYPT_HASH_CONTEXT        **NewContext
  );

/**
  Add data to a streaming hash.

  @param[in, out] Context   Hash context.
  @param[in]      Data      Data to hash. May be NULL if DataSize is 0.
  @param[in]      DataSize  Size of Data in bytes.

  @retval EFI_SUCCESS            Data was added.
  @retval EFI_INVALID_PARAMETER  Context is NULL, Data is NULL and DataSize is
                                 not 0, or Context was already finalized.
  @retval EFI_DEVICE_ERROR       The provider failed.
**/
EFI_STATUS
EFIAPI
AgileCryptHashUpdate (
  IN OUT AGILE_CRYPT_HASH_CONTEXT  *Context,
  IN     CONST VOID                *Data      OPTIONAL,
  IN     UINTN                     DataSize
  );

/**
  Finish a streaming hash. Context cannot be updated afterwards.

  @param[in, out] Context     Hash context.
  @param[out]     Digest      Buffer that receives the digest.
  @param[in, out] DigestSize  Digest buffer size in, digest size out.

  @retval EFI_SUCCESS            The digest was written.
  @retval EFI_INVALID_PARAMETER  Context or DigestSize is NULL, Digest is NULL
                                 and *DigestSize is not 0, or Context was
                                 already finalized.
  @retval EFI_BUFFER_TOO_SMALL   *DigestSize is too small and was updated.
                                 Context is not finalized.
  @retval EFI_DEVICE_ERROR       The provider failed.
**/
EFI_STATUS
EFIAPI
AgileCryptHashFinal (
  IN OUT AGILE_CRYPT_HASH_CONTEXT  *Context,
  OUT    VOID                      *Digest      OPTIONAL,
  IN OUT UINTN                     *DigestSize
  );

/**
  Release a hash context. Context may be NULL.

  @param[in] Context  Hash context to release.
**/
VOID
EFIAPI
AgileCryptHashFree (
  IN AGILE_CRYPT_HASH_CONTEXT  *Context  OPTIONAL
  );

/**
  Hash a buffer in one call.

  @param[in]      HashAlgorithm  Hash algorithm GUID.
  @param[in]      Data           Data to hash. May be NULL if DataSize is 0.
  @param[in]      DataSize       Size of Data in bytes.
  @param[out]     Digest         Buffer that receives the digest.
  @param[in, out] DigestSize     Digest buffer size in, digest size out.

  @retval EFI_SUCCESS            The digest was written.
  @retval EFI_INVALID_PARAMETER  A required pointer is NULL.
  @retval EFI_UNSUPPORTED        HashAlgorithm is not supported.
  @retval EFI_BUFFER_TOO_SMALL   *DigestSize is too small and was updated.
  @retval EFI_DEVICE_ERROR       The provider failed.
**/
EFI_STATUS
EFIAPI
AgileCryptHashAll (
  IN     CONST EFI_GUID  *HashAlgorithm,
  IN     CONST VOID      *Data        OPTIONAL,
  IN     UINTN           DataSize,
  OUT    VOID            *Digest      OPTIONAL,
  IN OUT UINTN           *DigestSize
  );

// =============================================================================
// HMAC and key derivation
//
// Replaces: HmacSha256*, HmacSha384*, HkdfSha256*, HkdfSha384*, HkdfSha512*,
//           and salted single-pass password hashing.
// Callers: HddPasswordDxe (password verifier); available to protocol
//          integrations once their key schedule is algorithm-negotiated.
// =============================================================================

/**
  Start a streaming HMAC.

  @param[in]  HashAlgorithm  Underlying hash algorithm GUID.
  @param[in]  Key            HMAC key.
  @param[in]  KeySize        Size of Key in bytes.
  @param[out] Context        Receives a new context. Release it with
                             AgileCryptHmacFree.

  @retval EFI_SUCCESS            Context was created.
  @retval EFI_INVALID_PARAMETER  A required pointer is NULL.
  @retval EFI_UNSUPPORTED        HashAlgorithm is not supported.
  @retval EFI_OUT_OF_RESOURCES   Memory allocation failed.
**/
EFI_STATUS
EFIAPI
AgileCryptHmacNew (
  IN  CONST EFI_GUID            *HashAlgorithm,
  IN  CONST VOID                *Key,
  IN  UINTN                     KeySize,
  OUT AGILE_CRYPT_HMAC_CONTEXT  **Context
  );

/**
  Copy a streaming HMAC.

  @param[in]  Context     Context to copy.
  @param[out] NewContext  Receives the copy. Release it with
                          AgileCryptHmacFree.

  @retval EFI_SUCCESS            The copy was created.
  @retval EFI_INVALID_PARAMETER  Context or NewContext is NULL.
  @retval EFI_OUT_OF_RESOURCES   Memory allocation failed.
**/
EFI_STATUS
EFIAPI
AgileCryptHmacDuplicate (
  IN  CONST AGILE_CRYPT_HMAC_CONTEXT  *Context,
  OUT AGILE_CRYPT_HMAC_CONTEXT        **NewContext
  );

/**
  Add data to a streaming HMAC.

  @param[in, out] Context   HMAC context.
  @param[in]      Data      Data to authenticate. May be NULL if DataSize is 0.
  @param[in]      DataSize  Size of Data in bytes.

  @retval EFI_SUCCESS            Data was added.
  @retval EFI_INVALID_PARAMETER  Context is NULL, Data is NULL and DataSize is
                                 not 0, or Context was already finalized.
  @retval EFI_DEVICE_ERROR       The provider failed.
**/
EFI_STATUS
EFIAPI
AgileCryptHmacUpdate (
  IN OUT AGILE_CRYPT_HMAC_CONTEXT  *Context,
  IN     CONST VOID                *Data      OPTIONAL,
  IN     UINTN                     DataSize
  );

/**
  Finish a streaming HMAC. Context cannot be updated afterwards.

  @param[in, out] Context  HMAC context.
  @param[out]     Mac      Buffer that receives the MAC.
  @param[in, out] MacSize  Mac buffer size in, MAC size out.

  @retval EFI_SUCCESS            The MAC was written.
  @retval EFI_INVALID_PARAMETER  Context or MacSize is NULL, Mac is NULL and
                                 *MacSize is not 0, or Context was already
                                 finalized.
  @retval EFI_BUFFER_TOO_SMALL   *MacSize is too small and was updated.
                                 Context is not finalized.
  @retval EFI_DEVICE_ERROR       The provider failed.
**/
EFI_STATUS
EFIAPI
AgileCryptHmacFinal (
  IN OUT AGILE_CRYPT_HMAC_CONTEXT  *Context,
  OUT    VOID                      *Mac      OPTIONAL,
  IN OUT UINTN                     *MacSize
  );

/**
  Release an HMAC context and clear its key material. Context may be NULL.

  @param[in] Context  HMAC context to release.
**/
VOID
EFIAPI
AgileCryptHmacFree (
  IN AGILE_CRYPT_HMAC_CONTEXT  *Context  OPTIONAL
  );

/**
  Derive key material with HKDF (RFC 5869), extract and expand.

  @param[in]  HashAlgorithm  Underlying hash algorithm GUID.
  @param[in]  Ikm            Input keying material.
  @param[in]  IkmSize        Size of Ikm in bytes.
  @param[in]  Salt           Optional salt. May be NULL if SaltSize is 0.
  @param[in]  SaltSize       Size of Salt in bytes.
  @param[in]  Info           Optional context. May be NULL if InfoSize is 0.
  @param[in]  InfoSize       Size of Info in bytes.
  @param[out] Okm            Buffer that receives the output keying material.
  @param[in]  OkmSize        Number of bytes to derive.

  @retval EFI_SUCCESS            Okm was written.
  @retval EFI_INVALID_PARAMETER  A required pointer is NULL or OkmSize exceeds
                                 the HKDF limit for HashAlgorithm.
  @retval EFI_UNSUPPORTED        HashAlgorithm is not supported.
  @retval EFI_DEVICE_ERROR       The provider failed.
**/
EFI_STATUS
EFIAPI
AgileCryptHkdf (
  IN  CONST EFI_GUID  *HashAlgorithm,
  IN  CONST VOID      *Ikm,
  IN  UINTN           IkmSize,
  IN  CONST VOID      *Salt      OPTIONAL,
  IN  UINTN           SaltSize,
  IN  CONST VOID      *Info      OPTIONAL,
  IN  UINTN           InfoSize,
  OUT VOID            *Okm,
  IN  UINTN           OkmSize
  );

/**
  Derive a key from a password with PBKDF2 (RFC 8018).

  @param[in]  HashAlgorithm   Underlying hash algorithm GUID.
  @param[in]  Password        Password bytes.
  @param[in]  PasswordSize    Size of Password in bytes.
  @param[in]  Salt            Salt.
  @param[in]  SaltSize        Size of Salt in bytes.
  @param[in]  IterationCount  Iteration count. Must be at least 1.
  @param[out] DerivedKey      Buffer that receives the derived key.
  @param[in]  DerivedKeySize  Number of bytes to derive.

  @retval EFI_SUCCESS            DerivedKey was written.
  @retval EFI_INVALID_PARAMETER  A required pointer is NULL or IterationCount
                                 is 0.
  @retval EFI_UNSUPPORTED        HashAlgorithm is not supported.
  @retval EFI_DEVICE_ERROR       The provider failed.
**/
EFI_STATUS
EFIAPI
AgileCryptPbkdf2 (
  IN  CONST EFI_GUID  *HashAlgorithm,
  IN  CONST VOID      *Password,
  IN  UINTN           PasswordSize,
  IN  CONST VOID      *Salt,
  IN  UINTN           SaltSize,
  IN  UINTN           IterationCount,
  OUT VOID            *DerivedKey,
  IN  UINTN           DerivedKeySize
  );

// =============================================================================
// Random
//
// Replaces: RandomSeed, RandomBytes. Seeding is the provider's job.
// Callers: HddPasswordDxe.
// =============================================================================

/**
  Fill a buffer with cryptographically secure random bytes.

  @param[out] Buffer      Buffer that receives the random bytes.
  @param[in]  BufferSize  Number of bytes to generate.

  @retval EFI_SUCCESS            Buffer was filled.
  @retval EFI_INVALID_PARAMETER  Buffer is NULL and BufferSize is not 0.
  @retval EFI_NOT_READY          No entropy source is available.
  @retval EFI_DEVICE_ERROR       The provider failed.
**/
EFI_STATUS
EFIAPI
AgileCryptGetRandomBytes (
  OUT VOID   *Buffer,
  IN  UINTN  BufferSize
  );

// =============================================================================
// Authenticated encryption
//
// Replaces: AeadAesGcmEncrypt, AeadAesGcmDecrypt.
// =============================================================================

/**
  Encrypt and authenticate data with an AEAD algorithm.

  @param[in]      AeadAlgorithm  AEAD algorithm GUID, such as
                                 gAgileCryptAeadAlgorithmAes256GcmGuid.
  @param[in]      Key            Key.
  @param[in]      KeySize        Size of Key in bytes.
  @param[in]      Nonce          Nonce. Must be unique per Key.
  @param[in]      NonceSize      Size of Nonce in bytes.
  @param[in]      Aad            Additional authenticated data. May be NULL if
                                 AadSize is 0.
  @param[in]      AadSize        Size of Aad in bytes.
  @param[in]      Plaintext      Data to encrypt. May be NULL if
                                 PlaintextSize is 0.
  @param[in]      PlaintextSize  Size of Plaintext in bytes.
  @param[out]     Ciphertext     Buffer of PlaintextSize bytes that receives
                                 the ciphertext.
  @param[out]     Tag            Buffer that receives the authentication tag.
  @param[in]      TagSize        Tag length in bytes.

  @retval EFI_SUCCESS            Ciphertext and Tag were written.
  @retval EFI_INVALID_PARAMETER  A required pointer is NULL, or KeySize,
                                 NonceSize, or TagSize is invalid for
                                 AeadAlgorithm.
  @retval EFI_UNSUPPORTED        AeadAlgorithm is not supported.
  @retval EFI_DEVICE_ERROR       The provider failed.
**/
EFI_STATUS
EFIAPI
AgileCryptAeadEncrypt (
  IN  CONST EFI_GUID  *AeadAlgorithm,
  IN  CONST VOID      *Key,
  IN  UINTN           KeySize,
  IN  CONST VOID      *Nonce,
  IN  UINTN           NonceSize,
  IN  CONST VOID      *Aad            OPTIONAL,
  IN  UINTN           AadSize,
  IN  CONST VOID      *Plaintext      OPTIONAL,
  IN  UINTN           PlaintextSize,
  OUT VOID            *Ciphertext     OPTIONAL,
  OUT VOID            *Tag,
  IN  UINTN           TagSize
  );

/**
  Authenticate and decrypt data with an AEAD algorithm.

  Plaintext is written only if the tag verifies.

  @param[in]  AeadAlgorithm   AEAD algorithm GUID.
  @param[in]  Key             Key.
  @param[in]  KeySize         Size of Key in bytes.
  @param[in]  Nonce           Nonce.
  @param[in]  NonceSize       Size of Nonce in bytes.
  @param[in]  Aad             Additional authenticated data. May be NULL if
                              AadSize is 0.
  @param[in]  AadSize         Size of Aad in bytes.
  @param[in]  Ciphertext      Data to decrypt. May be NULL if
                              CiphertextSize is 0.
  @param[in]  CiphertextSize  Size of Ciphertext in bytes.
  @param[in]  Tag             Authentication tag.
  @param[in]  TagSize         Size of Tag in bytes.
  @param[out] Plaintext       Buffer of CiphertextSize bytes that receives the
                              plaintext.

  @retval EFI_SUCCESS             The tag verified and Plaintext was written.
  @retval EFI_INVALID_PARAMETER   A required pointer is NULL, or KeySize,
                                  NonceSize, or TagSize is invalid for
                                  AeadAlgorithm.
  @retval EFI_UNSUPPORTED         AeadAlgorithm is not supported.
  @retval EFI_SECURITY_VIOLATION  The tag did not verify.
  @retval EFI_DEVICE_ERROR        The provider failed.
**/
EFI_STATUS
EFIAPI
AgileCryptAeadDecrypt (
  IN  CONST EFI_GUID  *AeadAlgorithm,
  IN  CONST VOID      *Key,
  IN  UINTN           KeySize,
  IN  CONST VOID      *Nonce,
  IN  UINTN           NonceSize,
  IN  CONST VOID      *Aad             OPTIONAL,
  IN  UINTN           AadSize,
  IN  CONST VOID      *Ciphertext      OPTIONAL,
  IN  UINTN           CiphertextSize,
  IN  CONST VOID      *Tag,
  IN  UINTN           TagSize,
  OUT VOID            *Plaintext       OPTIONAL
  );

// =============================================================================
// CMS signed data
//
// Replaces: Pkcs7Verify, Pkcs7GetSigners, Pkcs7GetAttachedContent, and every
//           raw-signature format verified with RsaPkcs1Verify,
//           RsaPssVerify, or EcDsaVerify.
// Callers: AuthVariableLib (time-based authenticated variables),
//          FmpAuthenticationLibPkcs7, Pkcs7VerifyDxe. The RSA2048-SHA256 FMP
//          and guided-section formats migrate to CMS-signed formats instead
//          of gaining an agile raw-signature API.
// =============================================================================

/**
  Verify a CMS SignedData object.

  SignedData must contain exactly one SignerInfo. Its signature must verify
  and its certificate must chain to one of Options->TrustAnchors. The digest
  and signature algorithms are taken from SignedData. Certificate validity
  periods and key-usage purposes are not checked.

  @param[in]  SignedData          DER-encoded CMS or PKCS#7 ContentInfo of
                                  type SignedData, or bare PKCS#7 SignedData.
  @param[in]  SignedDataSize      Size of SignedData in bytes.
  @param[in]  DetachedContent     Signed content for a detached SignedData.
                                  Must be NULL for an attached SignedData.
  @param[in]  DetachedContentSize Size of DetachedContent in bytes.
  @param[in]  Options             Trust policy.
  @param[out] AttachedContent     Optional. For an attached SignedData,
                                  receives a copy of the signed content.
                                  Release it with AgileCryptFree. Set to NULL
                                  for a detached or empty SignedData.
  @param[out] AttachedContentSize Optional. Receives the size of
                                  *AttachedContent. Required if
                                  AttachedContent is not NULL.
  @param[out] SignerChain         Optional. Receives the verified chain from
                                  the signer to the trust anchor. Release it
                                  with AgileCryptFreeCertificateChain.

  @retval EFI_SUCCESS             The signer verified and chained to a trust
                                  anchor. Outputs are valid.
  @retval EFI_INVALID_PARAMETER   A required pointer is NULL, a size is 0,
                                  Options->Revision is 0, SignedData is not a
                                  SignedData, detached content was supplied
                                  for an attached SignedData or omitted for a
                                  detached one, or a trust anchor is not a
                                  valid DER certificate.
  @retval EFI_UNSUPPORTED         SignedData has more than one SignerInfo or
                                  uses an unsupported digest or signature
                                  algorithm.
  @retval EFI_SECURITY_VIOLATION  SignedData has no signer, the signature does
                                  not verify, or the signer does not chain to
                                  a trust anchor.
  @retval EFI_OUT_OF_RESOURCES    Memory allocation failed.

  All outputs are set to NULL and 0 on failure.
**/
EFI_STATUS
EFIAPI
AgileCryptCmsVerify (
  IN  CONST VOID                        *SignedData,
  IN  UINTN                             SignedDataSize,
  IN  CONST VOID                        *DetachedContent      OPTIONAL,
  IN  UINTN                             DetachedContentSize,
  IN  CONST AGILE_CRYPT_VERIFY_OPTIONS  *Options,
  OUT VOID                              **AttachedContent     OPTIONAL,
  OUT UINTN                             *AttachedContentSize  OPTIONAL,
  OUT AGILE_CRYPT_CERTIFICATE_CHAIN     **SignerChain         OPTIONAL
  );

/**
  Find an embedded certificate by the digest of its DER TBSCertificate.

  This supports X.509 hash entries in Secure Boot signature databases. It
  extracts certificates from SignedData but does not establish trust.

  @param[in]  SignedData       DER-encoded CMS or PKCS#7 SignedData.
  @param[in]  SignedDataSize   Size of SignedData in bytes.
  @param[in,out] Cache         Optional per-SignedData cache. Reuse it only
                               with the same immutable SignedData buffer.
  @param[in]  HashAlgorithm    Hash algorithm used by the database entry.
  @param[in]  TbsDigest        Expected TBSCertificate digest.
  @param[in]  TbsDigestSize    Size of TbsDigest.
  @param[out] Certificate      Receives the matching DER certificate. Release
                               Certificate->Data with AgileCryptFree.

  @retval EFI_SUCCESS            A matching certificate was found.
  @retval EFI_INVALID_PARAMETER  A required pointer is NULL or input is invalid.
  @retval EFI_NOT_FOUND          No embedded certificate matches TbsDigest.
  @retval EFI_UNSUPPORTED        HashAlgorithm is unsupported.
  @retval EFI_OUT_OF_RESOURCES   Allocation failed.
**/
EFI_STATUS
EFIAPI
AgileCryptCmsGetCertificateByTbsDigest (
  IN OUT AGILE_CRYPT_CERTIFICATE_CACHE  **Cache  OPTIONAL,
  IN  CONST VOID                   *SignedData,
  IN  UINTN                        SignedDataSize,
  IN  CONST EFI_GUID               *HashAlgorithm,
  IN  CONST VOID                   *TbsDigest,
  IN  UINTN                        TbsDigestSize,
  OUT AGILE_CRYPT_CERTIFICATE      *Certificate
  );

/**
  Release a cache created by AgileCryptCmsGetCertificateByTbsDigest.

  @param[in] Cache  Cache to release. NULL is allowed.
**/
VOID
EFIAPI
AgileCryptFreeCertificateCache (
  IN AGILE_CRYPT_CERTIFICATE_CACHE  *Cache  OPTIONAL
  );

// =============================================================================
// CMS enveloped data
//
// Replaces: Pkcs7Encrypt, Pkcs1v2Encrypt, Pkcs1v2Decrypt, RsaOaepEncrypt,
//           RsaOaepDecrypt, and ad-hoc ECDH-based encryption. The recipient
//           certificate's key type selects key transport, key agreement, or
//           KEM recipient information (RFC 5652, RFC 9629).
// =============================================================================

/**
  Encrypt content to one or more recipients as CMS.

  @param[in]  Recipients             Recipient certificates.
  @param[in]  RecipientCount         Number of entries in Recipients.
  @param[in]  ContentEncryption      Optional AEAD algorithm GUID for the
                                     content. NULL selects the provider
                                     default.
  @param[in]  Content                Content to encrypt.
  @param[in]  ContentSize            Size of Content in bytes.
  @param[out] EnvelopedData          Receives a DER-encoded CMS ContentInfo of
                                     type AuthEnvelopedData. Release it with
                                     AgileCryptFree.
  @param[out] EnvelopedDataSize      Receives the size of *EnvelopedData.

  @retval EFI_SUCCESS            *EnvelopedData was created.
  @retval EFI_INVALID_PARAMETER  A required pointer is NULL, RecipientCount is
                                 0, or a recipient is not a valid DER
                                 certificate.
  @retval EFI_UNSUPPORTED        A recipient key type or ContentEncryption is
                                 not supported.
  @retval EFI_OUT_OF_RESOURCES   Memory allocation failed.
  @retval EFI_DEVICE_ERROR       The provider failed.
**/
EFI_STATUS
EFIAPI
AgileCryptCmsEncrypt (
  IN  CONST AGILE_CRYPT_CERTIFICATE  *Recipients,
  IN  UINTN                          RecipientCount,
  IN  CONST EFI_GUID                 *ContentEncryption  OPTIONAL,
  IN  CONST VOID                     *Content,
  IN  UINTN                          ContentSize,
  OUT VOID                           **EnvelopedData,
  OUT UINTN                          *EnvelopedDataSize
  );

/**
  Decrypt CMS enveloped content for a recipient.

  @param[in]  EnvelopedData      DER-encoded CMS ContentInfo of type
                                 EnvelopedData or AuthEnvelopedData.
  @param[in]  EnvelopedDataSize  Size of EnvelopedData in bytes.
  @param[in]  Recipient          Recipient certificate, used to select the
                                 RecipientInfo.
  @param[in]  PrivateKey         DER-encoded PKCS#8 private key for Recipient.
  @param[in]  PrivateKeySize     Size of PrivateKey in bytes.
  @param[out] Content            Receives the decrypted content. Release it
                                 with AgileCryptFree.
  @param[out] ContentSize        Receives the size of *Content.

  @retval EFI_SUCCESS             *Content was created.
  @retval EFI_INVALID_PARAMETER   A required pointer is NULL or an input is
                                  not validly encoded.
  @retval EFI_NOT_FOUND           No RecipientInfo matches Recipient.
  @retval EFI_UNSUPPORTED         A key-management or content-encryption
                                  algorithm is not supported.
  @retval EFI_SECURITY_VIOLATION  Decryption or content authentication failed.
  @retval EFI_OUT_OF_RESOURCES    Memory allocation failed.
**/
EFI_STATUS
EFIAPI
AgileCryptCmsDecrypt (
  IN  CONST VOID                     *EnvelopedData,
  IN  UINTN                          EnvelopedDataSize,
  IN  CONST AGILE_CRYPT_CERTIFICATE  *Recipient,
  IN  CONST VOID                     *PrivateKey,
  IN  UINTN                          PrivateKeySize,
  OUT VOID                           **Content,
  OUT UINTN                          *ContentSize
  );

// =============================================================================
// Authenticode
//
// Replaces: AuthenticodeVerify, ImageTimestampVerify, Pkcs7GetSigners on
//           Authenticode data, and the hard-coded digest OID table in
//           DxeImageVerificationLib.
// Callers: DxeImageVerificationLib, Pkcs7VerifyDxe.
// =============================================================================

/**
  Get the hash algorithm an Authenticode signature uses for the image digest.

  The caller hashes the PE image with this algorithm, then calls
  AgileCryptAuthenticodeVerify.

  @param[in]  AuthData       Authenticode PKCS#7 SignedData from the image's
                             WIN_CERTIFICATE.
  @param[in]  AuthDataSize   Size of AuthData in bytes.
  @param[out] HashAlgorithm  Receives the hash algorithm GUID.

  @retval EFI_SUCCESS            HashAlgorithm was returned.
  @retval EFI_INVALID_PARAMETER  A required pointer is NULL or AuthData is not
                                 Authenticode SignedData.
  @retval EFI_UNSUPPORTED        The digest algorithm is not supported.
  @retval EFI_OUT_OF_RESOURCES   Memory allocation failed.
**/
EFI_STATUS
EFIAPI
AgileCryptAuthenticodeGetHashAlgorithm (
  IN  CONST VOID  *AuthData,
  IN  UINTN       AuthDataSize,
  OUT EFI_GUID    *HashAlgorithm
  );

/**
  Verify an Authenticode signature over an image digest.

  ImageHash must equal the digest in AuthData's SpcIndirectDataContent. The
  signer must verify and chain to one of Options->TrustAnchors. Revocation
  (dbx) and timestamp policy are the caller's responsibility.

  @param[in]  AuthData       Authenticode PKCS#7 SignedData.
  @param[in]  AuthDataSize   Size of AuthData in bytes.
  @param[in]  ImageHash      PE image digest computed with the algorithm from
                             AgileCryptAuthenticodeGetHashAlgorithm.
  @param[in]  ImageHashSize  Size of ImageHash in bytes.
  @param[in]  Options        Trust policy.
  @param[out] SignerChain    Optional. Receives the verified chain from the
                             signer to the trust anchor, for revocation
                             checks. Release it with
                             AgileCryptFreeCertificateChain.

  @retval EFI_SUCCESS             The signature verified, matched ImageHash,
                                  and chained to a trust anchor.
  @retval EFI_INVALID_PARAMETER   A required pointer is NULL or an input is
                                  not validly encoded.
  @retval EFI_UNSUPPORTED         An algorithm in AuthData is not supported.
  @retval EFI_SECURITY_VIOLATION  ImageHash does not match, the signature does
                                  not verify, or the signer does not chain to
                                  a trust anchor.
  @retval EFI_OUT_OF_RESOURCES    Memory allocation failed.
**/
EFI_STATUS
EFIAPI
AgileCryptAuthenticodeVerify (
  IN  CONST VOID                        *AuthData,
  IN  UINTN                             AuthDataSize,
  IN  CONST VOID                        *ImageHash,
  IN  UINTN                             ImageHashSize,
  IN  CONST AGILE_CRYPT_VERIFY_OPTIONS  *Options,
  OUT AGILE_CRYPT_CERTIFICATE_CHAIN     **SignerChain  OPTIONAL
  );

/**
  Verify an RFC 3161 countersignature on Authenticode data and return the
  signing time.

  @param[in]  AuthData      Authenticode PKCS#7 SignedData.
  @param[in]  AuthDataSize  Size of AuthData in bytes.
  @param[in]  Options       Trust policy for the timestamp authority.
  @param[out] SigningTime   Receives the timestamped signing time.

  @retval EFI_SUCCESS             The timestamp verified and chained to a
                                  trust anchor.
  @retval EFI_INVALID_PARAMETER   A required pointer is NULL or AuthData is
                                  not validly encoded.
  @retval EFI_NOT_FOUND           AuthData has no timestamp countersignature.
  @retval EFI_UNSUPPORTED         An algorithm in the timestamp is not
                                  supported.
  @retval EFI_SECURITY_VIOLATION  The timestamp did not verify or did not
                                  chain to a trust anchor.
  @retval EFI_OUT_OF_RESOURCES    Memory allocation failed.
**/
EFI_STATUS
EFIAPI
AgileCryptAuthenticodeVerifyTimestamp (
  IN  CONST VOID                        *AuthData,
  IN  UINTN                             AuthDataSize,
  IN  CONST AGILE_CRYPT_VERIFY_OPTIONS  *Options,
  OUT EFI_TIME                          *SigningTime
  );

// =============================================================================
// X.509
//
// Replaces: X509GetTBSCert followed by a fixed hash, X509GetCommonName, and
//           RsaGetPublicKeyFromX509 used only to check that a certificate's
//           key is usable.
// Callers: AuthVariableLib (certificate database), DxeImageVerificationLib
//          and Pkcs7VerifyDxe (dbx EFI_CERT_X509_SHA* revocation),
//          SecureBootConfigDxe, SecureBootVariableProvisionLib.
// =============================================================================

/**
  Hash the TBSCertificate of an X.509 certificate.

  @param[in]      Certificate    Certificate.
  @param[in]      HashAlgorithm  Hash algorithm GUID.
  @param[out]     Digest         Buffer that receives the digest.
  @param[in, out] DigestSize     Digest buffer size in, digest size out.

  @retval EFI_SUCCESS            The digest was written.
  @retval EFI_INVALID_PARAMETER  A required pointer is NULL or Certificate is
                                 not a valid DER certificate.
  @retval EFI_UNSUPPORTED        HashAlgorithm is not supported.
  @retval EFI_BUFFER_TOO_SMALL   *DigestSize is too small and was updated.
**/
EFI_STATUS
EFIAPI
AgileCryptX509GetTbsDigest (
  IN     CONST AGILE_CRYPT_CERTIFICATE  *Certificate,
  IN     CONST EFI_GUID                 *HashAlgorithm,
  OUT    VOID                           *Digest,
  IN OUT UINTN                          *DigestSize
  );

/**
  Get the subject common name of an X.509 certificate as a NUL-terminated
  ASCII string.

  @param[in]      Certificate     Certificate.
  @param[out]     CommonName      Buffer that receives the common name.
  @param[in, out] CommonNameSize  Buffer size in, size including the NUL
                                  terminator out.

  @retval EFI_SUCCESS            CommonName was written.
  @retval EFI_INVALID_PARAMETER  A required pointer is NULL or Certificate is
                                 not a valid DER certificate.
  @retval EFI_NOT_FOUND          The subject has no common name.
  @retval EFI_BUFFER_TOO_SMALL   *CommonNameSize is too small and was updated.
**/
EFI_STATUS
EFIAPI
AgileCryptX509GetCommonName (
  IN     CONST AGILE_CRYPT_CERTIFICATE  *Certificate,
  OUT    CHAR8                          *CommonName      OPTIONAL,
  IN OUT UINTN                          *CommonNameSize
  );

/**
  Check that an X.509 certificate parses and its public key can be used for
  signature verification by this implementation.

  Use this when enrolling a certificate as a trust anchor, instead of
  extracting an algorithm-specific key.

  @param[in] Certificate  Certificate.

  @retval EFI_SUCCESS            The certificate's key is supported.
  @retval EFI_INVALID_PARAMETER  Certificate is NULL or not a valid DER
                                 certificate.
  @retval EFI_UNSUPPORTED        The public key algorithm or parameters are not
                                 supported.
**/
EFI_STATUS
EFIAPI
AgileCryptX509CheckPublicKey (
  IN CONST AGILE_CRYPT_CERTIFICATE  *Certificate
  );

// =============================================================================
// Memory
// =============================================================================

/**
  Release a buffer returned by AgileCryptLib. Buffer may be NULL.

  @param[in] Buffer  Buffer to release.
**/
VOID
EFIAPI
AgileCryptFree (
  IN VOID  *Buffer  OPTIONAL
  );

/**
  Release a certificate chain returned by AgileCryptLib. Chain may be NULL.

  @param[in] Chain  Chain to release.
**/
VOID
EFIAPI
AgileCryptFreeCertificateChain (
  IN AGILE_CRYPT_CERTIFICATE_CHAIN  *Chain  OPTIONAL
  );

#endif
