/** @file
  Host tests for AgileCryptLib signed-data verification.

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <Uefi.h>
#include <Library/AgileCryptLib.h>
#include <Library/BaseCryptLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <Protocol/Hash.h>

#include <openssl/cms.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

// The UEFI OpenSSL headers already supply uintptr_t.
#define HAVE_UINTPTR_T  1
#include <cmocka.h>

#include "../BaseCryptLib/AuthenticodeTestSignatures.h"
#include "../BaseCryptLib/Pkcs7EncryptTestCert.h"
#include "AgileSignatureFixtures.h"

STATIC
void
TestLegacyRsaPkcs7 (
  void **State
  )
{
  STATIC UINT8                   Payload[] = "Legacy PKCS#7";
  AGILE_CRYPT_CERTIFICATE        Anchors[] = {
    { mPkcs7TestRecipient2Cert, sizeof (mPkcs7TestRecipient2Cert) },
    { mPkcs7TestRecipient1Cert, sizeof (mPkcs7TestRecipient1Cert) }
  };
  AGILE_CRYPT_VERIFY_OPTIONS     Options = { AGILE_CRYPT_VERIFY_OPTIONS_REVISION, Anchors, ARRAY_SIZE (Anchors) };
  UINT8                          *Cert;
  UINT8                          *Signature;
  UINTN                          SignatureSize;
  AGILE_CRYPT_CERTIFICATE_CHAIN  *Chain;
  UINT8                          Tampered[sizeof (Payload)];

  assert_true (X509ConstructCertificate (Anchors[1].Data, Anchors[1].Size, &Cert));
  assert_true (Pkcs7Sign (
                    mPkcs7TestRecipient1KeyPem,
                    sizeof (mPkcs7TestRecipient1KeyPem),
                    (CONST UINT8 *)mPkcs7TestRecipient1KeyPass,
                    Payload,
                    sizeof (Payload),
                    Cert,
                    NULL,
                    &Signature,
                    &SignatureSize
                    ));
  X509Free (Cert);

  assert_int_equal (
    AgileCryptCmsVerify (Signature, SignatureSize, Payload, sizeof (Payload), &Options, NULL, NULL, &Chain),
    EFI_SUCCESS
    );
  assert_non_null (Chain);
  assert_int_equal (Chain->CertificateCount, 1);
  assert_int_equal (Chain->Certificates[0].Size, Anchors[1].Size);
  assert_memory_equal (Chain->Certificates[0].Data, Anchors[1].Data, Anchors[1].Size);
  AgileCryptFreeCertificateChain (Chain);

  CopyMem (Tampered, Payload, sizeof (Tampered));
  Tampered[0] ^= 1;
  assert_int_equal (
    AgileCryptCmsVerify (Signature, SignatureSize, Tampered, sizeof (Tampered), &Options, NULL, NULL, &Chain),
    EFI_SECURITY_VIOLATION
    );
  assert_true (Chain == NULL);
  assert_int_equal (
    AgileCryptCmsVerify (Signature, SignatureSize, NULL, 0, &Options, NULL, NULL, NULL),
    EFI_INVALID_PARAMETER
    );

  Options.TrustAnchorCount = 1;
  assert_int_equal (
    AgileCryptCmsVerify (Signature, SignatureSize, Payload, sizeof (Payload), &Options, NULL, NULL, NULL),
    EFI_SECURITY_VIOLATION
    );
  FreePool (Signature);
}

STATIC
void
TestAttachedRsaCms (
  void **State
  )
{
  STATIC CONST CHAR8             Payload[] = "Attached RSA CMS";
  CONST UINT8                    *Cursor;
  X509                           *Cert;
  BIO                            *Pem;
  BIO                            *Data;
  EVP_PKEY                       *Key;
  CMS_ContentInfo                *Cms;
  AGILE_CRYPT_CERTIFICATE        Anchor = { mPkcs7TestRecipient1Cert, sizeof (mPkcs7TestRecipient1Cert) };
  AGILE_CRYPT_VERIFY_OPTIONS     Options = { AGILE_CRYPT_VERIFY_OPTIONS_REVISION, &Anchor, 1 };
  UINT8                          *Der;
  int                            DerSize;
  VOID                           *Content;
  UINTN                          ContentSize;
  CMS_SignerInfo                 *Signer;
  X509_ALGOR                     *Algorithm;
  ASN1_OBJECT                    *Unknown;
  UINT8                          *Unsupported;
  int                            UnsupportedSize;

  Cursor = Anchor.Data;
  Cert   = d2i_X509 (NULL, &Cursor, (long)Anchor.Size);
  assert_non_null (Cert);
  Pem = BIO_new_mem_buf (mPkcs7TestRecipient1KeyPem, sizeof (mPkcs7TestRecipient1KeyPem));
  assert_non_null (Pem);
  Key = PEM_read_bio_PrivateKey (Pem, NULL, NULL, (VOID *)mPkcs7TestRecipient1KeyPass);
  BIO_free (Pem);
  assert_non_null (Key);
  Data = BIO_new_mem_buf (Payload, sizeof (Payload));
  assert_non_null (Data);
  Cms = CMS_sign (Cert, Key, NULL, Data, CMS_BINARY);
  X509_free (Cert);
  EVP_PKEY_free (Key);
  BIO_free (Data);
  assert_non_null (Cms);

  Der     = NULL;
  DerSize = i2d_CMS_ContentInfo (Cms, &Der);
  assert_true (DerSize > 0);

  assert_int_equal (
    AgileCryptCmsVerify (Der, (UINTN)DerSize, NULL, 0, &Options, &Content, &ContentSize, NULL),
    EFI_SUCCESS
    );
  assert_int_equal (ContentSize, sizeof (Payload));
  assert_memory_equal (Content, Payload, ContentSize);
  AgileCryptFree (Content);

  assert_int_equal (
    AgileCryptCmsVerify (Der, (UINTN)DerSize, Payload, sizeof (Payload), &Options, &Content, &ContentSize, NULL),
    EFI_INVALID_PARAMETER
    );
  assert_true (Content == NULL);
  assert_int_equal (ContentSize, 0);
  OPENSSL_free (Der);

  assert_true (CMS_set1_eContentType (Cms, OBJ_nid2obj (NID_pkcs7_digest)) == 1);
  Der     = NULL;
  DerSize = i2d_CMS_ContentInfo (Cms, &Der);
  assert_true (DerSize > 0);
  assert_int_equal (
    AgileCryptCmsVerify (Der, (UINTN)DerSize, NULL, 0, &Options, &Content, &ContentSize, NULL),
    EFI_SECURITY_VIOLATION
    );
  assert_true (Content == NULL);
  assert_int_equal (ContentSize, 0);
  OPENSSL_free (Der);
  assert_true (CMS_set1_eContentType (Cms, OBJ_nid2obj (NID_pkcs7_data)) == 1);

  Signer = sk_CMS_SignerInfo_value (CMS_get0_SignerInfos (Cms), 0);
  CMS_SignerInfo_get0_algs (Signer, NULL, NULL, NULL, &Algorithm);
  Unknown = OBJ_txt2obj ("1.2.3.4", 1);
  assert_non_null (Unknown);
  assert_true (X509_ALGOR_set0 (Algorithm, Unknown, V_ASN1_UNDEF, NULL) == 1);
  Unsupported     = NULL;
  UnsupportedSize = i2d_CMS_ContentInfo (Cms, &Unsupported);
  assert_true (UnsupportedSize > 0);
  CMS_ContentInfo_free (Cms);

  assert_int_equal (
    AgileCryptCmsVerify (Unsupported, (UINTN)UnsupportedSize, NULL, 0, &Options, &Content, &ContentSize, NULL),
    EFI_UNSUPPORTED
    );
  assert_true (Content == NULL);
  assert_int_equal (ContentSize, 0);
  OPENSSL_free (Unsupported);
}

STATIC
void
TestEcdsaCms (
  void **State
  )
{
  CHAR8                          Payload[] = "Agile detached CMS";
  AGILE_CRYPT_CERTIFICATE        Anchor = { mEcAnchor, sizeof (mEcAnchor) };
  AGILE_CRYPT_VERIFY_OPTIONS     Options = { AGILE_CRYPT_VERIFY_OPTIONS_REVISION, &Anchor, 1 };
  AGILE_CRYPT_CERTIFICATE_CHAIN  *Chain;
  AGILE_CRYPT_OP_CAPABILITY      *Capabilities;
  UINTN                          Count;
  UINTN                          Index;
  BOOLEAN                        Advertised;
  CONST UINT8                    *Cursor;
  CMS_ContentInfo                *Cms;
  X509_ALGOR                     *Algorithm;
  UINT8                          *Encoded;
  int                            EncodedSize;

  assert_int_equal (AgileCryptGetOperationCapabilities (AGILE_CRYPT_OP_CMS_VERIFY, &Capabilities, &Count), EFI_SUCCESS);
  Advertised = FALSE;
  for (Index = 0; Index < Count; Index++) {
    if ((Capabilities[Index].AlgorithmOidSize == sizeof ("1.2.840.10045.4.3.2")) &&
        (CompareMem (Capabilities[Index].AlgorithmOid, "1.2.840.10045.4.3.2", sizeof ("1.2.840.10045.4.3.2")) == 0))
    {
      Advertised = TRUE;
    }
  }

  AgileCryptFree (Capabilities);
  assert_true (Advertised);
  assert_int_equal (AgileCryptCmsVerify (mEcCms, sizeof (mEcCms), Payload, sizeof (Payload) - 1, &Options, NULL, NULL, &Chain), EFI_SUCCESS);
  assert_non_null (Chain);
  AgileCryptFreeCertificateChain (Chain);
  Payload[0] ^= 1;
  assert_int_equal (AgileCryptCmsVerify (mEcCms, sizeof (mEcCms), Payload, sizeof (Payload) - 1, &Options, NULL, NULL, &Chain), EFI_SECURITY_VIOLATION);
  assert_null (Chain);

  Payload[0] ^= 1;
  Cursor = mEcCms;
  Cms = d2i_CMS_ContentInfo (NULL, &Cursor, sizeof (mEcCms));
  assert_non_null (Cms);
  CMS_SignerInfo_get0_algs (sk_CMS_SignerInfo_value (CMS_get0_SignerInfos (Cms), 0), NULL, NULL, NULL, &Algorithm);
  assert_true (X509_ALGOR_set0 (Algorithm, OBJ_txt2obj ("1.2.3.4", 1), V_ASN1_UNDEF, NULL) == 1);
  Encoded = NULL;
  EncodedSize = i2d_CMS_ContentInfo (Cms, &Encoded);
  CMS_ContentInfo_free (Cms);
  assert_true (EncodedSize > 0);
  assert_int_equal (AgileCryptCmsVerify (Encoded, (UINTN)EncodedSize, Payload, sizeof (Payload) - 1, &Options, NULL, NULL, &Chain), EFI_UNSUPPORTED);
  assert_null (Chain);
  OPENSSL_free (Encoded);
}

STATIC
void
TestAuthenticode (
  void **State
  )
{
  STATIC CONST struct {
    CONST UINT8                    *Data;
    UINTN                          DataSize;
    CONST UINT8                    *Digest;
    UINTN                          DigestSize;
    CONST EFI_GUID                 *Algorithm;
    CONST AGILE_CRYPT_CERTIFICATE  Anchor;
  } Cases[] = {
    { AuthenticodeWithSha1,   sizeof (AuthenticodeWithSha1),   PeSha1Hash,   sizeof (PeSha1Hash),   &gEfiHashAlgorithmSha1Guid,   { TestRootCert1, sizeof (TestRootCert1) } },
    // The SHA-256 signature and trust-anchor fixtures include a trailing newline.
    { AuthenticodeWithSha256, sizeof (AuthenticodeWithSha256) - 1, PeSha256Hash, sizeof (PeSha256Hash), &gEfiHashAlgorithmSha256Guid, { TestRootCert2, sizeof (TestRootCert2) - 1 } },
    { mAuth384, sizeof (mAuth384), mPeHash384, sizeof (mPeHash384), &gEfiHashAlgorithmSha384Guid, { mFixtureRoot, sizeof (mFixtureRoot) } },
    { mAuth512, sizeof (mAuth512), mPeHash512, sizeof (mPeHash512), &gEfiHashAlgorithmSha512Guid, { mFixtureRoot, sizeof (mFixtureRoot) } }
  };
  AGILE_CRYPT_VERIFY_OPTIONS     Options = { AGILE_CRYPT_VERIFY_OPTIONS_REVISION, NULL, 1 };
  AGILE_CRYPT_CERTIFICATE_CHAIN  *Chain;
  CONST AGILE_CRYPT_CERTIFICATE  *Last;
  AGILE_CRYPT_CERTIFICATE        Resolved;
  AGILE_CRYPT_CERTIFICATE_CACHE  *Cache;
  EFI_GUID                       Algorithm;
  UINT8                          BadDigest[SHA512_DIGEST_SIZE];
  UINT8                          TbsDigest[SHA256_DIGEST_SIZE];
  UINTN                          TbsDigestSize;
  UINTN                          Index;

  for (Index = 0; Index < ARRAY_SIZE (Cases); Index++) {
    Options.TrustAnchors = &Cases[Index].Anchor;
#ifdef DISABLE_SHA1_DEPRECATED_INTERFACES
    if (CompareGuid (Cases[Index].Algorithm, &gEfiHashAlgorithmSha1Guid)) {
      assert_int_equal (AgileCryptAuthenticodeGetHashAlgorithm (Cases[Index].Data, Cases[Index].DataSize, &Algorithm), EFI_UNSUPPORTED);
      assert_int_equal (AgileCryptAuthenticodeVerify (Cases[Index].Data, Cases[Index].DataSize, Cases[Index].Digest, Cases[Index].DigestSize, &Options, &Chain), EFI_UNSUPPORTED);
      assert_null (Chain);
      continue;
    }
#endif
    assert_int_equal (
      AgileCryptAuthenticodeGetHashAlgorithm (Cases[Index].Data, Cases[Index].DataSize, &Algorithm),
      EFI_SUCCESS
      );
    assert_true (CompareGuid (&Algorithm, Cases[Index].Algorithm));
    Cache = NULL;
    assert_int_equal (
      AgileCryptAuthenticodeVerify (
        Cases[Index].Data,
        Cases[Index].DataSize,
        Cases[Index].Digest,
        Cases[Index].DigestSize,
        &Options,
        &Chain
        ),
      EFI_SUCCESS
      );
    assert_non_null (Chain);
    assert_true (Chain->CertificateCount > 1);
    TbsDigestSize = sizeof (TbsDigest) - 1;
    assert_int_equal (
      AgileCryptX509GetTbsDigest (
        &Chain->Certificates[0],
        &gEfiHashAlgorithmSha256Guid,
        TbsDigest,
        &TbsDigestSize
        ),
      EFI_BUFFER_TOO_SMALL
      );
    assert_int_equal (TbsDigestSize, sizeof (TbsDigest));
    TbsDigestSize = sizeof (TbsDigest);
    assert_int_equal (
      AgileCryptX509GetTbsDigest (
        &Chain->Certificates[0],
        &gEfiHashAlgorithmSha256Guid,
        TbsDigest,
        &TbsDigestSize
        ),
      EFI_SUCCESS
      );
    assert_int_equal (TbsDigestSize, sizeof (TbsDigest));
    assert_int_equal (
      AgileCryptCmsGetCertificateByTbsDigest (
        &Cache,
        Cases[Index].Data,
        Cases[Index].DataSize,
        &gEfiHashAlgorithmSha256Guid,
        TbsDigest,
        TbsDigestSize,
        &Resolved
        ),
      EFI_SUCCESS
      );
    assert_int_equal (Resolved.Size, Chain->Certificates[0].Size);
    assert_memory_equal (Resolved.Data, Chain->Certificates[0].Data, Resolved.Size);
    AgileCryptFree ((VOID *)Resolved.Data);

    assert_int_equal (
      AgileCryptCmsGetCertificateByTbsDigest (
        &Cache,
        Cases[Index].Data,
        Cases[Index].DataSize - 1,
        &gEfiHashAlgorithmSha256Guid,
        TbsDigest,
        TbsDigestSize,
        &Resolved
        ),
      EFI_INVALID_PARAMETER
      );
    assert_true (Resolved.Data == NULL);

    TbsDigest[0] ^= 1;
    assert_int_equal (
      AgileCryptCmsGetCertificateByTbsDigest (
        &Cache,
        Cases[Index].Data,
        Cases[Index].DataSize,
        &gEfiHashAlgorithmSha256Guid,
        TbsDigest,
        TbsDigestSize,
        &Resolved
        ),
      EFI_NOT_FOUND
      );
    assert_true (Resolved.Data == NULL);
    TbsDigest[0] ^= 1;
    AgileCryptFreeCertificateCache (Cache);
    Last = &Chain->Certificates[Chain->CertificateCount - 1];
    assert_int_equal (Last->Size, Cases[Index].Anchor.Size);
    assert_memory_equal (Last->Data, Cases[Index].Anchor.Data, Last->Size);
    AgileCryptFreeCertificateChain (Chain);

    CopyMem (BadDigest, Cases[Index].Digest, Cases[Index].DigestSize);
    BadDigest[0] ^= 1;
    assert_int_equal (
      AgileCryptAuthenticodeVerify (Cases[Index].Data, Cases[Index].DataSize, BadDigest, Cases[Index].DigestSize, &Options, &Chain),
      EFI_SECURITY_VIOLATION
      );
    assert_true (Chain == NULL);
    assert_int_equal (
      AgileCryptAuthenticodeGetHashAlgorithm (Cases[Index].Data, Cases[Index].DataSize - 8, &Algorithm),
      EFI_INVALID_PARAMETER
      );
  }
}

int
RunAgileCryptVerifyTests (void)
{
  const struct CMUnitTest Tests[] = {
    cmocka_unit_test (TestLegacyRsaPkcs7),
    cmocka_unit_test (TestAttachedRsaCms),
    cmocka_unit_test (TestEcdsaCms),
    cmocka_unit_test (TestAuthenticode),
  };

  return cmocka_run_group_tests_name ("AgileCryptLib.Verify", Tests, NULL, NULL);
}
