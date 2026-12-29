/** @file
  Agile CMS verification over OpenSSL.

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <Uefi.h>
#include <Library/AgileCryptLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>

#include <openssl/cms.h>
#include <openssl/cmserr.h>
#include <openssl/err.h>
#include <openssl/evperr.h>
#include <openssl/x509.h>
#include <limits.h>

#include "AgileVerifyInternal.h"

#define AGILE_CERTIFICATE_CACHE_SIGNATURE  SIGNATURE_32 ('A', 'C', 'C', '1')

struct _AGILE_CRYPT_CERTIFICATE_CACHE {
  UINT32         Signature;
  CONST VOID     *SignedData;
  UINTN          SignedDataSize;
  PKCS7          *Pkcs7;
};

EFI_STATUS
AgileVerifyError (
  IN EFI_STATUS  DefaultStatus
  )
{
  unsigned long  Error;
  int            Reason;
  int            Library;
  EFI_STATUS     Status;

  Status = DefaultStatus;
  while ((Error = ERR_get_error ()) != 0) {
    Reason  = ERR_GET_REASON (Error);
    Library = ERR_GET_LIB (Error);
    if (Reason == ERR_R_MALLOC_FAILURE) {
      Status = EFI_OUT_OF_RESOURCES;
    } else if ((Status != EFI_OUT_OF_RESOURCES) &&
               ((Reason == ERR_R_UNSUPPORTED) ||
                ((Library == ERR_LIB_CMS) &&
                 ((Reason == CMS_R_UNKNOWN_DIGEST_ALGORITHM) ||
                  (Reason == CMS_R_UNSUPPORTED_SIGNATURE_ALGORITHM) ||
                  (Reason == CMS_R_OPERATION_UNSUPPORTED))) ||
                ((Library == ERR_LIB_EVP) &&
                 ((Reason == EVP_R_UNSUPPORTED_ALGORITHM) ||
                  (Reason == EVP_R_UNSUPPORTED_KEY_TYPE) ||
                  (Reason == EVP_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE)))))
    {
      Status = EFI_UNSUPPORTED;
    }
  }

  return Status;
}

VOID
EFIAPI
AgileCryptFree (
  IN VOID  *Buffer OPTIONAL
  )
{
  if (Buffer != NULL) {
    FreePool (Buffer);
  }
}

VOID
EFIAPI
AgileCryptFreeCertificateChain (
  IN AGILE_CRYPT_CERTIFICATE_CHAIN  *Chain OPTIONAL
  )
{
  AgileCryptFree (Chain);
}

STATIC
EFI_STATUS
CopyCertificateChain (
  IN  CONST STACK_OF (X509)          *VerifiedChain,
  OUT AGILE_CRYPT_CERTIFICATE_CHAIN  **Chain
  )
{
  AGILE_CRYPT_CERTIFICATE_CHAIN  *Result;
  UINTN                         Size;
  UINT8                         *Cursor;
  CONST UINT8                   *Start;
  int                           Count;
  int                           Index;
  int                           Length;

  Count = sk_X509_num (VerifiedChain);
  if (Count <= 0) {
    return EFI_SECURITY_VIOLATION;
  }

  if ((UINTN)Count > (MAX_UINTN - OFFSET_OF (AGILE_CRYPT_CERTIFICATE_CHAIN, Certificates)) /
                     sizeof (AGILE_CRYPT_CERTIFICATE))
  {
    return EFI_OUT_OF_RESOURCES;
  }

  Size = OFFSET_OF (AGILE_CRYPT_CERTIFICATE_CHAIN, Certificates) + (UINTN)Count * sizeof (AGILE_CRYPT_CERTIFICATE);
  for (Index = 0; Index < Count; Index++) {
    Length = i2d_X509 (sk_X509_value (VerifiedChain, Index), NULL);
    if (Length <= 0) {
      return AgileVerifyError (EFI_SECURITY_VIOLATION);
    }

    if ((UINTN)Length > MAX_UINTN - Size) {
      return EFI_OUT_OF_RESOURCES;
    }

    Size += (UINTN)Length;
  }

  Result = AllocatePool (Size);
  if (Result == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  Result->CertificateCount = (UINTN)Count;
  Cursor                   = (UINT8 *)(Result->Certificates + Count);
  for (Index = 0; Index < Count; Index++) {
    Start  = Cursor;
    Length = i2d_X509 (sk_X509_value (VerifiedChain, Index), &Cursor);
    if (Length <= 0) {
      FreePool (Result);
      return AgileVerifyError (EFI_SECURITY_VIOLATION);
    }

    Result->Certificates[Index].Data = Start;
    Result->Certificates[Index].Size = (UINTN)Length;
  }

  *Chain = Result;
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
LoadTrustAnchors (
  IN     CONST AGILE_CRYPT_VERIFY_OPTIONS  *Options,
  IN OUT STACK_OF (X509)                   *Anchors
  )
{
  CONST AGILE_CRYPT_CERTIFICATE   *Anchor;
  CONST UINT8                    *Cursor;
  X509                           *Cert;
  UINTN                          Index;

  if ((Options == NULL) || (Options->Revision == 0) ||
      (Options->TrustAnchors == NULL) || (Options->TrustAnchorCount == 0))
  {
    return EFI_INVALID_PARAMETER;
  }

  for (Index = 0; Index < Options->TrustAnchorCount; Index++) {
    Anchor = &Options->TrustAnchors[Index];
    if ((Anchor->Data == NULL) || (Anchor->Size == 0) || (Anchor->Size > INT_MAX)) {
      return EFI_INVALID_PARAMETER;
    }

    Cursor = Anchor->Data;
    Cert   = d2i_X509 (NULL, &Cursor, (long)Anchor->Size);
    if (Cert == NULL) {
      return AgileVerifyError (EFI_INVALID_PARAMETER);
    }

    if (Cursor != Anchor->Data + Anchor->Size) {
      X509_free (Cert);
      return EFI_INVALID_PARAMETER;
    }

    if (sk_X509_push (Anchors, Cert) == 0) {
      X509_free (Cert);
      return EFI_OUT_OF_RESOURCES;
    }
  }

  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
VerifySignedData (
  IN OUT CMS_ContentInfo                  *Cms,
  IN     BIO                              *Data OPTIONAL,
  IN     CONST AGILE_CRYPT_VERIFY_OPTIONS  *Options,
  OUT    AGILE_CRYPT_CERTIFICATE_CHAIN     **SignerChain OPTIONAL
  )
{
  STACK_OF (CMS_SignerInfo)   *Signers;
  CMS_SignerInfo             *Info;
  STACK_OF (X509)            *Anchors;
  STACK_OF (X509)            *Embedded;
  X509_STORE_CTX             *StoreContext;
  X509                       *Signer;
  EVP_PKEY                   *Key;
  X509_ALGOR                 *Digest;
  X509_ALGOR                 *Signature;
  CONST ASN1_OBJECT          *Oid;
  CONST ASN1_OBJECT          *ContentType;
  CONST ASN1_OBJECT          *SignedType;
  EFI_STATUS                 Status;
  int                        Error;

  Signers      = CMS_get0_SignerInfos (Cms);
  Embedded     = NULL;
  StoreContext = NULL;

  Anchors = sk_X509_new_null ();
  if (Anchors == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  Status = LoadTrustAnchors (Options, Anchors);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  if (sk_CMS_SignerInfo_num (Signers) <= 0) {
    Status = EFI_SECURITY_VIOLATION;
    goto Done;
  }

  if (sk_CMS_SignerInfo_num (Signers) != 1) {
    Status = EFI_UNSUPPORTED;
    goto Done;
  }

  if (CMS_set1_signers_certs (Cms, Anchors, 0) != 1) {
    Status = AgileVerifyError (EFI_SECURITY_VIOLATION);
    goto Done;
  }

  Info = sk_CMS_SignerInfo_value (Signers, 0);
  CMS_SignerInfo_get0_algs (Info, &Key, &Signer, &Digest, &Signature);
  if (Key == NULL) {
    Status = AgileVerifyError (EFI_UNSUPPORTED);
    goto Done;
  }

  X509_ALGOR_get0 (&Oid, NULL, NULL, Digest);
  if (OBJ_obj2nid (Oid) == NID_undef) {
    Status = EFI_UNSUPPORTED;
    goto Done;
  }

  // OpenSSL checks the signed attribute's presence, but not its binding to eContentType.
  ContentType = CMS_get0_eContentType (Cms);
  if (CMS_signed_get_attr_count (Info) >= 0) {
    SignedType = CMS_signed_get0_data_by_OBJ (Info, OBJ_nid2obj (NID_pkcs9_contentType), -3, V_ASN1_OBJECT);
    if ((SignedType == NULL) || (OBJ_cmp (SignedType, ContentType) != 0)) {
      Status = EFI_SECURITY_VIOLATION;
      goto Done;
    }
  } else if (OBJ_obj2nid (ContentType) != NID_pkcs7_data) {
    Status = EFI_SECURITY_VIOLATION;
    goto Done;
  }

  X509_ALGOR_get0 (&Oid, NULL, NULL, Signature);
  if (OBJ_obj2nid (Oid) == NID_undef) {
    Status = EFI_UNSUPPORTED;
    goto Done;
  }

  Embedded = CMS_get1_certs (Cms);
  if ((Embedded == NULL) && (ERR_peek_error () != 0)) {
    Status = AgileVerifyError (EFI_SECURITY_VIOLATION);
    goto Done;
  }

  StoreContext = X509_STORE_CTX_new ();
  if ((StoreContext == NULL) ||
      (X509_STORE_CTX_init (StoreContext, NULL, Signer, Embedded) != 1))
  {
    Status = AgileVerifyError (EFI_OUT_OF_RESOURCES);
    goto Done;
  }

  X509_STORE_CTX_set0_trusted_stack (StoreContext, Anchors);
  X509_STORE_CTX_set_flags (StoreContext, X509_V_FLAG_PARTIAL_CHAIN | X509_V_FLAG_NO_CHECK_TIME);
  if (X509_verify_cert (StoreContext) != 1) {
    Error = X509_STORE_CTX_get_error (StoreContext);
    if (Error == X509_V_ERR_OUT_OF_MEM) {
      Status = EFI_OUT_OF_RESOURCES;
    } else if (Error == X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM) {
      Status = EFI_UNSUPPORTED;
    } else {
      Status = AgileVerifyError (EFI_SECURITY_VIOLATION);
    }

    goto Done;
  }

  // Trust was checked above for the exact signer CMS_verify will use.
  if (CMS_verify (Cms, NULL, NULL, Data, NULL, CMS_BINARY | CMS_NO_SIGNER_CERT_VERIFY) != 1) {
    Status = AgileVerifyError (EFI_SECURITY_VIOLATION);
    goto Done;
  }

  if (SignerChain != NULL) {
    Status = CopyCertificateChain (X509_STORE_CTX_get0_chain (StoreContext), SignerChain);
  }

Done:
  X509_STORE_CTX_free (StoreContext);
  sk_X509_pop_free (Embedded, X509_free);
  sk_X509_pop_free (Anchors, X509_free);
  return Status;
}

STATIC
EFI_STATUS
DecodeSignedData (
  IN  CONST UINT8      *Data,
  IN  UINTN            Size,
  OUT CMS_ContentInfo  **Cms
  )
{
  STATIC CONST UINT8  SignedDataOid[] = {
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02
  };
  CONST UINT8  *Cursor;
  UINT8        *Wrapped;
  UINT8        *Out;
  long         Length;
  int          Tag;
  int          Class;
  int          Flags;
  int          ContentSize;
  int          TotalSize;
  EFI_STATUS   Status;

  Cursor = Data;
  Flags  = ASN1_get_object (&Cursor, &Length, &Tag, &Class, (long)Size);
  if ((Flags != V_ASN1_CONSTRUCTED) || (Tag != V_ASN1_SEQUENCE) ||
      (Class != V_ASN1_UNIVERSAL) || (Length == 0) || (Cursor + Length != Data + Size))
  {
    return EFI_INVALID_PARAMETER;
  }

  // Legacy Pkcs7Sign strips ContentInfo, leaving SignedData's version INTEGER first.
  Wrapped = NULL;
  if (*Cursor == V_ASN1_INTEGER) {
    ContentSize = ASN1_object_size (1, (int)Size, 0);
    if ((ContentSize <= 0) || (ContentSize > INT_MAX - (int)sizeof (SignedDataOid) - 2)) {
      return EFI_INVALID_PARAMETER;
    }

    ContentSize += sizeof (SignedDataOid) + 2;
    TotalSize    = ASN1_object_size (1, ContentSize, V_ASN1_SEQUENCE);
    if (TotalSize <= 0) {
      return EFI_INVALID_PARAMETER;
    }

    Wrapped = AllocatePool ((UINTN)TotalSize);
    if (Wrapped == NULL) {
      return EFI_OUT_OF_RESOURCES;
    }

    Out = Wrapped;
    ASN1_put_object (&Out, 1, ContentSize, V_ASN1_SEQUENCE, V_ASN1_UNIVERSAL);
    ASN1_put_object (&Out, 0, sizeof (SignedDataOid), V_ASN1_OBJECT, V_ASN1_UNIVERSAL);
    CopyMem (Out, SignedDataOid, sizeof (SignedDataOid));
    Out += sizeof (SignedDataOid);
    ASN1_put_object (&Out, 1, (int)Size, 0, V_ASN1_CONTEXT_SPECIFIC);
    CopyMem (Out, Data, Size);
    Data = Wrapped;
    Size = (UINTN)TotalSize;
  }

  Cursor = Data;
  *Cms   = d2i_CMS_ContentInfo (NULL, &Cursor, (long)Size);
  Status = EFI_SUCCESS;
  if (*Cms == NULL) {
    Status = AgileVerifyError (EFI_INVALID_PARAMETER);
  } else if ((Cursor != Data + Size) || (OBJ_obj2nid (CMS_get0_type (*Cms)) != NID_pkcs7_signed)) {
    Status = EFI_INVALID_PARAMETER;
  }

  AgileCryptFree (Wrapped);
  return Status;
}

EFI_STATUS
EFIAPI
AgileCryptCmsVerify (
  IN  CONST VOID                        *SignedData,
  IN  UINTN                             SignedDataSize,
  IN  CONST VOID                        *DetachedContent OPTIONAL,
  IN  UINTN                             DetachedContentSize,
  IN  CONST AGILE_CRYPT_VERIFY_OPTIONS   *Options,
  OUT VOID                              **AttachedContent OPTIONAL,
  OUT UINTN                             *AttachedContentSize OPTIONAL,
  OUT AGILE_CRYPT_CERTIFICATE_CHAIN      **SignerChain OPTIONAL
  )
{
  EFI_STATUS                     Status;
  CMS_ContentInfo                *Cms;
  BIO                            *Data;
  CONST ASN1_OCTET_STRING        *Content;
  AGILE_CRYPT_CERTIFICATE_CHAIN  *Chain;
  UINTN                          Size;
  BOOLEAN                        Detached;

  if (AttachedContent != NULL) {
    *AttachedContent = NULL;
  }

  if (AttachedContentSize != NULL) {
    *AttachedContentSize = 0;
  }

  if (SignerChain != NULL) {
    *SignerChain = NULL;
  }

  if ((SignedData == NULL) || (SignedDataSize == 0) || (SignedDataSize > INT_MAX) ||
      (DetachedContentSize > INT_MAX) || ((DetachedContent == NULL) && (DetachedContentSize != 0)) ||
      ((AttachedContent != NULL) && (AttachedContentSize == NULL)))
  {
    return EFI_INVALID_PARAMETER;
  }

  Cms   = NULL;
  Data  = NULL;
  Chain = NULL;
  ERR_clear_error ();
  Status = DecodeSignedData (SignedData, SignedDataSize, &Cms);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  Detached = (BOOLEAN)(CMS_is_detached (Cms) == 1);
  if (Detached != (DetachedContent != NULL)) {
    Status = EFI_INVALID_PARAMETER;
    goto Done;
  }

  if (Detached) {
    Data = BIO_new_mem_buf (DetachedContent, (int)DetachedContentSize);
    if (Data == NULL) {
      Status = EFI_OUT_OF_RESOURCES;
      goto Done;
    }
  }

  Status = VerifySignedData (Cms, Data, Options, (SignerChain != NULL) ? &Chain : NULL);
  if (EFI_ERROR (Status)) {
    goto Done;
  }

  if (!Detached && (AttachedContentSize != NULL)) {
    Content = *CMS_get0_content (Cms);
    Size    = (UINTN)ASN1_STRING_length (Content);
    if ((AttachedContent != NULL) && (Size != 0)) {
      *AttachedContent = AllocateCopyPool (Size, ASN1_STRING_get0_data (Content));
      if (*AttachedContent == NULL) {
        Status = EFI_OUT_OF_RESOURCES;
        goto Done;
      }
    }

    *AttachedContentSize = Size;
  }

  if (SignerChain != NULL) {
    *SignerChain = Chain;
    Chain        = NULL;
  }

Done:
  AgileCryptFreeCertificateChain (Chain);
  BIO_free (Data);
  CMS_ContentInfo_free (Cms);
  ERR_clear_error ();
  return Status;
}

EFI_STATUS
EFIAPI
AgileCryptCmsGetCertificateByTbsDigest (
  IN OUT AGILE_CRYPT_CERTIFICATE_CACHE  **Cache OPTIONAL,
  IN  CONST VOID               *SignedData,
  IN  UINTN                    SignedDataSize,
  IN  CONST EFI_GUID           *HashAlgorithm,
  IN  CONST VOID               *TbsDigest,
  IN  UINTN                    TbsDigestSize,
  OUT AGILE_CRYPT_CERTIFICATE  *Certificate
  )
{
  EFI_STATUS                   Status;
  CONST UINT8                  *Cursor;
  PKCS7                        *Pkcs7;
  AGILE_CRYPT_CERTIFICATE_CACHE  *CacheEntry;
  STACK_OF (X509)              *Certificates;
  X509                         *X509Cert;
  UINT8                        *EncodedCert;
  UINT8                        *EncodedCursor;
  UINT8                        *CalculatedDigest;
  CONST UINT8                  *End;
  AGILE_CRYPT_CERTIFICATE      Candidate;
  UINTN                        RequiredDigestSize;
  UINTN                        Index;
  int                          EncodedSize;
  BOOLEAN                      FreePkcs7;

  if (Certificate == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  Certificate->Data = NULL;
  Certificate->Size = 0;
  if ((SignedData == NULL) || (SignedDataSize == 0) || (SignedDataSize > LONG_MAX) ||
      (HashAlgorithm == NULL) || (TbsDigest == NULL) || (TbsDigestSize == 0))
  {
    return EFI_INVALID_PARAMETER;
  }

  Status = AgileCryptHashGetDigestSize (HashAlgorithm, &RequiredDigestSize);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  if (TbsDigestSize != RequiredDigestSize) {
    return EFI_INVALID_PARAMETER;
  }

  Cursor = SignedData;
  End    = Cursor + SignedDataSize;
  Pkcs7 = NULL;
  FreePkcs7 = TRUE;
  if ((Cache != NULL) && (*Cache != NULL)) {
    CacheEntry = *Cache;
    if ((CacheEntry->Signature != AGILE_CERTIFICATE_CACHE_SIGNATURE) ||
        (CacheEntry->SignedData != SignedData) || (CacheEntry->SignedDataSize != SignedDataSize))
    {
      return EFI_INVALID_PARAMETER;
    }

    Pkcs7     = CacheEntry->Pkcs7;
    FreePkcs7 = FALSE;
  } else {
    ERR_clear_error ();
    Pkcs7 = d2i_PKCS7 (NULL, &Cursor, (long)SignedDataSize);
    if ((Pkcs7 == NULL) || (Cursor > End) || ((UINTN)(End - Cursor) > 7) ||
        (((UINTN)(End - Cursor) != 0) && !IsZeroBuffer (Cursor, (UINTN)(End - Cursor))) ||
        !PKCS7_type_is_signed (Pkcs7) || (Pkcs7->d.sign == NULL))
    {
      Status = AgileVerifyError (EFI_INVALID_PARAMETER);
      goto Done;
    }

    if (Cache != NULL) {
      CacheEntry = AllocateZeroPool (sizeof (*CacheEntry));
      if (CacheEntry == NULL) {
        Status = EFI_OUT_OF_RESOURCES;
        goto Done;
      }

      CacheEntry->Signature     = AGILE_CERTIFICATE_CACHE_SIGNATURE;
      CacheEntry->SignedData    = SignedData;
      CacheEntry->SignedDataSize = SignedDataSize;
      CacheEntry->Pkcs7         = Pkcs7;
      *Cache                    = CacheEntry;
      FreePkcs7                 = FALSE;
    }
  }

  if (Pkcs7 == NULL) {
    Status = EFI_INVALID_PARAMETER;
    goto Done;
  }

  Status       = EFI_NOT_FOUND;
  Certificates = Pkcs7->d.sign->cert;
  if (Certificates == NULL) {
    goto Done;
  }

  CalculatedDigest = AllocatePool (RequiredDigestSize);
  if (CalculatedDigest == NULL) {
    Status = EFI_OUT_OF_RESOURCES;
    goto Done;
  }

  for (Index = 0; Index < (UINTN)sk_X509_num (Certificates); Index++) {
    X509Cert   = sk_X509_value (Certificates, (int)Index);
    EncodedSize = i2d_X509 (X509Cert, NULL);
    if (EncodedSize <= 0) {
      Status = AgileVerifyError (EFI_DEVICE_ERROR);
      break;
    }

    EncodedCert = AllocatePool ((UINTN)EncodedSize);
    if (EncodedCert == NULL) {
      Status = EFI_OUT_OF_RESOURCES;
      break;
    }

    EncodedCursor = EncodedCert;
    if (i2d_X509 (X509Cert, &EncodedCursor) != EncodedSize) {
      FreePool (EncodedCert);
      Status = AgileVerifyError (EFI_DEVICE_ERROR);
      break;
    }

    Candidate.Data = EncodedCert;
    Candidate.Size = (UINTN)EncodedSize;
    RequiredDigestSize = TbsDigestSize;
    Status = AgileCryptX509GetTbsDigest (
               &Candidate,
               HashAlgorithm,
               CalculatedDigest,
               &RequiredDigestSize
               );
    if (EFI_ERROR (Status)) {
      FreePool (EncodedCert);
      break;
    }

    if (CompareMem (CalculatedDigest, TbsDigest, TbsDigestSize) == 0) {
      Certificate->Data = EncodedCert;
      Certificate->Size = (UINTN)EncodedSize;
      Status            = EFI_SUCCESS;
      break;
    }

    FreePool (EncodedCert);
    Status = EFI_NOT_FOUND;
  }

  FreePool (CalculatedDigest);

Done:
  if (FreePkcs7) {
    PKCS7_free (Pkcs7);
  }

  ERR_clear_error ();
  return Status;
}

VOID
EFIAPI
AgileCryptFreeCertificateCache (
  IN AGILE_CRYPT_CERTIFICATE_CACHE  *Cache OPTIONAL
  )
{
  if (Cache != NULL) {
    if (Cache->Signature == AGILE_CERTIFICATE_CACHE_SIGNATURE) {
      PKCS7_free (Cache->Pkcs7);
      Cache->Signature = 0;
      FreePool (Cache);
    }
  }
}
