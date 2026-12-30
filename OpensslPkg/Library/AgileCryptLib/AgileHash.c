/** @file
  AgileCryptLib hash operations using existing hash primitives.

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <Uefi.h>
#include <Guid/AgileCryptAlgorithm.h>
#include <Library/AgileCryptLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Protocol/Hash.h>

#include <openssl/err.h>
#include <openssl/evp.h>

typedef struct {
  CONST EFI_GUID    *Guid;
  CONST EVP_MD      *(*GetDigest)(VOID);
} HASH_METHOD;

STATIC CONST HASH_METHOD  mHashMethods[] = {
 #ifndef DISABLE_SHA1_DEPRECATED_INTERFACES
  { &gEfiHashAlgorithmSha1Guid,      EVP_sha1 },
 #endif
  { &gEfiHashAlgorithmSha256Guid,    EVP_sha256 },
  { &gEfiHashAlgorithmSha384Guid,    EVP_sha384 },
  { &gEfiHashAlgorithmSha512Guid,    EVP_sha512 },
  { &gAgileCryptHashAlgorithmSm3Guid, EVP_sm3 }
};

struct _AGILE_CRYPT_HASH_CONTEXT {
  CONST HASH_METHOD    *Method;
  EVP_MD_CTX           *State;
  BOOLEAN              Finalized;
};

STATIC
CONST HASH_METHOD *
FindHashMethod (
  IN CONST EFI_GUID  *Guid
  )
{
  UINTN  Index;

  for (Index = 0; Index < ARRAY_SIZE (mHashMethods); Index++) {
    if (CompareGuid (Guid, mHashMethods[Index].Guid)) {
      return &mHashMethods[Index];
    }
  }

  return NULL;
}

STATIC
AGILE_CRYPT_HASH_CONTEXT *
AllocateHashContext (
  IN CONST HASH_METHOD  *Method
  )
{
  AGILE_CRYPT_HASH_CONTEXT  *Context;

  Context = AllocateZeroPool (sizeof (*Context));
  if (Context == NULL) {
    return NULL;
  }

  Context->State = EVP_MD_CTX_new ();
  if (Context->State == NULL) {
    FreePool (Context);
    return NULL;
  }

  Context->Method = Method;
  return Context;
}

STATIC
EFI_STATUS
IsHashMethodAvailable (
  IN  CONST HASH_METHOD  *Method,
  OUT BOOLEAN            *Available
  )
{
  EVP_MD_CTX  *Context;
  EFI_STATUS  Status;

  *Available = FALSE;

  Context = EVP_MD_CTX_new ();
  if (Context == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  ERR_clear_error ();
  if (EVP_DigestInit_ex (Context, Method->GetDigest (), NULL) == 1) {
    Status = EFI_SUCCESS;
  } else {
    Status = EFI_UNSUPPORTED;
  }

  if (!EFI_ERROR (Status)) {
    *Available = TRUE;
  }

  ERR_clear_error ();
  EVP_MD_CTX_free (Context);
  return Status;
}

EFI_STATUS
EFIAPI
AgileCryptGetHashAlgorithms (
  OUT    EFI_GUID  *Algorithms OPTIONAL,
  IN OUT UINTN     *AlgorithmCount
  )
{
  UINTN    Index;
  UINTN    Capacity;
  UINTN    SupportedCount;
  EFI_STATUS Status;
  BOOLEAN  Available[ARRAY_SIZE (mHashMethods)];

  if (AlgorithmCount == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  for (Index = 0, SupportedCount = 0; Index < ARRAY_SIZE (mHashMethods); Index++) {
    Status = IsHashMethodAvailable (&mHashMethods[Index], &Available[Index]);
    if (EFI_ERROR (Status) && (Status != EFI_UNSUPPORTED)) {
      return Status;
    }

    if (Available[Index]) {
      SupportedCount++;
    }
  }

  Capacity        = (Algorithms == NULL) ? 0 : *AlgorithmCount;
  *AlgorithmCount = SupportedCount;
  if (Capacity < SupportedCount) {
    return EFI_BUFFER_TOO_SMALL;
  }

  for (Index = 0, SupportedCount = 0; Index < ARRAY_SIZE (mHashMethods); Index++) {
    if (Available[Index]) {
      CopyMem (&Algorithms[SupportedCount++], mHashMethods[Index].Guid, sizeof (EFI_GUID));
    }
  }

  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
AgileCryptHashGetDigestSize (
  IN  CONST EFI_GUID  *HashAlgorithm,
  OUT UINTN           *DigestSize
  )
{
  CONST HASH_METHOD  *Method;

  if ((HashAlgorithm == NULL) || (DigestSize == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  Method = FindHashMethod (HashAlgorithm);
  if (Method == NULL) {
    return EFI_UNSUPPORTED;
  }

  if (EVP_MD_get_size (Method->GetDigest ()) <= 0) {
    return EFI_UNSUPPORTED;
  }

  *DigestSize = (UINTN)EVP_MD_get_size (Method->GetDigest ());
  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
AgileCryptHashNew (
  IN  CONST EFI_GUID            *HashAlgorithm,
  OUT AGILE_CRYPT_HASH_CONTEXT  **Context
  )
{
  CONST HASH_METHOD         *Method;
  AGILE_CRYPT_HASH_CONTEXT  *NewContext;

  if ((HashAlgorithm == NULL) || (Context == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  *Context = NULL;
  Method   = FindHashMethod (HashAlgorithm);
  if (Method == NULL) {
    return EFI_UNSUPPORTED;
  }

  NewContext = AllocateHashContext (Method);
  if (NewContext == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  ERR_clear_error ();
  if (EVP_DigestInit_ex (NewContext->State, Method->GetDigest (), NULL) != 1) {
    AgileCryptHashFree (NewContext);
    ERR_clear_error ();
    return EFI_UNSUPPORTED;
  }

  *Context = NewContext;
  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
AgileCryptHashDuplicate (
  IN  CONST AGILE_CRYPT_HASH_CONTEXT  *Context,
  OUT AGILE_CRYPT_HASH_CONTEXT        **NewContext
  )
{
  AGILE_CRYPT_HASH_CONTEXT  *Copy;

  if ((Context == NULL) || (NewContext == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  *NewContext = NULL;
  if (Context->Finalized) {
    return EFI_INVALID_PARAMETER;
  }

  Copy = AllocateHashContext (Context->Method);
  if (Copy == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  if (EVP_MD_CTX_copy_ex (Copy->State, Context->State) != 1) {
    AgileCryptHashFree (Copy);
    return EFI_DEVICE_ERROR;
  }

  *NewContext = Copy;
  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
AgileCryptHashUpdate (
  IN OUT AGILE_CRYPT_HASH_CONTEXT  *Context,
  IN     CONST VOID                *Data  OPTIONAL,
  IN     UINTN                     DataSize
  )
{
  if ((Context == NULL) || Context->Finalized || ((Data == NULL) && (DataSize != 0))) {
    return EFI_INVALID_PARAMETER;
  }

  if ((DataSize != 0) && (EVP_DigestUpdate (Context->State, Data, DataSize) != 1)) {
    return EFI_DEVICE_ERROR;
  }

  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
CheckDigestBuffer (
  IN     UINTN       RequiredSize,
  OUT    CONST VOID  *Digest  OPTIONAL,
  IN OUT UINTN       *DigestSize
  )
{
  if ((DigestSize == NULL) || ((Digest == NULL) && (*DigestSize != 0))) {
    return EFI_INVALID_PARAMETER;
  }

  if (*DigestSize < RequiredSize) {
    *DigestSize = RequiredSize;
    return EFI_BUFFER_TOO_SMALL;
  }

  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
AgileCryptHashFinal (
  IN OUT AGILE_CRYPT_HASH_CONTEXT  *Context,
  OUT    VOID                      *Digest  OPTIONAL,
  IN OUT UINTN                     *DigestSize
  )
{
  EFI_STATUS  Status;
  UINTN       RequiredSize;
  UINT32      OutputSize;

  if ((Context == NULL) || Context->Finalized) {
    return EFI_INVALID_PARAMETER;
  }

  RequiredSize = (UINTN)EVP_MD_get_size (Context->Method->GetDigest ());
  Status       = CheckDigestBuffer (RequiredSize, Digest, DigestSize);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Context->Finalized = TRUE;
  if ((EVP_DigestFinal_ex (Context->State, Digest, &OutputSize) != 1) ||
      (OutputSize != (UINT32)EVP_MD_get_size (Context->Method->GetDigest ())))
  {
    return EFI_DEVICE_ERROR;
  }

  *DigestSize = RequiredSize;
  return EFI_SUCCESS;
}

VOID
EFIAPI
AgileCryptHashFree (
  IN AGILE_CRYPT_HASH_CONTEXT  *Context  OPTIONAL
  )
{
  if (Context != NULL) {
    EVP_MD_CTX_free (Context->State);
    FreePool (Context);
  }
}

EFI_STATUS
EFIAPI
AgileCryptHashAll (
  IN     CONST EFI_GUID  *HashAlgorithm,
  IN     CONST VOID      *Data  OPTIONAL,
  IN     UINTN           DataSize,
  OUT    VOID            *Digest  OPTIONAL,
  IN OUT UINTN           *DigestSize
  )
{
  EFI_STATUS                Status;
  AGILE_CRYPT_HASH_CONTEXT  *Context;
  UINTN                     RequiredSize;

  if ((Data == NULL) && (DataSize != 0)) {
    return EFI_INVALID_PARAMETER;
  }

  Status = AgileCryptHashGetDigestSize (HashAlgorithm, &RequiredSize);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = CheckDigestBuffer (RequiredSize, Digest, DigestSize);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = AgileCryptHashNew (HashAlgorithm, &Context);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = AgileCryptHashUpdate (Context, Data, DataSize);
  if (!EFI_ERROR (Status)) {
    Status = AgileCryptHashFinal (Context, Digest, DigestSize);
  }

  AgileCryptHashFree (Context);
  return Status;
}
