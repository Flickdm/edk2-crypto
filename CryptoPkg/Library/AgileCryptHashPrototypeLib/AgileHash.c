/** @file
  Opt-in AgileCryptLib hash prototype backed by BaseCryptLib.

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <Uefi.h>
#include <Guid/AgileCryptAlgorithm.h>
#include <Library/AgileCryptLib.h>
#include <Library/BaseCryptLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Protocol/Hash.h>

typedef struct {
  CONST EFI_GUID    *Guid;
  UINTN             DigestSize;
  UINTN             (EFIAPI *GetContextSize)(VOID);
  BOOLEAN           (EFIAPI *Init)(OUT VOID *Context);
  BOOLEAN           (EFIAPI *Duplicate)(IN CONST VOID *Context, OUT VOID *NewContext);
  BOOLEAN           (EFIAPI *Update)(IN OUT VOID *Context, IN CONST VOID *Data, IN UINTN DataSize);
  BOOLEAN           (EFIAPI *Final)(IN OUT VOID *Context, OUT UINT8 *Digest);
} HASH_METHOD;

STATIC CONST HASH_METHOD  mHashMethods[] = {
  { &gEfiHashAlgorithmSha256Guid,   SHA256_DIGEST_SIZE,  Sha256GetContextSize, Sha256Init, Sha256Duplicate, Sha256Update, Sha256Final },
  { &gEfiHashAlgorithmSha384Guid,   SHA384_DIGEST_SIZE,  Sha384GetContextSize, Sha384Init, Sha384Duplicate, Sha384Update, Sha384Final },
  { &gEfiHashAlgorithmSha512Guid,   SHA512_DIGEST_SIZE,  Sha512GetContextSize, Sha512Init, Sha512Duplicate, Sha512Update, Sha512Final },
  { &gAgileCryptHashAlgorithmSm3Guid, SM3_256_DIGEST_SIZE, Sm3GetContextSize, Sm3Init, Sm3Duplicate, Sm3Update, Sm3Final }
};

struct _AGILE_CRYPT_HASH_CONTEXT {
  CONST HASH_METHOD    *Method;
  VOID                 *State;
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
  IN CONST HASH_METHOD  *Method,
  IN UINTN              StateSize
  )
{
  AGILE_CRYPT_HASH_CONTEXT  *Context;

  Context = AllocateZeroPool (sizeof (*Context));
  if (Context == NULL) {
    return NULL;
  }

  Context->State = AllocatePool (StateSize);
  if (Context->State == NULL) {
    FreePool (Context);
    return NULL;
  }

  Context->Method = Method;
  return Context;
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

  *DigestSize = Method->DigestSize;
  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
AgileCryptHashNew (
  IN  CONST EFI_GUID            *HashAlgorithm,
  OUT AGILE_CRYPT_HASH_CONTEXT  **Context
  )
{
  CONST HASH_METHOD        *Method;
  AGILE_CRYPT_HASH_CONTEXT  *NewContext;
  UINTN                    StateSize;

  if ((HashAlgorithm == NULL) || (Context == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  *Context = NULL;
  Method   = FindHashMethod (HashAlgorithm);
  if (Method == NULL) {
    return EFI_UNSUPPORTED;
  }

  StateSize = Method->GetContextSize ();
  if (StateSize == 0) {
    return EFI_UNSUPPORTED;
  }

  NewContext = AllocateHashContext (Method, StateSize);
  if (NewContext == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  if (!Method->Init (NewContext->State)) {
    AgileCryptHashFree (NewContext);
    return EFI_DEVICE_ERROR;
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

  if ((Context == NULL) || (NewContext == NULL) || Context->Finalized) {
    return EFI_INVALID_PARAMETER;
  }

  *NewContext = NULL;
  Copy        = AllocateHashContext (Context->Method, Context->Method->GetContextSize ());
  if (Copy == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  if (!Context->Method->Duplicate (Context->State, Copy->State)) {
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

  if ((DataSize != 0) && !Context->Method->Update (Context->State, Data, DataSize)) {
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

  if ((Context == NULL) || Context->Finalized) {
    return EFI_INVALID_PARAMETER;
  }

  Status = CheckDigestBuffer (Context->Method->DigestSize, Digest, DigestSize);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Context->Finalized = TRUE;
  if (!Context->Method->Final (Context->State, Digest)) {
    return EFI_DEVICE_ERROR;
  }

  *DigestSize = Context->Method->DigestSize;
  return EFI_SUCCESS;
}

VOID
EFIAPI
AgileCryptHashFree (
  IN AGILE_CRYPT_HASH_CONTEXT  *Context  OPTIONAL
  )
{
  if (Context != NULL) {
    FreePool (Context->State);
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
