/** @file
  Operation algorithm capabilities for the OpenSSL AgileCryptLib instance.

  Copyright (c) Microsoft Corporation.
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <Uefi.h>
#include <Library/AgileCryptLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>

#include <openssl/evp.h>
#include <openssl/objects.h>

#define MAX_ALGORITHM_OID_SIZE  80

typedef struct _CAPABILITY_NODE {
  struct _CAPABILITY_NODE  *Next;
  UINTN                    Size;
  CHAR8                    Oid[MAX_ALGORITHM_OID_SIZE];
} CAPABILITY_NODE;

typedef struct {
  UINT64            Operation;
  CAPABILITY_NODE   *Head;
  UINTN             Count;
  UINTN             OidBytes;
  EFI_STATUS        Status;
  CONST BOOLEAN     *AvailableKeyTypes;
} CAPABILITY_STATE;

typedef struct {
  INT32        NId;
  CONST CHAR8  *Name;
} KEY_TYPE;

STATIC CONST KEY_TYPE  mKeyTypes[] = {
  { EVP_PKEY_RSA,     "RSA"     },
  { EVP_PKEY_EC,      "EC"      },
  { EVP_PKEY_ED25519, "ED25519" },
  { EVP_PKEY_ED448,   "ED448"   }
};

STATIC
BOOLEAN
IsFixedOutputDigest (
  IN CONST EVP_MD  *Digest
  )
{
  return (BOOLEAN)((EVP_MD_get_size (Digest) > 0) &&
                   ((EVP_MD_get_flags (Digest) & EVP_MD_FLAG_XOF) == 0));
}

STATIC
BOOLEAN
IsAllowedDigestNid (
  IN UINT64  Operation,
  IN INT32   DigestNid
  )
{
  if (DigestNid == NID_sha1) {
#ifndef DISABLE_SHA1_DEPRECATED_INTERFACES
    return TRUE;
#else
    return FALSE;
#endif
  }

  if ((DigestNid == NID_sha256) ||
      (DigestNid == NID_sha384) ||
      (DigestNid == NID_sha512))
  {
    return TRUE;
  }

  return (BOOLEAN)(((Operation == AGILE_CRYPT_OP_HASH) ||
                    (Operation == AGILE_CRYPT_OP_X509_GET_TBS_DIGEST)) &&
                   (DigestNid == NID_sm3));
}

STATIC
BOOLEAN
StateContainsOid (
  IN CONST CAPABILITY_STATE  *State,
  IN CONST CHAR8             *Oid
  )
{
  CONST CAPABILITY_NODE  *Node;

  for (Node = State->Head; Node != NULL; Node = Node->Next) {
    if (AsciiStrCmp (Node->Oid, Oid) == 0) {
      return TRUE;
    }
  }

  return FALSE;
}

STATIC
VOID
CollectOid (
  IN OUT CAPABILITY_STATE  *State,
  IN     CONST CHAR8       *Oid
  )
{
  CAPABILITY_NODE  *Node;
  UINTN            OidSize;

  if (EFI_ERROR (State->Status) || StateContainsOid (State, Oid)) {
    return;
  }

  OidSize = AsciiStrLen (Oid) + 1;
  if ((OidSize <= 1) || (OidSize > MAX_ALGORITHM_OID_SIZE) ||
      (State->Count == MAX_UINTN) || (State->OidBytes > MAX_UINTN - OidSize))
  {
    State->Status = EFI_OUT_OF_RESOURCES;
    return;
  }

  Node = AllocateZeroPool (sizeof (*Node));
  if (Node == NULL) {
    State->Status = EFI_OUT_OF_RESOURCES;
    return;
  }

  CopyMem (Node->Oid, Oid, OidSize);
  Node->Size  = OidSize;
  Node->Next  = State->Head;
  State->Head = Node;
  State->Count++;
  State->OidBytes += OidSize;
}

STATIC
VOID
CollectNidAsOid (
  IN OUT CAPABILITY_STATE  *State,
  IN     INT32             NId
  )
{
  ASN1_OBJECT  *Object;
  CHAR8        Oid[MAX_ALGORITHM_OID_SIZE];
  int          Length;

  Object = OBJ_nid2obj (NId);
  if (Object == NULL) {
    return;
  }

  Length = OBJ_obj2txt (Oid, sizeof (Oid), Object, 1);
  if ((Length <= 0) || ((UINTN)Length >= sizeof (Oid))) {
    return;
  }

  Oid[Length] = '\0';
  CollectOid (State, Oid);
}

STATIC
BOOLEAN
IsSignatureNid (
  IN INT32  NId
  )
{
  int  DigestNid;
  int  KeyNid;

  if (NId == NID_undef) {
    return FALSE;
  }

  return (BOOLEAN)(OBJ_find_sigid_algs (NId, &DigestNid, &KeyNid) == 1);
}

STATIC
VOID
DigestVisitor (
  IN EVP_MD  *Digest,
  IN VOID    *Context
  )
{
  CAPABILITY_STATE  *State;
  INT32             DigestNid;
  UINTN             KeyIndex;
  INT32             SignatureNid;

  State = (CAPABILITY_STATE *)Context;
  if (EFI_ERROR (State->Status) || !IsFixedOutputDigest (Digest)) {
    return;
  }

  DigestNid = EVP_MD_get_type (Digest);
  if (State->Operation == AGILE_CRYPT_OP_HASH ||
      State->Operation == AGILE_CRYPT_OP_AUTHENTICODE_GET_HASH ||
      State->Operation == AGILE_CRYPT_OP_X509_GET_TBS_DIGEST)
  {
    if (IsAllowedDigestNid (State->Operation, DigestNid)) {
      CollectNidAsOid (State, DigestNid);
    }

    return;
  }

  for (KeyIndex = 0; KeyIndex < ARRAY_SIZE (mKeyTypes); KeyIndex++) {
    if (!State->AvailableKeyTypes[KeyIndex]) {
      continue;
    }

    SignatureNid = NID_undef;
    if ((OBJ_find_sigid_by_algs (&SignatureNid, DigestNid, mKeyTypes[KeyIndex].NId) == 1) &&
        IsSignatureNid (SignatureNid))
    {
      CollectNidAsOid (State, SignatureNid);
    }
  }
}

STATIC
VOID
SignatureNameVisitor (
  IN CONST CHAR8  *Name,
  IN VOID         *Context
  )
{
  CAPABILITY_STATE  *State;
  INT32             NId;

  State = (CAPABILITY_STATE *)Context;
  NId   = OBJ_txt2nid (Name);
  if (IsSignatureNid (NId)) {
    CollectNidAsOid (State, NId);
  }
}

STATIC
VOID
SignatureVisitor (
  IN EVP_SIGNATURE  *Signature,
  IN VOID           *Context
  )
{
  EVP_SIGNATURE_names_do_all (Signature, SignatureNameVisitor, Context);
}

STATIC
VOID
FreeCollectedCapabilities (
  IN OUT CAPABILITY_STATE  *State
  )
{
  CAPABILITY_NODE  *Node;
  CAPABILITY_NODE  *Next;

  for (Node = State->Head; Node != NULL; Node = Next) {
    Next = Node->Next;
    FreePool (Node);
  }
}

STATIC
EFI_STATUS
BuildCapabilities (
  IN OUT CAPABILITY_STATE         *State,
  OUT AGILE_CRYPT_OP_CAPABILITY   **Capabilities,
  OUT UINTN                       *CapabilityCount
  )
{
  AGILE_CRYPT_OP_CAPABILITY  *Result;
  CAPABILITY_NODE            *Node;
  CHAR8                      *OidCursor;
  UINTN                      ArraySize;
  UINTN                      AllocationSize;
  UINTN                      Index;

  if (EFI_ERROR (State->Status)) {
    return State->Status;
  }

  if (State->Count == 0) {
    return EFI_SUCCESS;
  }

  if (State->Count > MAX_UINTN / sizeof (*Result)) {
    return EFI_OUT_OF_RESOURCES;
  }

  ArraySize = State->Count * sizeof (*Result);
  if (ArraySize > MAX_UINTN - State->OidBytes) {
    return EFI_OUT_OF_RESOURCES;
  }

  AllocationSize = ArraySize + State->OidBytes;
  Result         = AllocateZeroPool (AllocationSize);
  if (Result == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  OidCursor = (CHAR8 *)(Result + State->Count);
  for (Node = State->Head, Index = 0; Node != NULL; Node = Node->Next, Index++) {
    CopyMem (OidCursor, Node->Oid, Node->Size);
    Result[Index].AlgorithmOid     = OidCursor;
    Result[Index].AlgorithmOidSize = Node->Size;
    OidCursor                     += Node->Size;
  }

  *Capabilities    = Result;
  *CapabilityCount = State->Count;
  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
AgileCryptGetOperationCapabilities (
  IN  UINT64                     Operation,
  OUT AGILE_CRYPT_OP_CAPABILITY  **Capabilities,
  OUT UINTN                      *CapabilityCount
  )
{
  CAPABILITY_STATE  State;
  EVP_PKEY_CTX     *KeyContext;
  BOOLEAN           AvailableKeyTypes[ARRAY_SIZE (mKeyTypes)];
  EFI_STATUS        Status;
  UINTN             KeyIndex;
  BOOLEAN           IsSignatureOperation;

  if (Capabilities != NULL) {
    *Capabilities = NULL;
  }

  if (CapabilityCount != NULL) {
    *CapabilityCount = 0;
  }

  if ((Capabilities == NULL) || (CapabilityCount == NULL) ||
      (Operation == 0) || ((Operation & (Operation - 1)) != 0))
  {
    return EFI_INVALID_PARAMETER;
  }

  if ((Operation != AGILE_CRYPT_OP_HASH) &&
      (Operation != AGILE_CRYPT_OP_CMS_VERIFY) &&
      (Operation != AGILE_CRYPT_OP_AUTHENTICODE_VERIFY) &&
      (Operation != AGILE_CRYPT_OP_AUTHENTICODE_GET_HASH) &&
      (Operation != AGILE_CRYPT_OP_X509_GET_TBS_DIGEST))
  {
    return EFI_UNSUPPORTED;
  }

  ZeroMem (&State, sizeof (State));
  State.Operation = Operation;
  State.Status    = EFI_SUCCESS;
  IsSignatureOperation = (BOOLEAN)((Operation == AGILE_CRYPT_OP_CMS_VERIFY) ||
                                   (Operation == AGILE_CRYPT_OP_AUTHENTICODE_VERIFY));

  if (IsSignatureOperation) {
    for (KeyIndex = 0; KeyIndex < ARRAY_SIZE (mKeyTypes); KeyIndex++) {
      KeyContext = EVP_PKEY_CTX_new_from_name (NULL, mKeyTypes[KeyIndex].Name, NULL);
      AvailableKeyTypes[KeyIndex] = (BOOLEAN)(KeyContext != NULL);
      EVP_PKEY_CTX_free (KeyContext);
    }

    State.AvailableKeyTypes = AvailableKeyTypes;
    EVP_MD_do_all_provided (NULL, DigestVisitor, &State);
    EVP_SIGNATURE_do_all_provided (NULL, SignatureVisitor, &State);
  } else {
    EVP_MD_do_all_provided (NULL, DigestVisitor, &State);
  }

  Status = BuildCapabilities (&State, Capabilities, CapabilityCount);
  FreeCollectedCapabilities (&State);
  return Status;
}
