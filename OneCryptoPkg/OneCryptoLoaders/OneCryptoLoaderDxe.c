/** @file
  Publish a compatible, resident DXE provider under the public v2 GUID.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/OneCryptoV2.h>

EFI_STATUS
EFIAPI
OneCryptoLoaderEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  ONE_CRYPTO_V2_PROTOCOL  *Provider;
  EFI_STATUS              Status;

  Status = gBS->LocateProtocol (&gOneCryptoV2PrivateProtocolGuid, NULL, (VOID **)&Provider);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  if (!OneCryptoV2IsCompatible (Provider)) {
    return EFI_INCOMPATIBLE_VERSION;
  }

  return gBS->InstallProtocolInterface (
                &ImageHandle,
                &gOneCryptoV2ProtocolGuid,
                EFI_NATIVE_INTERFACE,
                Provider
                );
}
