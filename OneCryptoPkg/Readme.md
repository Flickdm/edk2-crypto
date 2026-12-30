# OneCrypto v2 for DXE

This is an alternative to linking the OpenSSL AgileCryptLib instance into
each DXE driver. Like Mu's load-by-protocol path, it uses a provider image
and a loader. Both are **boot-services DXE drivers**. The v2 producer uses
normal DXE library constructors and platform services directly. It does not
load a PE image itself, inject a v1 dependency table, or call into MM.

The binary publishes its resident table on a private v2 GUID. The loader
checks the major version, minimum size and all 34 required function pointers
before publishing the public v2 GUID. Clients depend on that GUID and bind
to the same table for calls and releases. Deploy one resident producer and
loader; unloading, replacing the provider, and calls after ExitBootServices
are not supported. There is no v1.1 dispatch table, GUID alias, or fallback.
Existing v1.1 binaries are separate deployments.

The public v2 protocol (`CryptoPkg/Include/Protocol/OneCryptoV2.h` in edk2) freezes the
EFIAPI signatures, slot order, and referenced AgileCryptLib data layouts for
the same UEFI architecture. Minor versions may append slots; never reorder
or reinterpret existing ones. Capabilities describe the provider, not policy.
An unsupported operation has a callable slot and follows the AgileCryptLib
unsupported-operation contract. Release buffers, chains and contexts with
the matching provider function, never with the caller's allocator.

## Platform integration

Use the [stock-first submodule setup](../README.md#opt-in-from-edk2).
In the platform DSC's `[Components]` add:

```ini
!include OneCryptoPkg/OneCryptoV2Dxe.dsc.inc
```

Include both drivers in a trusted DXE firmware volume in the platform FDF:

```ini
INF OneCryptoPkg/OneCryptoBin/OneCryptoBinDxe.inf
INF OneCryptoPkg/OneCryptoLoaders/OneCryptoLoaderDxe.inf
```

In each opted-in consumer component's `<LibraryClasses>` block, bind:

```ini
      AgileCryptLib|CryptoPkg/Library/AgileCryptLibOnOneCrypto/AgileCryptLibOnOneCrypto.inf
```

Leave the producer **source-linked**. The forwarding library adds a public
protocol dependency; using it in the producer would introduce a dispatch
cycle. A partially migrated verifier may still link a second crypto backend
for legacy BaseCryptLib calls. Measure the total linked images or compressed
FV for the platform; smaller consumers alone do not demonstrate a net saving.

## Host conformance

```sh
build -p OpensslPkg/Test/CryptoPkgHostUnitTest.dsc \
  -m CryptoPkg/Test/UnitTest/Library/AgileCryptLib/OneCryptoV2Host.inf -a X64 -b NOOPT -t GCC
Build/CryptoPkg/HostTest/NOOPT_GCC/X64/OneCryptoV2UnitTestHost
```

The host test substitutes protocol discovery and installation only. It
executes the real binary and loader entry points and runs the existing
Agile conformance suite through the client and dispatch table. Provider
symbols are renamed **only in the host fixture**, because real firmware
links the client and provider into separate images. The SHA-1-disabled
profile uses `-D AGILE_TEST_DISABLE_SHA1=TRUE`.
