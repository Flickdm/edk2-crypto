# EDK II Crypto

This repository currently hosts forward-looking development of crypto code for use in the EDK II project. It is
currently under active development as a separate repsository to facilitate easier collaboration and code review for
crypto changes.

Please see the [CONTRIBUTING.md](CONTRIBUTING.md) file for details on contributing to this repository.

If you are interested in using crypto in a production UEFI platform, please see
[CryptoPkg](https://github.com/tianocore/edk2/tree/master/CryptoPkg) in the main EDK II repository.

## Opt in from edk2

The consuming edk2 `CryptoPkg` owns the public AgileCryptLib header, class and algorithm
GUIDs. `OpensslPkg` implements it. `MbedTlsPkg` contains the existing Mbed
TLS BaseCryptLib implementation, not an AgileCryptLib provider. There is
no OneCrypto dependency for direct-source consumers. For a shared DXE provider,
see [OneCrypto v2](OneCryptoPkg/Readme.md).

Use edk2 contract revision `9bc7d8bb9abe2b6fe6489f73ab7b5282eff4dc41` or a descendant.
From the consuming edk2 root:

```sh
git submodule add https://github.com/Flickdm/edk2-crypto.git edk2-crypto
git -C edk2-crypto checkout --detach <reviewed-split-commit>
git submodule update --init --recursive -- edk2-crypto
git add .gitmodules edk2-crypto
```

Commit the gitlink with the consumer changes. Keep stock edk2 as the
workspace; append the submodule root to `PACKAGES_PATH`. For example, in
a Linux build shell, before sourcing `edksetup.sh`:

```sh
export WORKSPACE="$PWD"
export PACKAGES_PATH="$WORKSPACE:$WORKSPACE/edk2-crypto"
```

The consumer INF adds `CryptoPkg/CryptoPkg.dec` to `[Packages]`
and `AgileCryptLib` to `[LibraryClasses]`. Include
`<Library/AgileCryptLib.h>` and declare any algorithm GUIDs referenced by
the consumer in its `[Guids]` section. In the platform DSC, scope the
following bindings to the final component that links the consumer:

```ini
    <LibraryClasses>
      AgileCryptLib|OpensslPkg/Library/AgileCryptLib/AgileCryptLib.inf
      OpensslLib|OpensslPkg/Library/OpensslLib/OpensslLibFull.inf
```

If the same component still links an OpenSSL-backed BaseCryptLib, select
`BaseCryptLib|OpensslPkg/Library/BaseCryptLib/BaseCryptLib.inf` for that
DXE component as well, so both compile against the same backend. Leave
other components' bindings unchanged. **CryptoPkg is owned by edk2** and is
not vendored here. References to `CryptoPkg/CryptoPkg.dec`, the Crypto
Protocol/PPI drivers, and the legacy library interfaces resolve to the
consuming edk2 checkout.

## Building

To build the code in this repository, you will need to set up an EDK II build environment. Please refer to
[How to Build EDK II With Stuart](https://github.com/tianocore/tianocore.github.io/wiki/How-to-Build-With-Stuart)
and use the following commmands specific to this repository:

These instructions have only been tested on Windows with Visual Studio 2022. It is assumed developers currently
working in the repo are familiar with workspace setup in their preferred environment.

- Setup: `stuart_ci_setup -c ./.pytool/CISettings.py`
- Update: `stuart_update -c ./.pytool/CISettings.py`
- Submodule Update: `git submodule update --init`
- One-Time Tools Build: `python .\EDK2\BaseTools\Edk2ToolsBuild.py -t VS2022`
- Build: `stuart_ci_build -c ./.pytool/CISettings.py`
