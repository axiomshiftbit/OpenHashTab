# OpenHashTab

**English** · [Русский](README.md)

Calculate and verify file hashes in Windows Explorer, a standalone window, or scripts. Compare files and folders and export verification reports.

[Download](https://github.com/axiomshiftbit/OpenHashTab/releases) · [Build and tests](https://github.com/axiomshiftbit/OpenHashTab/actions/workflows/ci.yml) · [GPL-3.0-or-later](COPYING)

## Install and use

Download one MSI for **OpenHashTab 3.1.5**. Choose the row for your Windows architecture. **Machine** requires administrator privileges. **User** installs for your account without elevation.

| Platform | Current account only | All users |
| --- | --- | --- |
| Intel or AMD, Windows x64 | `OpenHashTab_User_x64.msi` | `OpenHashTab_Machine_x64.msi` |
| Windows on Arm, ARM64 | `OpenHashTab_User_ARM64.msi` | `OpenHashTab_Machine_ARM64.msi` |

For upgrades, keep the same **User** or **Machine** scope. The installer lets you deselect **Add Property Sheet Page**, **Add Context Menu** and **Register checksum file types** individually. To install for one user without registering checksum file types, run `msiexec /i OpenHashTab_User_x64.msi ADDLOCAL=ShExt,PropSheet,ContextMenu REMOVE=FileAssociations /qn` from the folder containing the MSI.

MSI filenames omit the version. Download the installer from the release you want. The installers are unsigned. The `SHA256SUMS.txt` file inside the ZIP covers the four MSI packages. The file of the same name on the release page covers the two archives.

- `OpenHashTab-3.1.5-Windows11-candidate.zip` contains all four MSI packages, documentation, licenses, build information and SHA-256 checksums. Extract the archive and run the appropriate MSI.
- `OpenHashTab-3.1.5-source.tar.gz` contains the source code and pinned submodules for building from source.

OpenHashTab targets Windows 11 x64/ARM64. Local testing also covers Windows 10 Enterprise LTSC. See Actions for the Windows 11 versions and results.

1. Right-click a file and select **Properties → Hashes**. In Windows 11 use **Show more options → Hashes** for the standalone window.
2. Choose algorithms in **Settings**. Paste a known hash into **Check against** to compare it. Double-click a hash to copy it.
3. Use **Export…** to create a checksum file for later verification. **Verification report…** saves the results as JSON or CSV.

## Features

- **61 hash variants** with algorithm search, descriptions, presets and a **Restore defaults** button.
- **Compare…** checks two files or folders. Select **Differences and errors**, search by path or hash and choose **Save visible rows**. The **Possible rename** column groups files with matching sizes and hashes under the same number. No files are moved.
- **Retry errors** reads only the files that failed. The report records attempt times and the source of each expected hash. You can save a partial checksum list under a new name.
- The results menu copies selected rows, filenames, full paths or hashes. **Show in folder** selects the file in Explorer.
- Progress shows processed bytes, average speed and estimated time remaining. You can cancel an operation.
- The CLI creates and verifies checksum files, compares folders and computes multiple hashes in a single read. Unicode and long paths are supported.
- Optional VirusTotal lookup.

The **Recommended** preset selects SHA-256 and BLAKE3. Legacy checksums remain available for compatibility. [Algorithm parameters and sources](Algorithms/extended/README.md) · [Reference test vectors](tests/ExtendedHashVectors.md)

In reports from the main window, `source` identifies the expected hash. A checksum list or a neighboring checksum file (`manifest`) takes precedence. The value from **Check against** (`input`) applies only to files without a reference value and requires confirmation. New optional fields include `attempts` (UTC timestamps), `rename_group` and `path_exact`. Read CSV columns by header name.

**When upgrading from a version earlier than 3.1.4**, review old SFV lists for filenames starting with `;` or containing two consecutive spaces. In a copy of the original list, prefix ambiguous relative names with `./`, for example `./;lost.txt 352441C2`. Preserve the original CRC and any spaces in the name. Run `verify --algorithm CRC32` and check that every expected file appears in the report. Recalculate K12-256, K12-264 and K12-512 hashes made by a 32-bit process for files of 32 TiB minus one byte or larger. Also recalculate ParallelHash hashes for nonempty files from the original implementation before the 3.1.2 fix.

## Supported hashes

All **61 variants** are listed below, using their names in the application. Different output lengths count as separate variants.

| Family | Supported variants |
| --- | --- |
| CRC | `CRC32`, `CRC64` |
| xxHash | `XXH32`, `XXH64`, `XXH3-64`, `XXH3-128` |
| MD | `MD4`, `MD5` |
| RIPEMD | `RipeMD160` |
| SHA-1 | `SHA-1` |
| SHA-2 | `SHA-224`, `SHA-256`, `SHA-384`, `SHA-512`, `SHA-512/224`, `SHA-512/256` |
| SHA-3 | `SHA3-224`, `SHA3-256`, `SHA3-384`, `SHA3-512` |
| SHAKE | `SHAKE128-256`, `SHAKE256-512` |
| BLAKE2 | `Blake2sp`, `BLAKE2b-256`, `BLAKE2b-512`, `BLAKE2s-256` |
| BLAKE3 | `BLAKE3`, `BLAKE3-512` |
| KangarooTwelve | `K12-264`, `K12-256`, `K12-512` |
| ParallelHash | `PH128-264`, `PH256-528` |
| Streebog (GOST R 34.11-2012) | `GOST 2012 (256)`, `GOST 2012 (512)` |
| BelT | `belt-hash` |
| eDonkey | `eD2k`, `eD2k (Old)` |
| QuickXorHash | `QuickXorHash` |
| Ascon | `Ascon-Hash256`, `Ascon-XOF128-256`, `Ascon-CXOF128-256` |
| TurboSHAKE | `TurboSHAKE128-256`, `TurboSHAKE256-512` |
| KT256 | `KT256-512` |
| Kupyna | `Kupyna-256`, `Kupyna-384`, `Kupyna-512` |
| Skein | `Skein-256-256`, `Skein-512-256`, `Skein-512-512`, `Skein-1024-1024` |
| Grøstl | `Groestl-224`, `Groestl-256`, `Groestl-384`, `Groestl-512` |
| JH | `JH-224`, `JH-256`, `JH-384`, `JH-512` |
| Whirlpool | `Whirlpool` |

## Command line

PowerShell example for a **Machine** installation. To verify a copy on another drive, move `checks.sha256` and the `Photos` folder together, keeping their relative locations.

```powershell
$cli = 'C:\Program Files\OpenHashTab\OpenHashTabCLI.exe'
& $cli algorithms
& $cli hash --algorithms 'SHA-256,BLAKE3' 'C:\Data\file.iso'
& $cli manifest --algorithm SHA-256 --output 'C:\Data\checks.sha256' 'C:\Data\Photos'
& $cli verify --algorithm SHA-256 'C:\Data\checks.sha256'
& $cli compare --format json 'C:\Data\before' 'C:\Data\after'
```

Exit codes are **0** for success, **1** for differences, **2** for invalid arguments, **3** for a read, operation or output error and **4** for cancellation. [Detailed guide, formats and limitations (Russian)](docs/Usage.md).

## Screenshots

OpenHashTab 3.1.4 with sample files.

![English main window with calculated hashes](docs/screenshots/main-en.png)

<details>
<summary>Settings and folder comparison</summary>

![English algorithm and display settings](docs/screenshots/settings-en.png)

![English folder comparison showing matches, differences and missing files](docs/screenshots/comparison-en.png)

</details>

## Privacy and testing

Hash calculation is local. After consent, VirusTotal receives the hash, file path and creation date; file contents are not uploaded. Update checks contact GitHub on request. Administrators can disable VirusTotal with a nonzero `ForceDisableVT` DWORD under `HKLM\SOFTWARE\OpenHashTab` (both registry views if using x86 and x64 components). `LangIdOverride` under `HKCU\SOFTWARE\OpenHashTab` selects the UI language: `1033` English, `1049` Russian.

CI includes known-answer and streaming tests, x86/x64/ARM64 builds, Windows 11 installation/upgrade/repair/uninstall, CodeQL, OSV/NVD, ASan/UBSan, Defender and Sysmon. These checks are not cryptographic certification; the Skein archive has no OSV package identifier. Folder comparison is not a filesystem snapshot and does not compare ACLs or alternate data streams.

## Build

Windows; Visual Studio 2022 C++, Clang, CMake, Ninja, Python 3, .NET SDK, Windows SDK/WDK 10.0.26100.0 and PowerShell 7.3+:

```powershell
git submodule update --init --recursive
pwsh ./build_all.ps1 -Compiler MSVC
```

## Credits and license

Based on **[OpenHashTab](https://github.com/namazso/OpenHashTab)** by **[namazso](https://github.com/namazso)**. This independently maintained repository started from the `master` branch of [MarkDDi/OpenHashTab](https://github.com/MarkDDi/OpenHashTab), preserving its history. It does not imply endorsement by the original author.

Copyright 2019–2025 namazso and the respective contributors. [GNU GPL v3 or later](COPYING); third-party notices remain in the sources and packages. See [installer notices](Setup/InstallerLicense.rtf), [Bee2 license](Algorithms/bee2/bee2/LICENSE.txt), and [additional implementations](Algorithms/extended/README.md).
