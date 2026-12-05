> [!WARNING]
> **Unsigned Preview Build.** Current preview builds are not yet signed with Windows or Apple code-signing certificates. The offline update-signing key ceremony is also pending. Operating systems may display security warnings when installing or launching these builds. Verify downloaded files using the published SHA-256 checksums. Do not interpret checksum verification as proof of publisher identity.

## Downloads

| System | File |
| --- | --- |
| Windows 10/11 (64-bit) | `Qalaa-Setup-{{VERSION}}-x64.exe` (installs for your user; no administrator rights) |
| macOS 12+ (Apple silicon) | `Qalaa-{{VERSION}}-mac-aarch64.dmg` (the `.zip` is the same app, for the updater) |
| Debian, Ubuntu, Mint (64-bit) | `qalaa_{{VERSION}}_amd64.deb` |
| Any 64-bit Linux | `qalaa-{{VERSION}}-linux-x86_64.tar.gz` (portable) |
| Android 10+ | `Qalaa-*.apk` |
| Chrome, Edge, Brave | `qalaa-extension-*-chrome.zip` |
| Firefox | `qalaa-extension-*-firefox.xpi` |
| Thunderbird | `qalaa-thunderbird-*.xpi` |

Software bills of materials (CycloneDX) are attached as `*.cdx.json`.

## Verify your download

`SHA256SUMS.txt` lists the SHA-256 of every file attached to this release. Put it in the same folder as your download, then:

```sh
# Linux (checks the files you downloaded, skips the others)
sha256sum --ignore-missing -c SHA256SUMS.txt
# macOS (one file)
grep "  Qalaa-{{VERSION}}-mac-aarch64.dmg$" SHA256SUMS.txt | shasum -a 256 -c
```

```powershell
# Windows PowerShell
$file = "Qalaa-Setup-{{VERSION}}-x64.exe"
$expected = (Select-String -Path SHA256SUMS.txt -Pattern ("^([0-9a-f]{64})  " + [regex]::Escape($file) + "$")).Matches[0].Groups[1].Value
$actual = (Get-FileHash -Algorithm SHA256 $file).Hash.ToLower()
if ($expected -and $actual -eq $expected) { "OK: $file" } else { "MISMATCH or not listed: $file" }
```

A matching checksum shows the file is the one published here, unchanged. It does not prove who published it: that is what code signing is for, and these builds aren't code-signed yet.
