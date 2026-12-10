<p align="center"><img src="build/appicon.png" width="88" height="88" alt="Brivacoin Vault"></p>

# Brivacoin Vault

**Official desktop client 1.0.0 · Created by Ibram · [MIT license](LICENSE)**

Vault encrypts a file on your computer and distributes the encrypted pieces across a network of participants. You can also send encrypted messages, transfer IBR and offer spare disk space to other users.

## Download Brivacoin Vault 1.0.0

Choose the ZIP for your computer. Each package includes the app, the signed network profile and an English guide. The **Code → Download ZIP** button gives you the source code for building Vault yourself.

| Download | Processor | Requirements |
| --- | --- | --- |
| **[Windows ZIP](https://github.com/Brivacoin/Brivacoin/releases/download/v1.0.0/Brivacoin-1.0.0-Vault-Windows-x64.zip)** | Intel or AMD x64 | WebView2 |
| **[macOS ZIP](https://github.com/Brivacoin/Brivacoin/releases/download/v1.0.0/Brivacoin-1.0.0-Vault-Mac-Apple-Silicon.zip)** | Apple silicon (M series) | macOS 13 or later |
| **[Linux ZIP](https://github.com/Brivacoin/Brivacoin/releases/download/v1.0.0/Brivacoin-1.0.0-Vault-Linux-x64.zip)** | Intel or AMD x64 | GTK 3 and WebKitGTK 4.1 |

[Release notes and all downloads](https://github.com/Brivacoin/Brivacoin/releases/tag/v1.0.0) · [SHA-256 checksums](https://github.com/Brivacoin/Brivacoin/releases/download/v1.0.0/SHA256SUMS.txt) · [Signed network profile](https://github.com/Brivacoin/Brivacoin/releases/download/v1.0.0/brivacoin-public.json)

**Network start is scheduled for 1 January 2027 at 00:00 UTC.** You can set up your wallet in advance. A new wallet starts at zero. The network must confirm the first block before any rewards can be credited. Installing early does not guarantee a reward.

> **Before you run Vault**
>
> Vault has not had an independent security audit. Independent reviews are welcome. The Windows app is unsigned. The Mac app uses ad hoc signing and has no Apple notarization. Read the [security notes](SECURITY.md) and keep backups of your files.

## Get started

[User guide](USER-GUIDE.txt) · [Build from source](BUILD.md) · [Security and recovery](SECURITY.md)

1. **Verify the download.** Follow the [checksum instructions](USER-GUIDE.txt) for your platform and compare the result with [SHA256SUMS.txt](https://github.com/Brivacoin/Brivacoin/releases/download/v1.0.0/SHA256SUMS.txt). Extract the whole ZIP to a new folder. Keep the files together.
2. **Open Brivacoin.** The signed file named `brivacoin-public.json` belongs beside the executable or next to the Mac app. Check the network fingerprint below.
3. **Create or restore a wallet.** Choose a unique password. Write the 12 recovery words down in order and keep them offline. Never share them.
4. **Reserve at least 10 GB.** Review the participation rules and choose **Start my node**. This can use disk space and bandwidth immediately. Open **Network settings** to check the connection.
5. **Test with a small file.** After wallet activation, choose a non-sensitive file you can replace. Review the storage quote before paying. Download the file and compare it with the original. Vault supports files up to 3 GB each.

> **Back up your file catalog.** Recovery words restore your keys. To find your uploads again, you also need your file catalog. Use **Back up file catalog** after uploads and store the encrypted backup on a second device. Keep the original files.

## One network

Vault checks the signed profile against a fixed **Genesis fingerprint**. This value identifies the network's starting configuration.

```text
3e09d20123b2b425534385cca98081a4646d00854b37a0e0183678290e8c4e17
```

If the application reports a mismatch, stop and verify your download. Do not delete your wallet or replace your backups. A modified copy of the software can follow different rules. Verify the fingerprint through an independent trusted source whenever possible.

## Storage and rewards

IBR is the network unit used to pay for storage and reward participation. The lifetime issuance limit is **75,000,000 IBR**. There is no guaranteed reward, market value or availability of stored data.

| Question | Answer |
| --- | --- |
| When does the first IBR appear? | Vault automatically requests a one-time 1 IBR grant for a new wallet. Confirmation and remaining budget are required. The pool covers up to 100,000 grants. |
| Can empty space qualify? | Yes. A verified reservation of at least 10 GB can qualify even when no customer files are stored. |
| How are ordinary rewards divided? | Each eligible ten-second interval allocates 30% by verified reserved space and the remainder by eligible occupied space. When no eligible space is occupied, reservations determine the full allocation. Hourly settlement needs confirmation. |
| Can anyone validate? | Every client checks blocks. A wallet can gain signing rights after meeting the eligibility requirements and a confirmed membership change. |
| Who approves storage prices? | A price change requires at least 100 eligible voting wallets representing at least half the eligible voting weight. |
| Are ten copies guaranteed? | No. The distribution target is ten distinct host identities. One person can run multiple hosts. Always keep your own backups. |

## Network launch and security

Two initial signing keys under common control must confirm the first block. The network can stall if either is offline. Until the first confirmation, a designated starting address alone can qualify for the entire scheduled reward for eligible hours. The [security notes](SECURITY.md) explain the launch rules, the transition to community validation and the limits of recovery.

For a non-sensitive bug, [open an issue](https://github.com/Brivacoin/Brivacoin/issues) with your operating system, Vault version, steps to reproduce and the result. Keep recovery words, keys, personal data and unredacted logs private.

## Source code and independent review

The [user client source](BUILD.md) is available under the MIT license. It differs from the code used to build the official download packages. A source review alone cannot verify the distributed executables. See the [security policy](SECURITY.md) for private reporting guidance.

[Third-party notices](THIRD-PARTY-NOTICES.txt)
