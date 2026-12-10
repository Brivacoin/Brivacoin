## Brivacoin Vault 1.0.0

**Official desktop applications · Created by Ibram**

The network is scheduled to start on **1 January 2027 at 00:00 UTC**. You can create a wallet in advance. A new wallet starts at zero. Activation and rewards depend on network confirmation and eligibility.

### Download for your computer

- [Windows x64](https://github.com/Brivacoin/Brivacoin/releases/download/v1.0.0/Brivacoin-1.0.0-Vault-Windows-x64.zip) requires WebView2.
- [macOS on Apple silicon](https://github.com/Brivacoin/Brivacoin/releases/download/v1.0.0/Brivacoin-1.0.0-Vault-Mac-Apple-Silicon.zip) requires macOS 13 or later.
- [Linux x64](https://github.com/Brivacoin/Brivacoin/releases/download/v1.0.0/Brivacoin-1.0.0-Vault-Linux-x64.zip) requires GTK 3 and WebKitGTK 4.1.

Check your ZIP against [SHA256SUMS.txt](https://github.com/Brivacoin/Brivacoin/releases/download/v1.0.0/SHA256SUMS.txt) using the [user guide](https://github.com/Brivacoin/Brivacoin/blob/main/USER-GUIDE.txt). Extract the whole ZIP. Each package includes README.txt and the signed network profile. Keep brivacoin-public.json beside the app. The [separate profile](https://github.com/Brivacoin/Brivacoin/releases/download/v1.0.0/brivacoin-public.json) is available as a spare copy.

**Genesis fingerprint**

```text
3e09d20123b2b425534385cca98081a4646d00854b37a0e0183678290e8c4e17
```

### Security and independent review

Vault has not had an independent security audit. Independent reviews are welcome. The Windows executable is unsigned. The Mac application uses ad hoc signing without Apple notarization. Read the [security and recovery notes](https://github.com/Brivacoin/Brivacoin/blob/main/SECURITY.md) before use. Keep offline backups of recovery words, your file catalog and original files.

The [user client source](https://github.com/Brivacoin/Brivacoin/tree/v1.0.0) differs from the code used to build the packaged executables. A review of the source alone cannot verify the distributed applications.
