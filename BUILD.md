# Build Brivacoin Vault

These instructions build the user client for the existing Brivacoin network. The published source differs from the code used to compile the official ZIPs. If you have an application ZIP, follow the [user guide](USER-GUIDE.txt).

## Choose a build environment

Use the Go version in [.go-version](.go-version) and Python 3.11 or later. Build on the target operating system and architecture. Run commands from the repository root. Use `python` instead of `python3` if that is the command on your system.

| System | Platform value | Additional build dependencies |
| --- | --- | --- |
| Windows x64 | `windows/amd64` | WebView2 and the Wails CLI below |
| macOS on Apple silicon | `darwin/arm64` | Xcode command line tools including codesign |
| Ubuntu 24.04 x64 | `linux/amd64` | build-essential, pkg-config, libgtk-3-dev, libwebkit2gtk-4.1-dev |

On Windows, install the pinned Wails CLI and make sure the Go binary directory is in your PATH.

```powershell
go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.1
```

## Check the source

```sh
go mod download
go mod verify
go vet ./...
go test -count=1 ./...
```

On Linux, run `sha256sum -c SOURCE-SHA256SUMS.txt` to check the source files. On macOS, run `shasum -a 256 -c SOURCE-SHA256SUMS.txt`. These checks cover the files in the source tree. They do not verify who supplied the archive.

## Build the application

Use the matching pair of commands for your computer. The first downloads and verifies the Tor runtime for that platform. The second compiles the desktop app, checks the network profile and creates a ZIP with checksums.

**Windows x64**

```powershell
go run ./cmd/torbundle -platform windows/amd64
python scripts/build_vault.py --platform windows/amd64
```

**macOS on Apple silicon**

```sh
go run ./cmd/torbundle -platform darwin/arm64
python3 scripts/build_vault.py --platform darwin/arm64
```

**Linux x64**

```sh
go run ./cmd/torbundle -platform linux/amd64
python3 scripts/build_vault.py --platform linux/amd64
```

Find the ZIP and its `.sha256` file in `build/bin`. Extract into a fresh folder. The app and the signed network profile ship together. Check the [Genesis fingerprint](README.md#one-network) before using the wallet.

The [build workflow](.github/workflows/vault.yml) checks all three platforms and tests the wallet screen. The Windows executable has no publisher signature. The Mac build uses local ad hoc signing without Apple notarization.
