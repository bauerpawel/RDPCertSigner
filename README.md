# RDP Certificate Signer

A Windows desktop application (WPF / .NET 10) that signs `.rdp` files with one reusable **publisher certificate** — so Remote Desktop shows your name as a verified publisher instead of the "unknown publisher" warning.

Create the certificate once, send its `.cer` to your clients once, and sign any number of `.rdp` files for any number of servers with it.

![RDP Certificate Signer](asset/screen.png)

## Download

Ready-to-use builds are available on the [Releases](../../releases) page. No installation required — run `RDPCertSigner.exe` as Administrator.

- **self-contained** — .NET runtime bundled (~65 MB)
- **framework-dependent** — requires the .NET 10 Desktop Runtime on the target PC (~0.4 MB)

## Requirements

- Windows 10 / 11
- Administrator privileges (required to write to the computer's certificate store)

## How It Works

### Step 1 — Publisher certificate

- **Use an existing certificate.** The list shows certificates from `LocalMachine\My` that have a private key and are currently valid. Certificates created by this app are listed first. On start, the newest one is selected automatically, so after a restart you keep signing with the same certificate.
- **Generate a new one.** Enter the **publisher name** (shown to users when they open the file) and the validity in years (1–20, default 5). The app creates a self-signed certificate (RSA-2048, SHA-256, Server Authentication EKU, not a CA) and installs it in `LocalMachine\My` (with the private key) and `LocalMachine\Root`. If you already have a certificate, the app warns you first: a new certificate means every client must install a new `.cer`.
- **Import from `.pfx`.** Use the same certificate on another server.

### Step 2 — Share the certificate

- **Export `.cer`** (or `.crt`) — public key only, for your clients.
- **Export `.pfx`** — includes the private key, password-protected (AES-256, PBKDF2-SHA256 with 100 000 iterations). Use it only to move the certificate to another server of your own.

### Step 3 — Sign RDP files

Select one or more `.rdp` files and click **Sign**. The app runs the Windows built-in `rdpsign.exe` for each file, logs every result, and shows a summary. A file that fails does not stop the others.

**Sign and save package (.zip)** signs the files and, if all succeeded, saves a package for the client:

- the signed `.rdp` files,
- `<publisher name>.cer`,
- `Instructions.txt` / `Instrukcja.txt` — step-by-step installation instructions with the publisher name, thumbprint and expiry date, in the current UI language.

A scrollable activity log at the bottom of the window shows the output of every operation.

## How to Trust the Certificate on Client PCs

1. Send the client the package from Step 3 (or the `.cer` exported in Step 2).
2. On the client PC, double-click the `.cer` file → **Install Certificate** → **Local Machine** (or **Current User**) → **Place all certificates in the following store** → **Trusted Root Certification Authorities**.
3. Every `.rdp` file signed with this certificate — for any server — now opens with the publisher shown as verified.

Notes:

- Since the April 2026 Windows update, Remote Desktop shows a security dialog for every `.rdp` file, including signed ones. With a trusted publisher it shows "Verify the publisher" with your name instead of "Unknown publisher". Local resources (drives, clipboard) are off by default and must be ticked in that dialog.
- When the certificate expires, files signed with it show "Unknown publisher" again, and clients need a new `.cer`. `mstsc` checks only the current validity of the signing certificate.

## Language Support

The UI is available in **English** and **Polish**. Switch at any time using the **EN** / **PL** buttons in the top-right corner.

## Build from Source

```bat
# Prerequisites: .NET 10 SDK (see global.json for the minimum version)

# Debug run
dotnet run --project RDPCertSigner.csproj

# Tests
dotnet test tests/RDPCertSigner.Tests

# Single-file release builds (output: dist/self-contained, dist/framework-dependent)
build.bat
```
