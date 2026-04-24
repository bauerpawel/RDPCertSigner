# RDP Certificate Signer

A Windows desktop application (WPF / .NET 10) that automates signing `.rdp` files with a self-signed certificate — eliminating the "publisher cannot be verified" warning when opening Remote Desktop connections.

![RDP Certificate Signer](asset/remote_desktop.png)

## Download

Ready-to-use builds are available on the [Releases](../../releases) page.  
Download `RDPCertSigner.exe` — no installation required, just run it as Administrator.

## Requirements

- Windows 10 / 11
- Administrator privileges (required to write to the Windows certificate store)

## How It Works

The application guides you through three steps:

### Step 1 — Generate a certificate

Enter the hostname of your RDP server and click **Generate new certificate**.  
The app creates a self-signed X.509 certificate (RSA-2048, SHA-256, Server Authentication EKU) in memory and displays its SHA-256 thumbprint.

### Step 2 — Install the certificate

Click **Make available in system (Add to store)** to install the certificate into `LocalMachine\My` and `LocalMachine\Root`.  
This allows the local machine to trust the certificate and enables `rdpsign.exe` to use it.

Optionally, export the certificate as a `.cer` file (public key only, no private key) and distribute it to client PCs.  
Installing it on a client machine removes the trust warning when the signed `.rdp` file is opened there.

### Step 3 — Sign the RDP file

Select an `.rdp` file and click **Sign RDP file**.  
The app calls the Windows built-in `rdpsign.exe /sha256 <thumbprint> <file>` to embed the certificate signature into the file.

A scrollable activity log at the bottom of the window shows the output of every operation.

## Language Support

The UI is available in **English** and **Polish**. Switch at any time using the **EN** / **PL** buttons in the top-right corner.

## Build from Source

```bat
# Prerequisites: .NET 10 SDK

# Debug run
dotnet run --project RDPCertSigner.csproj

# Self-contained single-file release build (output: dist/)
build.bat
```

## How to Trust the Certificate on Client PCs

1. In Step 2, export the `.cer` file.
2. On each client PC, double-click the `.cer` file → **Install Certificate** → **Local Machine** → place it in **Trusted Root Certification Authorities**.
3. After that, opening the signed `.rdp` file will no longer show a publisher warning.
