# Quantum Ready Connector

The desktop companion to Sectigo Quantum Ready. A browser page cannot reach private
addresses by itself, so this small app runs on your computer and carries the page's
handshakes to your own network. The TLS, SSH and IKEv2 logic stays in the browser tab; the
connector only moves bytes.

## What it will and will not do

- Listens on this computer only (loopback) and answers only the Quantum Ready page.
- Carries fixed protocol openings and TLS ClientHello records, nothing else. It is not a proxy.
- Over UDP it sends one IKEv2 `IKE_SA_INIT` question, and three discovery questions
  (mDNS, SSDP, NetBIOS name status) on the local network.
- Stores nothing and has no telemetry.

The guards are in [`connector/src/server.rs`](connector/src/server.rs) and
[`connector/src/discover.rs`](connector/src/discover.rs).

## Verify a download

Every build is made by the workflow in this repository and signed with a GitHub artifact
attestation. With the [GitHub CLI](https://cli.github.com):

```
gh attestation verify QuantumReadyConnector.exe --repo hassard0/qv_clients
gh attestation verify QuantumReadyConnector-mac.zip --repo hassard0/qv_clients
```

A pass means the file is byte-for-byte what this workflow built from the commit shown.
The attestation does not replace operating-system code signing, so Windows SmartScreen and
macOS Gatekeeper may still warn on first run.

## Build it yourself

Rust stable, then in `connector/`:

- Windows: `cargo build --release --features custom-protocol`
- macOS: `bash package-mac.sh`
