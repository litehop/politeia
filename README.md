# politeia

kubeconfig parsing, mutual-TLS (`tokio-rustls`) connector construction, and a
minimal [`hyper`](https://crates.io/crates/hyper) HTTP/1.1 API client with
watch-streaming support for Kubernetes-style API servers.

## Features

- **`parse_kubeconfig`** — read a kubeconfig file and extract TLS credentials
  (`ClientCreds`: server URL, CA cert, client cert, client key) via lightweight
  manual YAML field extraction (no `serde_yaml` dependency).
- **`build_tls_connector`** — build an mTLS `tokio_rustls::TlsConnector` from the
  parsed credentials, installing the ML-KEM-768 hybrid post-quantum key exchange
  provider (`rustls-post-quantum`).
- **`kubeconfig_client`** — build a `HyperApiClient` from a kubeconfig using
  inline `*-data` fields and/or `certificate-authority`, `client-certificate`,
  `client-key` file paths (relative paths resolve against the kubeconfig's
  directory). File-backed material is re-read every 30s
  (`kubeconfig_client_with_reload` sets or disables the interval); changed
  content that builds cleanly replaces the connector for new connections and
  ends open `watch_stream`s so the caller's reconnect loop reopens them. A
  corrupt, partial or mismatched replacement keeps the previous connector.
- **`in_cluster_client`** — build a `HyperApiClient` from the pod's ServiceAccount
  (`KUBERNETES_SERVICE_HOST`/`_PORT`, `ca.crt`, rotating `token` re-read every
  minute); TLS is CA-only (`build_ca_only_tls_connector`), no client cert.
- **`HyperApiClient`** — a minimal TLS client for the API server. When the
  server negotiates `h2` (ALPN), every request and watch is a stream on a
  shared HTTP/2 connection; a further connection is opened only when the
  server's `MAX_CONCURRENT_STREAMS` is reached. Otherwise it falls back to
  pooled HTTP/1.1 connections (one per watch). Supports plain requests, custom
  content types, per-call `Accept` (`request_accept`, `watch_stream_accept`,
  `ACCEPT_METADATA_LIST`, `ACCEPT_METADATA` for `PartialObjectMetadata`), and
  newline-delimited JSON **watch streams**.
- **`drain_watch_buffer`** — the canonical newline-delimited-JSON watch-event
  parser used by `HyperApiClient::watch_stream`, exported for reuse.

## Usage

```toml
[dependencies]
politeia = { git = "https://github.com/litehop/politeia", tag = "v0.1.0" }
```

```rust
use politeia::{build_tls_connector, parse_kubeconfig, HyperApiClient};

# async fn run() -> anyhow::Result<()> {
let creds = parse_kubeconfig("/path/to/kubeconfig")?;
let connector = build_tls_connector(&creds)?;
let client = HyperApiClient {
    server: creds.server.clone(),
    connector,
    bearer: None,
};

let (status, body) = client.request(hyper::Method::GET, "/api/v1/pods", None).await?;
println!("{status}: {body}");
# Ok(())
# }
```

## License

Licensed under the [Apache License 2.0](LICENSE).
