# SMB throughput benchmarks

This directory contains a small, dependency-free benchmark harness for the
`smb_connect_plus` implementation. It is deliberately kept outside the package
API so that it can be used while the protocol client is still evolving.

## Running the local smoke benchmark

The command below exercises the benchmark runner with an in-process file
transport. It validates deterministic test data generation, transfer timing,
SHA-256 verification, and the reconnect path without requiring a NAS:

```sh
dart run packages/smb_connect_plus/benchmark/smb_benchmark.dart --fake
```

The default fake run uses 100 MiB. Set `SMB_CONNECT_PLUS_BENCH_SIZES_MB` to run other
sizes (for example `100,1024`). A 1 GiB run intentionally writes a large
temporary file and can take a while on CI.

## SMB integration adapter

Real SMB runs are opt-in. Set `SMB_CONNECT_PLUS_BENCH_ENABLED=1` together with the
connection variables below; the standalone runner uses the public
`SmbConnect` API through `NativeSmbBenchmarkTransport`. A package test can also
provide its own `SmbBenchmarkTransport` adapter. Credentials are only read
from the process environment and are never printed in CI logs.

Recommended environment variables for an integration test are:

* `SMB_CONNECT_PLUS_HOST`, `SMB_CONNECT_PLUS_PORT` (default `445`), `SMB_CONNECT_PLUS_SHARE`
* `SMB_CONNECT_PLUS_USER`, `SMB_CONNECT_PLUS_PASSWORD`, `SMB_CONNECT_PLUS_ROOT`
* `SMB_CONNECT_PLUS_BENCH_SIZES_MB` (real SMB default `100,1024`; fake default `100`)

Example (run from `packages/smb_connect_plus`):

```sh
SMB_CONNECT_PLUS_BENCH_ENABLED=1 \
SMB_CONNECT_PLUS_HOST=192.168.1.100 SMB_CONNECT_PLUS_SHARE=photos \
SMB_CONNECT_PLUS_USER=user SMB_CONNECT_PLUS_PASSWORD='***' \
dart run benchmark/smb_benchmark.dart
```

Tests must skip when `SMB_CONNECT_PLUS_BENCH_ENABLED` is not `1` or when any required
credential is missing. The harness reports upload/download throughput,
verification time, and reconnect recovery separately so protocol and storage
bottlenecks are visible.
