# smb_connect_plus

English | [简体中文](README.zh-CN.md)

Maintained by the [PhotoArk](https://github.com/photo-ark) organization.

`smb_connect_plus` is a high-performance native Dart SMB/CIFS client. It is a
maintained fork of [vadia/smb_connect](https://github.com/vadia/smb_connect),
seeded from the open SMB3 pull request
[#11](https://github.com/vadia/smb_connect/pull/11) at commit `c016cca`.

It supports SMB 1.0, SMB 2.0/2.1, SMB 3.0/3.0.2 and SMB 3.1.1, including SMB3
encryption where the server negotiates it. SMB2/3 file transfers use bounded
pipelining and server credit accounting for higher throughput.

## Installation

This pre-release is distributed through Git. pub.dev publication is disabled.
Add the following dependency and run `dart pub get` (or `flutter pub get`):

```yaml
dependencies:
  smb_connect_plus:
    git:
      url: https://github.com/photo-ark/smb-connect-plus.git
      ref: main
```

The example follows the pre-release development branch. For reproducible builds,
replace `main` with a full commit SHA from this repository after cloning.
The PhotoArk application pins an exact commit in its own dependency manifest.

## Compatibility

- Dart >=3.3.0 <4.0.0; native Dart/Flutter on Android, iOS, macOS, Linux and
  Windows. This package uses `dart:io` and does not support Flutter Web.
- SMB1 is retained for legacy compatibility. Prefer SMB2/3 and a trusted network.
- SMB3 encryption depends on negotiation and server configuration. Configure
  `smb encrypt = required` on the server when encryption must be enforced.
- CI tests the oldest supported Dart minor line and stable Dart. Real server
  checks cover SMB 2.1 and SMB 3.1.1; see [server testing](doc/testing.md).
  Platform support does not imply every OS/NAS combination has been certified.

## Minimal usage

```dart
import 'package:smb_connect_plus/smb_connect_plus.dart';

final connection = await SmbConnect.connectAuth(
  host: '192.168.1.100',
  domain: '',
  username: 'user',
  password: 'password',
  // SMB311 is the default; set SMB210 only for legacy servers.
  maxDialect: DialectVersion.SMB311,
);

try {
  final file = await connection.file('/photos/example.jpg');
  final reader = await connection.openRead(file);
  await for (final chunk in reader) {
    // Consume the stream or pipe it to a file.
    print('received ${chunk.length} bytes');
  }
} finally {
  await connection.close();
}
```

The public entry point is [`lib/smb_connect_plus.dart`](lib/smb_connect_plus.dart)
(and the compatibility entry point [`lib/smb_connect.dart`](lib/smb_connect.dart)).
The compatibility entry point is retained for upstream API parity.

## Development

From the repository root:

```sh
dart pub get
dart analyze
dart test
dart run benchmark/smb_benchmark.dart --fake
```

The optional benchmark harness under `benchmark/` can run without a NAS:

```sh
dart run benchmark/smb_benchmark.dart --fake
```

Real SMB benchmarks are opt-in; see [`benchmark/README.md`](benchmark/README.md).

## Contributing

Read the [contribution guide](https://github.com/photo-ark/.github/blob/main/CONTRIBUTING.md)
for setup, validation, cross-repository changes and PR expectations.

## Attribution and license

The protocol implementation is derived from `vadia/smb_connect` and the
SMB3 contribution by `omp-llc`. Original copyright and Apache-2.0 terms are
preserved in [LICENSE](LICENSE) and [AUTHORS.md](AUTHORS.md). Fork modifications
are documented in [CHANGES.md](CHANGES.md).
