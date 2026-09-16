# Server compatibility tests

## Disposable local server

Requires Docker with a working Linux container image store and an unused local
port 445. This server uses public test credentials and an ephemeral share. It
binds only to loopback; do not expose it on the LAN or use it for personal media.

```sh
docker compose -f docker-compose.integration.yml up -d
SMB_INTEGRATION=1 SMB_DIALECT=SMB210 dart test test/smb_integration_test.dart
SMB_INTEGRATION=1 SMB_DIALECT=SMB311 dart test test/smb_integration_test.dart
docker compose -f docker-compose.integration.yml down -v

SMB_ENCRYPTION=required docker compose -f docker-compose.integration.yml up -d
SMB_INTEGRATION=1 SMB_DIALECT=SMB311 dart test test/smb_integration_test.dart
SMB_ENCRYPTION=required docker compose -f docker-compose.integration.yml down -v
```

The compose configuration always requires server signing. CI runs SMB 2.1 and
SMB 3.1.1 with encryption off, plus SMB 3.1.1 with encryption required. Tests
exercise a multi-megabyte write/read, exact stream and random-access byte ranges,
listing, rename, reconnect, hash verification and deletion. Test data is written
under a unique directory and cleanup is limited to that directory.

Default `dart test` skips this network test. A passing fake benchmark proves
neither server interoperability nor network throughput. A configured CI matrix
is not itself evidence that those jobs have passed.

For a dedicated external test share, set `SMB_HOST`, `SMB_SHARE`, `SMB_USER` and
`SMB_PASSWORD` through your private environment. The default values are only for
the disposable local compose service. Do not enable packet/debug credential
logging or paste environment variables into issues.

## Compatibility records

Record tested server/OS versions, dialect, signing and encryption policies, Dart
version and source commit in release notes. SMB1 and every NAS/vendor/OS
combination are not covered by this matrix. Windows, macOS, iOS and Android
runtime acceptance requires separate evidence.

The project currently uses Git distribution (`publish_to: none`). To deliberately
adopt pub.dev later, review package naming/ownership, change that field, add an
example suitable for pub.dev, run `dart pub publish --dry-run`, and resolve its
findings before the maintainer publishes. No package is published by CI.
