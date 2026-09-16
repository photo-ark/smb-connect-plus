import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:smb_connect_plus/smb_connect_plus.dart';
import 'package:test/test.dart';

void main() {
  final env = Platform.environment;
  final enabled = env['SMB_INTEGRATION'] == '1';
  test('SMB round trip, exact byte ranges and reconnect', () async {
    final dialect =
        DialectVersion.values.byName(env['SMB_DIALECT'] ?? 'SMB311');
    final host = env['SMB_HOST'] ?? '127.0.0.1';
    final share = env['SMB_SHARE'] ?? 'photos';
    final username = env['SMB_USER'] ?? 'pho';
    final password = env['SMB_PASSWORD'] ?? 'pho-pass';
    Future<SmbConnect> connect() => SmbConnect.connectAuth(
          host: host,
          domain: '',
          username: username,
          password: password,
          minDialect: dialect,
          maxDialect: dialect,
        ).timeout(const Duration(seconds: 20));
    SmbConnect? connection = await connect();
    final directory =
        '/$share/photoark-test-${DateTime.now().microsecondsSinceEpoch}';
    final original = '$directory/source.bin';
    final renamed = '$directory/renamed.bin';
    final data =
        Uint8List.fromList(List.generate(2 * 1024 * 1024 + 79, (i) => i % 251));
    try {
      await connection.createFolder(directory);
      final file = await connection.createFile(original);
      final sink = await connection.openWrite(file);
      await sink.addStream(Stream.value(data));
      await sink.close();
      final uploaded = await connection.file(original);
      final range = await connection.openRead(uploaded, 61, 72);
      expect(
          await range.expand((bytes) => bytes).toList(), data.sublist(61, 72));
      final random = await connection.open(uploaded);
      try {
        await random.setPosition(19);
        expect(await random.read(3), data.sublist(19, 22));
        expect(await random.read(2), data.sublist(22, 24));
      } finally {
        await random.close();
      }
      await connection.rename(uploaded, renamed);
      expect(
          (await connection.listFiles(await connection.file(directory)))
              .map((f) => f.path),
          contains(renamed));
      await connection.close();
      connection = null;
      connection = await connect();
      final downloaded =
          await connection.openRead(await connection.file(renamed));
      expect(await sha256.bind(downloaded).first, sha256.convert(data));
      await connection.delete(await connection.file(renamed));
      expect((await connection.file(renamed)).isExists, isFalse);
    } finally {
      final cleanup = connection;
      if (cleanup != null) {
        for (final path in [original, renamed, directory]) {
          try {
            final file = await cleanup.file(path);
            if (file.isExists) await cleanup.delete(file);
          } catch (_) {
            // Cleanup is limited to this test's uniquely named directory.
          }
        }
        await cleanup.close();
      }
    }
  },
      skip:
          enabled ? false : 'Set SMB_INTEGRATION=1 for a disposable SMB server',
      timeout: const Timeout(Duration(minutes: 3)));
}
