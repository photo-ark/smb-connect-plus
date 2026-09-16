import 'dart:async';
import 'dart:io';
import 'dart:math' as math;

import 'package:convert/convert.dart';
import 'package:crypto/crypto.dart';
import 'package:smb_connect_plus/smb_connect_plus.dart';

/// Result of one upload/download benchmark case.
class SmbBenchmarkResult {
  SmbBenchmarkResult({
    required this.sizeBytes,
    required this.upload,
    required this.download,
    required this.verification,
    required this.reconnect,
  });

  final int sizeBytes;
  final Duration upload;
  final Duration download;
  final Duration verification;
  final Duration reconnect;

  double get uploadMiBPerSecond => _rate(sizeBytes, upload);
  double get downloadMiBPerSecond => _rate(sizeBytes, download);

  static double _rate(int bytes, Duration duration) {
    final seconds = duration.inMicroseconds / Duration.microsecondsPerSecond;
    if (seconds <= 0) return double.infinity;
    return bytes / (1024 * 1024) / seconds;
  }

  @override
  String toString() => '${sizeBytes ~/ (1024 * 1024)} MiB: '
      'upload=${uploadMiBPerSecond.toStringAsFixed(2)} MiB/s, '
      'download=${downloadMiBPerSecond.toStringAsFixed(2)} MiB/s, '
      'verify=${verification.inMilliseconds} ms, '
      'reconnect=${reconnect.inMilliseconds} ms';
}

/// Minimal transport contract used by the benchmark. The production SMB
/// package can provide an adapter without coupling this harness to its API.
abstract interface class SmbBenchmarkTransport {
  Future<void> upload(File localFile, String remotePath);

  Future<void> download(String remotePath, File localFile);

  /// Re-establish the connection after a simulated/interrupted transfer.
  Future<void> reconnect();
}

/// Adapter that exercises the public smb_connect_plus API against a real SMB
/// share. Kept in benchmark/ so production code stays independent of
/// benchmark-only environment variables.
class NativeSmbBenchmarkTransport implements SmbBenchmarkTransport {
  NativeSmbBenchmarkTransport({
    required this.host,
    required this.share,
    required this.username,
    required this.password,
    this.domain = '',
    this.root = '',
  });

  final String host;
  final String share;
  final String username;
  final String password;
  final String domain;
  final String root;
  SmbConnect? _connection;

  String _fullPath(String path) {
    final parts = <String>[share];
    if (root.trim().isNotEmpty) parts.addAll(_segments(root));
    parts.addAll(_segments(path));
    return '/${parts.join('/')}';
  }

  static List<String> _segments(String path) => path
      .replaceAll('\\', '/')
      .split('/')
      .where((segment) => segment.isNotEmpty && segment != '.')
      .toList(growable: false);

  Future<SmbConnect> _connect() async {
    final current = _connection;
    if (current != null && current.isConnected()) return current;
    final connection = await SmbConnect.connectAuth(
      host: host,
      username: username,
      password: password,
      domain: domain,
      maxDialect: DialectVersion.SMB311,
      minDialect: DialectVersion.SMB210,
    );
    _connection = connection;
    return connection;
  }

  @override
  Future<void> upload(File localFile, String remotePath) async {
    final connection = await _connect();
    await _ensureParentDirectories(connection, remotePath);
    final targetPath = _fullPath(remotePath);
    final existing = await connection.file(targetPath);
    if (existing.isExist) await connection.delete(existing);
    final target = await connection.createFile(targetPath);
    final sink = await connection.openWrite(target);
    try {
      await sink.addStream(localFile.openRead());
      await sink.flush();
    } finally {
      await sink.close();
    }
  }

  Future<void> _ensureParentDirectories(
    SmbConnect connection,
    String remotePath,
  ) async {
    final segments = _segments(remotePath);
    if (segments.length < 2) return;
    var current = '/$share';
    if (root.trim().isNotEmpty) {
      for (final segment in _segments(root)) {
        current = '$current/$segment';
      }
    }
    for (final segment in segments.take(segments.length - 1)) {
      current = '$current/$segment';
      final existing = await connection.file(current);
      if (!existing.isExist) await connection.createFolder(current);
    }
  }

  @override
  Future<void> download(String remotePath, File localFile) async {
    final connection = await _connect();
    final source = await connection.file(_fullPath(remotePath));
    final sink = localFile.openWrite();
    try {
      await for (final chunk in await connection.openRead(source)) {
        sink.add(chunk);
      }
    } finally {
      await sink.close();
    }
  }

  @override
  Future<void> reconnect() async {
    final current = _connection;
    _connection = null;
    if (current != null) await current.close();
    await _connect();
  }

  Future<void> close() async {
    final current = _connection;
    _connection = null;
    if (current != null) await current.close();
  }
}

/// Runs deterministic upload/download/verification/reconnect measurements.
Future<SmbBenchmarkResult> runSmbBenchmark({
  required SmbBenchmarkTransport transport,
  required Directory workDir,
  required int sizeBytes,
}) async {
  await workDir.create(recursive: true);
  final source = File('${workDir.path}/source-$sizeBytes.bin');
  final restored = File('${workDir.path}/restored-$sizeBytes.bin');
  final remotePath = 'smb-connect-plus-bench/source-$sizeBytes.bin';

  await _writeDeterministicFile(source, sizeBytes);
  final sourceHash = await _sha256(source);
  final uploadStart = Stopwatch()..start();
  await transport.upload(source, remotePath);
  uploadStart.stop();

  // Reconnect between upload and download so the following read also proves
  // that a fresh session can reopen the transferred file.
  final reconnectStart = Stopwatch()..start();
  await transport.reconnect();
  reconnectStart.stop();

  final downloadStart = Stopwatch()..start();
  await transport.download(remotePath, restored);
  downloadStart.stop();
  final verificationStart = Stopwatch()..start();
  final restoredHash = await _sha256(restored);
  verificationStart.stop();
  if (sourceHash != restoredHash) {
    throw StateError('SMB benchmark content verification failed');
  }

  return SmbBenchmarkResult(
    sizeBytes: sizeBytes,
    upload: uploadStart.elapsed,
    download: downloadStart.elapsed,
    verification: verificationStart.elapsed,
    reconnect: reconnectStart.elapsed,
  );
}

Future<void> _writeDeterministicFile(File file, int sizeBytes) async {
  final random = math.Random(0x50484f); // Stable data across machines.
  final sink = file.openWrite();
  final block = List<int>.generate(1024 * 1024, (_) => random.nextInt(256));
  var remaining = sizeBytes;
  while (remaining > 0) {
    final count = math.min(remaining, block.length);
    sink.add(block.sublist(0, count));
    remaining -= count;
  }
  await sink.close();
}

Future<String> _sha256(File file) async {
  final sink = AccumulatorSink<Digest>();
  final input = sha256.startChunkedConversion(sink);
  await for (final chunk in file.openRead()) {
    input.add(chunk);
  }
  input.close();
  return sink.events.single.toString();
}

/// In-process transport used by `--fake`; useful for smoke tests and CI.
class LocalFileTransport implements SmbBenchmarkTransport {
  LocalFileTransport(this.root);

  final Directory root;

  @override
  Future<void> upload(File localFile, String remotePath) async {
    final target = File('${root.path}/$remotePath');
    await target.parent.create(recursive: true);
    await localFile.copy(target.path);
  }

  @override
  Future<void> download(String remotePath, File localFile) async {
    await File('${root.path}/$remotePath').copy(localFile.path);
  }

  @override
  Future<void> reconnect() async {}
}

Future<void> main(List<String> args) async {
  final fake = args.contains('--fake');
  final enabled = Platform.environment['SMB_CONNECT_PLUS_BENCH_ENABLED'] == '1';
  if (!fake && !enabled) {
    stdout.writeln(
      'SMB integration benchmark skipped. Set SMB_CONNECT_PLUS_BENCH_ENABLED=1 '
      'or pass --fake.',
    );
    return;
  }

  final sizes = _sizesFromEnvironment(fake ? '100' : '100,1024');
  final temp = await Directory.systemTemp.createTemp(
    'smb-connect-plus-benchmark-',
  );
  late final SmbBenchmarkTransport activeTransport;
  if (fake) {
    activeTransport = LocalFileTransport(Directory('${temp.path}/remote'));
  } else {
    try {
      activeTransport = await _realTransportFromEnvironment();
    } on StateError catch (error) {
      stdout.writeln('SMB integration benchmark skipped: $error');
      await temp.delete(recursive: true);
      return;
    }
  }
  try {
    for (final size in sizes) {
      final result = await runSmbBenchmark(
        transport: activeTransport,
        workDir: Directory('${temp.path}/work-$size'),
        sizeBytes: size,
      );
      stdout.writeln(result);
    }
  } finally {
    if (activeTransport is NativeSmbBenchmarkTransport) {
      await activeTransport.close();
    }
    await temp.delete(recursive: true);
  }
}

Future<NativeSmbBenchmarkTransport> _realTransportFromEnvironment() async {
  String required(String key) {
    final value = Platform.environment[key];
    if (value == null || value.isEmpty) {
      throw StateError(
          'Missing required SMB benchmark environment variable: $key');
    }
    return value;
  }

  final transport = NativeSmbBenchmarkTransport(
    host: required('SMB_CONNECT_PLUS_HOST'),
    share: required('SMB_CONNECT_PLUS_SHARE'),
    username: required('SMB_CONNECT_PLUS_USER'),
    password: required('SMB_CONNECT_PLUS_PASSWORD'),
    domain: Platform.environment['SMB_CONNECT_PLUS_DOMAIN'] ?? '',
    root: Platform.environment['SMB_CONNECT_PLUS_ROOT'] ?? '',
  );
  // Fail fast before generating a 1 GiB fixture when the NAS is unavailable.
  await transport.reconnect();
  return transport;
}

List<int> _sizesFromEnvironment(String defaultSizes) {
  final raw =
      Platform.environment['SMB_CONNECT_PLUS_BENCH_SIZES_MB'] ?? defaultSizes;
  return raw
      .split(',')
      .map((value) => int.tryParse(value.trim()))
      .whereType<int>()
      .where((value) => value > 0)
      .map((value) => value * 1024 * 1024)
      .toList(growable: false);
}
