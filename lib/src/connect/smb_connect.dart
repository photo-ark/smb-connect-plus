// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
// SPDX-FileCopyrightText: 2025-2026 Open Mobile Platform LLC <community@omp.ru>
// SPDX-License-Identifier: Apache-2.0

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:smb_connect_plus/src/connect/impl/base_configuration.dart';
import 'package:smb_connect_plus/src/configuration.dart';
import 'package:smb_connect_plus/src/connect/impl/smb1/smb1_connect.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/smb2_connect.dart';
import 'package:smb_connect_plus/src/connect/smb_file.dart';
import 'package:smb_connect_plus/src/connect/smb_session.dart';
import 'package:smb_connect_plus/src/connect/smb_transport.dart';
import 'package:smb_connect_plus/src/connect/smb_tree.dart';
import 'package:smb_connect_plus/src/credentials.dart';
import 'package:smb_connect_plus/src/dialect_version.dart';
import 'package:smb_connect_plus/src/smb/authentication_type.dart';
import 'package:smb_connect_plus/src/smb/file_entry.dart';
import 'package:smb_connect_plus/src/smb/nt_status.dart';
import 'package:smb_connect_plus/src/smb/ntlm_password_authenticator.dart';
import 'package:smb_connect_plus/src/utils/base.dart';
import 'package:smb_connect_plus/src/utils/extensions.dart';
import 'package:smb_connect_plus/src/utils/strings.dart';

enum ForceProtocol { auto, smb1, smb2 }

abstract class SmbConnect {
  bool _isConnected = false;

  bool isConnected() => _isConnected;

  static Credentials _buildCredentials(
      String? username, String? password, String? domain) {
    if (username != null && password != null && domain != null) {
      return NtlmPasswordAuthenticator(
        type: AuthenticationType.USER,
        domain: domain,
        username: username,
        password: password,
      );
    } else {
      return NtlmPasswordAuthenticator();
    }
  }

  static Future<bool> pingConnection({
    required String host,
    required String username,
    required String password,
    required String domain,
  }) async {
    final config = BaseConfiguration(
      credentials: _buildCredentials(username, password, domain),
      username: username,
      password: password,
      domain: domain,
      bufferCacheSize: 0x1FFF,
      // debugPrint: debugPrint,
    );
    SmbTransport transport = SmbTransport(config, host);
    try {
      return await transport.ensureConnected();
    } finally {
      await transport.close();
    }
  }

  static Future<SmbConnect> connect(
    Configuration config,
    // Credentials credentials,
    String host, {
    Function(SmbConnect)? onDisconnect,
    int? numberOfAttemptsToDeliverMessage,
  }) async {
    SmbTransport transport =
        SmbTransport(config, host, numberOfAttemptsToDeliverMessage ?? 5);
    if (!await transport.ensureConnected()) {
      throw "Can't connect to $host";
    }
    SmbConnect connect;
    if (transport.isSMB2()) {
      connect = Smb2Connect(config, transport);
    } else {
      connect = Smb1Connect(config, transport);
    }
    final session = connect.initSession();
    if (await session.setup()) {
      connect._isConnected = true;
    } else {
      throw "Failed to establish session";
    }

    if (onDisconnect != null) {
      transport.onDisconnect = (_) {
        connect._isConnected = false;
        onDisconnect.call(connect);
      };
    }
    return connect;
  }

  static Future<SmbConnect> connectAuth({
    required String host,
    required String username,
    required String password,
    required String domain,
    DialectVersion maxDialect = DialectVersion.SMB311,
    DialectVersion minDialect = DialectVersion.SMB1,
    bool debugPrint = false,
    bool debugPrintLowLevel = false,
    bool forceSmb1 = false,
    Function(SmbConnect)? onDisconnect,
    int? numberOfAttemptsToDeliverMessage,
  }) async =>
      await connect(
        BaseConfiguration(
          credentials: _buildCredentials(username, password, domain),
          username: username,
          password: password,
          domain: domain,
          bufferCacheSize: 0x1FFF,
          debugPrint: debugPrint,
          debugPrintLowLevel: debugPrintLowLevel,
          forceSmb1: (maxDialect == DialectVersion.SMB1) ? true : forceSmb1,
          maximumVersion: forceSmb1 ? DialectVersion.SMB1 : maxDialect,
          minimumVersion: forceSmb1 ? DialectVersion.SMB1 : minDialect,
        ),
        host,
        onDisconnect: onDisconnect,
        numberOfAttemptsToDeliverMessage: numberOfAttemptsToDeliverMessage,
      );

  final Configuration configuration;
  final SmbTransport transport;

  final String host;
  SmbSession? session;
  final Map<String, SmbTree> _trees = {};

  SmbConnect(this.configuration, this.transport) : host = transport.host;

  SmbSession initSession();

  SmbTree initTree(String share);

  @protected
  Future<SmbTree> shareTree(String share) async {
    var tree = _trees[share];
    if (tree == null) {
      tree = initTree(share);
      await tree.setup();
      _trees[share] = tree;
    }
    return tree;
  }

  Future close() async {
    var trees = _trees.values.toList();
    if (configuration.debugPrint) {
      print("Close SmbConnect $host/${trees.map((e) => e.share)}");
    }
    _trees.clear();
    for (var tree in trees) {
      await tree.close();
    }
    await closeProtocolResources();
    await transport.close();
    _isConnected = false;
  }

  Future closeProtocolResources() async {}

  Future<SmbFile> file(String path);

  Future<SmbFile> create(SmbFile file) async {
    return await createFile(file.path);
  }

  Future<SmbFile> createFile(String path);

  Future<SmbFile> createFolder(String path);

  Future<SmbFile> delete(SmbFile file);

  // Future<SmbFile> copyTo(SmbFile srcFile, String dstPath,
  //     {bool replace = false});

  Future<SmbFile> rename(SmbFile srcFile, String dstPath,
      {bool replace = false});

  Future<Stream<Uint8List>> openRead(SmbFile file, [int? start, int? end]);

  /// Opens a remote write stream.
  ///
  /// [onProgress] receives the contiguous byte offset acknowledged by the SMB
  /// server. For append mode the value includes the existing remote prefix.
  Future<IOSink> openWrite(
    SmbFile file, {
    bool append = false,
    void Function(int acknowledgedBytes)? onProgress,
  });

  Future<RandomAccessFile> open(SmbFile file, {FileMode mode = FileMode.read});

  Future<List<SmbFile>> listShares();

  Future<List<SmbFile>> listFiles(SmbFile folder, [String wildcard = "*"]);

  List<SmbFile> mapFileEntries(SmbFile folder, List<FileEntry> entries) {
    return entries.mapNotNull((e) {
      var name = e.getName();
      if (name == SmbFile.NAME_DOT || name == SmbFile.NAME_DOT_DOT) {
        return null;
      }
      return SmbFile(
          folder.path.addToken('/', name, ignoreDivIfSame: true),
          folder.uncPath.addToken("\\", name, ignoreDivIfSame: true),
          folder.share,
          e.createTime(),
          e.lastModified(),
          e.lastAccess(),
          e.getAttributes(),
          e.length(),
          true);
    });
  }

  static String getUncPath(String path) {
    path = path.replaceAll("/", "\\");
    if (path.startsWith("\\")) {
      return "\\${path.afterToken("\\").afterToken("\\")}";
    } else {
      return "\\${path.afterToken("\\")}";
    }
  }

  static String getShare(String path) {
    if (path.startsWith('/')) {
      var path2 = path.afterToken("/");
      return path2.beforeToken("/", def: path2);
    } else {
      return path.beforeToken('/');
    }
  }

  static bool responseStatusNotFound(int status) {
    return status == NtStatus.NT_STATUS_NO_SUCH_DEVICE ||
        status == NtStatus.NT_STATUS_NO_SUCH_FILE ||
        status == NtStatus.NT_STATUS_OBJECT_NAME_NOT_FOUND ||
        status == NtStatus.NT_STATUS_OBJECT_PATH_NOT_FOUND ||
        status == NtStatus.NT_STATUS_NETWORK_NAME_DELETED;
  }

  static const IPC_SHARE = "IPC\$";
  static const IPC_PATH = "/IPC\$/srvsvc";
}
