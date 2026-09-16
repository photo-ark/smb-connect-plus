// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
import 'dart:async';
import 'package:smb_connect_plus/smb_connect.dart';
import 'package:smb_connect_plus/src/connect/smb_transport.dart';
import 'package:smb_connect_plus/src/connect/smb_tree.dart';
import 'package:smb_connect_plus/src/smb/file_entry.dart';

abstract class SmbFilesEnumerator {
  final SmbTree tree;
  final SmbTransport transport;
  final SmbFile folder;
  final String wildcard;
  final int searchAttributes;

  SmbFilesEnumerator(
    this.tree,
    this.transport,
    this.folder,
    this.wildcard,
    this.searchAttributes,
  );

  Future<List<FileEntry>?> next();

  bool canNext();

  Future<void> close();
}
