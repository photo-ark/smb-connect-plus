// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
// SPDX-FileCopyrightText: 2025-2026 Open Mobile Platform LLC <community@omp.ru>
// SPDX-License-Identifier: Apache-2.0

import 'dart:async';

import 'package:smb_connect_plus/src/connect/smb_file.dart';
import 'package:smb_connect_plus/src/connect/smb_tree.dart';

abstract class SmbStreamConsumer implements StreamConsumer<List<int>> {
  final SmbFile file;
  final SmbTree tree;
  int position;
  final void Function(int acknowledgedBytes)? onProgress;
  static const int blockSize = 64936;

  SmbStreamConsumer(
    this.file,
    this.tree,
    this.position, {
    this.onProgress,
  });

  @override
  Future addStream(Stream<List<int>> stream) async {
    Completer completer = Completer();
    late StreamSubscription subscription;
    subscription = stream.listen(
      (event) async {
        subscription.pause();
        try {
          await writeToFile(event);
          onProgress?.call(position);
          subscription.resume();
        } catch (e, stackTrace) {
          await subscription.cancel();
          completer.completeError(e, stackTrace);
        }
      },
      onDone: () {
        if (!completer.isCompleted) {
          completer.complete();
        }
      },
      onError: (error, stackTrace) {
        if (!completer.isCompleted) {
          completer.completeError(error, stackTrace);
        }
      },
    );

    return completer.future;
  }

  @override
  Future close();
  // async {
  //   await smbCloseFile(file, tree, fileId, fid);
  // }

  Future writeToFile(List<int> b);
}
