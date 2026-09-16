// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
// SPDX-FileCopyrightText: 2025-2026 Open Mobile Platform LLC <community@omp.ru>
// SPDX-License-Identifier: Apache-2.0

import 'dart:typed_data';
import 'package:smb_connect_plus/src/connect/impl/smb2/smb2_session.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/tree/smb2_tree_connect_response.dart';
import 'package:smb_connect_plus/src/connect/smb_tree.dart';
import 'package:smb_connect_plus/src/connect/common/common_server_message_block_request.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/tree/smb2_tree_connect_request.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/tree/smb2_tree_disconnect_request.dart';
import 'package:smb_connect_plus/src/utils/encdec.dart';

class Smb2Tree extends SmbTree {
  Smb2Tree(
      super.transport, Smb2Session super.session, super.share, super.service);

  @override
  Future<void> setup() async {
    CommonServerMessageBlockRequest request;
    Smb2TreeConnectResponse? response;

    String tconHostName = session.getTargetHost();
    String unc = "\\\\$tconHostName\\$share";

    request = Smb2TreeConnectRequest(config, unc);
    session.prepareRequest(request);
    response = await transport.sendrecv(request);
    treeId = response.getTid();

    final tIDHex = Uint8List(4);
    Encdec.encUint32BE(treeId, tIDHex, 0);
  }

  @override
  bool isSMB2() => true;

  @override
  Future close() async {
    Smb2TreeDisconnectRequest disconnectReq = Smb2TreeDisconnectRequest(config);
    prepare(disconnectReq);
    await transport.sendrecv(disconnectReq);
  }
}
