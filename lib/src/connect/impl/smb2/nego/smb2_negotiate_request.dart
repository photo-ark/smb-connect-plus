// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
// SPDX-FileCopyrightText: 2025-2026 Open Mobile Platform LLC <community@omp.ru>
// SPDX-License-Identifier: Apache-2.0

import 'dart:typed_data';

import 'package:smb_connect_plus/src/configuration.dart';
import 'package:smb_connect_plus/src/dialect_version.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/nego/smb2_negotiate_response.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/server_message_block2.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/server_message_block2_request.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/smb2_constants.dart';
import 'package:smb_connect_plus/src/connect/common/smb_negotiation_request.dart';
import 'package:smb_connect_plus/src/connect/smb_util.dart';
import 'package:smb_connect_plus/src/exceptions.dart';
import 'package:smb_connect_plus/src/utils/base.dart';
import 'package:smb_connect_plus/src/utils/extensions.dart';

import 'encryption_negotiate_context.dart';
import 'negotiate_context_request.dart';
import 'preauth_integrity_negotiate_context.dart';

class Smb2NegotiateRequest
    extends ServerMessageBlock2Request<Smb2NegotiateResponse>
    implements SmbNegotiationRequest {
  List<int> dialects = [];
  int capabilities = 0;
  final Uint8List clientGuid = Uint8List(16);
  final int securityMode;
  final List<NegotiateContextRequest> negotiateContexts = [];
  late final Uint8List? preauthSalt;

  Smb2NegotiateRequest(super.config, this.securityMode) {
    if (!Configuration.isDfsDisabled) {
      capabilities |= Smb2Constants.SMB2_GLOBAL_CAP_DFS;
    }

    if (Configuration.isEncryptionEnabled &&
        // config.getMaximumVersion() != null &&
        config.maximumVersion.atLeast(DialectVersion.SMB300)) {
      capabilities |= Smb2Constants.SMB2_GLOBAL_CAP_ENCRYPTION;

      if (config.maximumVersion.atLeast(DialectVersion.SMB311)) {
        negotiateContexts.add(EncryptionNegotiateContext(
          ciphers: [
            EncryptionNegotiateContext.CIPHER_AES128_GCM,
            EncryptionNegotiateContext.CIPHER_AES128_CCM,
          ],
        ));
      }
    }

    DialectVersion minExceptSmb1 = config.minimumVersion;
    if (minExceptSmb1 == DialectVersion.SMB1) {
      minExceptSmb1 = DialectVersion.SMB202;
    }
    // A set of dialects that will be
    // offered to the server
    Set<DialectVersion> dvs =
        DialectVersion.range(minExceptSmb1, config.maximumVersion);
    for (DialectVersion dialectVersion in dvs) {
      dialects.add(dialectVersion.getDialect());
    }

    if (config.maximumVersion.atLeast(DialectVersion.SMB210)) {
      byteArrayCopy(
          src: config.machineId,
          srcOffset: 0,
          dst: clientGuid,
          dstOffset: 0,
          length: clientGuid.length);
    }

    if (config.maximumVersion.atLeast(DialectVersion.SMB311)) {
      Uint8List salt = config.random.nextBytes(32);
      negotiateContexts.add(PreauthIntegrityNegotiateContext(
          hashAlgos: [PreauthIntegrityNegotiateContext.HASH_ALGO_SHA512],
          salt: salt));
      preauthSalt = salt;
    }
  }

  @override
  bool isSigningEnforced() {
    return (securityMode & Smb2Constants.SMB2_NEGOTIATE_SIGNING_REQUIRED) != 0;
  }

  @override
  @protected
  Smb2NegotiateResponse createResponse(Configuration config,
      ServerMessageBlock2Request<Smb2NegotiateResponse> req) {
    return Smb2NegotiateResponse(config);
  }

  @override
  int size() {
    int size = Smb2Constants.SMB2_HEADER_LENGTH +
        36 +
        ServerMessageBlock2.size8(2 * dialects.length, align: 4);
    // if (_negotiateContexts != null) {
    for (NegotiateContextRequest ncr in negotiateContexts) {
      size += 8 + ServerMessageBlock2.size8(ncr.size());
    }
    // }
    return ServerMessageBlock2.size8(size);
  }

  @override
  @protected
  int writeBytesWireFormat(Uint8List dst, int dstIndex) {
    int start = dstIndex;
    _checkBufferSize(dst, dstIndex, 36);
    SMBUtil.writeInt2(36, dst, dstIndex);
    SMBUtil.writeInt2(dialects.length, dst, dstIndex + 2);
    dstIndex += 4;

    SMBUtil.writeInt2(securityMode, dst, dstIndex);
    SMBUtil.writeInt2(0, dst, dstIndex + 2); // Reserved
    dstIndex += 4;

    SMBUtil.writeInt4(capabilities, dst, dstIndex);
    dstIndex += 4;

    byteArrayCopy(
        src: clientGuid,
        srcOffset: 0,
        dst: dst,
        dstOffset: dstIndex,
        length: 16);
    dstIndex += 16;

    // if SMB 3.11 support negotiateContextOffset/negotiateContextCount
    int negotitateContextOffset = 0;
    _checkBufferSize(dst, dstIndex, 8);
    if (negotiateContexts.isEmpty) {
      SMBUtil.writeInt8(0, dst, dstIndex);
    } else {
      negotitateContextOffset = dstIndex;
      SMBUtil.writeInt2(0, dst, dstIndex + 4);
      SMBUtil.writeInt2(0, dst, dstIndex + 6);
    }
    dstIndex += 8;

    for (int dialect in dialects) {
      SMBUtil.writeInt2(dialect, dst, dstIndex);
      dstIndex += 2;
    }

    int padding = pad8(dstIndex);
    dstIndex += padding;

    // Negotiate Contexts (SMB3.1.1+)
    if (negotiateContexts.isNotEmpty) {
      SMBUtil.writeInt4(
          dstIndex - getHeaderStart(), dst, negotitateContextOffset);

      for (NegotiateContextRequest nc in negotiateContexts) {
        _checkBufferSize(dst, dstIndex, 4);
        SMBUtil.writeInt2(nc.getContextType(), dst, dstIndex);
        int lenOffset = dstIndex + 2;
        dstIndex += 4;

        _checkBufferSize(dst, dstIndex, 4);
        SMBUtil.writeInt4(0, dst, dstIndex);
        dstIndex += 4; // Reserved

        int dataLen = ServerMessageBlock2.size8(nc.encode(dst, dstIndex));
        _checkBufferSize(dst, lenOffset, 2);
        SMBUtil.writeInt2(dataLen, dst, lenOffset);
        dstIndex += dataLen;
      }

      SMBUtil.writeInt2(
          negotiateContexts.length, dst, negotitateContextOffset + 4);
    }

    return dstIndex - start;
  }

  void _checkBufferSize(Uint8List dst, int dstIndex, int requiredSize) {
    if (dstIndex + requiredSize > dst.length) {
      throw SmbException(
          "Buffer overflow: index $dstIndex + $requiredSize exceeds ${dst.length}");
    }
  }

  @override
  @protected
  int readBytesWireFormat(Uint8List buffer, int bufferIndex) {
    return 0;
  }
}
