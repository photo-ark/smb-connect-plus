// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
// SPDX-FileCopyrightText: 2025-2026 Open Mobile Platform LLC <community@omp.ru>
// SPDX-License-Identifier: Apache-2.0

import 'dart:math';
import 'dart:typed_data';
import 'package:smb_connect_plus/src/configuration.dart';
import 'package:smb_connect_plus/src/utils/base.dart';
import 'package:smb_connect_plus/src/exceptions.dart';
import 'package:smb_connect_plus/src/smb/nt_status.dart';
import 'package:smb_connect_plus/src/connect/smb_util.dart';
import 'package:smb_connect_plus/src/utils/extensions.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/smb2_constants.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/server_message_block2_response.dart';

class Smb2ReadResponse extends ServerMessageBlock2Response {
  static int overhead(Configuration config) {
    int baseOverhead = Smb2Constants.SMB2_HEADER_LENGTH + 16;
    return config.isEncrypted ? baseOverhead + 8 : baseOverhead;
  }

  int dataRemaining = 0;
  int dataLength = 0;
  final Uint8List outputBuffer;
  final int outputBufferOffset;

  Smb2ReadResponse(
      super.config, this.outputBuffer, this.outputBufferOffset); // {

  @override
  @protected
  int writeBytesWireFormat(Uint8List dst, int dstIndex) {
    return 0;
  }

  @override
  int getCommand() {
    return Smb2Constants.SMB2_READ;
  }

  @override
  @protected
  int readBytesWireFormat(Uint8List buffer, int bufferIndex) {
    int start = bufferIndex;
    int structureSize = SMBUtil.readInt2(buffer, bufferIndex);
    if (structureSize == 9) {
      return readErrorResponse(buffer, bufferIndex);
    } else if (structureSize != 17) {
      throw SmbProtocolDecodingException("Expected structureSize = 17");
    }

    int dataOffset = buffer[bufferIndex + 2];
    bufferIndex += 4;
    dataLength = SMBUtil.readInt4(buffer, bufferIndex);
    bufferIndex += 4;
    dataRemaining = SMBUtil.readInt4(buffer, bufferIndex);
    bufferIndex += 4;
    bufferIndex += 4; // Reserved2

    int dataStart = getHeaderStart() + dataOffset;

    if (dataLength + outputBufferOffset > outputBuffer.length) {
      throw SmbProtocolDecodingException("Buffer too small for read response");
    }
    byteArrayCopy(
        src: buffer,
        srcOffset: dataStart,
        dst: outputBuffer,
        dstOffset: outputBufferOffset,
        length: dataLength);
    bufferIndex = max(bufferIndex, dataStart + dataLength);
    return bufferIndex - start;
  }

  @override
  @protected
  bool isErrorResponseStatus() {
    return getStatus() != NtStatus.NT_STATUS_BUFFER_OVERFLOW &&
        super.isErrorResponseStatus();
  }
}
