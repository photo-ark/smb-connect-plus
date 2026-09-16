// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
import 'dart:typed_data';
import 'package:smb_connect_plus/src/utils/base.dart';
import 'package:smb_connect_plus/src/connect/impl/smb1/server_message_block.dart';
import 'package:smb_connect_plus/src/connect/smb_util.dart';

class SmbComSeekResponse extends ServerMessageBlock {
  int _offset = 0;

  SmbComSeekResponse(super.config);

  int getOffset() {
    return _offset;
  }

  @override
  @protected
  int writeParameterWordsWireFormat(Uint8List dst, int dstIndex) {
    return 0;
  }

  @override
  @protected
  int writeBytesWireFormat(Uint8List dst, int dstIndex) {
    return 0;
  }

  @override
  @protected
  int readParameterWordsWireFormat(Uint8List buffer, int bufferIndex) {
    _offset = SMBUtil.readInt4(buffer, bufferIndex);
    return 4;
  }

  @override
  @protected
  int readBytesWireFormat(Uint8List buffer, int bufferIndex) {
    return 0;
  }
}
