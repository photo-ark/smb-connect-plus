// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
import 'dart:typed_data';

import 'package:smb_connect_plus/src/connect/smb_util.dart';
import 'package:smb_connect_plus/src/ntlmssp/av/av_pair.dart';
import 'package:smb_connect_plus/src/utils/extensions.dart';

class AvFlags extends AvPair {
  AvFlags(Uint8List raw) : super(AvPair.MsvAvFlags, raw);

  int getFlags() => SMBUtil.readInt4(raw, 0);

  @override
  String toString() {
    return "AvFlags(type: $type, flags: ${getFlags()}, raw: ${raw.toHexString()})";
  }

  factory AvFlags.encode(int flags) {
    Uint8List raw = Uint8List(4);
    SMBUtil.writeInt4(flags, raw, 0);
    return AvFlags(raw);
  }
}
