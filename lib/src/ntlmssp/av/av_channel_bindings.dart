// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
import 'dart:typed_data';

import 'package:smb_connect_plus/src/ntlmssp/av/av_pair.dart';
import 'package:smb_connect_plus/src/utils/extensions.dart';

class AvChannelBindings extends AvPair {
  AvChannelBindings(Uint8List channelBindingHash)
      : super(AvPair.MsvAvChannelBindings, channelBindingHash);

  @override
  String toString() {
    return "AvChannelBindings(type: $type, raw: ${raw.toHexString()})";
  }
}
