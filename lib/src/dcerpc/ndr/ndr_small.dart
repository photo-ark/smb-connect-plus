// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
import 'package:smb_connect_plus/src/dcerpc/ndr/ndr_buffer.dart';
import 'package:smb_connect_plus/src/dcerpc/ndr/ndr_object.dart';

class NdrSmall extends NdrObject {
  int value;

  NdrSmall(int v) : value = v & 0xFF;

  @override
  void encode(NdrBuffer dst) {
    dst.encNdrSmall(value);
  }

  @override
  void decode(NdrBuffer src) {
    value = src.decNdrSmall();
  }
}
