// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
import 'package:smb_connect_plus/src/encodable.dart';

abstract class NegotiateContextRequest extends Encodable {
  int getContextType();
}
