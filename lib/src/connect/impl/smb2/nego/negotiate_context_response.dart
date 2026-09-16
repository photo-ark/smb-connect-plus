// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
import 'package:smb_connect_plus/src/decodable.dart';

abstract class NegotiateContextResponse extends Decodable {
  // @return context type
  int getContextType();
}
