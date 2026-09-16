// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
import 'package:smb_connect_plus/src/connect/common/common_server_message_block_response.dart';

abstract class TreeConnectResponse extends CommonServerMessageBlockResponse {
  int getTid();
}
