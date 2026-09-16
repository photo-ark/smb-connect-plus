// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
import 'package:smb_connect_plus/src/connect/common/common_server_message_block.dart';
import 'package:smb_connect_plus/src/connect/common/common_server_message_block_response.dart';

import '../transport/request.dart';

abstract class CommonServerMessageBlockRequest
    implements CommonServerMessageBlock, Request {
  @override
  CommonServerMessageBlockRequest? getNext();

  int size();

  void setTid(int t);

  /// custom response timeout for this request
  int? getOverrideTimeout();

  @override
  CommonServerMessageBlockResponse? getResponse();
}
