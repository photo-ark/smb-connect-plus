// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
import 'package:smb_connect_plus/src/connect/common/common_server_message_block.dart';
import 'package:smb_connect_plus/src/connect/transport/response.dart';

import 'common_server_message_block_request.dart';

abstract class CommonServerMessageBlockResponse
    implements CommonServerMessageBlock, Response {
  @override
  CommonServerMessageBlockResponse? getNextResponse();

  void prepare(CommonServerMessageBlockRequest next);
}
