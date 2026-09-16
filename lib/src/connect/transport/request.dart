// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
import 'package:smb_connect_plus/src/connect/transport/response.dart';

import 'message.dart';

abstract class Request extends Message {
  /// number of credits this request requires
  int getCreditCost();

  /// credits
  void setRequestCredits(int credits);

  /// whether this is a cancel request
  // bool isCancel();

  /// chained request
  Request? getNext();

  /// the response for this request
  Response? getResponse();
}
