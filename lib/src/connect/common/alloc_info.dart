// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
import 'package:smb_connect_plus/src/connect/fscc/file_system_information.dart';

abstract class AllocInfo extends FileSystemInformation {
  int getCapacity();

  // int getFree();
}
