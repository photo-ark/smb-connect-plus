// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
import 'package:smb_connect_plus/src/decodable.dart';

abstract class FileSystemInformation extends Decodable {
  static const int SMB_INFO_ALLOCATION = -1;

  static const int FS_SIZE_INFO = 3;
  static const int FS_FULL_SIZE_INFO = 7;

  int getFileSystemInformationClass();
}
