## 0.1.0-dev.1

- Forked the upstream SMB3 implementation from vadia/smb_connect PR #11.
- Prepared the maintained Git-distributed fork as `smb_connect_plus`; pub.dev
  publication is not enabled. It can coexist with the `smb_connect` package.
- Added a stable `smb_connect_plus.dart` public entry point.
- Added bounded SMB2/3 read and write pipelining with server credit accounting.
- Report upload progress from server acknowledgements and wake waiting socket readers.
- Corrected exact byte ranges for remote video reads.
- Added protocol integration tests for round trips, byte ranges, and reconnects;
  CI includes mandatory-signing and encryption-required server configurations.
- Added release provenance, Git installation instructions, and CI for the minimum
  supported Dart SDK and stable Dart.

## 0.1.0 SMB3 implementation
 - Add SMB 3.0.0, 3.0.2, 3.1.1 with encryption/
 - Fix some operations.
 - Improved SMB2 speed

## 0.0.9 Connect fixes.
 - Check auth while connect;

## 0.0.8 Add createFolder & bug fixes.
 - Add createFolder operation.
 - Bug fix. Operation listFiles did not close the folder.
 - minor bug fixes.

## 0.0.7 Auth bug fix.
 - smb1 auth bug fixes.

## 0.0.6 Auth bug fix.
 - bug fixes "Unable to Determine connectAuth Connection Issues #1".

## 0.0.5 Initial release.
 - Initial package release.
 - Tested work form Smb2/Smb1.
 - Get list of shares.
 - Get list of folders/files.
 - Create empty file.
 - Read/Write stream.
 - Random access file support async.
 - Rename/delete operations.
