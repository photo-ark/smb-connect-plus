import 'package:smb_connect_plus/smb_connect_plus.dart';
import 'package:test/test.dart';

void main() {
  test('public API exposes SMB3 dialects and protocol selection', () {
    expect(DialectVersion.values, contains(DialectVersion.SMB311));
    expect(DialectVersion.SMB311.atLeast(DialectVersion.SMB210), isTrue);
    expect(ForceProtocol.auto, isA<ForceProtocol>());
  });
}
