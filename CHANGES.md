# Fork provenance and modifications

The source originated from `vadia/smb_connect` and the SMB3 contribution in
[upstream PR #11](https://github.com/vadia/smb_connect/pull/11), commit `c016cca`.
Original authors and Apache-2.0 notices remain in LICENSE, AUTHORS.md and source
headers.

PhotoArk contributors adapted this source for the `smb_connect_plus` package:

- Renamed package imports and added the canonical public entry point while
  retaining the compatibility entry point.
- Added bounded SMB2/3 read/write pipelining, credit accounting and progress
  based on acknowledged bytes.
- Changed socket reader wakeups and corrected exact ranged video reads.
- Added offline scheduler tests, benchmarks, and opt-in server integration tests.

Adapted files carry a modification notice referring to this document. This
document records provenance and changes; it does not replace any upstream license.
