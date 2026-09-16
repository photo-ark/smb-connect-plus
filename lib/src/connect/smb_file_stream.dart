// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
// SPDX-FileCopyrightText: 2025-2026 Open Mobile Platform LLC <community@omp.ru>
// SPDX-License-Identifier: Apache-2.0

import 'dart:async';
import 'dart:math';
import 'dart:typed_data';

import 'package:smb_connect_plus/src/connect/smb_file.dart';
import 'package:smb_connect_plus/src/connect/smb_tree.dart';
import 'package:smb_connect_plus/src/connect/impl/smb1/com/smb_com_blank_response.dart';
import 'package:smb_connect_plus/src/connect/impl/smb1/com/smb_com_close.dart';
import 'package:smb_connect_plus/src/connect/impl/smb1/com/smb_com_read_and_x.dart';
import 'package:smb_connect_plus/src/connect/impl/smb1/com/smb_com_read_and_x_response.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/create/smb2_close_request.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/create/smb2_close_response.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/io/smb2_read_request.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/io/smb2_read_response.dart';
import 'package:smb_connect_plus/src/smb/nt_status.dart';
import 'package:smb_connect_plus/src/smb/request_param.dart';
import 'package:smb_connect_plus/src/smb_constants.dart';
import 'package:smb_connect_plus/src/exceptions.dart';
import 'package:smb_connect_plus/src/configuration.dart';

int openReadNextNum = 0;

Stream<Uint8List> smbOpenRead(SmbFile file, SmbTree tree, Uint8List? fileId,
    int fid, int start, Configuration config,
    [int? length]) async* {
  length = length ?? (file.size - start);

  // SMB2 supports multiple outstanding READ requests. Keep SMB1 on the
  // legacy path because SMB1 responses are matched serially by MID. The
  // pipelined implementation below still yields buffers in file order while
  // allowing the server and network to work on up to eight reads at once.
  if (tree.transport.isSMB2()) {
    await for (final chunk in _smb2OpenReadPipelined(
        file, tree, fileId, fid, start, length, config)) {
      yield chunk;
    }
    return;
  }

  var buffSize = min(length, tree.config.maximumBufferSize);

  var position = 0;
  Uint8List buff = Uint8List(buffSize);
  int maxFileReadRetries = 3;

  do {
    var remain = length - position;
    var readLen = min(buff.length, remain);

    for (int retry = 0; retry < maxFileReadRetries; retry++) {
      try {
        if (!await tree.transport.checkAndReconnect()) {
          throw SmbException("Connection lost");
        }

        var res = await smbReadFromFile(file, tree, fileId, fid, buff,
            position + start, 0, readLen, config);

        if (res <= 0) {
          if (retry < maxFileReadRetries - 1) {
            print("Retry reading at position $position, attempt ${retry + 1}");
            await Future.delayed(
                Duration(milliseconds: SmbConstants.FILE_OPEN_TIMEOUT_TIME));
            continue;
          }
          throw SmbException("Failed to read data at position $position");
        }

        if (readLen == buff.length) {
          yield buff;
        } else {
          yield Uint8List.view(buff.buffer, 0, readLen);
        }
        position += res;
        break;
      } catch (e) {
        if (config.debugPrint) {
          print("Error reading at position $position, retry $retry: $e");
        }
        if (retry == maxFileReadRetries - 1) {
          rethrow;
        }
        await Future.delayed(
            Duration(milliseconds: SmbConstants.FILE_OPEN_TIMEOUT_TIME));
      }
    }
  } while (position < length);

  await smbCloseFile(file, tree, fileId, fid);
}

/// SMB2 read pipeline with bounded memory and ordered delivery.
///
/// Each request owns its output buffer until its response has been decoded.
/// The transport has one socket reader which dispatches responses by
/// MessageId, so requests may complete out of order without corrupting packet
/// framing. We await the requests in offset order before yielding them to the
/// caller's stream.
Stream<Uint8List> _smb2OpenReadPipelined(
    SmbFile file,
    SmbTree tree,
    Uint8List? fileId,
    int fid,
    int start,
    int length,
    Configuration config) async* {
  const maxInFlight = 8;
  const targetChunkSize = 1024 * 1024;

  final negotiatedRead =
      tree.transport.getNegotiatedResponse()?.getReceiveBufferSize() ?? 0;
  final protocolLimit =
      tree.config.maximumBufferSize - Smb2ReadResponse.overhead(tree.config);
  var chunkSize = targetChunkSize;
  if (negotiatedRead > 0) chunkSize = min(chunkSize, negotiatedRead);
  if (protocolLimit > 0) chunkSize = min(chunkSize, protocolLimit);
  if (chunkSize <= 0) {
    throw StateError('SMB2 maximum read buffer is too small');
  }

  final pending = <int, Future<_ReadChunkResult>>{};
  var nextOffset = 0;
  var deliveredOffset = 0;
  var reachedEof = length == 0;

  Future<_ReadChunkResult> submit(int relativeOffset, int readLength) async {
    final output = Uint8List(readLength);
    final request = Smb2ReadRequest(
      tree.config,
      fileId!,
      output,
      0,
      readLength: readLength,
      offset: start + relativeOffset,
      remainingBytes: max(0, length - relativeOffset - readLength),
      // Ask the server to keep the full pipeline credit window available.
      // CreditCharge remains the cost of this individual READ.
      channel: 0,
    );
    final creditCharge = max(1, (readLength + 65535) ~/ 65536);
    request.creditCharge = creditCharge;
    request.credit = creditCharge * maxInFlight;
    request.setOverrideTimeout(30000);
    tree.prepare(request);

    try {
      final response = await tree.transport.sendrecvPipelined<Smb2ReadResponse>(
        request,
        params: {RequestParam.NO_RETRY},
      );
      final status = response.getStatus();
      if (status != NtStatus.NT_STATUS_OK &&
          status != NtStatus.NT_STATUS_END_OF_FILE) {
        throw SmbException(
            'SMB2 READ failed at ${start + relativeOffset}: 0x${status.toRadixString(16)}');
      }
      final count = response.dataLength;
      if (count < 0 || count > readLength) {
        throw SmbProtocolDecodingException(
            'Invalid SMB2 READ length $count (requested $readLength)');
      }
      return _ReadChunkResult(
        offset: relativeOffset,
        requestedLength: readLength,
        data: count == output.length
            ? output
            : Uint8List.sublistView(output, 0, count),
        eof: status == NtStatus.NT_STATUS_END_OF_FILE || count < readLength,
      );
    } catch (error, stackTrace) {
      return _ReadChunkResult.failure(
        offset: relativeOffset,
        requestedLength: readLength,
        error: error,
        stackTrace: stackTrace,
      );
    }
  }

  Future<void> drainPending() async {
    if (pending.isEmpty) return;
    await Future.wait(pending.values);
    pending.clear();
  }

  try {
    while (deliveredOffset < length && !reachedEof) {
      while (nextOffset < length && pending.length < maxInFlight) {
        final readLength = min(chunkSize, length - nextOffset);
        pending[nextOffset] = submit(nextOffset, readLength);
        nextOffset += readLength;
      }

      final expectedOffset = deliveredOffset;
      final result = await pending.remove(expectedOffset)!;
      if (result.error != null) {
        Error.throwWithStackTrace(result.error!, result.stackTrace!);
      }
      if (result.offset != expectedOffset) {
        throw StateError(
            'SMB2 READ response offset mismatch: ${result.offset} != $expectedOffset');
      }
      if (result.data.isNotEmpty) {
        yield result.data;
      }
      deliveredOffset += result.requestedLength;
      reachedEof = result.eof;
    }
  } finally {
    // A cancelled consumer or a failed request must not leave response
    // futures unobserved. Drain them before closing the handle.
    await drainPending();
    await smbCloseFile(file, tree, fileId, fid);
  }
}

final class _ReadChunkResult {
  const _ReadChunkResult({
    required this.offset,
    required this.requestedLength,
    required this.data,
    required this.eof,
  })  : error = null,
        stackTrace = null;

  _ReadChunkResult.failure({
    required this.offset,
    required this.requestedLength,
    required this.error,
    required this.stackTrace,
  })  : data = Uint8List(0),
        eof = true;

  final int offset;
  final int requestedLength;
  final Uint8List data;
  final bool eof;
  final Object? error;
  final StackTrace? stackTrace;
}

void readAsync(
    SmbFile file,
    SmbTree tree,
    Uint8List? fileId,
    int fid,
    int start,
    int? length,
    StreamController<Uint8List> controller,
    Configuration config) async {
  length ??= (file.size - start);

  var buffSize = min(length, tree.config.maximumBufferSize);
  // int index = 0;
  var position = 0;
  Uint8List buff = Uint8List(buffSize);
  do {
    var remain = length - position;
    var readLen = min(buff.length, remain);
    var res = await smbReadFromFile(
        file, tree, fileId, fid, buff, start + position, 0, readLen, config);
    if (readLen == buff.length) {
      controller.add(buff);
    } else {
      var lastBuff = Uint8List.view(buff.buffer, 0, readLen);
      controller.add(lastBuff);
    }
    position += res;
  } while (position < length);
  await smbCloseFile(file, tree, fileId, fid);
  await controller.close();
}

Stream<Uint8List> smbOpenRead2(SmbFile file, SmbTree tree, Uint8List? fileId,
    int fid, int start, Configuration config,
    [int? length]) {
  var controller = StreamController<Uint8List>.broadcast();
  readAsync(file, tree, fileId, fid, start, length, controller, config);
  return controller.stream;
}

Future<void> smbCloseFile(
    SmbFile file, SmbTree tree, Uint8List? fileId, int fid) async {
  if (tree.transport.isSMB2()) {
    Smb2CloseRequest closeReq =
        Smb2CloseRequest(tree.config, fileId: fileId, fileName: file.uncPath);
    closeReq.setCloseFlags(Smb2CloseResponse.SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB);
    tree.prepare(closeReq);
    await tree.transport.sendrecv(closeReq, params: {RequestParam.NO_RETRY});
  } else {
    var lastWriteTime = 0;
    var closeReq = SmbComClose(tree.config, fid, lastWriteTime);
    var closeResp = SmbComBlankResponse(tree.config);
    tree.prepare(closeReq);
    await tree.transport.sendrecv(closeReq,
        response: closeResp, params: {RequestParam.NO_RETRY});
  }
}

Future<int> smbReadFromFile(SmbFile file, SmbTree tree, Uint8List? fileId,
    int fid, Uint8List b, int position, int off, int len, Configuration config,
    {bool largeReadX = false}) async {
  int fp = position;
  int start = fp;
  int type = SmbConstants.TYPE_FILESYSTEM; //file.getType();
  int maxRetries = 3;

  SmbComReadAndXResponse response = SmbComReadAndXResponse(tree.config, b, off);
  int r, n;
  int blockSize = min(tree.config.maximumBufferSize, 65536);

  do {
    r = len > blockSize ? blockSize : len;

    for (int retry = 0; retry < maxRetries; retry++) {
      try {
        if (tree.transport.isSMB2()) {
          Smb2ReadRequest request = Smb2ReadRequest(
            tree.config,
            fileId!,
            b,
            off,
            readLength: r,
            offset: type == SmbConstants.TYPE_NAMED_PIPE ? 0 : fp,
            remainingBytes: len - r,
          );

          request.setOverrideTimeout(30000);

          tree.prepare(request);

          Smb2ReadResponse resp = await tree.transport
              .sendrecv(request, params: {RequestParam.NO_RETRY});

          n = resp.dataLength;

          if (resp.getStatus() != NtStatus.NT_STATUS_OK) {
            if (config.debugPrint) {
              print(
                  "Read error status: 0x${resp.getStatus().toRadixString(16)}");
            }
            if (resp.getStatus() == NtStatus.NT_STATUS_END_OF_FILE) {
              return ((fp - start) > 0 ? fp - start : -1);
            }
            if (retry < maxRetries - 1) {
              await Future.delayed(
                  Duration(milliseconds: SmbConstants.FILE_OPEN_TIMEOUT_TIME));
              continue;
            }
            return ((fp - start) > 0 ? fp - start : -1);
          }

          if (n <= 0) {
            if (retry < maxRetries - 1) {
              await Future.delayed(
                  Duration(milliseconds: SmbConstants.FILE_OPEN_TIMEOUT_TIME));
              continue;
            }
            return ((fp - start) > 0 ? fp - start : -1);
          }

          fp += n;
          off += n;
          len -= n;
          break;
        } else {
          SmbComReadAndX request =
              SmbComReadAndX(tree.config, fid, fp, r, andx: null);
          if (type == SmbConstants.TYPE_NAMED_PIPE) {
            request.minCount = 1024;
            request.maxCount = 1024;
            request.remaining = 1024;
          } else if (largeReadX) {
            request.maxCount = r & 0xFFFF;
            request.setOpenTimeout((r >> 16) & 0xFFFF);
          }
          tree.prepare(request);
          response = await tree.transport.sendrecv(request,
              response: response, params: {RequestParam.NO_RETRY});
          n = response.getDataLength();

          if (n <= 0) {
            if (retry < maxRetries - 1) {
              await Future.delayed(
                  Duration(milliseconds: SmbConstants.FILE_OPEN_TIMEOUT_TIME));
              continue;
            }
            return ((fp - start) > 0 ? fp - start : -1);
          }

          fp += n;
          len -= n;
          response.adjustOffset(n);
          break;
        }
      } catch (e) {
        print("Read error at position $fp, retry $retry: $e");
        if (retry == maxRetries - 1) {
          rethrow;
        }
        await Future.delayed(
            Duration(milliseconds: SmbConstants.FILE_OPEN_TIMEOUT_TIME));
      }
    }
  } while (len > 0);

  return (fp - start);
}
