// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
// SPDX-FileCopyrightText: 2025-2026 Open Mobile Platform LLC <community@omp.ru>
// SPDX-License-Identifier: Apache-2.0

import 'dart:async';
import 'dart:typed_data';
import 'dart:math' as math;

import 'package:smb_connect_plus/src/exceptions.dart';
import 'package:smb_connect_plus/src/connect/smb_file_stream.dart';
import 'package:smb_connect_plus/src/connect/smb_stream_consumer.dart';
import 'package:smb_connect_plus/src/pipelined_write.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/io/smb2_write_request.dart';
import 'package:smb_connect_plus/src/connect/impl/smb2/io/smb2_write_response.dart';
import 'package:smb_connect_plus/src/smb/nt_status.dart';
import 'package:smb_connect_plus/src/smb/request_param.dart';

class Smb2StreamConsumer extends SmbStreamConsumer {
  final Uint8List fileId;
  final PipelinedWriteOptions pipelineOptions;

  Smb2StreamConsumer(
    super.file,
    super.tree,
    this.fileId,
    super.position, {
    this.pipelineOptions = const PipelinedWriteOptions(),
    super.onProgress,
  });

  @override
  Future<void> addStream(Stream<List<int>> stream) async {
    // SMB1 has no credit window and keeps the legacy serialized path.
    if (!tree.transport.isSMB2()) {
      return super.addStream(stream);
    }

    final negotiated = tree.transport.getNegotiatedResponse();
    final negotiatedWrite = negotiated?.getSendBufferSize() ?? 0;
    // The transport buffer also carries the four-byte NetBIOS header and the
    // SMB2 encoder aligns the payload. Keep a small safety margin so a server
    // negotiated maximum does not overflow the local buffer by a few bytes.
    final protocolLimit =
        tree.config.maximumBufferSize - Smb2WriteRequest.OVERHEAD - 16;
    var chunkSize = pipelineOptions.chunkSize;
    if (negotiatedWrite > 0) chunkSize = math.min(chunkSize, negotiatedWrite);
    if (protocolLimit > 0) chunkSize = math.min(chunkSize, protocolLimit);
    if (chunkSize <= 0) {
      throw StateError('SMB2 maximum write buffer is too small');
    }

    final scheduler = PipelinedWriteScheduler(
      PipelinedWriteOptions(
        chunkSize: chunkSize,
        maxInFlight: pipelineOptions.maxInFlight,
        maxBufferedBytes: math.max(chunkSize, pipelineOptions.maxBufferedBytes),
      ),
    );
    final reader = _StreamChunkReader(stream);
    try {
      final acknowledged = await scheduler.run(
        read: reader.read,
        onProgress: (acknowledgedBytes) =>
            onProgress?.call(position + acknowledgedBytes),
        submit: (chunk) async {
          final creditCharge =
              math.max(1, (chunk.data.length + 65535) ~/ 65536);
          final request = Smb2WriteRequest(
            tree.config,
            fileId,
            data1: chunk.data,
            dataLength: chunk.data.length,
            offset: chunk.offset + position,
            // Request enough credits to keep the configured write window
            // populated. CreditCharge is the cost of this request; Credit is
            // the desired resulting window and may be larger.
            credit: creditCharge * scheduler.options.maxInFlight,
          );
          request.creditCharge = creditCharge;
          tree.prepare(request);
          final response =
              await tree.transport.sendrecvPipelined<Smb2WriteResponse>(
            request,
            params: {RequestParam.NO_RETRY},
          );
          if (response.status != NtStatus.NT_STATUS_OK) {
            throw SmbException.getMessageByCode(response.status);
          }
          return WriteAck(offset: chunk.offset, count: response.count);
        },
      );
      position += acknowledged;
    } finally {
      await reader.close();
    }
  }

  @override
  Future close() async {
    await smbCloseFile(file, tree, fileId, 0);
  }

  @override
  Future writeToFile(List<int> b) async {
    int off = 0;
    int len = b.length;
    // int blockSize = (this.file.getType() == SmbConstants.TYPE_FILESYSTEM)
    //     ? this.writeSizeFile
    //     : this.writeSize;

    do {
      int w =
          len > SmbStreamConsumer.blockSize ? SmbStreamConsumer.blockSize : len;
      Smb2WriteRequest wr = Smb2WriteRequest(
        tree.config,
        fileId,
        data2: b,
        dataOffset: off,
        dataLength: w,
        offset: position,
        credit: 1,
      );

      tree.prepare(wr);
      Smb2WriteResponse resp = await tree.transport.sendrecv(wr);
      if (resp.status != NtStatus.NT_STATUS_OK) {
        throw SmbException.getMessageByCode(resp.status);
      }
      int cnt = resp.count;
      position += cnt;
      len -= cnt;
      off += cnt;
    } while (len > 0);
  }
}

/// Converts an arbitrary input stream into bounded, stable buffers for the
/// pipelined scheduler. At most one chunk is retained while awaiting a new
/// stream event, so IOSink backpressure remains effective.
final class _StreamChunkReader {
  _StreamChunkReader(Stream<List<int>> source)
      : _iterator = StreamIterator(source);

  final StreamIterator<List<int>> _iterator;
  List<int>? _carry;
  int _carryOffset = 0;
  bool _done = false;

  Future<Uint8List?> read(int offset, int maxBytes) async {
    if (_done) return null;
    final output = Uint8List(maxBytes);
    var written = 0;
    while (written < maxBytes) {
      final carry = _carry;
      if (carry != null && _carryOffset < carry.length) {
        final count = math.min(maxBytes - written, carry.length - _carryOffset);
        output.setRange(written, written + count, carry, _carryOffset);
        written += count;
        _carryOffset += count;
        continue;
      }
      _carry = null;
      _carryOffset = 0;
      if (!await _iterator.moveNext()) {
        _done = true;
        break;
      }
      _carry = _iterator.current;
    }
    if (written == 0) return null;
    final result = written == output.length
        ? output
        : Uint8List.sublistView(output, 0, written);
    return result;
  }

  Future<void> close() => _iterator.cancel();
}
