// Modified for smb_connect_plus by PhotoArk contributors; see CHANGES.md.
import 'dart:async';
import 'dart:typed_data';

/// A bounded write submitted to an SMB2 file handle.
///
/// [offset] is the absolute file offset. The transport is responsible for
/// encoding this into an SMB2 WRITE request and returning an acknowledgement
/// with the number of bytes committed by the server.
final class WriteChunk {
  const WriteChunk({required this.offset, required this.data});

  final int offset;
  final Uint8List data;
}

/// Acknowledgement returned by the transport for one [WriteChunk].
final class WriteAck {
  const WriteAck({required this.offset, required this.count});

  final int offset;
  final int count;
}

/// Reads at most [maxBytes] from [offset]. Returning `null` or an empty buffer
/// signals EOF. Implementations should return a fresh buffer (or one that is
/// no longer mutated) because it may remain in flight until acknowledged.
typedef PipelinedChunkReader = Future<Uint8List?> Function(
    int offset, int maxBytes);

/// Submits one SMB2 WRITE and completes when the server acknowledges it.
typedef PipelinedChunkSubmit = Future<WriteAck> Function(WriteChunk chunk);

typedef PipelinedProgress = void Function(int acknowledgedBytes);

final class PipelinedWriteOptions {
  const PipelinedWriteOptions({
    this.chunkSize = 1024 * 1024,
    this.maxInFlight = 8,
    this.maxBufferedBytes = 32 * 1024 * 1024,
  })  : assert(chunkSize > 0),
        assert(maxInFlight > 0),
        assert(maxBufferedBytes >= chunkSize);

  final int chunkSize;
  final int maxInFlight;
  final int maxBufferedBytes;
}

final class PipelinedWriteCancelledException implements Exception {
  const PipelinedWriteCancelledException();

  @override
  String toString() => 'Pipelined write cancelled';
}

/// Runs bounded concurrent writes while preserving a contiguous acknowledged
/// offset for resumable uploads.
///
/// This class is protocol agnostic: [submit] is where an SMB2 transport should
/// reserve credits, register the MessageId, encode/write the packet, and await
/// its response. The scheduler never reads a socket and can therefore be used
/// with the existing single SMB response reader.
final class PipelinedWriteScheduler {
  PipelinedWriteScheduler([this.options = const PipelinedWriteOptions()]);

  final PipelinedWriteOptions options;
  bool _cancelled = false;

  /// Requests cancellation. No new chunks are read after cancellation. Writes
  /// already submitted are drained before [run] completes with cancellation.
  void cancel() => _cancelled = true;

  Future<int> run({
    required PipelinedChunkReader read,
    required PipelinedChunkSubmit submit,
    PipelinedProgress? onProgress,
  }) async {
    final pending = <int, Future<_CompletedChunk>>{};
    final completed = <int, int>{};
    var nextOffset = 0;
    var bufferedBytes = 0;
    var contiguous = 0;
    var eof = false;

    Future<void> drainPending() async {
      if (pending.isEmpty) return;
      await Future.wait(pending.values);
      pending.clear();
    }

    void applyAck(_CompletedChunk result) {
      bufferedBytes -= result.length;
      final ack = result.ack;
      if (ack == null) {
        throw StateError('SMB write completed without an acknowledgement');
      }
      if (ack.offset != result.offset) {
        throw StateError(
          'SMB write acknowledgement offset mismatch: '
          '${ack.offset} != ${result.offset}',
        );
      }
      if (ack.count != result.length) {
        throw StateError(
          'Short SMB write at ${result.offset}: '
          '${ack.count}/${result.length} bytes',
        );
      }
      completed[result.offset] = ack.count;
      while (completed.containsKey(contiguous)) {
        final count = completed.remove(contiguous)!;
        contiguous += count;
        onProgress?.call(contiguous);
      }
    }

    try {
      while (!eof || pending.isNotEmpty) {
        if (_cancelled) {
          await drainPending();
          throw const PipelinedWriteCancelledException();
        }

        while (!eof &&
            pending.length < options.maxInFlight &&
            bufferedBytes + options.chunkSize <= options.maxBufferedBytes) {
          final data = await read(nextOffset, options.chunkSize);
          if (data == null || data.isEmpty) {
            eof = true;
            break;
          }
          if (data.length > options.chunkSize) {
            throw StateError(
              'Reader returned ${data.length} bytes; maximum is ${options.chunkSize}',
            );
          }
          final chunk = WriteChunk(offset: nextOffset, data: data);
          nextOffset += data.length;
          bufferedBytes += data.length;

          // Register the future immediately. The transport implementation must
          // register its MessageId before sending bytes to avoid a fast response
          // racing the response reader.
          // Convert failures into values immediately. This keeps every
          // in-flight future observed by the scheduler and prevents a fast
          // failed write from becoming an unhandled asynchronous error while
          // another chunk is still completing.
          final future = Future<WriteAck>.sync(() => submit(chunk)).then(
            (ack) => _CompletedChunk(
              offset: chunk.offset,
              length: chunk.data.length,
              ack: ack,
            ),
            onError: (Object error, StackTrace stackTrace) =>
                _CompletedChunk.failure(
              offset: chunk.offset,
              length: chunk.data.length,
              failure: error,
              failureStack: stackTrace,
            ),
          );
          pending[chunk.offset] = future;
        }

        if (pending.isEmpty) continue;
        final result = await Future.any(pending.values);
        pending.remove(result.offset);
        if (result.error != null) {
          Error.throwWithStackTrace(result.error!, result.stackTrace!);
        }
        applyAck(result);
      }
      return contiguous;
    } catch (_) {
      // Drain all in-flight requests and intentionally ignore secondary
      // failures while preserving the original exception from the scheduler.
      await Future.wait(pending.values);
      pending.clear();
      rethrow;
    }
  }
}

final class _CompletedChunk {
  const _CompletedChunk({
    required this.offset,
    required this.length,
    required this.ack,
  })  : error = null,
        stackTrace = null;

  const _CompletedChunk.failure({
    required this.offset,
    required this.length,
    required Object failure,
    required StackTrace failureStack,
  })  : ack = null,
        error = failure,
        stackTrace = failureStack;

  final int offset;
  final int length;
  final WriteAck? ack;
  final Object? error;
  final StackTrace? stackTrace;
}
