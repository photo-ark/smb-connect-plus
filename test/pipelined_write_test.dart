import 'dart:async';
import 'dart:typed_data';

import 'package:smb_connect_plus/src/pipelined_write.dart';
import 'package:test/test.dart';

void main() {
  test('keeps bounded in-flight writes and reports contiguous progress',
      () async {
    final chunks = List.generate(
      4,
      (index) => Uint8List.fromList(List<int>.filled(4, index)),
    );
    var maxActive = 0;
    var active = 0;
    final submitted = <int>[];
    final progress = <int>[];

    final scheduler = PipelinedWriteScheduler(
      const PipelinedWriteOptions(
        chunkSize: 4,
        maxInFlight: 2,
        maxBufferedBytes: 8,
      ),
    );
    final result = await scheduler.run(
      read: (offset, _) async {
        final index = offset ~/ 4;
        return index < chunks.length ? chunks[index] : null;
      },
      submit: (chunk) async {
        submitted.add(chunk.offset);
        active++;
        if (active > maxActive) maxActive = active;
        await Future<void>.delayed(
            Duration(milliseconds: 3 * (4 - chunk.offset ~/ 4)));
        active--;
        return WriteAck(offset: chunk.offset, count: chunk.data.length);
      },
      onProgress: progress.add,
    );

    expect(result, 16);
    expect(maxActive, 2);
    expect(submitted, [0, 4, 8, 12]);
    expect(progress, orderedEquals([4, 8, 12, 16]));
  });

  test('propagates a failed request', () async {
    final scheduler = PipelinedWriteScheduler(
      const PipelinedWriteOptions(
          chunkSize: 4, maxInFlight: 2, maxBufferedBytes: 8),
    );
    await expectLater(
      scheduler.run(
        read: (offset, _) async => offset == 0 ? Uint8List(4) : null,
        submit: (_) => Future<WriteAck>.error(StateError('write failed')),
      ),
      throwsA(isA<StateError>()),
    );
  });

  test('cancellation drains submitted writes and fails the run', () async {
    final scheduler = PipelinedWriteScheduler(
      const PipelinedWriteOptions(
          chunkSize: 4, maxInFlight: 2, maxBufferedBytes: 8),
    );
    final gate = Completer<void>();
    var reads = 0;
    final run = scheduler.run(
      read: (offset, _) async {
        reads++;
        if (reads > 1) scheduler.cancel();
        return Uint8List(4);
      },
      submit: (_) async {
        await gate.future;
        return const WriteAck(offset: 0, count: 4);
      },
    );
    await Future<void>.delayed(Duration.zero);
    gate.complete();
    await expectLater(run, throwsA(isA<PipelinedWriteCancelledException>()));
  });
}
