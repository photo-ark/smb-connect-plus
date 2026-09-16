# High-performance SMB transport design

This document describes the first transport revision for `smb_connect_plus`. It
keeps the existing file API while replacing the request/response bottleneck in
SMB2 uploads. The implementation is deliberately incremental: SMB1 remains on
the compatibility path and SMB2 pipelining is enabled only after negotiation
has established a usable credit window.

## Why the current transport is slow

The current client serializes every operation behind `sendrecvMutex`. A write
of a large file is split into roughly 64 KiB requests, and the next request is
not sent until the previous response has arrived. The effective upper bound is
therefore approximately `request_size / round_trip_time`. The `_credits`
semaphore is initialized and updated but is not used to gate requests, while
`doSend` forces a credit value of one for SMB2 writes.

The fork must also avoid changing the response reader into a second concurrent
reader. SMB responses can arrive out of order; one reader must parse complete
NetBIOS/SMB frames and dispatch by `MessageId`.

## Transport layers

The transport is split into four small components:

1. **`SmbConnection`** owns the socket, negotiation/session state, and one
   response reader. It exposes `send(Request)` and returns a future completed by
   the reader when the matching `MessageId` arrives.
2. **`CreditWindow`** tracks granted credits and reservations. A request
   reserves `creditCharge` credits before it is written and returns the server's
   grant when its response is decoded.
3. **`WritePipeline`** reads local data into bounded buffers and submits several
   SMB2 WRITE requests without awaiting each response. It limits both credits
   and memory (`maxInFlight`, `maxBufferedBytes`).
4. **`ReconnectController`** transitions a connection to `disconnected`, fails
   in-flight futures, reconnects, and lets the file layer reopen handles and
   resume from the last acknowledged offset.

Only `SmbConnection` writes to the socket. Writes are serialized at the byte
stream level, but request futures are independent, so multiple SMB2 requests
can be in flight at once.

## SMB2 credit accounting

For each SMB2 READ/WRITE request:

* `creditCharge = max(1, ceil(dataLength / 65536))`.
* `creditRequest` is the number of credits the client would like the server to
  grant. Start at `min(32, maxCredits)` and adapt to the observed window.
* Reserve `creditCharge` before encoding/sending. If the window cannot satisfy
  the charge, wait for a release notification instead of spinning.
* Register the response completer **before** writing bytes. A fast server may
  reply before `send` returns.
* On response, remove the `MessageId` entry exactly once, release the request's
  charge, then add the server's `Credit` grant. A malformed or duplicate response
  is a protocol error and must not increase the window.

`CreditWindow` should use a FIFO waiter queue and expose:

```dart
Future<CreditLease> acquire(int charge);
void release(CreditLease lease, {required int granted});
void fail(Object error);
```

The negotiated initial credit count must replace the current hard-coded
single-permit behavior. Clamp the usable window to a configurable safety limit
(default 128 credits) to avoid unbounded memory use on servers that advertise a
large value.

## Request registration and out-of-order responses

`send` allocates a monotonically increasing 64-bit MessageId (32-bit wrapping
for SMB1), creates an `InFlightRequest` containing the response decoder,
credit lease, and deadline, and inserts it into `inFlight[messageId]`. The
socket writer then emits the encoded packet. The single reader parses each
frame, extracts MessageId, looks up `inFlight`, decodes the response, and
completes that request's future. SMB2 responses may arrive out of order, so no
FIFO assumption is allowed.

Timeout handling removes the entry and fails the future. A late response is
logged and discarded; it must not be delivered to a newer request that reused a
MessageId. MessageIds are never reused within a connection generation.

## Write pipeline

The first implementation uses bounded parallelism rather than unbounded async
loops:

* Negotiate `maxWriteSize`; use `min(maxWriteSize, configuredChunkSize)` with a
  default of 1 MiB and a hard upper bound of 8 MiB. The effective value is also
  bounded by `transactionBufferSize` and `sendBufferSize`; raise both (and
  `maximumBufferSize`/buffer-cache capacity) during configuration, otherwise the
  upstream defaults clamp writes to about 64 KiB regardless of pipeline settings.
* Keep at most `min(maxInFlight, availableCredits / charge)` writes in flight;
  default `maxInFlight = 8`.
* Keep at most 32 MiB of local buffers. Reuse `Uint8List` instances through a
  pool so each chunk is not copied by `Smb2WriteRequest`.
* Advance the durable upload offset only after the corresponding WRITE response
  reports success. Progress callbacks may report submitted bytes separately
  from acknowledged bytes; the task queue should persist acknowledged bytes.
* On cancellation, stop reading new chunks, await or cancel in-flight requests,
  and close the remote handle. Do not issue blind retries for writes whose
  acknowledgement is unknown.

A pipeline worker may submit requests in offset order. The server can complete
responses out of order, but the file layer commits the highest contiguous
acknowledged offset. This preserves resumability when a disconnect occurs.

## Reconnect and resume

When the socket closes or a response times out:

1. Mark the connection generation as failed and fail every in-flight future with
   `SmbConnectionLostException`.
2. Close the old reader/writer and clear session/tree/file identifiers.
3. Re-negotiate and authenticate. Require the configured minimum dialect; do not
   silently downgrade SMB2 to SMB1.
4. Reopen the share and file handle with the same create disposition.
5. Query the temporary remote length. Resume only when it equals the durable
   acknowledged offset and the prefix hash matches. Otherwise restart the file.

A WRITE request that may have reached the server before disconnect must not be
replayed automatically because SMB does not provide a portable request UUID.
Prefix length/hash verification makes the retry decision deterministic.

## SMB1 fallback

SMB1 has no SMB2 credit window and remains strictly serialized. It uses the
existing `sendrecvMutex`, a conservative 60 KiB chunk, and the current retry
rules. The pipeline API is still used, but its concurrency is forced to one.
SMB1 is never selected when `minimumVersion` requires SMB2 or newer. Metrics
must expose the selected dialect so a slow SMB1 connection is visible.

## Safety limits and tuning

Expose these options in `SmbPerformanceConfig`:

| Option | Default | Purpose |
|---|---:|---|
| `chunkSize` | 1 MiB | SMB2 WRITE payload, clamped to negotiated max |
| `maxInFlight` | 8 | Upper bound on outstanding writes |
| `maxBufferedBytes` | 32 MiB | Memory bound for pipeline buffers |
| `maxCredits` | 128 | Client-side credit safety cap |
| `requestTimeout` | 60 s | Per-request deadline |
| `enablePipelining` | true | Disable for diagnostics or problematic NAS |

The app should keep its existing three-file worker limit. Pipelining applies
within one file; total memory is bounded by `workers * maxBufferedBytes`.

## Tests and rollout

Unit tests (no network):

* credit acquisition blocks at zero and wakes FIFO after a release;
* charge/release accounting never becomes negative or exceeds the cap;
* responses complete the matching MessageId when delivered out of order;
* timeout removes an in-flight request and ignores a late response;
* disconnect fails all pending requests and increments the generation;
* SMB1 mode forces one in-flight request.

Protocol integration tests:

* Docker Samba with SMB2 and SMB3: upload 100 MiB and 1 GiB, verify SHA-256,
  interrupt at several offsets, reconnect, and resume;
* a test server that returns fewer credits than requested and later increases
  the grant;
* a server that completes writes out of order;
* NAS interoperability test with `forceSmb1=false` and an explicit SMB1 compatibility test.

Roll out behind `enablePipelining`. Compare upload, remote verification, and
rename timings separately. Keep strict end-to-end hash verification as the
correctness mode; a future fast mode can defer the full remote read to a
background consistency scan.
