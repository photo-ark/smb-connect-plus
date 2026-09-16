# Performance baseline

This fork adds bounded SMB2 write and read pipelines while keeping the wire
behavior compatible with the original package. Measurements should be
collected with the benchmark harness before changing wire behavior.

## Current baseline limits

- SMB2/3 stream writes target up to 1 MiB by default, then clamp the payload
  to the negotiated `MaxWriteSize` and the local buffer capacity after protocol
  overhead. The old 64,936-byte value remains a safe fallback for peers that
  cannot accept larger frames; it is not an SMB or Samba protocol limit.
- SMB2 writes use up to eight in-flight requests with a single serialized
  socket writer and response reader. The scheduler reports contiguous
  acknowledged progress, while SMB1 keeps the legacy serialized path.
- SMB2 reads use up to eight in-flight requests with independent response
  buffers. Completed chunks are yielded in file-offset order while the single
  response reader dispatches out-of-order packets safely. SMB1 keeps the legacy
  serialized path.
- Socket reads wake waiting frame decoders from the socket event callback
  instead of polling every millisecond, reducing idle latency between SMB
  packets.
- SMB2 WRITE requests set `CreditCharge` from the payload length, the
  MessageId allocator advances over the charged sequence range, and the
  pipeline reserves/releases a bounded server-credit window. The local
  in-flight limit remains an additional safety cap.
- The application may perform a full remote read for SHA-256 verification after
  upload, which adds a second transfer of the payload.
- SMB1 has lower protocol limits and should be treated as a compatibility mode.

## Planned work

1. Negotiate SMB3.0/3.0.2/3.1.1 by default and expose the selected dialect.
2. Make chunk size and in-flight window configurable per connection.
3. Add resumable writes and a remote size/hash verification policy.
4. Keep benchmark results for upload, download, verification and reconnect in
   version control when comparing implementations.

## Docker Samba smoke results

The benchmark was run against the local `dperson/samba` integration container
with the default 1 MiB chunk size and eight in-flight requests:

| Payload | Upload | Download | SHA-256 | Reconnect |
| --- | ---: | ---: | ---: | ---: |
| 100 MiB | 73.73 MiB/s | 190.90 MiB/s | 615 ms | 28 ms |
| 1 GiB | 66.09 MiB/s | 181.39 MiB/s | 6517 ms | 31 ms |

These numbers are a local Docker baseline; NAS and mobile throughput depends
on the server, storage, Wi-Fi and negotiated dialect.

Any optimization must pass interoperability tests against Samba and a reference
NAS in both SMB2 and SMB3 modes.
