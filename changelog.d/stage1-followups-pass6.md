# Stage 1 follow-ups: Go single-GET slot streaming and automatic H2/H3 resume

- XDRIVE `slotStream` reads now follow Go `readFrameStream`: one whole-body GET
  (no `Range`, no forced `Accept-Encoding: identity`) streams 4 KiB first and
  32 KiB payload chunks as they arrive, validates tag/status/`Content-Range`/
  `Content-Length` and exact EOF, and after an interruption resumes only the
  tagged block containing the next undelivered byte (accepting a 200 whole-file
  answer and skipping already delivered chunks). No per-256-KiB-block GETs.
- `DriveStorage::stream_slot_body_lane` reports the response head before body
  chunks, retries token/429/5xx/network failures with the usual lane rotation
  and backoff, and does not set `Range`/identity encoding on the first GET.
- `read_slot_body_lane` automatically resumes over real HTTP/2 stream resets
  and HTTP/3 QUIC connection closes (new integration tests perform the first
  request, reset/close and rebuilt remainder without a manual second request).
- HTTP/2 CONNECT tunnels keep x/net/http2's Go SETTINGS (no header-table
  entry, 1 MiB max frame, 10 MiB max header list), while XHTTP keeps the
  pinned Chromium v26.12.22 SETTINGS.
