- XDRIVE now matches the frozen Xray-core v26.12.22 client wire protocol:
  `XDRVSL07/08` selective-credit frames, lazy slot rings allocated through
  Drive `generateIds`, ordered tagged media bodies, and a Google Drive
  backend compatible with HTTP/2 and HTTP/3 slot servers. The live Google
  Drive tests are re-enabled in `scripts/check-xdrive-interop.sh`.
- XDRIVE's S3 session cleanup deletes children before the parent key and
  template lists support `nextPagePath` pagination with `{pageToken}`,
  response limits and flattened descendant deletion. XDRIVE HTTP/3 storages
  use the stock QUIC first flight (ChromeParrot disabled, as in v26.12.22).
