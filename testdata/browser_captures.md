# Firefox, Edge and Safari ClientHello fixtures

Each `*_clienthello.hex` here is the complete first TLS record of a fresh
HTTPS connection (no session to resume, no `pre_shared_key`), with the bytes
as the browser sent them.

| Fixture | Browser | Record | SHA-256 of the handshake message |
| --- | --- | ---: | --- |
| `firefox156_clienthello.hex` | Firefox 156.0.1, official Linux x86_64 build | 1 896 bytes | `1436caa76d4dac4582929007eb930dc5d11f8b8ee7faa2fd513a27af1b7580cd` |
| `firefox162_clienthello.hex` | Firefox 162.0, conda-forge Linux x86_64 build | 1 893 bytes | `53458f8b407ea3e57481bad56a27cb52df917b87c2df62467e5b6b9bc6a386cf` |
| `edge157_clienthello.hex` | Microsoft Edge 157.0.4341.60, official Linux x86_64 build | 1 768 bytes | `2e221beb1d0bf588adcc1c5375f35d92fc6cc03ca8806ef5a79439e34ad98ba8` |
| `safari27_clienthello.hex` | Safari 27.3 (22626.1.17) on macOS 27.3 (26C5047e), arm64 | 1 535 bytes | `0fedf608b4e8d94ceace3ff87c7bd8c7329ccd7427dbefac5192c7151f4d14be` |

Firefox 156.0.1 and Edge 157 were recorded on November 16, 2026, on Debian 13,
each browser headless with a fresh profile in its own network namespace,
loading `https://nginx.example.test/` from a local nginx over TCP. `tcpdump`
recorded the client side, and the record was cut from the first TCP stream.

Firefox 162.0 was recorded on December 22, 2026: headless, a fresh profile
with no proxy, `www.example.com` resolved to 127.0.0.1, where a listener kept
the first TLS record of each connection and closed it without answering. The
fixture is the first connection's record. Firefox's retries after the closed
connection drop `compress_certificate`; they are not what a server that
answers sees, and are not kept.

Safari 27.3 was recorded on November 18, 2026, loading
`https://c1.localhost:47411/`, a name and port it had not visited, from a
listener on 127.0.0.1 that kept the first record and closed the connection.
All eight connections Safari opened for the page sent 1 535-byte records.

What `u_browser_captures_test.go` compares:

- `HelloFirefox_156` with both Firefox fixtures, built for the fixture's
  server name: the record header and length, cipher suites, extension order
  and every extension body, except the key share bytes and the GREASE ECH
  config id, enc and payload bytes and AEAD, which NSS picks per hello from
  AES-128-GCM and ChaCha20-Poly1305. Firefox 156.0.1, 160.0 and 162.0 send
  the same hello. The X25519 share must be the X25519 part of the
  X25519MLKEM768 share, as in the fixtures, and the GREASE ECH enc must be
  random bytes: an X25519 public key never has the top bit of its last byte
  set, Firefox's enc has it in about half of its hellos.
- `HelloEdge_157` with the Edge fixture as `u_chrome155_test.go` compares
  Chrome 155: the extensions are shuffled, so they are compared as a set.
  Edge 157 sends Chrome 155's hello without `trust_anchors`.
- `HelloIOS_26` and `HelloSafari_26_3` with the Safari fixture, in wire
  order with every body; GREASE values are free and key shares are compared
  by group and length. Safari on an iPhone (Safari 26.6.1) has the JA4 of
  this fixture, `t13d2013h2_a09f3c656075_7f0f34a4126d`.
