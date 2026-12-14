# Postfiatd post-quantum peer-handshake migration assessment

Pinned upstream: `postfiatorg/postfiatd`
`0085a1ff885d6a446369cf73a4430f75af22be55`. Permalinks below are to
that commit; line numbers verified with `grep -n` on a local checkout.

## Current handshake (inventory)

| Element | Evidence |
|---|---|
| TLS transport via Boost.Beast ssl_stream | https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/overlay/Overlay.h#L52 |
| TLS certificate verification disabled (`verify_none`) — identity comes from the application-layer handshake, not PKI | https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/overlay/detail/ConnectAttempt.cpp#L175 |
| Session binding: hash of TLS Finished messages (`SSL_get_finished`/`SSL_get_peer_finished`), XOR + SHA-512-half | https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/overlay/detail/Handshake.cpp#L148-L174 |
| Node identity advertised as `Public-Key` header (base58 NodePublic) | https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/overlay/detail/Handshake.cpp#L199 |
| `Session-Signature` = node identity key signs the shared session value | https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/overlay/detail/Handshake.cpp#L203-L205 |
| Identity key type restricted to secp256k1 (peer rejected otherwise) | https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/overlay/detail/Handshake.cpp#L294 |
| Missing/invalid session signature rejected | https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/overlay/detail/Handshake.cpp#L314-L319 |

Absent in pinned tree (grep over `src/xrpld/overlay/`, `src/libxrpl/`):
ML-KEM/Kyber — 0 hits. No post-quantum key establishment, no hybrid
group negotiation, no capability advertisement for PQ support, and no
identity-key rotation protocol (node identity is a persistent
secp256k1 keypair; rotation means a new node identity).

## What a quantum adversary breaks

1. **Confidentiality (harvest-now-decrypt-later):** TLS key exchange
   is classical; recorded peer traffic is decryptable later. Peer
   traffic includes transaction/ledger propagation, so impact is
   metadata + any non-public relay content.
2. **Identity:** secp256k1 node identity signatures are forgeable by
   a cryptographically relevant quantum computer; the
   Session-Signature binding (Handshake.cpp#L203-L205) then proves
   nothing. This is the higher-severity, harder-to-migrate piece:
   identity keys are long-lived and referenced by peers/validators.

## Migration design

- **Phase 1 — hybrid key establishment:** add X25519+ML-KEM-768 as a
  TLS 1.3 group (or application-layer equivalent where the TLS stack
  cannot). Sizes (FIPS 203, measured in `evidence/bench.log`):
  ML-KEM-768 encapsulation key 1184 B, ciphertext 1088 B; hybrid
  client key share 1216 B, server share 1120 B — fits one extra
  TCP segment, no fragmentation cliff at typical MSS. ML-KEM-1024:
  1568/1568 B for higher margin.
- **Phase 2 — capability + downgrade policy:** advertise hybrid
  support in signed handshake headers; once a peer advertises it,
  classical-only negotiation is rejected (`negotiation/negotiate.py`
  models the five cases: hybrid accept, stripped-offer downgrade
  reject, legacy peer flagged accept, transcript tamper reject,
  unknown group reject). Bind the negotiated group into the
  Session-Signature transcript so stripping changes the signed value.
- **Phase 3 — PQ identity:** dual-sign Session-Signature with
  secp256k1 + ML-DSA during transition; accept either, then require
  both, then ML-DSA only. Publish identity-key rotation as a signed
  successor-key record so peers can follow rotation without trusting
  a fresh identity blindly.
- **Latency model:** handshake adds one encaps + one decaps per
  connection (not per message). Pure-Python upper-bound timings in
  `evidence/bench.log`; native ML-KEM is typically tens of
  microseconds, negligible vs network RTT — labelled unmeasured here
  for native code.

## Findings (severity)

1. **HIGH** — No PQ key establishment; harvest-now-decrypt-later
   exposure on all peer traffic (0 ML-KEM hits in pinned tree).
2. **HIGH** — Node identity is secp256k1-only and enforced as such
   (Handshake.cpp#L294); PQ identity migration requires protocol
   change, not just library swap.
3. **MEDIUM** — `verify_none` TLS (ConnectAttempt.cpp#L175) makes
   the application-layer Session-Signature the sole authentication;
   any future weakening there is total.
4. **MEDIUM** — No capability advertisement / downgrade policy
   exists to build on; Phase 2 must be designed before hybrid
   rollout or stripping attacks will silently keep peers classical.
5. **LOW** — Finished-message session binding
   (Handshake.cpp#L148-L174) is sound design to reuse: extend the
   signed value to cover the negotiated group + ML-KEM ciphertext
   hash.

## Remediation order

Phase 1 hybrid group behind capability flag → Phase 2 downgrade
policy enforcement → Phase 3 dual-sign identity → require PQ.
Each phase is independently deployable and measurable with the
harness in this repository.

Sources: FIPS 203 (ML-KEM sizes Table 2, implicit rejection),
pinned postfiatd source permalinks above. Unmeasured/unsupported:
native-code ML-KEM timings (pure-Python upper bound only), TLS stack
hybrid-group support in the pinned Boost/OpenSSL versions (not
tested), live-network handshake capture (not performed).
