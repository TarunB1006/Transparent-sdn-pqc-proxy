# pqsdn v3 native channel

All integers are big endian. Suite 1 is ML-KEM-1024, ML-DSA-87, SHA-256 (HKDF)
and AES-256-GCM. There is no negotiation: any other version or suite is refused.

## Handshake
    m1  switch -> controller   "PQSDN" 03 01 00 | nonce[32] | pk[1568]                      1608 B
    m2  controller -> switch   nonce[32] | ct[1568] | id_ctrl[32] | sig_ctrl[4627]          6259 B
    AUTH (first record)        id_sw[32] | sig_sw[4627]

    id       = SHA-256(raw ML-DSA-87 public key)
    sig_ctrl = Sign("pqsdn-v3 controller" | SHA-256(m1 | m2 without sig_ctrl))
    th       = SHA-256(m1 | m2)
    sig_sw   = Sign("pqsdn-v3 switch" | th)

Public keys are provisioned out of band, so only their identifiers are sent. The
switch verifies the controller before it decapsulates. The controller proxy
connects to the controller only after AUTH verifies.

## Signature-free handshake (suite 2, `--mode native-kem`)
Static ML-KEM-1024 keys replace ML-DSA-87. The idea of authenticating with
pre-distributed KEM keys is from KEMTLS-PDK (Schwabe, Stebila, Wiggers 2021).

    m1  "PQSDN" 03 02 00 | nonce[32] | pk_e[1568] | id_ctrl[32] | ct1[1568] | sealed id_sw[48]   3256 B
    m2  nonce[32] | ct2[1568] | ct3[1568] | confirm[32]                                           3200 B
    AUTH (first record)   empty

    ct1, ss1 = Encaps(pk_ctrl)   only the pinned controller can answer
    ct2, ss2 = Encaps(pk_e)      ephemeral, gives forward secrecy
    ct3, ss3 = Encaps(pk_sw)     only the authorized switch proxy can continue
    th       = SHA-256(m1 | m2 without confirm)
    chain    = HMAC(th, ss1 | ss2 | ss3)
    confirm  = HMAC(chain, "controller confirm" | 01)

id_sw is sealed with AES-256-GCM under a key from HMAC(SHA-256(m1 before the
seal), ss1), so it is hidden from observers but, unlike the data, not forward
secret. An unknown switch is refused before ss2 and ss3 are computed. If
several controller keys are pinned, a failed attempt moves on to the next one.

## Hybrid handshake (suite 3, `--mode native-hybrid`)
Suite 2 with X25519 next to the ephemeral ML-KEM exchange, 64 bytes more in total:

    pk_e  becomes  pk_e[1568] | X25519 public key of the switch side[32]
    ct2   becomes  ct2[1568]  | X25519 public key of the controller side[32]
    ss2   becomes  ss2 | X25519 shared secret       (an all-zero secret is refused)

The same extension applies to REKEY1 and REKEY2. A recorded session stays secret unless both
ML-KEM and X25519 are broken. Authentication and the sealing of id_sw rest on ML-KEM alone.
Uses the same ML-KEM-1024 key files as suite 2. The suites do not negotiate or fall back.

## Keys
    chain = HMAC(th, ss)                          HKDF-Extract
    key   = HMAC(chain, "<dir> key" | 01)         dir is c2s or s2c
    iv    = HMAC(chain, "<dir> iv"  | 01)[0..12]

## Records
    len[4] | AES-256-GCM(key, iv xor seq, aad = len, type[1] | n[2] | data[n] | zeros)

`len` is the only cleartext field and is authenticated. The sequence number is
implicit, so replay, reordering and removal all fail authentication. Padding
fills the plaintext to a multiple of the block size. Types: DATA 0, AUTH 1,
REKEY1 2, REKEY2 3, REKEY3 4, CLOSE 5. Any violation closes the connection, and
an end of stream without CLOSE is reported as truncation.

## Rekeying
The switch side starts it after `--rekey-secs` or `--rekey-records`.

    REKEY1  switch -> controller   fresh ML-KEM pk
    REKEY2  controller -> switch   ct           controller then changes its sending key
    REKEY3  switch -> controller   empty        switch then changes its sending key

    chain' = HMAC(HMAC(chain, ss'), "rekey" | SHA-256(pk | ct) | 01)

## Trust file
PEM public keys of authorized peers. It is re-read when it changes. Listing two
keys allows rotation, and removing a key closes live sessions within about 1 s.
Replace the file with an atomic rename. Applies to native and tls-rpk modes.

## Datapath ID binding (--bind, controller side, off by default)
One `key-id datapath-id` line per switch: the hex SHA-256 of the raw public key (native,
native-kem, tls-rpk) or the PSK identity (tls-psk), and 16 hex digits (colons allowed).
Fail-closed: a trusted key without a line is refused before the controller is contacted. Every
FEATURES_REPLY from the switch is checked before it is forwarded; another datapath ID closes the
channel. Changing or removing the line closes a live channel within about 1 s. Not for tls-x509.
Follows the mitigation recommended for CVE-2018-1000155 (ONOS checks certificates, fail-open).

## Upstream window (--upstream-window N, controller side, off by default)
At most N connections to the controller may be unanswered; a connection counts as answered at
the controller's first bytes (OpenFlow HELLO) or after 1 s. Others wait in the proxy instead of
overflowing the controller's listen queue (Ryu: 50), which costs a 1 s TCP retry.

## Known limits
- Key identifiers: `id_ctrl` is visible on the wire, `id_sw` is encrypted.
- An unauthenticated peer can force one encapsulation and one signature
  (suite 1), or one decapsulation (suite 2) and two more encapsulations if it
  replays the first message of an authorized switch.
  `--max-pending` and `--hs-rate` bound this.
- Padding hides lengths, not timing or the number of records.

## TLS baselines
`tls-rpk` (raw public keys), `tls-x509` (certificates) and `tls-psk`: TLS 1.3 with one external
pre-shared key per switch proxy and an ephemeral ML-KEM-1024 exchange. Its `--trust` file holds
`identity hexkey` lines with 48-byte keys, all switches on the controller side and the own
key on the switch side. The identity is visible on the network, and the file is secret.

## Evidence
- `make test`: functional, attack, revocation, rotation, rekeying and OVSDB tests
- `python3 campaign.py 100`: 17 attacks on both suites plus two negative controls
- `formal/prove.sh`: Tamarin proofs for both suites. KEMs are modelled as
  public-key encryption; sequence numbers and truncation are not modelled.

## DSCP priority (controller side, optional)

`--priority` orders PACKET_IN messages after decryption, so the DSCP value never
appears on the network. EF, CS6 and CS7 go first, AF41 to AF43 second, all other
traffic last. The controller works on `--window` (8) PACKET_INs at a time, and the
queues are shared by all switches. Other messages pass at once. So does LLDP, which is
never answered, up to the budget below.

A PACKET_OUT that returns the same packet frees the slot of its PACKET_IN, on any
switch, and the slots of older requests that the controller has passed without an
answer. While the controller is silent, requests stay counted and the window grows by
its initial size every 50 ms. After one second of silence the controller is taken for
one that does not answer, and the window doubles every 50 ms up to 4096. The next answer
resets the window to its initial size plus the number of requests that recently went
unanswered between two answers. A pause of the controller therefore costs at most a
short backlog, and priority returns once it is worked off. If 16 answers in a row match
no request, the controller is assumed to rewrite packets and answers are only counted.
An application that answers very few requests leaves more of them waiting in the queue.

Hosts choose what they send, so each ingress port has a budget of `--urgent-rate`
(200 per second) for each urgent class and for LLDP. Excess is treated as ordinary
traffic. This protects other ports, not other hosts on the same port. Honest urgent
traffic above the budget also waits. Ordinary traffic can wait longer than without
priority. When `--queue-max` is reached, the newest ordinary request is dropped first.

## Connections that are not authenticated yet

At most `--max-pending` (256) connections wait at a time, and one source address
holds at most three quarters of them. An attacker with two or more addresses can
still fill all slots.
