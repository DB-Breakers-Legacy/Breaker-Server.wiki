# Diarkis protocol: answers to the open questions

This document answers the "Still Looking For" list from the reverse-engineering feedback. Every answer is confirmed against decrypted packet captures.

Sources, with line numbers throughout:

- The golden transcripts in `diarkis-transcripts/` (this folder). Each file is one annotated session with capture frame numbers.
- The protocol doc [Diarkis.md](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md) in the public DBTB-API-Documentation repo. Citations below link to line ranges in it.
- Working Python code in the [Breaker-Server](https://github.com/DB-Breakers-Legacy/Breaker-Server) repo (see the last section).

PRIVATE: the transcripts contain real player IDs, session identifiers, and server addresses. Share with trusted collaborators only.

## 1. Crypto algorithm, keys, IV, HMAC

AES-128-CBC with a fixed per-session IV, zero padding, and HMAC-SHA256 over the ciphertext only.

The command-envelope payload is a crypto envelope with this layout:

| offset c->s | offset s->c | size | field |
|---|---|---|---|
| 0..15 | absent | 16 | session ID (SID), cleartext, client->server only |
| 16..19 | 0..3 | 4 | plaintext length, big-endian, excludes padding |
| 20..51 | 4..35 | 32 | HMAC-SHA256 over the ciphertext |
| 52.. | 36.. | n | AES-128-CBC ciphertext |

You can see every field annotated in a real packet: client side at `diarkis-transcripts/bootstrap.txt:33-36`, server side at `diarkis-transcripts/bootstrap.txt:70-72`. The server side is the 36-byte crypto header already mapped (4 length + 32 HMAC).

Padding: zero bytes, always 1 to 16 of them. Ciphertext length is always `16 * (len//16 + 1)`, so an aligned length still gets a full extra block. The transcripts verify this inline per packet, for example `bootstrap.txt:37`, `bootstrap.txt:58`, `bootstrap.txt:73`.

IV: fixed for the whole session. There is no per-packet IV. Proof: decrypting with the session IV yields valid content from byte 0, and with CBC a wrong IV corrupts only the first block ([Diarkis.md:L174-L178](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md#L174-L178)). One warning: `RUDPserver.py`'s decryptData treats bytes 32:48 as a per-packet IV. That reading is wrong, do not copy it.

HMAC: computed over the ciphertext only; the length field and the SID are not covered (`bootstrap.txt:35`, [Diarkis.md:L154](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md#L154)).

Keys: random per session, handed out over HTTPS in the `get_diarkis_matching_server_info` response. Array layout ([Diarkis.md:L195-L219](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md#L195-L219)):

| response position | wire role |
|---|---|
| `[1][0]` | endpoint hostname |
| `[1][1]` | UDP port (7100 matchmaking, 7102 session-host redirect) |
| `[1][2]` | 16-byte SID: body of the SYN, cleartext prefix on every client DAT |
| `[1][3]` | AES-128 key |
| `[1][4]` | AES-128 IV (fixed) |
| `[1][5]` | HMAC-SHA256 key |

Every new session SYNs with a fresh SID and a fresh four-value key set ([Diarkis.md:L221-L227](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md#L221-L227)). A real working key set is in `diarkis-transcripts/matchmaking-stream43.keys.json` (sid, key, iv, mac), and the matching transcript `matchmaking-stream43.txt` shows `hmac=OK` on every decrypted packet.

Another labeling trap: `unpackmsg.py` swaps two labels. Its `udpIV` is the SID and its `sid` is the AES IV ([Diarkis.md:L218-L219](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md#L218-L219)).

## 2. ClientKey / session handshake

The client never sends a key. The server hands out SID, AES key, IV, and HMAC key in the HTTPS response (section 1). The UDP session then opens like this, all visible in `diarkis-transcripts/matchmaking-stream43.txt`:

1. C->S SYN (type 2, 20 B): 3-byte sequence + `02` + 16-byte SID. `matchmaking-stream43.txt:1`, annotated at `bootstrap.txt:13-17`.
2. S->C bare ACK `00000004`. `matchmaking-stream43.txt:2`, `bootstrap.txt:19-23`.
3. C->S init DAT, cmd 0x0001: 4-byte token + `a0 01 00 00` + STUN public address + LAN address, both as length-prefixed ASCII. `matchmaking-stream43.txt:3`.
4. C->S cmd 0x0131 (P2P NAT check), 16 zero bytes. `matchmaking-stream43.txt:4`.
5. S->C cmd 0x0001 answer: `01` + token echo + `a0 01 00 00` + the public address the server actually observed (can differ from the client's STUN claim). `matchmaking-stream43.txt:5`.
6. S->C cmd 0x0131 answer, one byte `02`. `matchmaking-stream43.txt:20`.
7. S->C two cmd 0x012f pushes with endpoint strings, ports 7100 and 7099. `matchmaking-stream43.txt:8,11`.
8. C->S cmd 0x0130 answer cookie, one per push. `matchmaking-stream43.txt:10,14`.

Full walkthrough with decrypted plaintexts: [Diarkis.md:L236-L282](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md#L236-L282).

## 3. RUDP flag (datagram type) values

Every datagram starts with a 4-byte header: 3-byte little-endian sequence number, then a 1-byte type ([Diarkis.md:L17-L34](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md#L17-L34)).

| type | name | role |
|---|---|---|
| 1 | UNRELIABLE | in-match data and P2P signaling, no ACK |
| 2 | SYN | session open, 20 B: header + 16-byte SID |
| 3 | DAT | reliable data, carries a command envelope |
| 4 | ACK | see section 4 |
| 5 | RETRANSMIT | resend of an unacked DAT |
| 6 | EACK | reserved, never observed in 48 decrypted sessions |
| 7 | FIN | teardown, 20 B: header + 16-byte SID |

Observed examples: SYN at `bootstrap.txt:13-17`, DAT at `bootstrap.txt:25-28`, ACK at `bootstrap.txt:19-23`, FIN at `diarkis-transcripts/teardown.txt:7-20`, retransmit at `teardown.txt:92-139`.

Each direction numbers its DATs independently from 0. The sequence wraps `ff 00 00` -> `00 01 00` at 255 -> 256 ([Diarkis.md:L32-L34](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md#L32-L34)).

## 4. ACK / EACK packet layout

ACKs are asymmetric by side.

Server ACKs are always bare 4 bytes: `<3-byte seq><04>`, echoing the acked DAT's sequence. The SYN gets `00000004`. Examples: `bootstrap.txt:19-23`, `bootstrap.txt:40-44`, `matchmaking-stream43.txt:2,6`.

Client ACKs are one or more 20-byte records, each `<3-byte seq><04><16-byte SID>`. Batched ACKs concatenate records, each with its own 4-byte header. In the transcripts this shows up as `tailbytes` (total size minus the first 4-byte header): 16 means one record (`matchmaking-stream43.txt:7`), 36 means two records acking two sequences (`matchmaking-stream43.txt:50`, capture frame 9020), 76 means four (`matchmaking-stream43.txt:59`). Confirmed at [Diarkis.md:L48-L55](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md#L48-L55).

EACK (type 6): reserved. It never appeared in 48 decrypted sessions ([Diarkis.md:L45](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md#L45), [Diarkis.md:L866](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md#L866)). There is no layout to find in these captures; the only named source for it is the Ghidra RUDP transport code.

## 5. Retransmission behavior

Type 5 carries the original DAT's command envelope unchanged: original sequence number, identical payload, resent every 0.5 s until acked. `teardown.txt:92-139` shows a server resending its two unacked DATs (seq 0 and 1) on this schedule. Confirmed at [Diarkis.md:L57-L60](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md#L57-L60).

One stale label to watch: `teardown.txt` still calls type 5 "(RST)" at lines 113 and 129. That interpretation was wrong and was corrected to retransmission; RUDP DATs are not multi-blasted either, reliability comes only from type-5 resends ([Diarkis.md:L67-L70](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md#L67-L70)).

Teardown: FIN is type 7, 20 B. Its sequence field carries the sender's next DAT sequence, and the answering bare ACK carries the answerer's next DAT sequence. If a client DAT is still unacked when FIN arrives, the server acks it separately first, then the FIN (`teardown.txt:7-20`, `teardown.txt:73-75`, [Diarkis.md:L62-L65](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md#L62-L65)).

## 6. Global packet prefix

If this means a fixed magic: the command envelope begins with `FE BE DE EF` plus a 1-byte version (0 or 1 observed). Visible at `bootstrap.txt:29`, `bootstrap.txt:50`, `bootstrap.txt:65`, and in the body of every type-1/3/5 datagram. There is no prefix in front of the 4-byte datagram header itself.

## 7. Diarkis command / message framing

Type 1, 3, and 5 datagram bodies carry a command envelope ([Diarkis.md:L72-L99](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md#L72-L99)):

| offset | size | field |
|---|---|---|
| 0..3 | 4 | magic `FE BE DE EF` |
| 4 | 1 | version |
| 5..7 | 3 | payloadSize, big-endian, payload only |
| 8..9 | 2 | command ID, big-endian |
| 10 | 1 | status, server->client only: `01` OK, `04` BAD, `ff` push |
| 11 (10).. | n | payload (starts at byte 11 s->c, byte 10 c->s) |

Annotated example: `bootstrap.txt:25-37`. Maximum payload per datagram is about 1300 B; larger messages fragment, with one layout per direction ([Diarkis.md:L100-L145](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md#L100-L145)). A reassembly shows at `matchmaking-stream43.txt:34` (2 fragments, 1502 B) feeding the cmd 12000 packet on the next line.

Game commands ride inside this envelope. Cmds 12000 and 22000 use CSMS framing: the payload starts with the ASCII `CSMS` (`43 53 4d 53`, visible at `matchmaking-stream43.txt:35`), followed by a fixed header and msgpack bodies. CSMS layout: [Diarkis.md:L411-L472](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md#L411-L472). MatchMaker sub-IDs under cmd 12000: [Diarkis.md:L473-L530](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md#L473-L530). Full command census: [Diarkis.md:L374-L410](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md#L374-L410).

## 8. Actual match / session packets

Full decrypted sessions exist, including three full matches:

- `diarkis-transcripts/sessionhost-162-163.txt`: room create/join via cmd 22000 (line 4, answer line 17), member-join pushes (line 18), the type-1 real-time channel cmd 19/24 (lines 19-42), cmd 104 "RoomMessage" property sync (lines 43-50), P2P mesh init cmd 127 (line 52).
- `diarkis-transcripts/more-matches-sessionhost-809-813.txt` and `more-matches-sessionhost-2295-2296.txt`: full ~500k-packet matches. The session-host handoff is a cmd 0x0002 redirect whose plaintext is `beeffeed` + host:port (line 25 of 809-813). Cmd 104 bulk traffic starts at line 84; in the three full-match files the cmd 104 channel is elided to the first and last 150 messages, with all control traffic kept.
- `diarkis-transcripts/m34-sessionhost-1474-1475.txt`: a full 367k-packet match, with the 7102 -> 7100 redirect.
- `diarkis-transcripts/m34-sessionhost-189-190.txt`: the 7100 -> 7102 redirect flow (endpoint notes at lines 3-5, redirect at line 25), cmd 127 mesh init (line 137), cmd 301 P2P reports (line 142).
- Heartbeats: cmd 0x0001 ver 0, about every 5 s (`diarkis-transcripts/heartbeat.txt:4,17`, live examples at `matchmaking-stream43.txt:22-33`). Plaintext layout at [Diarkis.md:L352-L373](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md#L352-L373).
- The direct player-to-player protocol (the `0b0e0e0d` / `0d0e0a0f` family): [Diarkis.md:L785-L820](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md#L785-L820).

Unabridged versions of the three full-match transcripts (no cmd-104 elision; 1.0M to 1.6M lines each) exist as one zip per match: `m34-sessionhost-1474-1475-full.zip`, `more-matches-sessionhost-809-813-full.zip`, `more-matches-sessionhost-2295-2296-full.zip`.

## Working code

The [Breaker-Server](https://github.com/DB-Breakers-Legacy/Breaker-Server) repo implements all of the above: [`src/diarkis/crypto.py`](https://github.com/DB-Breakers-Legacy/Breaker-Server/blob/main/src/diarkis/crypto.py) (AES/HMAC), [`src/diarkis/envelope.py`](https://github.com/DB-Breakers-Legacy/Breaker-Server/blob/main/src/diarkis/envelope.py), [`src/diarkis/fragment.py`](https://github.com/DB-Breakers-Legacy/Breaker-Server/blob/main/src/diarkis/fragment.py), [`src/diarkis/header.py`](https://github.com/DB-Breakers-Legacy/Breaker-Server/blob/main/src/diarkis/header.py), plus [`src/diarkis_peer.py`](https://github.com/DB-Breakers-Legacy/Breaker-Server/blob/phase-2-diarkis-peer/src/diarkis_peer.py) (on the `phase-2-diarkis-peer` branch). The test [`tests/diarkis/test_golden_transcripts.py`](https://github.com/DB-Breakers-Legacy/Breaker-Server/blob/main/tests/diarkis/test_golden_transcripts.py) replays these transcripts through the parser and decryptor and asserts every recorded plaintext matches, so the layouts in this document are verified by an executable test.

## Still unknown

Status 2026-09-30: none of these block the server implementation. Each item has a named resolution path. The full list with evidence: [Diarkis.md:L821-L871](https://github.com/DB-Breakers-Legacy/DBTB-API-Documentation/blob/master/md/Structure/Diarkis.md#L821-L871). The unabridged full-match transcripts (every cmd-104 message, see section 8) are now available for the cmd-104 and cmd-12116 items.

Resolvable by Ghidra static analysis in the analysis sandbox (no new data needed):

| unknown | what we know | resolution path |
|---|---|---|
| 0c0c directory flag flip (`0000`/`0f0f`) | cleartext protocol, no key material involved | client-side 0x0c0c sender/receiver code |
| P2P type-0x05 semantics | 8-byte packet ~21 ms after every type-4 reliable message, echoes its header (3091 = 3091 on stream 164); behaves as the type-4 ack | client P2P sender/receiver code |
| handout `[1,1]` tail | two u32 at `this+0x168/0x16c`, constant across all 32 handout responses | exe reads of those two offsets |
| EACK (type 6) | never observed in 48 decrypted sessions | RUDP transport code; if this build has no send path for type 6, close as "reserved, unused" |
| cmd 104 property-bag head/tail | first push carries an 8-byte head (`u64le 0xff01`) and 8-byte tail (`00 2b ef ef 07 00 00 00`); bytes fully dumped at frames 18145/18150/18152/18155 | game-side record parser at `FUN_140d8d250`; fallback is a breakpoint on the cmd-0x68 callback in the offline-execution branch |

Resolvable only with new captures (recorded with SSLKEYLOGFILE enabled):

| unknown | what we know | resolution path |
|---|---|---|
| cmd 12116 (0x2f54) | one occurrence ever | a capture where it recurs, or the matchmaking push handler in Ghidra |
| cmd 101's leading u32 | correlates with the HTTPS session token in 2 samples | more captured auth sessions to confirm |
| handout `[1,1]` tail | (alternate path) | a capture where the pair differs from `[1,1]` |

Closable without further work:

- P2P type-4 payload internals (u8/u32 tags): game-state logic that the server relays opaquely. Not required for the server implementation; mark "won't resolve, not needed."
- `matchmaking data 3.pcapng` stream 17: the handout predates keylog coverage, so the keys were never captured. Unrecoverable unless the keys surface elsewhere.

Once Breaker-Server is live there is a stronger answer for the capture-dependent items: the server generates every key set itself, so clients pointed at it produce fully decryptable traffic by construction, and rare paths can be triggered on demand.
