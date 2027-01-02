#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Vectors of tests/scp81: an SCP81 administration session of the ISD
(GlobalPlatform Card Specification Amendment B) as the terminal and the
remote administration server see it.

- the administration session triggering parameters (tag '81', Amendment B
  3.7, TS 102 226 5.3) in a command packet to TAR B20100 (the ISD,
  automatic data format detection), with the connection parameters, the
  PSK identity and the key version of the PSK TLS key (KVN 40) and the HTTP
  parameters; the PoR without data;
- OPEN CHANNEL for TCP; TLS 1.2 with TLS_PSK_WITH_AES_128_CBC_SHA256 (RFC
  5246, RFC 4279, RFC 5487): ClientHello, ServerHello and ServerHelloDone,
  ClientKeyExchange, ChangeCipherSpec and Finished, the server's
  ChangeCipherSpec and Finished, every record of the card checked byte by
  byte;
- the first POST, a response with a remote APDU string (GET DATA of the
  card data) and X-Admin-Next-URI, the POST with the response string, the
  final 204, close_notify and CLOSE CHANNEL; then a session with
  TLS_PSK_WITH_NULL_SHA256 whose server sends a script in the chunked
  transfer coding for an unknown targeted application, and a session whose
  Finished is wrong (decrypt_error alert, the channel closed);
- a trigger without the security parameters (the PoR only); the ISD's
  administration session parameters (3.7.1) by STORE DATA and GET DATA
  '0085' over SMS, and a trigger with only the connection parameters;
- PUT KEY of the PSK TLS key set in a session (3.8.1, 3.8.3), and a session
  with the new PSK;
- the retry policy (3.5, 3.7.4): OPEN CHANNEL failing and opened again at
  once; the link dropped after a script, the card's timer with the retry
  waiting delay, a new handshake and the last request with X-Admin-Resume;
- PSK TLS keys over SMS (TS 102 226 8.2.1.5): PUT KEY of a new key set
  under the DEK of the packet's key version, of its PSK alone under its own
  Triple DES DEK; the ISD's parameters in two STORE DATA commands; in SCP81
  sessions PUT KEY under the Triple DES DEK of the session's key set (CBC,
  3.3.3.1, 3.8.3) and STORE DATA of a PSK (3.8.2), each new PSK used;
- the ServerHello's extensions (RFC 6066 4, RFC 5746, RFC 5246 7.4.1.4)
  and record lengths: alerts for a missing or other max_fragment_length, an
  extension not asked for, a renegotiation_info not empty; long padding
  taken; record_overflow for an oversized plaintext and record;
- targeted security domains (3.3.3.2, 3.6): four made in a session, then
  strings for a trusted one, one with its own SCP03 secure channel across
  strings (a wrong C-MAC ends it), one through its associated security
  domain's secure channel, one with SCP81 keys only, an application that
  is no security domain, the ISD refusing a secure channel, the first key
  set of the trusted one by PUT KEY.

The server side of TLS and HTTP is worked out here from the RFCs with the
HMAC, SHA-256 and AES of the Python package 'cryptography' and the TS 102
225 packets with its Triple DES.

    python3 -I tests/scp81/gen_vectors.py > tests/scp81/vectors.h
    clang-format -i tests/scp81/vectors.h

The test's ss_utils_random() gives on call n the bytes n0 n1 n2 ...; the
card takes the client random of each ClientHello (32 bytes) and the IV of
each record it protects (16 bytes), in this order. '..' at the start of an
expected response matches any bytes before the rest, '??' any byte; 'fetch'
takes Le from the SW before.
"""

import hashlib
import warnings

warnings.filterwarnings("ignore")
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES  # noqa: E402
from cryptography.hazmat.primitives import hashes, hmac  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402

# ------------------------------------------------------------- OTA (TS 102 225)
TAR = bytes.fromhex("b20100")
KIC = KID = bytes.fromhex("d1d2d3d4d5d6d7d8e1e2e3e4e5e6e7e8")  # key version 6 (KIc); KID below
KID = bytes.fromhex("c1c2c3c4c5c6c7c8d8d7d6d5d4d3d2d1")
KEYS = 0x65  # key version 6, Triple DES with two keys


def tdes(key, data):
    c = Cipher(TripleDES(key), modes.CBC(b"\0" * 8)).encryptor()
    return c.update(data) + c.finalize()


def mac(data):
    if len(data) % 8:
        data += b"\0" * (8 - len(data) % 8)
    return tdes(KID, data)[-8:]


def ber(n):
    return bytes([n]) if n < 0x80 else bytes([0x81, n]) if n < 0x100 else bytes([0x82, n >> 8, n & 0xFF])


def tlv(tag, v):
    return bytes([tag]) + ber(len(v)) + v


def sms_packet(cntr, data, spi2=0x19, tar=TAR):
    pad = (8 - (6 + 8 + len(data)) % 8) % 8
    clear = bytes([21, 0x16, spi2, KEYS, KEYS]) + tar
    pre = (len(clear) + 6 + 8 + len(data) + pad).to_bytes(2, "big")
    tail = cntr.to_bytes(5, "big") + bytes([pad])
    body = data + b"\0" * pad
    return bytes([0x02, 0x70, 0x00]) + pre + clear + tdes(KIC, tail + mac(pre + clear + tail + body) + body)


def response(cntr, rsc, data, tar=TAR):
    pad = (8 - (5 + 2 + 8 + len(data)) % 8) % 8
    rpl = 1 + 3 + 5 + 2 + 8 + len(data) + pad
    hdr = bytes([0x02, 0x71, 0x00]) + rpl.to_bytes(2, "big") + bytes([18]) + tar + cntr.to_bytes(5, "big") \
        + bytes([pad, rsc])
    body = data + b"\0" * pad
    pkt = hdr + mac(hdr + body) + body
    return pkt[:9] + tdes(KIC, pkt[9:])


def envelope_sms(user_data):
    tpdu = bytes.fromhex("6003912143" "7ff6" "62408011934280") + bytes([len(user_data)]) + user_data
    inner = bytes.fromhex("82028381" "860510426587f9" "8b") + ber(len(tpdu)) + tpdu
    env = bytes([0xD1]) + ber(len(inner)) + inner
    return bytes.fromhex("80c20000") + bytes([len(env)]) + env


# ------------------------------------------------------------- TLS 1.2 PSK
PSK = bytes(range(0x50, 0x60))
IDENTITY = b"open-uicc-81"


def hmac256(key, data):
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize()


def prf(secret, label, seed, n):
    seed = label + seed
    out, a = b"", hmac256(secret, seed)
    while len(out) < n:
        out += hmac256(secret, a + seed)
        a = hmac256(secret, a)
    return out[:n]


calls = 0


def rand(n):
    """the next value of the test's ss_utils_random()"""
    global calls
    calls += 1
    return bytes(((calls << 4) | (i & 0x0F)) & 0xFF for i in range(n))


def hs(t, body):
    return bytes([t]) + len(body).to_bytes(3, "big") + body


def rec(t, frag):
    return bytes([t, 3, 3]) + len(frag).to_bytes(2, "big") + frag


# the ServerHello's extensions: renegotiation_info (RFC 5746), and
# max_fragment_length 2^10 as the card asks (RFC 6066 4)
SERVER_EXT = bytes.fromhex("ff01000100" "0001000102")
RENEG_EXT = bytes.fromhex("ff01000100")


class Tls:
    def __init__(self, suite, psk=PSK, identity=IDENTITY):
        self.suite = suite
        self.psk = psk
        self.identity = identity
        self.transcript = b""
        self.cseq = self.sseq = 0

    def protect(self, key, mackey, seq, t, data, iv, extra_pad=0):
        m = hmac256(mackey, seq.to_bytes(8, "big") + bytes([t, 3, 3]) + len(data).to_bytes(2, "big") + data)
        if self.suite == 0x00B0:
            return rec(t, data + m)
        p = data + m
        pad = (16 - (len(p) + 1) % 16) % 16 + 16 * extra_pad
        p += bytes([pad]) * (pad + 1)
        c = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        return rec(t, iv + c.update(p) + c.finalize())

    def client(self, t, data):
        """a record of the card, with the IV it takes"""
        iv = rand(16) if self.suite == 0x00AE else None
        r = self.protect(self.ckey, self.cmac, self.cseq, t, data, iv)
        self.cseq += 1
        return r

    def server(self, t, data, extra_pad=0):
        """a record of the server; extra_pad: blocks of padding beyond the
        least (RFC 5246 6.2.3.2: up to 255 bytes)"""
        r = self.protect(self.skey, self.smac, self.sseq, t, data, bytes(range(0xA0, 0xB0)), extra_pad)
        self.sseq += 1
        return r

    def client_hello(self, offer=b""):
        """offer: the session ID of a session to resume"""
        self.cr = rand(32)
        body = (bytes([3, 3]) + self.cr + bytes([len(offer)]) + offer
                + bytes.fromhex("0004" "00ae00b0" "0100" "000a" "ff01000100" "0001000102"))
        m = hs(1, body)
        self.transcript += m
        return rec(22, m)

    def server_flight1(self, hint=False, ext=SERVER_EXT, sid=b""):
        """ServerHello (with the session ID sid and the extensions ext, None
        for none), the identity hint, ServerHelloDone"""
        self.sr = bytes(range(0x70, 0x90))
        msgs = hs(2, bytes([3, 3]) + self.sr + bytes([len(sid)]) + sid + self.suite.to_bytes(2, "big") + b"\x00"
                  + (len(ext).to_bytes(2, "big") + ext if ext is not None else b""))
        if hint:
            msgs += hs(12, b"\x00\x04hint")
        msgs += hs(14, b"")
        self.transcript += msgs
        return rec(22, msgs)

    def client_flight(self):
        cke = hs(16, len(self.identity).to_bytes(2, "big") + self.identity)
        self.transcript += cke
        n = len(self.psk)
        pre = n.to_bytes(2, "big") + bytes(n) + n.to_bytes(2, "big") + self.psk
        self.master = prf(pre, b"master secret", self.cr + self.sr, 48)
        kb = prf(self.master, b"key expansion", self.sr + self.cr, 96)
        self.cmac, self.smac, self.ckey, self.skey = kb[:32], kb[32:64], kb[64:80], kb[80:96]
        fin = hs(20, prf(self.master, b"client finished", hashlib.sha256(self.transcript).digest(), 12))
        self.transcript += fin
        return rec(22, cke) + rec(20, b"\x01") + self.client(22, fin)

    def server_resume(self, sid, master, suite=None, ext=RENEG_EXT, hello_only=False):
        """the abbreviated handshake (RFC 5246 7.3): ServerHello with the
        session ID, ChangeCipherSpec, Finished; the keys from the master
        secret of the session and the new randoms (suite: another cipher
        suite in the ServerHello). The extensions: by RFC 6066 1.1 none of
        those of RFC 6066 (max_fragment_length is that of the session), the
        empty renegotiation_info of RFC 5746; None for no extensions"""
        self.sr = bytes(range(0x50, 0x70))
        sh = hs(2, bytes([3, 3]) + self.sr + bytes([len(sid)]) + sid + (suite or self.suite).to_bytes(2, "big")
                + b"\x00" + (b"" if ext is None else len(ext).to_bytes(2, "big") + ext))
        self.transcript += sh
        if suite or hello_only:
            return rec(22, sh)
        self.master = master
        kb = prf(master, b"key expansion", self.sr + self.cr, 96)
        self.cmac, self.smac, self.ckey, self.skey = kb[:32], kb[32:64], kb[64:80], kb[80:96]
        fin = hs(20, prf(master, b"server finished", hashlib.sha256(self.transcript).digest(), 12))
        self.transcript += fin
        return rec(22, sh) + rec(20, b"\x01") + self.server(22, fin)

    def client_resume(self):
        """the card's ChangeCipherSpec and Finished of a resumed session"""
        fin = hs(20, prf(self.master, b"client finished", hashlib.sha256(self.transcript).digest(), 12))
        self.transcript += fin
        return rec(20, b"\x01") + self.client(22, fin)

    def server_flight2(self, bad=False):
        v = prf(self.master, b"server finished", hashlib.sha256(self.transcript).digest(), 12)
        if bad:
            v = bytes([v[0] ^ 1]) + v[1:]
        return rec(20, b"\x01") + self.server(22, hs(20, v))


# ------------------------------------------------------------- terminal
steps = []


def step(name, apdu, rsp="9000"):
    steps.append((name, apdu if isinstance(apdu, str) else apdu.hex(),
                  rsp if rsp is None or isinstance(rsp, str) else rsp.hex()))


def proactive(typ, qual, dev, *tlvs):
    body = tlv(0x81, bytes([1, typ, qual])) + tlv(0x82, bytes([0x81, dev])) + b"".join(tlvs)
    return bytes([0xD0]) + ber(len(body)) + body


def tr(typ, qual, result=b"\x00", *tlvs):
    body = tlv(0x81, bytes([1, typ, qual])) + tlv(0x82, bytes([0x82, 0x81])) + tlv(0x83, result) + b"".join(tlvs)
    return bytes.fromhex("80140000") + bytes([len(body)]) + body


def announce(cmd):
    return "91%02x" % len(cmd)


def fetch(name, cmd):
    step(name, "fetch", cmd.hex() + "9000")


def send_data(ch, data, qual=0x01):
    return proactive(0x43, qual, 0x20 | ch, tlv(0xB6, data))


def receive_data(ch, n):
    return proactive(0x42, 0x00, 0x20 | ch, tlv(0xB7, bytes([n])))


def close_channel(ch):
    return proactive(0x41, 0x00, 0x20 | ch)


def status(ch, b2=0x00):
    return tlv(0xB8, bytes([0x80 | ch, b2]))


def data_available(ch, n):
    body = tlv(0x99, b"\x09") + tlv(0x82, b"\x82\x81") + status(ch) + tlv(0xB7, bytes([min(n, 255)]))
    return bytes.fromhex("80c20000") + bytes([len(body) + 2, 0xD6, len(body)]) + body


def first_send(ch, payload):
    return send_data(ch, payload[:200], 0x01 if len(payload) <= 200 else 0x00)


def deliver(name, ch, data, follow):
    """Data available and RECEIVE DATA in pieces of up to 200 bytes; follow:
    the command after the last TERMINAL RESPONSE (None: 9000)"""
    step(name + ": Data available", data_available(ch, len(data)), announce(receive_data(ch, min(len(data), 200))))
    off = 0
    while off < len(data):
        k = min(len(data) - off, 200)
        fetch(name + ": RECEIVE DATA", receive_data(ch, k))
        left = len(data) - off - k
        nxt = receive_data(ch, min(left, 200)) if left else follow
        step(name + ": TERMINAL RESPONSE", tr(0x42, 0x00, b"\x00", tlv(0xB6, data[off:off + k]),
                                               tlv(0xB7, bytes([min(left, 255)]))), announce(nxt) if nxt else "9000")
        off += k


def sent(name, ch, payload, follow=None):
    """the card's SEND DATA of payload (store mode for all but the last 200
    bytes) and the TERMINAL RESPONSEs; follow: the command after the last"""
    chunks = [payload[i:i + 200] for i in range(0, len(payload), 200)]
    for i, c in enumerate(chunks):
        last = i == len(chunks) - 1
        fetch(name + ": SEND DATA", send_data(ch, c, 0x01 if last else 0x00))
        nxt = follow if last else send_data(ch, chunks[i + 1], 0x01 if i + 1 == len(chunks) - 1 else 0x00)
        step(name + ": TERMINAL RESPONSE", tr(0x43, 0x01 if last else 0x00, b"\x00", tlv(0xB7, b"\xff")),
             announce(nxt) if nxt else "9000")


# ------------------------------------------------------------- the session
CONN = bytes.fromhex("350103" "39020578" "3c030201bb" "3e05217f000001")
HOST, AGENT, URI = b"127.0.0.1", b"89001122334455667788", b"/server/adminagent"
CRD = bytes.fromhex("734906072a864886fc6b01600c060a2a864886fc6b02020301630906072a864886fc6b03"
                    "640b06092a864886fc6b040370640b06092a864886fc6b040235640b06092a864886fc6b04110b")
PROTO = b"X-Admin-Protocol: globalplatform-remote-admin/1.0\r\n"


SEC = bytes([len(IDENTITY)]) + IDENTITY + bytes([2, 0x40, 0x01])
HTTP = tlv(0x8A, HOST) + tlv(0x8B, AGENT) + tlv(0x8C, URI)


def trigger():
    return tlv(0x81, tlv(0x84, CONN) + tlv(0x85, SEC) + tlv(0x89, HTTP))


def request(uri, body=b"", status=None, ct=b"application/vnd.globalplatform.card-content-mgt-response;version=1.0",
            resume=False):
    h = b"POST " + uri + b" HTTP/1.1\r\nHost: " + HOST + b"\r\n" + PROTO + b"X-Admin-From: " + AGENT + b"\r\n"
    if resume:
        h += b"X-Admin-Resume: true\r\n"
    if status and body:
        h += b"Content-Type: " + ct + b"\r\nContent-Length: " + str(len(body)).encode() + b"\r\n"
    if status:
        h += b"X-Admin-Script-Status: " + status + b"\r\n"
    return h + b"\r\n" + body


def session(name, cntr, ch, suite, script_rsp, bad_finished=False, hint=False, trig=None, psk=PSK):
    t = Tls(suite, psk)
    oc = proactive(0x40, 0x01, 0x82, CONN)
    step(name + ": SMS-PP with the triggering parameters", envelope_sms(sms_packet(cntr, trig or trigger())),
         response(cntr, 0x00, b"").hex() + announce(oc))
    fetch(name + ": OPEN CHANNEL", oc)
    ch_hello = t.client_hello()
    step(name + ": OPEN CHANNEL: TERMINAL RESPONSE", tr(0x40, 0x01, b"\x00", status(ch), tlv(0x35, b"\x03"),
                                                         tlv(0x39, b"\x05\x78")), announce(first_send(ch, ch_hello)))
    sent(name + ": ClientHello", ch, ch_hello)
    sf1 = t.server_flight1(hint)
    cf = t.client_flight()
    deliver(name + ": ServerHello, ServerHelloDone", ch, sf1, first_send(ch, cf))
    sent(name + ": ClientKeyExchange, ChangeCipherSpec, Finished", ch, cf)
    sf2 = t.server_flight2(bad_finished)
    if bad_finished:
        # decrypt_error (51) as a fatal alert, then the channel closed
        alert = t.client(21, bytes([2, 51]))
        deliver(name + ": wrong server Finished", ch, sf2, first_send(ch, alert))
        sent(name + ": the alert", ch, alert, close_channel(ch))
        fetch(name + ": CLOSE CHANNEL", close_channel(ch))
        step(name + ": CLOSE CHANNEL: TERMINAL RESPONSE", tr(0x41, 0x00))
        return
    post1 = t.client(23, request(URI))
    deliver(name + ": server ChangeCipherSpec, Finished", ch, sf2, first_send(ch, post1))
    sent(name + ": first POST", ch, post1)
    script_rsp(t, ch, name)
    rsp204 = b"HTTP/1.1 204 No Content\r\n" + PROTO + b"\r\n"
    close = t.client(21, b"\x01\x00")
    deliver(name + ": 204, the end", ch, t.server(23, rsp204), first_send(ch, close))
    sent(name + ": close_notify", ch, close, close_channel(ch))
    fetch(name + ": CLOSE CHANNEL", close_channel(ch))
    step(name + ": CLOSE CHANNEL: TERMINAL RESPONSE", tr(0x41, 0x00))


def script_post(t, ch, name, script, rstr):
    """a script in a 200 response and the POST with its response string"""
    rsp = (b"HTTP/1.1 200 OK\r\n" + PROTO + b"X-Admin-Next-URI: /server/adminagent?cmd=2\r\n"
           + b"Content-Type: application/vnd.globalplatform.card-content-mgt;version=1.0\r\n"
           + b"Content-Length: " + str(len(script)).encode() + b"\r\n\r\n" + script)
    post2 = t.client(23, request(b"/server/adminagent?cmd=2", rstr, b"ok"))
    deliver(name + ": a script", ch, t.server(23, rsp), first_send(ch, post2))
    sent(name + ": POST with the response string", ch, post2)


NEW_PSK, NEW_DEK = bytes(range(0x70, 0x80)), bytes(range(0x80, 0x90))


def put_key(t, ch, name):
    """PUT KEY of the PSK TLS key set 40 (Amendment B 3.8.1): the new PSK and
    DEK ciphered with the DEK of the key set of the session (3.8.3)"""
    def enc(v):
        c = Cipher(algorithms.AES(bytes(range(0x60, 0x70))), modes.CBC(b"\0" * 16)).encryptor()
        return c.update(v) + c.finalize()
    kcv_psk = hashlib.sha1(NEW_PSK).digest()[:3]
    e = Cipher(algorithms.AES(NEW_DEK), modes.ECB()).encryptor()
    kcv_dek = (e.update(b"\x01" * 16) + e.finalize())[:3]
    data = (b"\x40" + b"\x85\x11\x10" + enc(NEW_PSK) + b"\x03" + kcv_psk
            + b"\x88\x10" + enc(NEW_DEK) + b"\x03" + kcv_dek)
    script = tlv(0xAA, tlv(0x22, bytes.fromhex("80d84001") + bytes([len(data)]) + data + b"\x00"))
    rstr = tlv(0xAB, bytes.fromhex("800101") + tlv(0x23, b"\x40" + kcv_psk + kcv_dek + b"\x90\x00"))
    script_post(t, ch, name, script, rstr)


def get_data(t, ch, name):
    script = tlv(0xAA, tlv(0x22, bytes.fromhex("80ca006600")))
    rstr = tlv(0xAB, bytes.fromhex("800101") + tlv(0x23, bytes([0x66, len(CRD)]) + CRD + b"\x90\x00"))
    script_post(t, ch, name + " (GET DATA)", script, rstr)


def unknown_target(t, ch, name):
    script = tlv(0xAA, tlv(0x22, bytes.fromhex("80ca006600")))
    body = b"%x\r\n" % len(script) + script + b"\r\n0\r\n\r\n"
    rsp = (b"HTTP/1.1 200 OK\r\n" + PROTO + b"X-Admin-Next-URI: /next\r\n"
           + b"X-Admin-Targeted-Application: //aid/A000000151/9999\r\n"
           + b"Content-Type: application/vnd.globalplatform.card-content-mgt;version=1.0\r\n"
           + b"Transfer-Encoding: chunked\r\n\r\n" + body)
    post2 = t.client(23, request(b"/next", b"", b"unknown-application"))
    deliver(name + ": a chunked script for an unknown application", ch, t.server(23, rsp), first_send(ch, post2))
    sent(name + ": POST with the status", ch, post2)


step("TERMINAL PROFILE", "8010000014" + "ff" * 20)
session("AES", 1, 1, 0x00AE, get_data)
session("NULL", 2, 2, 0x00B0, unknown_target, hint=True)
session("wrong Finished", 3, 3, 0x00AE, None, bad_finished=True)
# a trigger without the security parameters, none in the ISD's: the PoR
# only, no session
noparam = tlv(0x81, tlv(0x84, CONN) + tlv(0x89, tlv(0x8C, URI)))
step("trigger without security parameters", envelope_sms(sms_packet(4, noparam)),
     response(4, 0x00, b"").hex() + "9000")

# the ISD's administration session parameters (Amendment B 3.7.1) by
# remote application management: STORE DATA of '85' with the security and
# HTTP POST parameters, GET DATA '0085' of all and of '89' alone
params = tlv(0x85, SEC) + tlv(0x89, HTTP)
script = tlv(0xAA, tlv(0x22, bytes.fromhex("80e29000") + bytes([len(params) + 2]) + tlv(0x85, params))
             + tlv(0x22, bytes.fromhex("80ca008500"))
             + tlv(0x22, bytes.fromhex("80ca008503") + bytes.fromhex("5c0189") + b"\x00"))
rstr = tlv(0xAB, bytes.fromhex("800103") + tlv(0x23, tlv(0x85, params) + b"\x90\x00")
           + tlv(0x23, tlv(0x89, HTTP) + b"\x90\x00"))
step("STORE DATA, GET DATA of the ISD's parameters", envelope_sms(sms_packet(5, script)),
     response(5, 0x00, rstr).hex() + "9000")
# a trigger with the connection parameters only: the rest from the ISD's
session("ISD's parameters", 6, 4, 0x00AE, get_data, trig=tlv(0x81, tlv(0x84, CONN)))
# PUT KEY of the session's PSK TLS key set, then a session with the new PSK
session("PUT KEY", 7, 1, 0x00AE, put_key)
session("new PSK", 8, 2, 0x00B0, get_data, psk=NEW_PSK)


# ------------------------------------------------------------- retries (3.5)
def handshake(name, ch, t, first):
    """from the TERMINAL RESPONSE of OPEN CHANNEL to the first record of the
    card after the handshake (first, which the caller makes)"""
    ch_hello = t.client_hello()
    step(name + ": OPEN CHANNEL: TERMINAL RESPONSE", tr(0x40, 0x01, b"\x00", status(ch), tlv(0x35, b"\x03"),
                                                         tlv(0x39, b"\x05\x78")), announce(first_send(ch, ch_hello)))
    sent(name + ": ClientHello", ch, ch_hello)
    sf1 = t.server_flight1()
    cf = t.client_flight()
    deliver(name + ": ServerHello, ServerHelloDone", ch, sf1, first_send(ch, cf))
    sent(name + ": ClientKeyExchange, ChangeCipherSpec, Finished", ch, cf)
    sf2 = t.server_flight2()
    rec1 = first(t)
    deliver(name + ": server ChangeCipherSpec, Finished", ch, sf2, first_send(ch, rec1))
    sent(name + ": request", ch, rec1)
    return rec1


def end(name, ch, t):
    rsp204 = b"HTTP/1.1 204 No Content\r\n" + PROTO + b"\r\n"
    close = t.client(21, b"\x01\x00")
    deliver(name + ": 204, the end", ch, t.server(23, rsp204), first_send(ch, close))
    sent(name + ": close_notify", ch, close, close_channel(ch))
    fetch(name + ": CLOSE CHANNEL", close_channel(ch))
    step(name + ": CLOSE CHANNEL: TERMINAL RESPONSE", tr(0x41, 0x00))


def timer_expiration(tid, value):
    body = tlv(0x82, b"\x82\x81") + tlv(0xA4, bytes([tid])) + tlv(0xA5, value)
    env = bytes([0xD7, len(body)]) + body
    return bytes.fromhex("80c20000") + bytes([len(env)]) + env


def retry_trigger(counter, delay):
    retry = counter.to_bytes(2, "big") + tlv(0xA5, delay)
    return tlv(0x81, tlv(0x84, CONN) + tlv(0x85, SEC) + tlv(0x86, retry) + tlv(0x89, HTTP))


# OPEN CHANNEL fails; with the retry policy (one retry, no delay) the card
# opens it again at once and the session runs from its start
name = "retry after OPEN CHANNEL failed"
oc = proactive(0x40, 0x01, 0x82, CONN)
step(name + ": SMS-PP with the triggering parameters", envelope_sms(sms_packet(9, retry_trigger(1, b"\0\0\0"))),
     response(9, 0x00, b"").hex() + announce(oc))
fetch(name + ": OPEN CHANNEL", oc)
step(name + ": OPEN CHANNEL failed", tr(0x40, 0x01, b"\x20"), announce(oc))
fetch(name + ": OPEN CHANNEL again", oc)
t = Tls(0x00AE, NEW_PSK)
handshake(name, 3, t, lambda t: t.client(23, request(URI)))
get_data(t, 3, name)
end(name, 3, t)

# the link dropped after the server's first script: TIMER MANAGEMENT with
# the retry waiting delay (10 s) on the card's timer 8 (the last free
# one), at TIMER EXPIRATION OPEN CHANNEL, a new
# handshake and the last request again with X-Admin-Resume
name = "resume after the link dropped"
delay = bytes([0x00, 0x00, 0x01])  # 10 seconds (BCD, nibbles swapped)
step(name + ": SMS-PP with the triggering parameters", envelope_sms(sms_packet(10, retry_trigger(2, delay))),
     response(10, 0x00, b"").hex() + announce(oc))
fetch(name + ": OPEN CHANNEL", oc)
t = Tls(0x00AE, NEW_PSK)
handshake(name, 4, t, lambda t: t.client(23, request(URI)))
get_data(t, 4, name)
rstr = tlv(0xAB, bytes.fromhex("800101") + tlv(0x23, bytes([0x66, len(CRD)]) + CRD + b"\x90\x00"))
link_dropped = tlv(0x99, b"\x0a") + tlv(0x82, b"\x82\x81") + tlv(0xB8, bytes([0x04, 0x05]))
step(name + ": Channel status, link dropped",
     bytes.fromhex("80c20000") + bytes([len(link_dropped) + 2, 0xD6, len(link_dropped)]) + link_dropped,
     announce(close_channel(4)))
fetch(name + ": CLOSE CHANNEL", close_channel(4))
timer = proactive(0x27, 0x00, 0x82, tlv(0xA4, b"\x08"), tlv(0xA5, delay))
step(name + ": CLOSE CHANNEL: TERMINAL RESPONSE", tr(0x41, 0x00), announce(timer))
fetch(name + ": TIMER MANAGEMENT", timer)
step(name + ": TIMER MANAGEMENT: TERMINAL RESPONSE", tr(0x27, 0x00, b"\x00", tlv(0xA4, b"\x08")))
step(name + ": TIMER EXPIRATION", timer_expiration(8, delay), announce(oc))
fetch(name + ": OPEN CHANNEL again", oc)
t = Tls(0x00AE, NEW_PSK)
handshake(name, 5, t, lambda t: t.client(23, request(b"/server/adminagent?cmd=2", rstr, b"ok", resume=True)))
end(name, 5, t)

print("/* SPDX-License-Identifier: CC-BY-SA-4.0 */")
print("/* made by gen_vectors.py: name, command ('fetch': FETCH with Le from the SW before), response ('..'")
print(" * first: any bytes before, '??' any byte) */")
# ------------------------------------------------- PSK TLS keys by SMS (3.8)
def des_kcv(key):
    return tdes(key, b"\0" * 8)[:3]


def aes_ecb(key, data):
    c = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return c.update(data) + c.finalize()


def ecb3(key, data):
    c = Cipher(TripleDES(key), modes.ECB()).encryptor()
    return c.update(data) + c.finalize()


def psk_key_data(psk, enc):
    """the key data of a PSK TLS key (3.8.1) with enc the ciphering"""
    return (b"\x85" + bytes([1 + len(enc(psk))]) + bytes([len(psk)]) + enc(psk) + b"\x03"
            + hashlib.sha1(psk).digest()[:3])


def sms_script(name, cntr, script, rstr):
    step(name, envelope_sms(sms_packet(cntr, script)), response(cntr, 0x00, rstr).hex() + "9000")


OTA_DEK = bytes.fromhex("9a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9")  # the DEK of key version 6
PSK41, DEK41 = bytes(range(0xA0, 0xB0)), bytes(range(0xB0, 0xC0))
# a new PSK TLS key set 41 with a Triple DES DEK by RAM over SMS: under the
# DEK of the key version of the command packet, Triple DES ECB (TS 102 226
# 8.2.1.5)
data = (b"\x41" + psk_key_data(PSK41, lambda v: ecb3(OTA_DEK, v))
        + b"\x80\x10" + ecb3(OTA_DEK, DEK41) + b"\x03" + des_kcv(DEK41))
script = tlv(0xAA, tlv(0x22, bytes.fromhex("80d80001") + bytes([len(data)]) + data + b"\x00"))
sms_script("SMS: PUT KEY of a new PSK TLS key set", 11, script, tlv(0xAB, bytes.fromhex("800101") + tlv(
    0x23, b"\x41" + hashlib.sha1(PSK41).digest()[:3] + des_kcv(DEK41) + b"\x90\x00")))
# its PSK replaced alone: under the DEK of the same key version (the key
# set's own), the DEK stays
PSK41 = bytes(range(0xC0, 0xD0))
data = b"\x41" + psk_key_data(PSK41, lambda v: ecb3(DEK41, v))
script = tlv(0xAA, tlv(0x22, bytes.fromhex("80d84101") + bytes([len(data)]) + data + b"\x00"))
sms_script("SMS: PUT KEY of the PSK of key set 41", 12, script, tlv(0xAB, bytes.fromhex("800101") + tlv(
    0x23, b"\x41" + hashlib.sha1(PSK41).digest()[:3] + b"\x90\x00")))

# the administration session parameters in two STORE DATA commands (3.7.1)
params = tlv(0x85, SEC) + tlv(0x86, bytes.fromhex("0001") + tlv(0xA5, b"\0\0\x01")) + tlv(0x89, HTTP)
whole = tlv(0x85, params)
part1, part2 = whole[:20], whole[20:]
script = tlv(0xAA, tlv(0x22, bytes.fromhex("80e21000") + bytes([len(part1)]) + part1)
             + tlv(0x22, bytes.fromhex("80e29001") + bytes([len(part2)]) + part2)
             + tlv(0x22, bytes.fromhex("80ca008500")))
sms_script("SMS: the ISD's parameters in two STORE DATA", 13, script,
           tlv(0xAB, bytes.fromhex("800103") + tlv(0x23, whole + b"\x90\x00")))


# ------------------------------------- PSK TLS keys in an SCP81 session (3.8)
def cbc3(key, v):
    c = Cipher(TripleDES(key), modes.CBC(b"\0" * 8)).encryptor()
    return c.update(v) + c.finalize()


SEC41 = bytes([len(IDENTITY)]) + IDENTITY + bytes([2, 0x41, 0x01])
TRIG41 = tlv(0x81, tlv(0x84, CONN) + tlv(0x85, SEC41) + tlv(0x89, HTTP))
PSK41B, DEK41B = bytes(range(0xD0, 0xE0)), bytes(range(0xE0, 0xF0))


def put_key_des(t, ch, name):
    """PUT KEY of the session's key set under its Triple DES DEK, CBC with a
    zero ICV (3.3.3.1, 3.8.3)"""
    data = (b"\x41" + psk_key_data(PSK41B, lambda v: cbc3(DEK41, v))
            + b"\x80\x10" + cbc3(DEK41, DEK41B) + b"\x03" + des_kcv(DEK41B))
    script = tlv(0xAA, tlv(0x22, bytes.fromhex("80d84101") + bytes([len(data)]) + data + b"\x00"))
    rstr = tlv(0xAB, bytes.fromhex("800101") + tlv(
        0x23, b"\x41" + hashlib.sha1(PSK41B).digest()[:3] + des_kcv(DEK41B) + b"\x90\x00"))
    script_post(t, ch, name, script, rstr)


PSK41C = bytes(range(0xF0, 0x100))


def store_data_psk(t, ch, name):
    """STORE DATA of the PSK (DGI '00B9', '8113', 3.8.2) under the DEK of the
    session's key set; the DEK stays"""
    crt = tlv(0xB9, tlv(0x95, b"\x3c") + tlv(0x80, b"\x85") + tlv(0x81, b"\x10") + tlv(0x82, b"\x01")
              + tlv(0x83, b"\x41") + tlv(0x84, hashlib.sha1(PSK41C).digest()[:3]))
    dgis = b"\x00\xb9" + bytes([len(crt)]) + crt + b"\x81\x13\x10" + cbc3(DEK41B, PSK41C)
    script = tlv(0xAA, tlv(0x22, bytes.fromhex("80e28800") + bytes([len(dgis)]) + dgis)
                 + tlv(0x22, bytes.fromhex("80ca00e000")))
    info = ("c00401308810c00402308810c00403308810" "c00401208010c00402208010c00403208010"
            "c00401408510c00402408810" "c00401418510c00402418010")
    rstr = tlv(0xAB, bytes.fromhex("800102") + tlv(0x23, tlv(0xE0, bytes.fromhex(info)) + b"\x90\x00"))
    script_post(t, ch, name, script, rstr)


session("PUT KEY, Triple DES DEK", 14, 1, 0x00AE, put_key_des, trig=TRIG41, psk=PSK41)
session("STORE DATA of a PSK", 15, 2, 0x00AE, store_data_psk, trig=TRIG41, psk=PSK41B)
session("PSK of STORE DATA", 16, 3, 0x00B0, get_data, trig=TRIG41, psk=PSK41C)


# --------------------------------- the ServerHello's extensions (RFC 6066 4)
def bad_hello(name, cntr, ch, ext, desc):
    """a ServerHello with the extensions ext: the card's fatal alert desc in
    plaintext, then CLOSE CHANNEL"""
    t = Tls(0x00AE, PSK41C)
    oc = proactive(0x40, 0x01, 0x82, CONN)
    step(name + ": SMS-PP with the triggering parameters", envelope_sms(sms_packet(cntr, TRIG41)),
         response(cntr, 0x00, b"").hex() + announce(oc))
    fetch(name + ": OPEN CHANNEL", oc)
    ch_hello = t.client_hello()
    step(name + ": OPEN CHANNEL: TERMINAL RESPONSE", tr(0x40, 0x01, b"\x00", status(ch), tlv(0x35, b"\x03"),
                                                         tlv(0x39, b"\x05\x78")), announce(first_send(ch, ch_hello)))
    sent(name + ": ClientHello", ch, ch_hello)
    alert = rec(21, bytes([2, desc]))
    deliver(name + ": ServerHello", ch, t.server_flight1(False, ext), first_send(ch, alert))
    sent(name + ": the alert", ch, alert, close_channel(ch))
    fetch(name + ": CLOSE CHANNEL", close_channel(ch))
    step(name + ": CLOSE CHANNEL: TERMINAL RESPONSE", tr(0x41, 0x00))


# no max_fragment_length: records of 2^14 bytes the card cannot take,
# handshake_failure (40)
bad_hello("no max_fragment_length", 17, 1, bytes.fromhex("ff01000100"), 40)
# another length than asked: illegal_parameter (47)
bad_hello("max_fragment_length 2^11", 18, 2, bytes.fromhex("ff01000100" "0001000103"), 47)
# an extension the card did not ask for: unsupported_extension (110)
bad_hello("unasked extension", 19, 3, SERVER_EXT + bytes.fromhex("00170000"), 110)
# renegotiation_info not empty: handshake_failure
bad_hello("renegotiation_info", 20, 1, bytes.fromhex("ff0100020100" "0001000102"), 40)


def long_padding(t, ch, name):
    """the script in a record with 239 bytes of padding (RFC 5246 6.2.3.2),
    then a record whose plaintext is more than 2^10 bytes: record_overflow
    (22), the channel closed"""
    script = tlv(0xAA, tlv(0x22, bytes.fromhex("80ca006600")))
    rsp = (b"HTTP/1.1 200 OK\r\n" + PROTO + b"X-Admin-Next-URI: /server/adminagent?cmd=2\r\n"
           + b"Content-Type: application/vnd.globalplatform.card-content-mgt;version=1.0\r\n"
           + b"Content-Length: " + str(len(script)).encode() + b"\r\n\r\n" + script)
    rstr = tlv(0xAB, bytes.fromhex("800101") + tlv(0x23, bytes([0x66, len(CRD)]) + CRD + b"\x90\x00"))
    post2 = t.client(23, request(b"/server/adminagent?cmd=2", rstr, b"ok"))
    deliver(name + ": a script, long padding", ch, t.server(23, rsp, extra_pad=14), first_send(ch, post2))
    sent(name + ": POST with the response string", ch, post2)
    alert = t.client(21, bytes([2, 22]))
    deliver(name + ": 1025 bytes of plaintext", ch, t.server(23, b"x" * 1025), first_send(ch, alert))
    sent(name + ": record_overflow", ch, alert, close_channel(ch))
    fetch(name + ": CLOSE CHANNEL", close_channel(ch))
    step(name + ": CLOSE CHANNEL: TERMINAL RESPONSE", tr(0x41, 0x00))


def session_until_post(name, cntr, ch, suite, psk, trig):
    t = Tls(suite, psk)
    oc = proactive(0x40, 0x01, 0x82, CONN)
    step(name + ": SMS-PP with the triggering parameters", envelope_sms(sms_packet(cntr, trig)),
         response(cntr, 0x00, b"").hex() + announce(oc))
    fetch(name + ": OPEN CHANNEL", oc)
    handshake(name, ch, t, lambda t: t.client(23, request(URI)))
    return t


t = session_until_post("record_overflow", 21, 2, 0x00AE, PSK41C, TRIG41)
long_padding(t, 2, "record_overflow")

# a record longer than 2^10 + 2^8 + 48 bytes: record_overflow at its header,
# without decrypting it (RFC 6066 4)
t = session_until_post("long record", 22, 3, 0x00AE, PSK41C, TRIG41)
big = bytes([23, 3, 3]) + (1400).to_bytes(2, "big") + bytes(1400)
alert = t.client(21, bytes([2, 22]))
name = "long record"
step(name + ": Data available", data_available(3, len(big)), announce(receive_data(3, 200)))
fetch(name + ": RECEIVE DATA", receive_data(3, 200))
step(name + ": TERMINAL RESPONSE", tr(0x42, 0x00, b"\x00", tlv(0xB6, big[:200]), tlv(0xB7, b"\xff")),
     announce(first_send(3, alert)))
sent(name + ": record_overflow", 3, alert, close_channel(3))
fetch(name + ": CLOSE CHANNEL", close_channel(3))
step(name + ": CLOSE CHANNEL: TERMINAL RESPONSE", tr(0x41, 0x00))


# ------------------------- targeted security domains (3.3.3.2, 3.6)
from cryptography.hazmat.primitives.cmac import CMAC  # noqa: E402


def cmac(key, data):
    c = CMAC(algorithms.AES(key))
    c.update(data)
    return c.finalize()


def kdf(key, constant, context, bits):
    """SCP03 KDF in counter mode with CMAC (GP Amendment D 4.1.5)"""
    out, i = b"", 1
    while len(out) * 8 < bits:
        out += cmac(key, bytes(11) + bytes([constant, 0]) + bits.to_bytes(2, "big") + bytes([i]) + context)
        i += 1
    return out[:bits // 8]


class Scp03:
    """an SCP03 session at security level 01 on the basic channel; the
    card challenge from the sequence counter and the AID of the security
    domain whose keys it uses (Amendment D 6.2.2.1)"""

    def __init__(self, enc, mac, kvn, seq, aid, host_ch):
        self.kvn, self.seq = kvn, seq.to_bytes(3, "big")
        self.card_ch = kdf(enc, 0x02, self.seq + aid, 64)
        ctx = host_ch + self.card_ch
        self.s_mac = kdf(mac, 0x06, ctx, 128)
        self.card_crypt = kdf(self.s_mac, 0x00, ctx, 64)
        self.host_crypt = kdf(self.s_mac, 0x01, ctx, 64)
        self.host_ch = host_ch
        self.mcv = bytes(16)

    def initialize_update(self):
        return (bytes([0x80, 0x50, self.kvn, 0x00, 8]) + self.host_ch + b"\x00",
                bytes(10) + bytes([self.kvn, 0x03, 0x70]) + self.card_ch + self.card_crypt + self.seq)

    def wrap(self, ins, p1, p2, data, le=False):
        hdr = bytes([0x84, ins, p1, p2, len(data) + 8])
        self.mcv = cmac(self.s_mac, self.mcv + hdr + data)
        return hdr + data + self.mcv[:8] + (b"\x00" if le else b"")


def lv(v):
    return bytes([len(v)]) + v


def install_data(elf, module, aid, priv, c9=b""):
    params = tlv(0xC9, c9)
    return lv(elf) + lv(module) + lv(aid) + lv(priv) + lv(params) + b"\x00"


def aes_kcv(key):
    return aes_ecb(key, b"\x01" * 16)[:3]


def store_crt(kid, kvn, typ, key, kcv):
    return tlv(0xB9, tlv(0x95, b"\x18") + tlv(0x80, bytes([typ])) + tlv(0x81, bytes([len(key)]))
               + tlv(0x82, bytes([kid])) + tlv(0x83, bytes([kvn])) + tlv(0x84, kcv))


def dgi(tag, v):
    return tag.to_bytes(2, "big") + bytes([len(v)]) + v


def capdu(apdu):
    return tlv(0x22, apdu)


SD_ELF, SD_MODULE = bytes.fromhex("a0000001515350"), bytes.fromhex("a000000151535041")
SSDA, SSDB = bytes.fromhex("a0000001515344410a"), bytes.fromhex("a0000001515344410b")
SSDC, SSDD = bytes.fromhex("a0000001515344410c"), bytes.fromhex("a0000001515344410d")
ARA_M = bytes.fromhex("a00000015141434c00")
ENCB, MACB, DEKB = bytes(range(0x10, 0x20)), bytes(range(0x20, 0x30)), bytes(range(0x30, 0x40))
PSKD, DEKD = bytes(range(0x40, 0x50)), bytes(range(0x50, 0x60))


def setup_sds(t, ch, name):
    """by the ISD, trusted: four security domains; SSDB gets an SCP03 key
    set, SSDD a PSK TLS key set only (STORE DATA under the DEK of the
    session's PSK TLS key set, Triple DES CBC); SSDC goes to SSDB"""
    enc = lambda v: cbc3(DEK41B, v)  # noqa: E731
    cmds = b""
    for aid in (SSDA, SSDB, SSDC, SSDD):
        d = install_data(SD_ELF, SD_MODULE, aid, b"\x80\x00\x00")
        cmds += capdu(bytes.fromhex("80e60c00") + bytes([len(d)]) + d)
    d = lv(SSDB) + b"\x00" + lv(SSDC) + b"\x00\x00\x00"
    cmds += capdu(bytes.fromhex("80e61000") + bytes([len(d)]) + d)
    d = b"\x00\x00" + lv(SSDB) + b"\x00\x00\x00"
    cmds += capdu(bytes.fromhex("80e62000") + bytes([len(d)]) + d)
    crts = b"".join(store_crt(i + 1, 0x30, 0x88, k, aes_kcv(k)) for i, k in enumerate((ENCB, MACB, DEKB)))
    d = dgi(0x00B9, crts) + b"".join(dgi(0x8113, enc(k)) for k in (ENCB, MACB, DEKB))
    cmds += capdu(bytes.fromhex("80e28800") + bytes([len(d)]) + d)
    d = b"\x00\x00" + lv(SSDD) + b"\x00\x00\x00"
    cmds += capdu(bytes.fromhex("80e62000") + bytes([len(d)]) + d)
    crts = (store_crt(1, 0x40, 0x85, PSKD, hashlib.sha1(PSKD).digest()[:3])
            + store_crt(2, 0x40, 0x88, DEKD, aes_kcv(DEKD)))
    d = dgi(0x00B9, crts) + dgi(0x8113, enc(PSKD)) + dgi(0x8113, enc(DEKD))
    cmds += capdu(bytes.fromhex("80e28800") + bytes([len(d)]) + d)
    rstr = tlv(0xAB, bytes.fromhex("800109") + tlv(0x23, b"\x90\x00"))
    script_post(t, ch, name, tlv(0xAA, cmds), rstr)


def targeted(t, ch, name, n, aid, script, status, rstr=b""):
    """a remote APDU string for the security domain aid (None: no
    X-Admin-Targeted-Application) and the POST with its status"""
    uri = b"/server/t%d" % n
    hdr = b"HTTP/1.1 200 OK\r\n" + PROTO + b"X-Admin-Next-URI: " + uri + b"\r\n"
    if aid:
        hdr += b"X-Admin-Targeted-Application: //aid/" + aid[:5].hex().upper().encode() + b"/" \
            + aid[5:].hex().upper().encode() + b"\r\n"
    rsp = (hdr + b"Content-Type: application/vnd.globalplatform.card-content-mgt;version=1.0\r\n"
           + b"Content-Length: " + str(len(script)).encode() + b"\r\n\r\n" + script)
    post = t.client(23, request(uri, rstr, status))
    deliver(name + ": a string", ch, t.server(23, rsp), first_send(ch, post))
    sent(name + ": POST", ch, post)


session("security domains made", 23, 1, 0x00AE, setup_sds, trig=TRIG41, psk=PSK41C)
name = "targets"
t = session_until_post(name, 24, 2, 0x00AE, PSK41C, TRIG41)
# 1a: SSDA, no key sets, associated with the ISD: trusted, GET STATUS needs
# no secure channel; SSDA sees itself


def tlv2(tag, v):
    return (tag.to_bytes(2, "big") if tag > 0xFF else bytes([tag])) + bytes([len(v)]) + v


ISD = bytes.fromhex("a000000151000000")
entry = tlv2(0xE3, tlv2(0x4F, SSDA) + tlv2(0x9F70, b"\x07") + tlv2(0xC5, b"\x80\x00\x00") + tlv2(0xC4, SD_ELF)
             + tlv2(0xCC, ISD))
sc = tlv(0xAA, capdu(bytes.fromhex("80ca00e000")) + capdu(bytes.fromhex("80f24002024f0000")))
targeted(t, 2, name + ": SSDA", 1, SSDA, sc, b"ok",
         tlv(0xAB, bytes.fromhex("800102") + tlv(0x23, bytes.fromhex("e0009000")) + tlv(0x23, entry + b"\x90\x00")))
# 2a: SSDB, its own SCP03 session opened in one string ...
b = Scp03(ENCB, MACB, 0x30, 1, SSDB, bytes.fromhex("1122334455667788"))
iu, iu_rsp = b.initialize_update()
ea = b.wrap(0x82, 0x01, 0x00, b.host_crypt)
targeted(t, 2, name + ": SSDB, INITIALIZE UPDATE, EXTERNAL AUTHENTICATE", 2, SSDB,
         tlv(0xAA, capdu(iu) + capdu(ea)), b"ok",
         tlv(0xAB, bytes.fromhex("800102") + tlv(0x23, iu_rsp + b"\x90\x00") + tlv(0x23, b"\x90\x00")))
# ... goes on in the next string of the command session; a command without
# its C-MAC is refused
info = bytes.fromhex("c00401308810c00402308810c00403308810")
targeted(t, 2, name + ": SSDB, C-MAC", 3, SSDB,
         tlv(0xAA, capdu(b.wrap(0xCA, 0x00, 0xE0, b"", True)) + capdu(bytes.fromhex("80f24002024f0000"))), b"ok",
         tlv(0xAB, bytes.fromhex("800102") + tlv(0x23, tlv(0xE0, info) + b"\x90\x00") + tlv(0x23, b"\x69\x82")))
# a wrong C-MAC ends the secure channel (3.6): the next command too is refused
bad = bytearray(b.wrap(0xCA, 0x00, 0xE0, b"", True))
bad[-2] ^= 1
targeted(t, 2, name + ": SSDB, wrong C-MAC", 4, SSDB, tlv(0xAA, capdu(bytes(bad))), b"ok",
         tlv(0xAB, bytes.fromhex("800101") + tlv(0x23, b"\x69\x82")))
targeted(t, 2, name + ": SSDB, after the error", 5, SSDB, tlv(0xAA, capdu(b.wrap(0xCA, 0x00, 0xE0, b"", True))),
         b"ok", tlv(0xAB, bytes.fromhex("800101") + tlv(0x23, b"\x69\x82")))
# 1b: SSDC, no key sets, associated with SSDB: SSDB's keys verify, the
# commands go to SSDC (no key sets of its own)
c = Scp03(ENCB, MACB, 0x30, 2, SSDB, bytes.fromhex("8877665544332211"))
iu, iu_rsp = c.initialize_update()
ea = c.wrap(0x82, 0x01, 0x00, c.host_crypt)
targeted(t, 2, name + ": SSDC through SSDB", 6, SSDC,
         tlv(0xAA, capdu(iu) + capdu(ea) + capdu(c.wrap(0xCA, 0x00, 0xE0, b"", True))), b"ok",
         tlv(0xAB, bytes.fromhex("800103") + tlv(0x23, iu_rsp + b"\x90\x00") + tlv(0x23, bytes.fromhex("e0009000"))))
# SSDD with a PSK TLS key set only: it cannot verify the string
targeted(t, 2, name + ": SSDD", 7, SSDD, tlv(0xAA, capdu(bytes.fromhex("80ca00e000"))), b"security-error")
# an application that is no security domain
targeted(t, 2, name + ": ARA-M", 8, ARA_M, tlv(0xAA, capdu(bytes.fromhex("80ca00e000"))), b"not-a-security-domain")
# the ISD, which unwraps the session: no secure channel in its strings
targeted(t, 2, name + ": the ISD", 9, None, tlv(0xAA, capdu(bytes.fromhex("8050300008") + bytes(8) + b"\x00")),
         b"ok", tlv(0xAB, bytes.fromhex("800101") + tlv(0x23, b"\x69\x85")))
# trusted SSDA gets its first key set: PUT KEY under the DEK of the
# session's PSK TLS key set (3.3.3.1, Triple DES CBC)
keysA = [bytes(range(0x60 + 16 * k, 0x70 + 16 * k)) for k in range(3)]
d = b"\x31" + b"".join(b"\x88\x11\x10" + cbc3(DEK41B, k) + b"\x03" + aes_kcv(k) for k in keysA)
targeted(t, 2, name + ": SSDA, PUT KEY", 10, SSDA,
         tlv(0xAA, capdu(bytes.fromhex("80d80081") + bytes([len(d)]) + d + b"\x00")
             + capdu(bytes.fromhex("80ca00e000"))), b"ok",
         tlv(0xAB, bytes.fromhex("800102") + tlv(0x23, b"\x31" + b"".join(aes_kcv(k) for k in keysA) + b"\x90\x00")
             + tlv(0x23, tlv(0xE0, bytes.fromhex("c00401318810c00402318810c00403318810")) + b"\x90\x00")))
end(name, 2, t)


# ----------------------- sessions of a Supplementary Security Domain (3.2)
# SSDE, a 16-byte AID whose bytes 13 to 15 are its TAR (TS 101 220 annex
# D: one of the issuer's, 'C0 00 00' to 'FF FF FF'; its counter is that of
# the profile's 'C0 00 00' to 'CF FF FF'), its administration session
# parameters in 'C9' of INSTALL (3.7.1), its own PSK TLS key set 40 (3.8.2)
SSDE = bytes.fromhex("a0000001515344410e000000c5534501")
TAR_E = SSDE[12:15]
PSKE, DEKE = bytes(range(0x10, 0x20)), bytes(range(0x30, 0x40))
ID_E, URI_E = b"ssd-e", b"/server/ssde"
SEC_E = lv(ID_E) + bytes([2, 0x40, 0x01])
PARAMS_E = tlv(0x85, SEC_E)
PARAMS_E2 = tlv(0x85, SEC_E) + tlv(0x89, tlv(0x8A, HOST) + tlv(0x8B, AGENT) + tlv(0x8C, URI_E))
name = "SSDE made"
t = session_until_post(name, 25, 1, 0x00AE, PSK41C, TRIG41)
d = install_data(SD_ELF, SD_MODULE, SSDE, b"\x80\x00\x00", tlv(0x85, PARAMS_E))
targeted(t, 1, name + ": INSTALL with 'C9' '85'", 1, None, tlv(0xAA, capdu(bytes.fromhex("80e60c00") + bytes([len(d)]) + d)),
         b"ok", tlv(0xAB, bytes.fromhex("800101") + tlv(0x23, b"\x90\x00")))
# trusted (no key sets, associated with the ISD): its parameters, then new
# ones in two STORE DATA commands (blocks 0 and 1)
whole = tlv(0x85, PARAMS_E2)
part1, part2 = whole[:12], whole[12:]
targeted(t, 1, name + ": its parameters", 2, SSDE,
         tlv(0xAA, capdu(bytes.fromhex("80ca008500")) + capdu(bytes.fromhex("80e21000") + lv(part1))
             + capdu(bytes.fromhex("80e29001") + lv(part2)) + capdu(bytes.fromhex("80ca008500"))), b"ok",
         tlv(0xAB, bytes.fromhex("800104") + tlv(0x23, tlv(0x85, PARAMS_E) + b"\x90\x00")
             + tlv(0x23, whole + b"\x90\x00")))
# its PSK TLS key set by the ISD (INSTALL [for personalization], STORE DATA
# under the DEK of the session, Triple DES CBC)
crts = (store_crt(1, 0x40, 0x85, PSKE, hashlib.sha1(PSKE).digest()[:3])
        + store_crt(2, 0x40, 0x88, DEKE, aes_kcv(DEKE)))
d1 = b"\x00\x00" + lv(SSDE) + b"\x00\x00\x00"
d2 = dgi(0x00B9, crts) + dgi(0x8113, cbc3(DEK41B, PSKE)) + dgi(0x8113, cbc3(DEK41B, DEKE))
targeted(t, 1, name + ": its PSK TLS key set", 3, None,
         tlv(0xAA, capdu(bytes.fromhex("80e62000") + lv(d1)) + capdu(bytes.fromhex("80e28800") + lv(d2))), b"ok",
         tlv(0xAB, bytes.fromhex("800102") + tlv(0x23, b"\x90\x00")))
end(name, 1, t)

# RAM by SMS at the TAR of SSDE: a PSK TLS key set is none for a secured
# SMS, the ISD processes its security (TS 102 226 6.1), the commands are
# trusted
script = tlv(0xAA, capdu(bytes.fromhex("80ca008500")))
step("SMS at SSDE's TAR: trusted", envelope_sms(sms_packet(26, script, tar=TAR_E)),
     response(26, 0x00, tlv(0xAB, bytes.fromhex("800101") + tlv(0x23, whole + b"\x90\x00")), tar=TAR_E).hex()
     + "9000")

# a trigger at the TAR of SSDE with the connection parameters only: the
# rest from SSDE's parameters, its PSK TLS key set (3.7)
name = "SSDE's session"
t = Tls(0x00AE, PSKE, ID_E)
oc = proactive(0x40, 0x01, 0x82, CONN)
step(name + ": SMS-PP with the triggering parameters",
     envelope_sms(sms_packet(27, tlv(0x81, tlv(0x84, CONN)), tar=TAR_E)),
     response(27, 0x00, b"", tar=TAR_E).hex() + announce(oc))
fetch(name + ": OPEN CHANNEL", oc)
handshake(name, 2, t, lambda t: t.client(23, request(URI_E)))
# (the R-APDU of a command without Le only when it is the last, TS 102 226
# 5.2.2)
# its own strings are trusted: its parameters; PUT KEY of a first SCP03 key
# set under the DEK of its PSK TLS key set (AES CBC); INITIALIZE UPDATE is
# refused (3.3.3.2)
keysE = [bytes(range(0x40 + 16 * k, 0x50 + 16 * k)) for k in range(3)]


def aes_cbc(key, v):
    c = Cipher(algorithms.AES(key), modes.CBC(b"\0" * 16)).encryptor()
    return c.update(v) + c.finalize()


d = b"\x32" + b"".join(b"\x88\x11\x10" + aes_cbc(DEKE, k) + b"\x03" + aes_kcv(k) for k in keysE)
script = tlv(0xAA, capdu(bytes.fromhex("80ca008500")) + capdu(bytes.fromhex("80d80081") + lv(d) + b"\x00")
             + capdu(bytes.fromhex("8050320008") + bytes(8) + b"\x00"))
rsp = (b"HTTP/1.1 200 OK\r\n" + PROTO + b"X-Admin-Next-URI: /server/ssde/1\r\n"
       + b"Content-Type: application/vnd.globalplatform.card-content-mgt;version=1.0\r\n"
       + b"Content-Length: " + str(len(script)).encode() + b"\r\n\r\n" + script)
rstr = tlv(0xAB, bytes.fromhex("800103") + tlv(0x23, whole + b"\x90\x00")
           + tlv(0x23, b"\x32" + b"".join(aes_kcv(k) for k in keysE) + b"\x90\x00") + tlv(0x23, b"\x69\x85"))
post = t.client(23, request(b"/server/ssde/1", rstr, b"ok"))
deliver(name + ": its own string", 2, t.server(23, rsp), first_send(2, post))
sent(name + ": POST", 2, post)
# the ISD is not associated with SSDE: its own secure channel; an SSD
# associated with the ISD, not with SSDE, the ISD's (1b); SSDD with a PSK
# TLS key set only: security-error
targeted(t, 2, name + ": the ISD", 11, ISD, tlv(0xAA, capdu(bytes.fromhex("80ca006600"))), b"ok",
         tlv(0xAB, bytes.fromhex("800101") + tlv(0x23, bytes([0x66, len(CRD)]) + CRD + b"\x90\x00")))
targeted(t, 2, name + ": SSDD", 12, SSDD, tlv(0xAA, capdu(bytes.fromhex("80ca00e000"))), b"security-error")
end(name, 2, t)

# RAM by SMS at the TAR of SSDE (TS 102 226 10.2): it has an SCP03 key set
# now, its own secure channel verifies the commands
b = Scp03(keysE[0], keysE[1], 0x32, 1, SSDE, bytes.fromhex("0102030405060708"))
iu, iu_rsp = b.initialize_update()
ea = b.wrap(0x82, 0x01, 0x00, b.host_crypt)
script = tlv(0xAA, capdu(iu) + capdu(ea) + capdu(b.wrap(0xCA, 0x00, 0x85, b"", True)))
sms_script_tar = tlv(0xAB, bytes.fromhex("800103") + tlv(0x23, iu_rsp + b"\x90\x00")
                     + tlv(0x23, whole + b"\x90\x00"))
step("SMS at SSDE's TAR: its secure channel", envelope_sms(sms_packet(28, script, tar=TAR_E)),
     response(28, 0x00, sms_script_tar, tar=TAR_E).hex() + "9000")


# ------------------- an application asks for a session (Amendment B 4)
# a native application of scp81_test.c (module F0554943438101) installed by
# RAM over SMS: its request ('3A') starts a session of its security domain,
# the ISD; at its end NO_ERROR to it ('3C': one report, HTTP, ok)
REQ_ELF, REQ_MODULE, REQ = (bytes.fromhex("f05549434381"), bytes.fromhex("f0554943438101"),
                            bytes.fromhex("f055494343810101"))
d = install_data(REQ_ELF, REQ_MODULE, REQ, b"\x00")
script = tlv(0xAA, capdu(bytes.fromhex("80e60c00") + lv(d)))
sms_script("SMS: INSTALL of the requesting application", 29, script,
           tlv(0xAB, bytes.fromhex("800101") + tlv(0x23, b"\x90\x00")))
name = "application's request"
step(name + ": SELECT", "00a4040008" + REQ.hex(), "9000")
step(name + ": no parameters", "803a000000", "6a80")
oc = proactive(0x40, 0x01, 0x82, CONN)
step(name + ": the request", "803a0000" + lv(TRIG41).hex(), announce(oc))
fetch(name + ": OPEN CHANNEL", oc)
t = Tls(0x00AE, PSK41C)
handshake(name, 1, t, lambda t: t.client(23, request(URI)))
get_data(t, 1, name)
end(name, 1, t)
step(name + ": the report", "803c000003", "010101" + "9000")


# ------------------------- TLS session resumption (RFC 5246 7.3, F.1.4)
SID1, SID2 = bytes(range(0x01, 0x21)), bytes(range(0x21, 0x31))


def triggered(name, cntr, ch, t, offer=b""):
    """SMS-PP, OPEN CHANNEL, the ClientHello (with the session ID offer)"""
    oc = proactive(0x40, 0x01, 0x82, CONN)
    step(name + ": SMS-PP with the triggering parameters", envelope_sms(sms_packet(cntr, TRIG41)),
         response(cntr, 0x00, b"").hex() + announce(oc))
    fetch(name + ": OPEN CHANNEL", oc)
    ch_hello = t.client_hello(offer)
    step(name + ": OPEN CHANNEL: TERMINAL RESPONSE", tr(0x40, 0x01, b"\x00", status(ch), tlv(0x35, b"\x03"),
                                                         tlv(0x39, b"\x05\x78")), announce(first_send(ch, ch_hello)))
    sent(name + ": ClientHello", ch, ch_hello)


def full_with_sid(name, cntr, ch, sid, offer=b""):
    """a full handshake whose ServerHello has the session ID sid; GET DATA;
    the master secret"""
    t = Tls(0x00AE, PSK41C)
    triggered(name, cntr, ch, t, offer)
    sf1 = t.server_flight1(sid=sid)
    cf = t.client_flight()
    deliver(name + ": ServerHello, ServerHelloDone", ch, sf1, first_send(ch, cf))
    sent(name + ": ClientKeyExchange, ChangeCipherSpec, Finished", ch, cf)
    post1 = t.client(23, request(URI))
    deliver(name + ": server ChangeCipherSpec, Finished", ch, t.server_flight2(), first_send(ch, post1))
    sent(name + ": first POST", ch, post1)
    get_data(t, ch, name)
    end(name, ch, t)
    return t.master


# the server gives a session ID: the card keeps the session
master1 = full_with_sid("TLS session with an ID", 30, 2, SID1)
# the next session offers it and the server resumes it: ServerHello,
# ChangeCipherSpec and Finished, then the card's ChangeCipherSpec and
# Finished and the first POST



def resumed(name, cntr, ch, sid, master, ext=RENEG_EXT):
    """a session that offers sid, resumed by the server with the extensions
    ext in its ServerHello"""
    t = Tls(0x00AE, PSK41C)
    triggered(name, cntr, ch, t, sid)
    sflight = t.server_resume(sid, master, ext=ext)
    cflight = t.client_resume()
    post1 = t.client(23, request(URI))
    deliver(name + ": ServerHello, ChangeCipherSpec, Finished", ch, sflight, first_send(ch, cflight))
    sent(name + ": ChangeCipherSpec, Finished", ch, cflight, first_send(ch, post1))
    sent(name + ": first POST", ch, post1)
    get_data(t, ch, name)
    end(name, ch, t)


# without max_fragment_length (RFC 6066 1.1): the 2^10 of the session
resumed("TLS session resumed", 31, 3, SID1, master1)
# the server does not resume it: a full handshake with another session ID,
# which the card keeps in its place
master2 = full_with_sid("TLS session not resumed", 32, 1, SID2, SID1)
# a resumption with another cipher suite than the session's:
# illegal_parameter (47), the session dropped
name = "TLS session resumed with another cipher suite"
t = Tls(0x00AE, PSK41C)
triggered(name, 33, 2, t, SID2)
alert = rec(21, bytes([2, 47]))
deliver(name + ": ServerHello", 2, t.server_resume(SID2, master2, suite=0x00B0), first_send(2, alert))
sent(name + ": the alert", 2, alert, close_channel(2))
fetch(name + ": CLOSE CHANNEL", close_channel(2))
step(name + ": CLOSE CHANNEL: TERMINAL RESPONSE", tr(0x41, 0x00))
# no session to offer any more
name = "TLS session after the fatal alert"
t = Tls(0x00AE, PSK41C)
triggered(name, 34, 3, t)
sf1 = t.server_flight1()
cf = t.client_flight()
deliver(name + ": ServerHello, ServerHelloDone", 3, sf1, first_send(3, cf))
sent(name + ": ClientKeyExchange, ChangeCipherSpec, Finished", 3, cf)
post1 = t.client(23, request(URI))
deliver(name + ": server ChangeCipherSpec, Finished", 3, t.server_flight2(), first_send(3, post1))
sent(name + ": first POST", 3, post1)
get_data(t, 3, name)
end(name, 3, t)


# ----------------------- two channels of the card at a time (TS 102 223 8.7)
# PUSH '01' (TS 102 226 9.2.1) to the ISD opens a UDP channel for the remote
# commands; while it is open an SCP81 session runs on a second channel
name = "PUSH channel"
PUSH_OPEN = bytes.fromhex("350702030403041f02" "39020578" "3c0301ad9c" "3e0521c0a80101")
oc_udp = proactive(0x40, 0x01, 0x82, PUSH_OPEN)
step(name + ": SMS-PP with PUSH '01'", envelope_sms(sms_packet(35, bytes.fromhex("80ec0101") + lv(PUSH_OPEN),
                                                                spi2=0x39)), announce(oc_udp))
fetch(name + ": OPEN CHANNEL", oc_udp)
step(name + ": OPEN CHANNEL: TERMINAL RESPONSE, channel 1",
     tr(0x40, 0x01, b"\x00", status(1), tlv(0x35, PUSH_OPEN[2:9]), tlv(0x39, b"\x05\x78")), "91??")
step(name + ": SEND SHORT MESSAGE with the response packet", "fetch",
     ".." + response(35, 0x00, bytes.fromhex("019000")).hex() + "9000")
step(name + ": SEND SHORT MESSAGE: TERMINAL RESPONSE", tr(0x13, 0x00))
session("SCP81 beside the PUSH channel", 36, 2, 0x00AE, get_data, trig=TRIG41, psk=PSK41C)
ev = tlv(0x99, b"\x0a") + tlv(0x82, b"\x82\x81") + tlv(0xB8, bytes([0x01, 0x05]))
step(name + ": Channel status, link dropped", bytes.fromhex("80c20000") + bytes([2 + len(ev), 0xD6, len(ev)]) + ev,
     announce(close_channel(1)))
fetch(name + ": CLOSE CHANNEL", close_channel(1))
step(name + ": CLOSE CHANNEL: TERMINAL RESPONSE", tr(0x41, 0x00))


# ------------------ the extensions of the ServerHello of a resumed session
master3 = full_with_sid("TLS session with an ID for resumption", 37, 2, SID1)
# the max_fragment_length of the session again (against RFC 6066 1.1, but
# it is the same): taken
resumed("TLS session resumed with max_fragment_length 2^10", 38, 3, SID1, master3, SERVER_EXT)
# no extensions at all
resumed("TLS session resumed without extensions", 39, 2, SID1, master3, None)
# another max_fragment_length: illegal_parameter (47, RFC 6066 4)
name = "TLS session resumed with max_fragment_length 2^9"
t = Tls(0x00AE, PSK41C)
triggered(name, 40, 3, t, SID1)
alert = rec(21, bytes([2, 47]))
deliver(name + ": ServerHello", 3, t.server_resume(SID1, master3, ext=bytes.fromhex("ff01000100" "0001000101"), hello_only=True),
        first_send(3, alert))
sent(name + ": the alert", 3, alert, close_channel(3))
fetch(name + ": CLOSE CHANNEL", close_channel(3))
step(name + ": CLOSE CHANNEL: TERMINAL RESPONSE", tr(0x41, 0x00))


print("static const struct step {\n\tconst char *name;\n\tconst char *apdu;\n\tconst char *rsp;\n} steps[] = {")
for name, apdu, rsp in steps:
    r = f'"{rsp}"' if rsp else "NULL"
    print(f'\t{{ "{name}",\n\t  "{apdu}",\n\t  {r} }},')
print("};")
