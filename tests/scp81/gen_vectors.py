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
  3.3.3.1, 3.8.3) and STORE DATA of a PSK (3.8.2), each new PSK used.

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


def sms_packet(cntr, data, spi2=0x19):
    pad = (8 - (6 + 8 + len(data)) % 8) % 8
    clear = bytes([21, 0x16, spi2, KEYS, KEYS]) + TAR
    pre = (len(clear) + 6 + 8 + len(data) + pad).to_bytes(2, "big")
    tail = cntr.to_bytes(5, "big") + bytes([pad])
    body = data + b"\0" * pad
    return bytes([0x02, 0x70, 0x00]) + pre + clear + tdes(KIC, tail + mac(pre + clear + tail + body) + body)


def response(cntr, rsc, data):
    pad = (8 - (5 + 2 + 8 + len(data)) % 8) % 8
    rpl = 1 + 3 + 5 + 2 + 8 + len(data) + pad
    hdr = bytes([0x02, 0x71, 0x00]) + rpl.to_bytes(2, "big") + bytes([18]) + TAR + cntr.to_bytes(5, "big") \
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


class Tls:
    def __init__(self, suite, psk=PSK):
        self.suite = suite
        self.psk = psk
        self.transcript = b""
        self.cseq = self.sseq = 0

    def protect(self, key, mackey, seq, t, data, iv):
        m = hmac256(mackey, seq.to_bytes(8, "big") + bytes([t, 3, 3]) + len(data).to_bytes(2, "big") + data)
        if self.suite == 0x00B0:
            return rec(t, data + m)
        p = data + m
        pad = (16 - (len(p) + 1) % 16) % 16
        p += bytes([pad]) * (pad + 1)
        c = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        return rec(t, iv + c.update(p) + c.finalize())

    def client(self, t, data):
        """a record of the card, with the IV it takes"""
        iv = rand(16) if self.suite == 0x00AE else None
        r = self.protect(self.ckey, self.cmac, self.cseq, t, data, iv)
        self.cseq += 1
        return r

    def server(self, t, data):
        r = self.protect(self.skey, self.smac, self.sseq, t, data, bytes(range(0xA0, 0xB0)))
        self.sseq += 1
        return r

    def client_hello(self):
        self.cr = rand(32)
        body = bytes([3, 3]) + self.cr + bytes.fromhex("00" "0004" "00ae00b0" "0100" "000a" "ff01000100" "0001000102")
        m = hs(1, body)
        self.transcript += m
        return rec(22, m)

    def server_flight1(self, hint=False):
        self.sr = bytes(range(0x70, 0x90))
        msgs = hs(2, bytes([3, 3]) + self.sr + b"\x00" + self.suite.to_bytes(2, "big") + b"\x00")
        if hint:
            msgs += hs(12, b"\x00\x04hint")
        msgs += hs(14, b"")
        self.transcript += msgs
        return rec(22, msgs)

    def client_flight(self):
        cke = hs(16, len(IDENTITY).to_bytes(2, "big") + IDENTITY)
        self.transcript += cke
        n = len(self.psk)
        pre = n.to_bytes(2, "big") + bytes(n) + n.to_bytes(2, "big") + self.psk
        self.master = prf(pre, b"master secret", self.cr + self.sr, 48)
        kb = prf(self.master, b"key expansion", self.sr + self.cr, 96)
        self.cmac, self.smac, self.ckey, self.skey = kb[:32], kb[32:64], kb[64:80], kb[80:96]
        fin = hs(20, prf(self.master, b"client finished", hashlib.sha256(self.transcript).digest(), 12))
        self.transcript += fin
        return rec(22, cke) + rec(20, b"\x01") + self.client(22, fin)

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
CRD = bytes.fromhex("733c06072a864886fc6b01600c060a2a864886fc6b02020301630906072a864886fc6b03"
                    "640b06092a864886fc6b040370640b06092a864886fc6b040235")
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


print("static const struct step {\n\tconst char *name;\n\tconst char *apdu;\n\tconst char *rsp;\n} steps[] = {")
for name, apdu, rsp in steps:
    r = f'"{rsp}"' if rsp else "NULL"
    print(f'\t{{ "{name}",\n\t  "{apdu}",\n\t  {r} }},')
print("};")
