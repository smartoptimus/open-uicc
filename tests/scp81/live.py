#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Live SCP81 test: the card (scp81_live, a terminal with the card in the
process and its BIP channel on a TCP socket) against a remote
administration server here, with the TLS of Python's ssl module (OpenSSL)
and its PSK server callback, for TLS_PSK_WITH_AES_128_CBC_SHA256 and
TLS_PSK_WITH_NULL_SHA256 (GlobalPlatform Card Specification Amendment B).

For each cipher suite: the administration session triggering parameters
in an SMS-PP DOWNLOAD to TAR B20100 (Triple DES of key version 6, as
gen_vectors.py makes them) with the port of the server; the server checks
the first POST (Host, X-Admin-Protocol, X-Admin-From), answers with a
remote APDU string (GET DATA of the card data), checks the POST with its
response string and ends with 204; the card sends close_notify and closes
the channel. Then two sessions one after the other in the same card: the
server gives a session ID in the first, the card offers it in the second
and the server resumes it (RFC 5246 7.3; OpenSSL decides by itself which
extensions its ServerHello of the resumed session has, RFC 6066 1.1).

    python3 -I tests/scp81/live.py <scp81_live program>

Run where files/ of the card is (ctest does). Exit 77 (skipped) without
PSK in the ssl module (Python 3.13 or later) or without the package
'cryptography'.
"""

import os
import socket
import ssl
import subprocess
import sys
import threading

if not hasattr(ssl.SSLContext, "set_psk_server_callback"):
    print("ssl without PSK: skipped")
    sys.exit(77)
try:
    import warnings

    warnings.filterwarnings("ignore")
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    from cryptography.hazmat.primitives.ciphers import Cipher, modes
except ImportError:
    print("no cryptography: skipped")
    sys.exit(77)

TAR = bytes.fromhex("b20100")
KIC = bytes.fromhex("d1d2d3d4d5d6d7d8e1e2e3e4e5e6e7e8")
KID = bytes.fromhex("c1c2c3c4c5c6c7c8d8d7d6d5d4d3d2d1")
KEYS = 0x65
PSK = bytes(range(0x50, 0x60))
IDENTITY = b"open-uicc-81"
HOST, AGENT, URI = b"127.0.0.1", b"89001122334455667788", b"/server/adminagent"
CRD = bytes.fromhex("734906072a864886fc6b01600c060a2a864886fc6b02020301630906072a864886fc6b03"
                    "640b06092a864886fc6b040370640b06092a864886fc6b040235640b06092a864886fc6b04110b")


def tdes(key, data):
    c = Cipher(TripleDES(key), modes.CBC(b"\0" * 8)).encryptor()
    return c.update(data) + c.finalize()


def mac(data):
    if len(data) % 8:
        data += b"\0" * (8 - len(data) % 8)
    return tdes(KID, data)[-8:]


def ber(n):
    return bytes([n]) if n < 0x80 else bytes([0x81, n])


def tlv(tag, v):
    return bytes([tag]) + ber(len(v)) + v


def sms_packet(cntr, data):
    pad = (8 - (6 + 8 + len(data)) % 8) % 8
    clear = bytes([21, 0x16, 0x19, KEYS, KEYS]) + TAR
    pre = (len(clear) + 6 + 8 + len(data) + pad).to_bytes(2, "big")
    tail = cntr.to_bytes(5, "big") + bytes([pad])
    body = data + b"\0" * pad
    return bytes([0x02, 0x70, 0x00]) + pre + clear + tdes(KIC, tail + mac(pre + clear + tail + body) + body)


def envelope_sms(user_data):
    tpdu = bytes.fromhex("6003912143" "7ff6" "62408011934280") + bytes([len(user_data)]) + user_data
    inner = bytes.fromhex("82028381" "860510426587f9" "8b") + ber(len(tpdu)) + tpdu
    env = bytes([0xD1]) + ber(len(inner)) + inner
    return bytes.fromhex("80c20000") + bytes([len(env)]) + env


def trigger(port):
    conn = bytes.fromhex("350103" "39020578" "3c0302") + port.to_bytes(2, "big") + bytes.fromhex("3e05217f000001")
    sec = bytes([len(IDENTITY)]) + IDENTITY + bytes([2, 0x40, 0x01])
    http = tlv(0x8A, HOST) + tlv(0x8B, AGENT) + tlv(0x8C, URI)
    return tlv(0x81, tlv(0x84, conn) + tlv(0x85, sec) + tlv(0x89, http))


def read_request(s):
    """an HTTP request: the request line and headers, the body"""
    data = b""
    while b"\r\n\r\n" not in data:
        d = s.recv(4096)
        if not d:
            raise RuntimeError("connection closed in a request")
        data += d
    head, body = data.split(b"\r\n\r\n", 1)
    lines = head.split(b"\r\n")
    headers = {}
    for line in lines[1:]:
        k, v = line.split(b":", 1)
        headers[k.strip().lower()] = v.strip()
    n = int(headers.get(b"content-length", b"0"))
    while len(body) < n:
        body += s.recv(4096)
    return lines[0], headers, body


def check(cond, what):
    if not cond:
        raise RuntimeError(what)


def serve(srv, cipher, result, sessions=1):
    """sessions connections with one context (its session cache); the
    last is to be a resumed TLS session when there are more"""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(cipher + ":@SECLEVEL=0")
        ctx.set_psk_server_callback(lambda identity: PSK if identity == IDENTITY.decode() else b"", "hint")
        for k in range(sessions):
            serve_one(srv, ctx, cipher, sessions > 1 and k == sessions - 1)
        result.append("ok")
    except Exception as e:  # reported by the main thread
        result.append(repr(e))


def serve_one(srv, ctx, cipher, resumed):
    c, _ = srv.accept()
    c.settimeout(15)
    s = ctx.wrap_socket(c, server_side=True)
    check(s.cipher()[0] == cipher, "cipher suite " + s.cipher()[0])
    check(s.session_reused == resumed, "session_reused %s" % s.session_reused)
    line, h, body = read_request(s)
    check(line == b"POST " + URI + b" HTTP/1.1", "first request line")
    check(h.get(b"host") == HOST and h.get(b"x-admin-from") == AGENT, "Host, X-Admin-From")
    check(h.get(b"x-admin-protocol") == b"globalplatform-remote-admin/1.0", "X-Admin-Protocol")
    check(not body, "a body in the first POST")
    script = tlv(0xAA, tlv(0x22, bytes.fromhex("80ca006600")))
    s.sendall(b"HTTP/1.1 200 OK\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\n"
              b"X-Admin-Next-URI: /server/next\r\n"
              b"Content-Type: application/vnd.globalplatform.card-content-mgt;version=1.0\r\n"
              b"Content-Length: " + str(len(script)).encode() + b"\r\n\r\n" + script)
    line, h, body = read_request(s)
    check(line == b"POST /server/next HTTP/1.1", "second request line")
    check(h.get(b"x-admin-script-status") == b"ok", "X-Admin-Script-Status")
    check(h.get(b"content-type") == b"application/vnd.globalplatform.card-content-mgt-response;version=1.0",
          "Content-Type")
    want = tlv(0xAB, bytes.fromhex("800101") + tlv(0x23, bytes([0x66, len(CRD)]) + CRD + b"\x90\x00"))
    check(body == want, "response string " + body.hex())
    s.sendall(b"HTTP/1.1 204 No Content\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\n\r\n")
    # close_notify of the card
    check(s.recv(1) == b"", "data after the end")
    s.close()


def main():
    prog = sys.argv[1]
    rc = 0
    for cntrs, cipher in (((1,), "PSK-AES128-CBC-SHA256"), ((2,), "PSK-NULL-SHA256"),
                          ((3, 4), "PSK-AES128-CBC-SHA256")):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        srv.settimeout(15)
        port = srv.getsockname()[1]
        result = []
        t = threading.Thread(target=serve, args=(srv, cipher, result, len(cntrs)))
        t.start()
        apdus = [envelope_sms(sms_packet(cntr, trigger(port))).hex() for cntr in cntrs]
        p = subprocess.run([prog] + apdus, capture_output=True, text=True, timeout=30 * len(cntrs),
                           env=dict(os.environ))
        t.join(20 * len(cntrs))
        srv.close()
        ok = p.returncode == 0 and result == ["ok"]
        print("%s%s: %s" % (cipher, ", resumed" if len(cntrs) > 1 else "", "ok" if ok else "FAILED"))
        if not ok:
            print(p.stdout, p.stderr, result)
            rc = 1
    return rc


sys.exit(main())
