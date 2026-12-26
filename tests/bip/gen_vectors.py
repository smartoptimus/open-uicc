#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Vectors of tests/bip: the card's own BIP channel for remote management
as a terminal and an OTA server see it.

- PUSH (ETSI TS 102 226 9) in a command packet of an SMS-PP DOWNLOAD (TS 102
  225, TS 31.115) to TAR B00011 (Triple DES, key version 1): '01' opens a
  UDP channel with OPEN CHANNEL (TS 102 223 6.4.27), '02' a CAT_TP link on
  it (TS 102 127: SYN, SYN/ACK, ACK); the script waits for them and its
  response packet comes by SEND SHORT MESSAGE;
- a command packet on the link (TS 102 225 6: CPI '01', BER CPL) after Data
  available and RECEIVE DATA, its response packet (RPI '02') in a CAT_TP
  ACK PDU with SEND DATA; TIMER MANAGEMENT for the retransmission, the PDU
  again at TIMER EXPIRATION; acknowledgement, NUL PDU, a duplicate, RST and
  CLOSE CHANNEL;
- PUSH '03' (TCP connection) and '04' (identification packet, TS 102 225
  table 6) with the response packet announced in the SMS-DELIVER-REPORT
  ('0B'), a command packet of more than one RECEIVE DATA on TCP, the link
  dropped (Channel status) and CLOSE CHANNEL;
- PUSH refused at once ('6A80'), PUSH '02' without a channel ('6F00' with
  '01'), OPEN CHANNEL failing ('6F00' with the Result TLV), a card reset
  while the script waits.

The coding is worked out here from the specifications; Triple DES from the
Python package 'cryptography'.

    python3 -I tests/bip/gen_vectors.py > tests/bip/vectors.h
    clang-format -i tests/bip/vectors.h

The test's ss_utils_random() gives on call n the bytes n0 n1 n2 ...; the
card takes one value of 2 bytes, the initial sequence number of CAT_TP.
In an expected response '..' at the start matches any bytes before the
rest, '??' any byte; 'fetch' takes Le from the SW before.
"""

import warnings

warnings.filterwarnings("ignore")
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402
from cryptography.hazmat.primitives.cmac import CMAC  # noqa: E402

TAR = bytes.fromhex("b00011")
KIC = bytes.fromhex("010203040506070811121314151617182122232425262728")
KID = bytes.fromhex("313233343536373841424344454647485152535455565758")
KEYS = 0x19  # key version 1, Triple DES with three keys
ICCID = bytes.fromhex("00112233445566778899")
MUX = bytes.fromhex("b20200")  # the Multiplexing application (AES, key version 3)
TIMER = 8  # the highest timer, no application has one


def tdes(key, data, decrypt=False):
    c = Cipher(TripleDES(key), modes.CBC(b"\0" * 8))
    o = c.decryptor() if decrypt else c.encryptor()
    return o.update(data) + o.finalize()


def mac(data):
    """CBC MAC, last block padded with '00' (TS 102 225 5.1.3.1)"""
    if len(data) % 8:
        data += b"\0" * (8 - len(data) % 8)
    return tdes(KID, data)[-8:]


AES_KIC = bytes.fromhex("00112233445566778899aabbccddeeff")
AES_KID = bytes.fromhex("0123456789abcdef0123456701234567")
AES_KEYS = 0x32  # key version 3, AES


def aes_cbc(data, decrypt=False):
    c = Cipher(algorithms.AES(AES_KIC), modes.CBC(b"\0" * 16))
    o = c.decryptor() if decrypt else c.encryptor()
    return o.update(data) + o.finalize()


def cmac8(data):
    c = CMAC(algorithms.AES(AES_KID))
    c.update(data)
    return c.finalize()[:8]


def aes_secured(prefix_fn, tar, spi2, cntr, cmds):
    data = bytes.fromhex(cmds)
    pad = (16 - (6 + 8 + len(data)) % 16) % 16
    clear = bytes([21, 0x16, spi2, AES_KEYS, AES_KEYS]) + tar
    pre = prefix_fn(len(clear) + 6 + 8 + len(data) + pad)
    tail = cntr.to_bytes(5, "big") + bytes([pad])
    body = data + b"\0" * pad
    return pre + clear + aes_cbc(tail + cmac8(pre + clear + tail + body) + body)


def aes_sms_packet(tar, cntr, cmds, spi2):
    return bytes([0x02, 0x70, 0x00]) + aes_secured(lambda n: n.to_bytes(2, "big"), tar, spi2, cntr, cmds)


def aes_response(tar, cntr, rsc, data, bip=False):
    pad = (16 - (5 + 2 + 8 + len(data)) % 16) % 16
    rpl = 1 + 3 + 5 + 2 + 8 + len(data) + pad
    pre = bytes([0x02]) + ber(rpl) if bip else bytes([0x02, 0x71, 0x00]) + rpl.to_bytes(2, "big")
    hdr = pre + bytes([18]) + tar + cntr.to_bytes(5, "big") + bytes([pad, rsc])
    body = data + b"\0" * pad
    n = len(hdr) - 7
    pkt = hdr + cmac8(hdr + body) + body
    return pkt[:n] + aes_cbc(pkt[n:])


def aes_bip_packet(cntr, cmds, tar=None):
    """a command packet on CAT_TP with the AES keys: the header before the
    ciphered part is no whole block"""
    tar = tar or TAR
    data = bytes.fromhex(cmds)
    pad = (16 - (6 + 8 + len(data)) % 16) % 16
    clear = bytes([21, 0x16, 0x19, AES_KEYS, AES_KEYS]) + tar
    pre = bytes([0x01]) + ber(len(clear) + 6 + 8 + len(data) + pad)
    tail = cntr.to_bytes(5, "big") + bytes([pad])
    body = data + b"\0" * pad
    return pre + clear + aes_cbc(tail + cmac8(pre + clear + tail + body) + body)


def aes_bip_response(cntr, data):
    pad = (16 - (5 + 2 + 8 + len(data)) % 16) % 16
    rpl = 1 + 3 + 5 + 2 + 8 + len(data) + pad
    hdr = bytes([0x02]) + ber(rpl) + bytes([18]) + TAR + cntr.to_bytes(5, "big") + bytes([pad, 0x00])
    body = data + b"\0" * pad
    n = len(hdr) - 7
    pkt = hdr + cmac8(hdr + body) + body
    return pkt[:n] + aes_cbc(pkt[n:])


def ber(n):
    return bytes([n]) if n < 0x80 else bytes([0x81, n]) if n < 0x100 else bytes([0x82, n >> 8, n & 0xFF])


def secured(prefix_fn, spi1, spi2, cntr, cmds):
    """CHL to the end of a command packet with SPI1 '16' (ciphering, CC,
    counter higher) and the prefix (CPL...) the checksum covers"""
    data = bytes.fromhex(cmds) if isinstance(cmds, str) else cmds
    pad = (8 - (6 + 8 + len(data)) % 8) % 8
    sec_len = 6 + 8 + len(data) + pad
    clear = bytes([21, spi1, spi2, KEYS, KEYS]) + TAR  # CHL .. TAR
    pre = prefix_fn(len(clear) + sec_len)
    tail = cntr.to_bytes(5, "big") + bytes([pad])
    body = data + b"\0" * pad
    cc = mac(pre + clear + tail + body)
    return pre + clear + tdes(KIC, tail + cc + body)


def sms_packet(cntr, cmds, spi2):
    """the user data of an SM: UDH (CPI '70') and the command packet with
    CPL on two bytes"""
    return bytes([0x02, 0x70, 0x00]) + secured(lambda n: n.to_bytes(2, "big"), 0x16, spi2, cntr, cmds)


def bip_packet(cntr, cmds, spi2=0x19):
    """a command packet on CAT_TP or TCP: CPI '01', CPL as a BER length"""
    return secured(lambda n: bytes([0x01]) + ber(n), 0x16, spi2, cntr, cmds)


def response(cntr, rsc, data, bip=False):
    """the response packet: ciphered, with CC (SPI2 b4b3 '10', b5)"""
    pad = (8 - (5 + 2 + 8 + len(data)) % 8) % 8
    rpl = 1 + 3 + 5 + 2 + 8 + len(data) + pad
    pre = bytes([0x02]) + ber(rpl) if bip else bytes([0x02, 0x71, 0x00]) + rpl.to_bytes(2, "big")
    hdr = pre + bytes([18]) + TAR + cntr.to_bytes(5, "big") + bytes([pad, rsc])
    body = data + b"\0" * pad
    cc = mac(hdr + body)
    n = len(pre) + 1 + 3
    pkt = hdr + cc + body
    return pkt[:n] + tdes(KIC, pkt[n:])


def envelope_sms(user_data):
    tpdu = bytes.fromhex("6003912143" "7ff6" "62408011934280") + bytes([len(user_data)]) + user_data
    inner = bytes.fromhex("82028381" "860510426587f9" "8b") + ber(len(tpdu)) + tpdu
    env = bytes([0xD1]) + ber(len(inner)) + inner
    return bytes.fromhex("80c20000") + bytes([len(env)]) + env


# ------------------------------------------------------------- CAT_TP
def csum(p):
    if len(p) % 2:
        p += b"\0"
    s = sum((p[i] << 8) | p[i + 1] for i in range(0, len(p), 2))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s & 0xFFFF).to_bytes(2, "big")


def pdu(flags, src, dst, seq, ack, win, var=b"", data=b""):
    h = bytes([flags, 0, 0, 18 + len(var)]) + src.to_bytes(2, "big") + dst.to_bytes(2, "big") \
        + len(data).to_bytes(2, "big") + seq.to_bytes(2, "big") + ack.to_bytes(2, "big") + win.to_bytes(2, "big")
    p = h + b"\0\0" + var + data
    return h + csum(p) + var + data


SYN, ACK, RST, NUL, SEG = 0x80, 0x40, 0x10, 0x08, 0x04
CARD_PORT, SERVER_PORT = 1024, 0x0102

# ------------------------------------------------------------- proactive
steps = []


def step(name, apdu, rsp="9000"):
    steps.append((name, apdu if isinstance(apdu, str) else apdu.hex(),
                  rsp if rsp is None or isinstance(rsp, str) else rsp.hex()))


def tlv(tag, v):
    return bytes([tag]) + ber(len(v)) + v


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


def timer_start():
    return proactive(0x27, 0x00, 0x82, tlv(0xA4, bytes([TIMER])), tlv(0xA5, bytes([0, 0, 0x01])))


def status(ch, b2=0x00, link=True):
    return tlv(0xB8, bytes([(0x80 if link else 0) | ch, b2]))


def data_available(ch, n):
    body = tlv(0x99, b"\x09") + tlv(0x82, b"\x82\x81") + status(ch) + tlv(0xB7, bytes([n]))
    return bytes.fromhex("80c20000") + bytes([len(body) + 2, 0xD6, len(body)]) + body


def channel_status(ch, b2):
    body = tlv(0x99, b"\x0a") + tlv(0x82, b"\x82\x81") + status(ch, b2, link=False)
    return bytes.fromhex("80c20000") + bytes([len(body) + 2, 0xD6, len(body)]) + body


def timer_expiration():
    body = tlv(0x82, b"\x82\x81") + tlv(0xA4, bytes([TIMER])) + tlv(0xA5, bytes([0, 0, 0x01]))
    return bytes.fromhex("80c20000") + bytes([len(body) + 2, 0xD7, len(body)]) + body


def sw_of(cmd, data=b""):
    return data.hex() + announce(cmd)


def deliver(name, ch, data, follow):
    """Data available, RECEIVE DATA in pieces of up to 200 bytes; follow:
    the command after the last TERMINAL RESPONSE (None: 9000)"""
    rd = receive_data(ch, min(len(data), 200))
    step(name + ": Data available", data_available(ch, len(data)), announce(rd))
    off = 0
    while off < len(data):
        k = min(len(data) - off, 200)
        rd = receive_data(ch, k)
        fetch(name + ": RECEIVE DATA", rd)
        left = len(data) - off - k
        nxt = receive_data(ch, min(left, 200)) if left else follow
        step(name + ": TERMINAL RESPONSE", tr(0x42, 0x00, b"\x00", tlv(0xB6, data[off:off + k]),
                                               tlv(0xB7, bytes([left]))), announce(nxt) if nxt else "9000")
        off += k


SM = b"SEND SHORT MESSAGE"  # its length is not worked out here


def sent(name, ch, payload, follow=None, result=b"\x00"):
    """the card's SEND DATA of payload (store mode for all but the last 200
    bytes), its TERMINAL RESPONSEs; follow: the command after the last"""
    chunks = [payload[i:i + 200] for i in range(0, len(payload), 200)]
    for i, c in enumerate(chunks):
        last = i == len(chunks) - 1
        cmd = send_data(ch, c, 0x01 if last else 0x00)
        fetch(name + ": SEND DATA", cmd)
        nxt = follow if last else send_data(ch, chunks[i + 1], 0x01 if i + 1 == len(chunks) - 1 else 0x00)
        step(name + ": TERMINAL RESPONSE", tr(0x43, 0x01 if last else 0x00, result, tlv(0xB7, b"\xff")),
             "91??" if nxt == SM else announce(nxt) if nxt else "9000")


def timer(name):
    t = timer_start()
    fetch(name + ": TIMER MANAGEMENT", t)
    step(name + ": TERMINAL RESPONSE", tr(0x27, 0x00, b"\x00", tlv(0xA4, bytes([TIMER]))))


step("TERMINAL PROFILE", "8010000014" + "ff" * 20)

# ------------------------------------------------------------- PUSH: UDP channel and CAT_TP
BEARER = bytes.fromhex("350702030403041f02")
BUFFER = bytes.fromhex("39020578")
UDP = bytes.fromhex("3c0301ad9c")
DEST = bytes.fromhex("3e0521c0a80101")
push_open = BEARER + BUFFER + UDP + DEST
push_link = bytes.fromhex("3c0300") + SERVER_PORT.to_bytes(2, "big") + tlv(0x36, b"SIM1")
script = ("80ec0101" + "%02x" % len(push_open) + push_open.hex()
          + "80ec0102" + "%02x" % len(push_link) + push_link.hex())
oc = proactive(0x40, 0x01, 0x82, push_open)
step("SMS-PP: PUSH open channel, PUSH CAT_TP link (PoR by SMS-SUBMIT)", envelope_sms(sms_packet(1, script, 0x39)),
     announce(oc))
fetch("OPEN CHANNEL", oc)
isn = 0x1011
syn = pdu(SYN, CARD_PORT, SERVER_PORT, isn, 0, 0, bytes.fromhex("04000400") + bytes([4]) + b"SIM1")
step("OPEN CHANNEL: TERMINAL RESPONSE, channel 1", tr(0x40, 0x01, b"\x00", status(1), tlv(0x35, BEARER[2:]),
                                                       tlv(0x39, b"\x05\x78")), announce(send_data(1, syn)))
sent("SYN", 1, syn, timer_start())
timer("SYN")
srv = 0x5000
synack = pdu(SYN | ACK, SERVER_PORT, CARD_PORT, srv, isn, 4, bytes.fromhex("04000400") + b"\x00")
card_ack = pdu(ACK, CARD_PORT, SERVER_PORT, isn + 1, srv, 1)
deliver("SYN/ACK", 1, synack, send_data(1, card_ack))
por = response(1, 0x00, bytes.fromhex("029000"))
sent("ACK", 1, card_ack, SM)
step("SEND SHORT MESSAGE: the response packet of the PUSH script", "fetch", ".." + por.hex() + "9000")
step("SEND SHORT MESSAGE: TERMINAL RESPONSE", tr(0x13, 0x00))

# a command packet on the link: SELECT MF, SELECT EF.ICCID, READ BINARY
cmdp = bip_packet(2, "00a4000c023f00" "00a4000c022fe2" "00b000000a")
data_pdu = pdu(ACK, SERVER_PORT, CARD_PORT, srv + 1, isn, 4, data=cmdp)
rspp = response(2, 0x00, bytes.fromhex("039000") + ICCID, bip=True)
card_data = pdu(ACK, CARD_PORT, SERVER_PORT, isn + 1, srv + 1, 1, data=rspp)
deliver("command packet on CAT_TP", 1, data_pdu, send_data(1, card_data))
sent("response packet on CAT_TP", 1, card_data, timer_start())
timer("response packet")
step("TIMER EXPIRATION: the PDU again", timer_expiration(), announce(send_data(1, card_data)))
sent("response packet again", 1, card_data, timer_start())
timer("response packet again")
deliver("ACK of the response packet", 1, pdu(ACK, SERVER_PORT, CARD_PORT, srv + 2, isn + 1, 4), None)
card_ack2 = pdu(ACK, CARD_PORT, SERVER_PORT, isn + 2, srv + 2, 1)
deliver("NUL PDU", 1, pdu(ACK | NUL, SERVER_PORT, CARD_PORT, srv + 2, isn + 1, 4), send_data(1, card_ack2))
sent("ACK of the NUL PDU", 1, card_ack2)
deliver("the command packet again (a duplicate)", 1, data_pdu, send_data(1, card_ack2))
sent("ACK of the duplicate", 1, card_ack2)
deliver("a PDU with a wrong checksum", 1, data_pdu[:16] + b"\0\0" + data_pdu[18:], None)
# a command packet with the AES keys: CC over a header of no whole blocks
aesp = aes_bip_packet(3, "00a4000c023f00" "00a4000c022fe2" "00b000000a")
aes_pdu = pdu(ACK, SERVER_PORT, CARD_PORT, srv + 3, isn + 2, 4, data=aesp)
aes_rsp = aes_bip_response(3, bytes.fromhex("039000") + ICCID)
card_aes = pdu(ACK, CARD_PORT, SERVER_PORT, isn + 2, srv + 3, 1, data=aes_rsp)
deliver("command packet with AES keys", 1, aes_pdu, send_data(1, card_aes))
sent("response packet with AES keys", 1, card_aes, timer_start())
timer("response packet with AES keys")
deliver("ACK of it", 1, pdu(ACK, SERVER_PORT, CARD_PORT, srv + 4, isn + 2, 4), None)
# the link was opened by PUSH to TAR B00011: its CAT_TP port addresses that
# application (TS 102 225 6), a packet for another TAR is not run
muxp = aes_bip_packet(1, "00a4000c023f00", MUX)
card_ack3 = pdu(ACK, CARD_PORT, SERVER_PORT, isn + 3, srv + 4, 1)
deliver("packet for TAR B20200 on the port of TAR B00011: not run", 1,
        pdu(ACK, SERVER_PORT, CARD_PORT, srv + 4, isn + 2, 4, data=muxp), send_data(1, card_ack3))
sent("only acknowledged", 1, card_ack3)
deliver("RST", 1, pdu(RST | ACK, SERVER_PORT, CARD_PORT, srv + 5, isn + 2, 0, b"\x00"), close_channel(1))
fetch("CLOSE CHANNEL", close_channel(1))
step("CLOSE CHANNEL: TERMINAL RESPONSE", tr(0x41, 0x00))
step("Data available on the closed channel: no owner", data_available(1, 4))

# ------------------------------------------------------------- PUSH: TCP and the identification packet
TCP_OPEN = bytes.fromhex("350103") + bytes.fromhex("3c03021f90") + bytes.fromhex("3e05210a000001")
script = "80ec0103" + "%02x" % len(TCP_OPEN) + TCP_OPEN.hex() + "80ec010400"
oc = proactive(0x40, 0x01, 0x82, TCP_OPEN)
notice = aes_response(MUX, 2, 0x0B, b"")
step("SMS-PP to TAR B20200: PUSH TCP connection, PUSH identification packet (PoR announced)",
     envelope_sms(aes_sms_packet(MUX, 2, script, 0x19)), notice.hex() + announce(oc))
fetch("OPEN CHANNEL (TCP)", oc)
idp = bytes([0x03, 2 + len(ICCID), 0xB6, len(ICCID)]) + ICCID
step("OPEN CHANNEL: TERMINAL RESPONSE, channel 2", tr(0x40, 0x01, b"\x00", status(2), tlv(0x35, b"\x03"),
                                                       tlv(0x39, b"\x05\x78")), announce(send_data(2, idp)))
por = aes_response(MUX, 2, 0x00, bytes.fromhex("029000"))
sent("identification packet", 2, idp, SM)
step("SEND SHORT MESSAGE: the response packet", "fetch", ".." + por.hex() + "9000")
step("SEND SHORT MESSAGE: TERMINAL RESPONSE", tr(0x13, 0x00))
big = bip_packet(104, "00a4000c023f00" * 30)
rsp_big = response(104, 0x00, bytes.fromhex("1e9000"), bip=True)
deliver("command packet on TCP in two RECEIVE DATA", 2, big, send_data(2, rsp_big))
sent("response packet on TCP", 2, rsp_big)
# (TAR B00011 starts in ADF.USIM, TS 102 226 7.3)
two = bip_packet(105, "00a4000c023f00") + bip_packet(106, "00a4000c023f00" "00a4000c022fe2")
r5 = response(105, 0x00, bytes.fromhex("019000"), bip=True)
r6 = response(106, 0x00, bytes.fromhex("029000"), bip=True)
deliver("two command packets in one RECEIVE DATA", 2, two, send_data(2, r5))
sent("first response packet", 2, r5, send_data(2, r6))
sent("second response packet", 2, r6)
# on TCP packets go by TAR (TS 102 225 7)
muxp = aes_bip_packet(3, "00a4000c023f00", MUX)
rmux = aes_response(MUX, 3, 0x00, bytes.fromhex("019000"), bip=True)
deliver("command packet for TAR B20200 on TCP", 2, muxp, send_data(2, rmux))
sent("its response packet", 2, rmux)
step("Channel status: link dropped", channel_status(2, 0x05), announce(close_channel(2)))
fetch("CLOSE CHANNEL", close_channel(2))
step("CLOSE CHANNEL: TERMINAL RESPONSE", tr(0x41, 0x00))

# ------------------------------------------------------------- no SYN/ACK: the retries run out
link2 = bytes.fromhex("3c0300") + SERVER_PORT.to_bytes(2, "big")
script = ("80ec0101" + "%02x" % len(push_open) + push_open.hex() + "80ec0102" + "%02x" % len(link2) + link2.hex())
oc = proactive(0x40, 0x01, 0x82, push_open)
step("SMS-PP: PUSH open channel, PUSH CAT_TP link without identification",
     envelope_sms(sms_packet(112, script, 0x39)), announce(oc))
fetch("OPEN CHANNEL", oc)
isn2 = 0x2021
syn2 = pdu(SYN, CARD_PORT, SERVER_PORT, isn2, 0, 0, bytes.fromhex("04000400") + bytes([len(ICCID)]) + ICCID)
step("OPEN CHANNEL: TERMINAL RESPONSE, channel 3", tr(0x40, 0x01, b"\x00", status(3), tlv(0x35, BEARER[2:]),
                                                       tlv(0x39, b"\x05\x78")), announce(send_data(3, syn2)))
sent("SYN with the ICCID", 3, syn2, timer_start())
timer("SYN")
for i in range(1, 4):
    step("TIMER EXPIRATION %u: the SYN again" % i, timer_expiration(), announce(send_data(3, syn2)))
    sent("SYN again", 3, syn2, timer_start())
    timer("SYN again")
rst = pdu(RST, CARD_PORT, SERVER_PORT, isn2 + 1, 0, 0, b"\x05")
step("TIMER EXPIRATION 4: the retries run out, the PUSH fails", timer_expiration(), "91??")
step("SEND SHORT MESSAGE: the response packet ('6F00', '02')", "fetch",
     ".." + response(112, 0x00, bytes.fromhex("026f0002")).hex() + "9000")
step("SEND SHORT MESSAGE: TERMINAL RESPONSE", tr(0x13, 0x00), announce(send_data(3, rst)))
sent("RST", 3, rst, close_channel(3))
fetch("CLOSE CHANNEL", close_channel(3))
step("CLOSE CHANNEL: TERMINAL RESPONSE", tr(0x41, 0x00))

# ------------------------------------------------------------- errors
LOCAL = bytes.fromhex("350103") + DEST + UDP
step("PUSH with a local address: refused", envelope_sms(sms_packet(113, "80ec0101%02x" % len(LOCAL) + LOCAL.hex(), 0x19)),
     response(113, 0x00, bytes.fromhex("016a80")).hex() + "9000")
step("PUSH with P2 '05'", envelope_sms(sms_packet(114, "80ec010500", 0x19)),
     response(114, 0x00, bytes.fromhex("016a86")).hex() + "9000")
step("PUSH CAT_TP link without a channel", envelope_sms(sms_packet(115, "80ec0102" + "%02x" % len(push_link)
                                                                   + push_link.hex(), 0x19)),
     response(115, 0x00, bytes.fromhex("016f0001")).hex() + "9000")
oc = proactive(0x40, 0x01, 0x82, push_open)
step("SMS-PP: PUSH open channel, SELECT after it", envelope_sms(sms_packet(116, "80ec0101%02x" % len(push_open)
                                                                            + push_open.hex() + "00a4000c023f00",
                                                                            0x39)), announce(oc))
fetch("OPEN CHANNEL", oc)
por = response(116, 0x00, bytes.fromhex("016f00") + bytes.fromhex("83023a02"))
step("OPEN CHANNEL fails: the Result TLV in the response packet", tr(0x40, 0x01, b"\x3a\x02"), "91??")
step("SEND SHORT MESSAGE: the response packet", "fetch", ".." + por.hex() + "9000")
step("SEND SHORT MESSAGE: TERMINAL RESPONSE", tr(0x13, 0x00))
# PUSH in the expanded format (TS 102 226 9.2 with 5.2): the script waits
# for it and goes on
def capdu(h):
    return tlv(0x22, bytes.fromhex(h))


exp = capdu("80ec0101%02x" % len(push_open) + push_open.hex()) + capdu("00a4000c023f00")
oc = proactive(0x40, 0x01, 0x82, push_open)
step("SMS-PP: expanded script with PUSH open channel and SELECT", envelope_sms(sms_packet(118, (tlv(0xAA, exp)).hex(),
                                                                                         0x39)), announce(oc))
fetch("OPEN CHANNEL", oc)
step("OPEN CHANNEL: TERMINAL RESPONSE, channel 4", tr(0x40, 0x01, b"\x00", status(4), tlv(0x35, BEARER[2:]),
                                                       tlv(0x39, b"\x05\x78")), "91??")
step("SEND SHORT MESSAGE: the Response Scripting template", "fetch",
     ".." + response(118, 0x00, tlv(0xAB, bytes.fromhex("800102") + tlv(0x23, b"\x90\x00"))).hex() + "9000")
step("SEND SHORT MESSAGE: TERMINAL RESPONSE", tr(0x13, 0x00))
step("Channel status: link dropped", channel_status(4, 0x05), announce(close_channel(4)))
fetch("CLOSE CHANNEL", close_channel(4))
step("CLOSE CHANNEL: TERMINAL RESPONSE", tr(0x41, 0x00))
oc = proactive(0x40, 0x01, 0x82, push_open)
step("SMS-PP: PUSH open channel again", envelope_sms(sms_packet(119, "80ec0101%02x" % len(push_open)
                                                                 + push_open.hex(), 0x39)), announce(oc))
fetch("OPEN CHANNEL", oc)
step("card reset while the script waits", "reset", None)
step("TERMINAL PROFILE", "8010000014" + "ff" * 20)
step("TERMINAL RESPONSE of the command before the reset: ignored", tr(0x40, 0x01, b"\x00", status(1)))

print("/* SPDX-License-Identifier: CC-BY-SA-4.0 */")
print("/* made by gen_vectors.py: name, command ('reset': a card reset; 'fetch': FETCH with Le from the SW")
print(" * before), response ('..' first: any bytes before, '??' any byte) */")
print("static const struct step {\n\tconst char *name;\n\tconst char *apdu;\n\tconst char *rsp;\n} steps[] = {")
for name, apdu, rsp in steps:
    r = f'"{rsp}"' if rsp else "NULL"
    print(f'\t{{ "{name}",\n\t  "{apdu}",\n\t  {r} }},')
print("};")
