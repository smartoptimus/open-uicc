// SPDX-License-Identifier: CC-BY-SA-4.0
package org.openuicc.jctest.crypto;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.CardRuntimeException;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.security.AESKey;
import javacard.security.Checksum;
import javacard.security.CryptoException;
import javacard.security.DESKey;
import javacard.security.DHKey;
import javacard.security.DHPrivateKey;
import javacard.security.DHPublicKey;
import javacard.security.DSAKey;
import javacard.security.DSAPrivateKey;
import javacard.security.DSAPublicKey;
import javacard.security.ECKey;
import javacard.security.ECPrivateKey;
import javacard.security.ECPublicKey;
import javacard.security.GenericSecretKey;
import javacard.security.HMACKey;
import javacard.security.InitializedMessageDigest;
import javacard.security.Key;
import javacard.security.KeyAgreement;
import javacard.security.KeyBuilder;
import javacard.security.KeyPair;
import javacard.security.KoreanSEEDKey;
import javacard.security.MessageDigest;
import javacard.security.NamedParameterSpec;
import javacard.security.PrivateKey;
import javacard.security.PublicKey;
import javacard.security.RSAPrivateCrtKey;
import javacard.security.RSAPrivateKey;
import javacard.security.RSAPublicKey;
import javacard.security.RandomData;
import javacard.security.SM2KeyAgreementParameterSpec;
import javacard.security.SM4Key;
import javacard.security.Signature;
import javacard.security.SignatureMessageRecovery;
import javacard.security.XECKey;
import javacard.security.XECPrivateKey;
import javacardx.crypto.AEADCipher;
import javacardx.crypto.Cipher;

/**
 * A shell over javacard.security and javacardx.crypto: keys and engines in
 * numbered slots, one operation per command. The answers are data and 9000,
 * or a status word for an exception: 6Axx CryptoException (xx the reason),
 * 6Bxx another CardRuntimeException, 6Fxx other exceptions (6F01 null
 * pointer, 6F02 array index, 6F03 class cast, 6F04 security, 6FFF others).
 */
public class Crypto extends Applet {
	private final Key[] keys = new Key[16];
	private final Object[] eng = new Object[16];
	private final KeyPair[] pairs = new KeyPair[4];
	private final byte[] tmp = new byte[600];
	private final short[] recLen = JCSystem.makeTransientShortArray((short) 1, JCSystem.CLEAR_ON_DESELECT);

	/* the parameters of an SM2 key exchange, set by a command */
	private static final class Sm2Spec implements SM2KeyAgreementParameterSpec {
		byte[] idA, idB, ephPub, conf;
		boolean initiator;
		short len;
		XECPrivateKey eph;

		public byte[] getInitiatorID() { return idA; }
		public byte[] getResponderID() { return idB; }
		public boolean isInitiator() { return initiator; }
		public short getLength() { return len; }
		public XECPrivateKey getEphemeralPrivateKey() { return eph; }
		public byte[] getEphemeralPublicKey() { return ephPub; }
		public byte[] getConfirmationValue() { return conf; }
	}

	private final Sm2Spec spec = new Sm2Spec();

	/* a length-prefixed array of the command (null for length 0xFF) */
	private static byte[] part(byte[] b, short o) {
		if (b[o] == (byte) 0xFF)
			return null;
		byte[] a = new byte[b[o] & 0xFF];
		Util.arrayCopyNonAtomic(b, (short) (o + 1), a, (short) 0, (short) a.length);
		return a;
	}

	private static short skip(byte[] b, short o) {
		return b[o] == (byte) 0xFF ? (short) (o + 1) : (short) (o + 1 + (b[o] & 0xFF));
	}

	public static void install(byte[] b, short o, byte l) {
		new Crypto().register();
	}

	private static short getComp(Key k, byte c, byte[] b, short o) {
		if (k instanceof RSAPrivateCrtKey) {
			RSAPrivateCrtKey r = (RSAPrivateCrtKey) k;
			switch (c) {
			case 0: return r.getP(b, o);
			case 1: return r.getQ(b, o);
			case 2: return r.getDP1(b, o);
			case 3: return r.getDQ1(b, o);
			default: return r.getPQ(b, o);
			}
		}
		if (k instanceof RSAPublicKey)
			return c == 0 ? ((RSAPublicKey) k).getModulus(b, o) : ((RSAPublicKey) k).getExponent(b, o);
		if (k instanceof RSAPrivateKey)
			return c == 0 ? ((RSAPrivateKey) k).getModulus(b, o) : ((RSAPrivateKey) k).getExponent(b, o);
		if (k instanceof DSAKey) {
			DSAKey d = (DSAKey) k;
			switch (c) {
			case 0: return d.getP(b, o);
			case 1: return d.getQ(b, o);
			case 2: return d.getG(b, o);
			default: return k instanceof DSAPublicKey ? ((DSAPublicKey) k).getY(b, o) : ((DSAPrivateKey) k).getX(b, o);
			}
		}
		if (k instanceof DHKey) {
			DHKey d = (DHKey) k;
			switch (c) {
			case 0: return d.getP(b, o);
			case 1: return d.getQ(b, o);
			case 2: return d.getG(b, o);
			default: return k instanceof DHPublicKey ? ((DHPublicKey) k).getY(b, o) : ((DHPrivateKey) k).getX(b, o);
			}
		}
		if (k instanceof ECKey) {
			ECKey e = (ECKey) k;
			switch (c) {
			case 0: return e.getField(b, o);
			case 1: return e.getA(b, o);
			case 2: return e.getB(b, o);
			case 3: return e.getG(b, o);
			case 4: return e.getR(b, o);
			case 5: return Util.setShort(b, o, e.getK());
			default: return k instanceof ECPublicKey ? ((ECPublicKey) k).getW(b, o) : ((ECPrivateKey) k).getS(b, o);
			}
		}
		if (k instanceof XECKey)
			return c == 0 ? ((XECKey) k).getEncoded(b, o) : Util.setShort(b, o, ((XECKey) k).getEncodingLength());
		if (k instanceof DESKey)
			return ((DESKey) k).getKey(b, o);
		if (k instanceof AESKey)
			return ((AESKey) k).getKey(b, o);
		if (k instanceof KoreanSEEDKey)
			return ((KoreanSEEDKey) k).getKey(b, o);
		if (k instanceof HMACKey)
			return ((HMACKey) k).getKey(b, o);
		if (k instanceof SM4Key)
			return ((SM4Key) k).getKey(b, o);
		return ((GenericSecretKey) k).getKey(b, o);
	}

	private static void setComp(Key k, byte c, byte[] b, short o, short l) {
		if (k instanceof RSAPrivateCrtKey) {
			RSAPrivateCrtKey r = (RSAPrivateCrtKey) k;
			switch (c) {
			case 0: r.setP(b, o, l); return;
			case 1: r.setQ(b, o, l); return;
			case 2: r.setDP1(b, o, l); return;
			case 3: r.setDQ1(b, o, l); return;
			default: r.setPQ(b, o, l); return;
			}
		}
		if (k instanceof RSAPublicKey) {
			if (c == 0) ((RSAPublicKey) k).setModulus(b, o, l); else ((RSAPublicKey) k).setExponent(b, o, l);
			return;
		}
		if (k instanceof RSAPrivateKey) {
			if (c == 0) ((RSAPrivateKey) k).setModulus(b, o, l); else ((RSAPrivateKey) k).setExponent(b, o, l);
			return;
		}
		if (k instanceof DSAKey) {
			DSAKey d = (DSAKey) k;
			switch (c) {
			case 0: d.setP(b, o, l); return;
			case 1: d.setQ(b, o, l); return;
			case 2: d.setG(b, o, l); return;
			default:
				if (k instanceof DSAPublicKey) ((DSAPublicKey) k).setY(b, o, l); else ((DSAPrivateKey) k).setX(b, o, l);
				return;
			}
		}
		if (k instanceof DHKey) {
			DHKey d = (DHKey) k;
			switch (c) {
			case 0: d.setP(b, o, l); return;
			case 1: d.setQ(b, o, l); return;
			case 2: d.setG(b, o, l); return;
			default:
				if (k instanceof DHPublicKey) ((DHPublicKey) k).setY(b, o, l); else ((DHPrivateKey) k).setX(b, o, l);
				return;
			}
		}
		if (k instanceof ECKey) {
			ECKey e = (ECKey) k;
			switch (c) {
			case 0: e.setFieldFP(b, o, l); return;
			case 1: e.setA(b, o, l); return;
			case 2: e.setB(b, o, l); return;
			case 3: e.setG(b, o, l); return;
			case 4: e.setR(b, o, l); return;
			case 5: e.setK(Util.getShort(b, o)); return;
			case 7: e.setFieldF2M(Util.getShort(b, o)); return;
			case 8: e.setFieldF2M(Util.getShort(b, o), Util.getShort(b, (short) (o + 2)), Util.getShort(b, (short) (o + 4))); return;
			default:
				if (k instanceof ECPublicKey) ((ECPublicKey) k).setW(b, o, l); else ((ECPrivateKey) k).setS(b, o, l);
				return;
			}
		}
		if (k instanceof XECKey) {
			((XECKey) k).setEncoded(b, o, l);
			return;
		}
		if (k instanceof DESKey) ((DESKey) k).setKey(b, o);
		else if (k instanceof AESKey) ((AESKey) k).setKey(b, o);
		else if (k instanceof KoreanSEEDKey) ((KoreanSEEDKey) k).setKey(b, o);
		else if (k instanceof HMACKey) ((HMACKey) k).setKey(b, o, l);
		else if (k instanceof SM4Key) ((SM4Key) k).setKey(b, o);
		else ((GenericSecretKey) k).setKey(b, o, l);
	}

	/* the answer's length; the answer is in buf at 0 */
	private short run(byte[] buf, byte ins, byte p1, byte p2, short d, short lc) {
		short s0 = Util.getShort(buf, d);
		switch (ins) {
		case 0x30: /* key slot p1: p2 = 0 build(type, len), 1 set comp, 2 get comp, 3 clear, 4 info, 5 build(alg type, mem, len), 6 XEC(spec, attr) */
			switch (p2) {
			case 0: keys[p1] = KeyBuilder.buildKey(buf[d], Util.getShort(buf, (short) (d + 1)), false); return 0;
			case 1: setComp(keys[p1], buf[d], buf, (short) (d + 1), (short) (lc - 1)); return 0;
			case 2: return getComp(keys[p1], buf[d], buf, (short) 0);
			case 3: keys[p1].clearKey(); return 0;
			case 4:
				buf[0] = keys[p1].getType();
				Util.setShort(buf, (short) 1, keys[p1].getSize());
				buf[3] = KeyBuilder.getMemoryType(keys[p1]);
				buf[4] = keys[p1].isInitialized() ? (byte) 1 : 0;
				return 5;
			case 5: keys[p1] = KeyBuilder.buildKey(buf[d], buf[(short) (d + 1)], Util.getShort(buf, (short) (d + 2)), false); return 0;
			case 6: keys[p1] = KeyBuilder.buildXECKey(NamedParameterSpec.getInstance(s0), Util.getShort(buf, (short) (d + 2)), false); return 0;
			case 7: keys[p1] = KeyBuilder.buildKeyWithSharedDomain(buf[d], buf[(short) (d + 1)], keys[buf[(short) (d + 2)]], false); return 0;
			case 8: ((ECKey) keys[p1]).copyDomainParametersFrom((ECKey) keys[buf[d]]); return 0;
			case 9: return Util.setShort(buf, (short) 0, ((XECKey) keys[p1]).getParams().getName());
			}
			break;
		case 0x31: /* key pair p1: p2 = 0 new(alg, len) into key slots d+3, d+4; 1 new(pub slot, priv slot); 2 gen; 3 gen(named spec) */
			switch (p2) {
			case 0:
				pairs[p1] = new KeyPair(buf[d], Util.getShort(buf, (short) (d + 1)));
				keys[buf[(short) (d + 3)]] = pairs[p1].getPublic();
				keys[buf[(short) (d + 4)]] = pairs[p1].getPrivate();
				return 0;
			case 1: pairs[p1] = new KeyPair((PublicKey) keys[buf[d]], (PrivateKey) keys[buf[(short) (d + 1)]]); return 0;
			case 2: pairs[p1].genKeyPair(); return 0;
			case 3: pairs[p1].genKeyPair(NamedParameterSpec.getInstance(s0)); return 0;
			}
			break;
		case 0x32: { /* signature p1: p2 = 0 new(alg), 1 new(md, cipher, pad), 2 init(key, mode), 3 init(key, mode, param), 4 update, 5 sign, 6 verify(len, data, sig), 7 info, 8 sign pre-computed, 9 verify pre-computed, 10 setInitialDigest(st len, st, len bytes), 11 OneShot open */
			Signature s = (Signature) eng[p1];
			switch (p2) {
			case 0: eng[p1] = Signature.getInstance(buf[d], false); return 0;
			case 1: eng[p1] = Signature.getInstance(buf[d], buf[(short) (d + 1)], buf[(short) (d + 2)], false); return 0;
			case 2: s.init(keys[buf[d]], buf[(short) (d + 1)]); return 0;
			case 3: s.init(keys[buf[d]], buf[(short) (d + 1)], buf, (short) (d + 2), (short) (lc - 2)); return 0;
			case 4: s.update(buf, d, lc); return 0;
			case 5: Util.arrayCopyNonAtomic(buf, d, tmp, (short) 0, lc); return s.sign(tmp, (short) 0, lc, buf, (short) 0);
			case 6: buf[0] = s.verify(buf, (short) (d + 1), buf[d], buf, (short) (d + 1 + buf[d]), (short) (lc - 1 - buf[d])) ? (byte) 1 : 0; return 1;
			case 7:
				buf[0] = s.getAlgorithm();
				buf[1] = s.getMessageDigestAlgorithm();
				buf[2] = s.getCipherAlgorithm();
				buf[3] = s.getPaddingAlgorithm();
				Util.setShort(buf, (short) 4, s.getLength());
				return 6;
			case 8: Util.arrayCopyNonAtomic(buf, d, tmp, (short) 0, lc); return s.signPreComputedHash(tmp, (short) 0, lc, buf, (short) 0);
			case 9: buf[0] = s.verifyPreComputedHash(buf, (short) (d + 1), buf[d], buf, (short) (d + 1 + buf[d]), (short) (lc - 1 - buf[d])) ? (byte) 1 : 0; return 1;
			case 10: s.setInitialDigest(buf, (short) (d + 1), buf[d], buf, (short) (d + 1 + buf[d]), (short) (lc - 1 - buf[d])); return 0;
			case 13: { /* sign then verify with engine d (the same key pair): both results, the right and a changed signature */
				Util.arrayCopyNonAtomic(buf, (short) (d + 1), tmp, (short) 0, (short) (lc - 1));
				short n = s.sign(tmp, (short) 0, (short) (lc - 1), tmp, (short) 300);
				Signature v = (Signature) eng[buf[d]];
				buf[0] = v.verify(tmp, (short) 0, (short) (lc - 1), tmp, (short) 300, n) ? (byte) 1 : 0;
				tmp[300] ^= 1;
				buf[1] = v.verify(tmp, (short) 0, (short) (lc - 1), tmp, (short) 300, n) ? (byte) 1 : 0;
				return 2;
			}
			case 14: { /* message recovery sign: sig, then recoverable length */
				SignatureMessageRecovery m = (SignatureMessageRecovery) s;
				Util.arrayCopyNonAtomic(buf, d, tmp, (short) 0, lc);
				short n = m.sign(tmp, (short) 0, lc, buf, (short) 0, recLen, (short) 0);
				Util.setShort(buf, n, recLen[0]);
				return (short) (n + 2);
			}
			case 15: /* message recovery: begin verify (sig) */
				return Util.setShort(buf, (short) 0, ((SignatureMessageRecovery) s).beginVerify(buf, d, lc));
			case 16: buf[0] = ((SignatureMessageRecovery) s).verify(buf, d, lc) ? (byte) 1 : 0; return 1;
			case 17: ((SignatureMessageRecovery) s).init(keys[buf[d]], buf[(short) (d + 1)]); return 0;
			case 18: ((SignatureMessageRecovery) s).update(buf, d, lc); return 0;
			}
			break;
		}
		case 0x33: { /* cipher p1: p2 = 0 new(alg), 1 new(cipher, pad), 2 init(key, mode), 3 init(key, mode, iv), 4 update, 5 doFinal, 6 info, 7 AEAD init(key, mode, nonce len, aad len, msg len, tag len, nonce), 8 updateAAD, 9 retrieveTag(len), 10 verifyTag(len, tag), 11 OneShot open */
			Cipher c = (Cipher) eng[p1];
			switch (p2) {
			case 0: eng[p1] = Cipher.getInstance(buf[d], false); return 0;
			case 1: eng[p1] = Cipher.getInstance(buf[d], buf[(short) (d + 1)], false); return 0;
			case 2: c.init(keys[buf[d]], buf[(short) (d + 1)]); return 0;
			case 3: c.init(keys[buf[d]], buf[(short) (d + 1)], buf, (short) (d + 2), (short) (lc - 2)); return 0;
			case 4: Util.arrayCopyNonAtomic(buf, d, tmp, (short) 0, lc); return c.update(tmp, (short) 0, lc, buf, (short) 0);
			case 5: Util.arrayCopyNonAtomic(buf, d, tmp, (short) 0, lc); return c.doFinal(tmp, (short) 0, lc, buf, (short) 0);
			case 6:
				buf[0] = c.getAlgorithm();
				buf[1] = c.getCipherAlgorithm();
				buf[2] = c.getPaddingAlgorithm();
				return 3;
			case 7:
				((AEADCipher) c).init(keys[buf[d]], buf[(short) (d + 1)], buf, (short) (d + 10), Util.getShort(buf, (short) (d + 2)),
						Util.getShort(buf, (short) (d + 4)), Util.getShort(buf, (short) (d + 6)), Util.getShort(buf, (short) (d + 8)));
				return 0;
			case 8: ((AEADCipher) c).updateAAD(buf, d, lc); return 0;
			case 9: return ((AEADCipher) c).retrieveTag(buf, (short) 0, s0);
			case 10: buf[0] = ((AEADCipher) c).verifyTag(buf, (short) (d + 2), (short) (lc - 2), s0) ? (byte) 1 : 0; return 1;
			}
			break;
		}
		case 0x34: { /* digest p1: p2 = 0 new(alg), 1 new initialized(alg), 2 update, 3 doFinal, 4 intermediate, 5 reset, 6 setInitialDigest(st len, st, len bytes), 7 info, 8 OneShot open, 9 close, 10 InitializedMessageDigest.OneShot open */
			MessageDigest m = (MessageDigest) eng[p1];
			switch (p2) {
			case 0: eng[p1] = MessageDigest.getInstance(buf[d], false); return 0;
			case 1: eng[p1] = MessageDigest.getInitializedMessageDigestInstance(buf[d], false); return 0;
			case 2: m.update(buf, d, lc); return 0;
			case 3: Util.arrayCopyNonAtomic(buf, d, tmp, (short) 0, lc); return m.doFinal(tmp, (short) 0, lc, buf, (short) 0);
			case 4: return m.doIntermediateMessageDigest(buf, (short) 0);
			case 5: m.reset(); return 0;
			case 6: ((InitializedMessageDigest) m).setInitialDigest(buf, (short) (d + 1), buf[d], buf, (short) (d + 1 + buf[d]), (short) (lc - 1 - buf[d])); return 0;
			case 7: buf[0] = m.getAlgorithm(); buf[1] = m.getLength(); return 2;
			}
			break;
		}
		case 0x35: { /* key agreement p1: 0 new(alg), 1 init(key), 2 generateSecret(public), 3 algorithm, 4 init(key, SM2 parameters), 5 set the SM2 parameters */
			KeyAgreement k = (KeyAgreement) eng[p1];
			switch (p2) {
			case 0: eng[p1] = KeyAgreement.getInstance(buf[d], false); return 0;
			case 1: k.init((PrivateKey) keys[buf[d]]); return 0;
			case 2: Util.arrayCopyNonAtomic(buf, d, tmp, (short) 0, lc); return k.generateSecret(tmp, (short) 0, lc, buf, (short) 0);
			case 3: buf[0] = k.getAlgorithm(); return 1;
			case 4: k.init((PrivateKey) keys[buf[d]], spec); return 0;
			case 5: { /* SM2 parameters: initiator, length (2), ephemeral private key slot (FF: none), IDs A and B, ephemeral public key, confirmation (each length-prefixed, FF: null) */
				spec.initiator = buf[d] != 0;
				spec.len = Util.getShort(buf, (short) (d + 1));
				spec.eph = buf[(short) (d + 3)] == (byte) 0xFF ? null : (XECPrivateKey) keys[buf[(short) (d + 3)]];
				short o = (short) (d + 4);
				spec.idA = part(buf, o);
				o = skip(buf, o);
				spec.idB = part(buf, o);
				o = skip(buf, o);
				spec.ephPub = part(buf, o);
				o = skip(buf, o);
				spec.conf = part(buf, o);
				return 0;
			}
			}
			break;
		}
		case 0x36: { /* random p1: 0 new(alg), 1 setSeed, 2 generateData(len): length and whether not all equal, 3 nextBytes(len), 4 algorithm, 5 OneShot open, 6 close */
			RandomData r = (RandomData) eng[p1];
			switch (p2) {
			case 0: eng[p1] = RandomData.getInstance(buf[d]); return 0;
			case 1: r.setSeed(buf, d, lc); return 0;
			case 2:
			case 3: {
				Util.arrayFillNonAtomic(tmp, (short) 0, (short) 300, (byte) 0x5A);
				short n = s0;
				if (p2 == 2) r.generateData(tmp, (short) 1, n); else n = r.nextBytes(tmp, (short) 1, n);
				byte same = 1;
				for (short i = 2; i <= n; i++)
					if (tmp[i] != tmp[1]) same = 0;
				Util.setShort(buf, (short) 0, n);
				buf[2] = same;
				buf[3] = tmp[0];
				buf[4] = tmp[(short) (s0 + 1)];
				return 5;
			}
			case 4: buf[0] = r.getAlgorithm(); return 1;
			}
			break;
		}
		case 0x37: { /* checksum p1: 0 new(alg), 1 init(param), 2 update, 3 doFinal, 4 algorithm */
			Checksum c = (Checksum) eng[p1];
			switch (p2) {
			case 0: eng[p1] = Checksum.getInstance(buf[d], false); return 0;
			case 1: c.init(buf, d, lc); return 0;
			case 2: c.update(buf, d, lc); return 0;
			case 3: Util.arrayCopyNonAtomic(buf, d, tmp, (short) 0, lc); return c.doFinal(tmp, (short) 0, lc, buf, (short) 0);
			case 4: buf[0] = c.getAlgorithm(); return 1;
			}
			break;
		}
		case 0x38: /* transactions and object deletion */
			switch (p2) {
			case 0: JCSystem.beginTransaction(); return 0;
			case 1: JCSystem.commitTransaction(); return 0;
			case 2: JCSystem.abortTransaction(); return 0;
			case 3: JCSystem.requestObjectDeletion(); return 0;
			case 4: keys[p1] = null; eng[p1] = null; return 0;
			}
			break;
		case 0x3A: /* one-shot objects, opened and closed in the command: p1 = 0 digest(alg, data), 1 signature(md, cipher, pad, key, mode, data), 2 cipher(cipher, pad, key, mode, data), 3 random(alg, len), 4 initialized digest(alg, data) */
			switch (p1) {
			case 0: {
				MessageDigest.OneShot m = MessageDigest.OneShot.open(buf[d]);
				try {
					Util.arrayCopyNonAtomic(buf, (short) (d + 1), tmp, (short) 0, (short) (lc - 1));
					return m.doFinal(tmp, (short) 0, (short) (lc - 1), buf, (short) 0);
				} finally {
					m.close();
				}
			}
			case 1: {
				Signature.OneShot g = Signature.OneShot.open(buf[d], buf[(short) (d + 1)], buf[(short) (d + 2)]);
				try {
					g.init(keys[buf[(short) (d + 3)]], buf[(short) (d + 4)]);
					Util.arrayCopyNonAtomic(buf, (short) (d + 5), tmp, (short) 0, (short) (lc - 5));
					return g.sign(tmp, (short) 0, (short) (lc - 5), buf, (short) 0);
				} finally {
					g.close();
				}
			}
			case 2: {
				Cipher.OneShot c = Cipher.OneShot.open(buf[d], buf[(short) (d + 1)]);
				try {
					c.init(keys[buf[(short) (d + 2)]], buf[(short) (d + 3)]);
					Util.arrayCopyNonAtomic(buf, (short) (d + 4), tmp, (short) 0, (short) (lc - 4));
					return c.doFinal(tmp, (short) 0, (short) (lc - 4), buf, (short) 0);
				} finally {
					c.close();
				}
			}
			case 3: {
				RandomData.OneShot r = RandomData.OneShot.open(buf[d]);
				try {
					r.nextBytes(tmp, (short) 0, Util.getShort(buf, (short) (d + 1)));
					buf[0] = r.getAlgorithm();
					return 1;
				} finally {
					r.close();
				}
			}
			case 4: {
				InitializedMessageDigest.OneShot m = InitializedMessageDigest.OneShot.open(buf[d]);
				try {
					Util.arrayCopyNonAtomic(buf, (short) (d + 1), tmp, (short) 0, (short) (lc - 1));
					return m.doFinal(tmp, (short) 0, (short) (lc - 1), buf, (short) 0);
				} finally {
					m.close();
				}
			}
			}
			break;
		case 0x39: /* key encryption etc.: slot types */
			buf[0] = (byte) (keys[p1] instanceof PublicKey ? 1 : keys[p1] instanceof PrivateKey ? 2 : 3);
			return 1;
		}
		ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
		return 0;
	}

	public void process(APDU apdu) {
		if (selectingApplet())
			return;
		byte[] buf = apdu.getBuffer();
		short lc = apdu.setIncomingAndReceive();
		short n = 0;
		try {
			n = run(buf, buf[ISO7816.OFFSET_INS], buf[ISO7816.OFFSET_P1], buf[ISO7816.OFFSET_P2], ISO7816.OFFSET_CDATA, lc);
		} catch (CryptoException e) {
			ISOException.throwIt((short) (0x6A00 | (e.getReason() & 0xFF)));
		} catch (ISOException e) {
			throw e;
		} catch (CardRuntimeException e) {
			ISOException.throwIt((short) (0x6B00 | (e.getReason() & 0xFF)));
		} catch (NullPointerException e) {
			ISOException.throwIt((short) 0x6F01);
		} catch (ArrayIndexOutOfBoundsException e) {
			ISOException.throwIt((short) 0x6F02);
		} catch (ClassCastException e) {
			ISOException.throwIt((short) 0x6F03);
		} catch (SecurityException e) {
			ISOException.throwIt((short) 0x6F04);
		} catch (RuntimeException e) {
			ISOException.throwIt((short) 0x6FFF);
		}
		apdu.setOutgoingAndSend((short) 0, n);
	}
}
