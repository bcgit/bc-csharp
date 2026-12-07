using System;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.EdEC;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Math.EC.Multiplier;
using Org.BouncyCastle.Math.EC.Rfc7748;
using Org.BouncyCastle.Math.EC.Rfc8032;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    /// <summary>
    /// Checks that a decrypted secret key belongs to the public key stored beside it.
    /// </summary>
    /// <remarks>
    /// The public key fields of a Secret-Key packet are covered by neither the encryption nor the checksum of a key
    /// protected with S2K usage 254 or 255 (or not protected at all), so someone able to modify the stored key can
    /// replace them, and the key still unlocks. The secret would then be used with parameters it was never generated
    /// for, which can leak it (RFC 9580 sec. 13.7; Bruseghini, Paterson and Huigens, "Victory by KO", CCS 2022). AEAD
    /// protection (usage 253) authenticates the public key, so such keys do not need this check.
    /// <para>
    /// For a composite key only the traditional half is checked: the ML-DSA and ML-KEM halves are stored as seeds and
    /// the operations expand them, never reading the stored public half.
    /// </para>
    /// </remarks>
    internal static class SecretKeyConsistency
    {
        /// <summary>
        /// Throw a <see cref="PgpException"/> if the secret key material does not match the public key packet.
        /// </summary>
        /// <param name="pubPk">The public key packet stored with the secret key.</param>
        /// <param name="secKey">The decrypted secret key material.</param>
        /// <exception cref="PgpException">If they do not match.</exception>
        internal static void Check(PublicKeyPacket pubPk, BcpgKeyObject secKey)
        {
            bool consistent;
            try
            {
                consistent = IsConsistent(pubPk, secKey);
            }
            catch (Exception)
            {
                // a malformed public key (an unknown curve, an invalid point) cannot match either
                consistent = false;
            }

            if (!consistent)
                throw new PgpException("secret key does not match its public key");
        }

        /// <summary>
        /// Return true if keys of this algorithm are checked, false if the check passes them unexamined.
        /// </summary>
        /// <param name="algorithm">A public key algorithm tag.</param>
        /// <returns><c>true</c> if the algorithm is checked.</returns>
        internal static bool IsChecked(PublicKeyAlgorithmTag algorithm)
        {
            switch (algorithm)
            {
            case PublicKeyAlgorithmTag.RsaEncrypt:
            case PublicKeyAlgorithmTag.RsaGeneral:
            case PublicKeyAlgorithmTag.RsaSign:
            case PublicKeyAlgorithmTag.Dsa:
            case PublicKeyAlgorithmTag.ElGamalEncrypt:
            case PublicKeyAlgorithmTag.ElGamalGeneral:
            case PublicKeyAlgorithmTag.ECDH:
            case PublicKeyAlgorithmTag.ECDsa:
            case PublicKeyAlgorithmTag.EdDsa_Legacy:
            case PublicKeyAlgorithmTag.X25519:
            case PublicKeyAlgorithmTag.X448:
            case PublicKeyAlgorithmTag.Ed25519:
            case PublicKeyAlgorithmTag.Ed448:
                return true;
            default:
                return false;
            }
        }

        private static bool IsConsistent(PublicKeyPacket pubPk, BcpgKeyObject secKey)
        {
            IBcpgKey pubKey = pubPk.Key;

            switch (pubPk.Algorithm)
            {
            case PublicKeyAlgorithmTag.RsaEncrypt:
            case PublicKeyAlgorithmTag.RsaGeneral:
            case PublicKeyAlgorithmTag.RsaSign:
                return IsConsistentRsa((RsaPublicBcpgKey)pubKey, (RsaSecretBcpgKey)secKey);
            case PublicKeyAlgorithmTag.Dsa:
                return IsConsistentDsa((DsaPublicBcpgKey)pubKey, ((DsaSecretBcpgKey)secKey).X);
            case PublicKeyAlgorithmTag.ElGamalEncrypt:
            case PublicKeyAlgorithmTag.ElGamalGeneral:
            {
                ElGamalPublicBcpgKey elPub = (ElGamalPublicBcpgKey)pubKey;
                BigInteger x = ((ElGamalSecretBcpgKey)secKey).X;

                return IsInRange(x, elPub.P) && elPub.G.ModPow(x, elPub.P).Equals(elPub.Y);
            }
            case PublicKeyAlgorithmTag.ECDH:
            {
                ECPublicBcpgKey ecPub = (ECPublicBcpgKey)pubKey;
                DerObjectIdentifier curveOid = ecPub.CurveOid;
                BigInteger x = ((ECSecretBcpgKey)secKey).X;

                // legacy X25519 and X448 store the native scalar byte reversed, the point prefixed with 0x40
                if (PgpUtilities.IsX25519(curveOid))
                {
                    byte[] k = Arrays.ReverseInPlace(BigIntegers.AsUnsignedByteArray(X25519.ScalarSize, x));
                    byte[] r = new byte[X25519.PointSize];
                    X25519.ScalarMultBase(k, 0, r, 0);
                    Arrays.ZeroMemory(k);
                    return Arrays.FixedTimeEquals(Arrays.Prepend(r, 0x40), EncodedPoint(ecPub));
                }
                if (PgpUtilities.IsX448(curveOid))
                {
                    byte[] k = Arrays.ReverseInPlace(BigIntegers.AsUnsignedByteArray(X448.ScalarSize, x));
                    byte[] r = new byte[X448.PointSize];
                    X448.ScalarMultBase(k, 0, r, 0);
                    Arrays.ZeroMemory(k);
                    return Arrays.FixedTimeEquals(Arrays.Prepend(r, 0x40), EncodedPoint(ecPub));
                }
                return IsConsistentEC(ecPub, x);
            }
            case PublicKeyAlgorithmTag.ECDsa:
                return IsConsistentEC((ECPublicBcpgKey)pubKey, ((ECSecretBcpgKey)secKey).X);
            case PublicKeyAlgorithmTag.EdDsa_Legacy:
            {
                ECPublicBcpgKey edPub = (ECPublicBcpgKey)pubKey;
                BigInteger x = ((EdSecretBcpgKey)secKey).X;
                byte[] pEnc = EncodedPoint(edPub);
                byte[] point = (pEnc.Length > 0 && pEnc[0] == 0x40) ? Arrays.CopyOfRange(pEnc, 1, pEnc.Length) : pEnc;

                if (EdECObjectIdentifiers.id_Ed448.Equals(edPub.CurveOid))
                    return IsConsistentEd448(BigIntegers.AsUnsignedByteArray(Ed448.SecretKeySize, x), point);

                return IsConsistentEd25519(BigIntegers.AsUnsignedByteArray(Ed25519.SecretKeySize, x), point);
            }
            case PublicKeyAlgorithmTag.X25519:
                return IsConsistentX25519(((OctetArrayBcpgKey)secKey).Key, ((OctetArrayBcpgKey)pubKey).Key);
            case PublicKeyAlgorithmTag.X448:
                return IsConsistentX448(((OctetArrayBcpgKey)secKey).Key, ((OctetArrayBcpgKey)pubKey).Key);
            case PublicKeyAlgorithmTag.Ed25519:
                return IsConsistentEd25519(((OctetArrayBcpgKey)secKey).Key, ((OctetArrayBcpgKey)pubKey).Key);
            case PublicKeyAlgorithmTag.Ed448:
                return IsConsistentEd448(((OctetArrayBcpgKey)secKey).Key, ((OctetArrayBcpgKey)pubKey).Key);
            default:
                return true;
            }
        }

        private static bool IsConsistentRsa(RsaPublicBcpgKey pub, RsaSecretBcpgKey sec)
        {
            BigInteger p = sec.PrimeP, q = sec.PrimeQ, e = pub.PublicExponent;

            // n = p * q, and e inverts the CRT exponents the private operation uses
            return pub.Modulus.Equals(p.Multiply(q))
                && e.Multiply(sec.PrimeExponentP).Mod(p.Subtract(BigIntegers.One)).Equals(BigIntegers.One)
                && e.Multiply(sec.PrimeExponentQ).Mod(q.Subtract(BigIntegers.One)).Equals(BigIntegers.One);
        }

        private static bool IsConsistentDsa(DsaPublicBcpgKey pub, BigInteger x)
        {
            BigInteger p = pub.P, q = pub.Q, g = pub.G;

            // y = g^x fixes p and g; q must also be the prime order of g, as signing works modulo q
            return IsInRange(x, q)
                && g.CompareTo(BigIntegers.One) > 0 && g.CompareTo(p) < 0
                && g.ModPow(q, p).Equals(BigIntegers.One)
                && q.IsProbablePrime(100)
                && g.ModPow(x, p).Equals(pub.Y);
        }

        private static bool IsConsistentEC(ECPublicBcpgKey pub, BigInteger d)
        {
            X9ECParameters x9 = PgpUtilities.GetX9ECParameters(pub.CurveOid);
            if (x9 == null || !IsInRange(d, x9.N))
                return false;

            ECPoint q = PgpUtilities.DecodePoint(pub.EncodedPoint, x9.Curve);
            ECPoint computed = new FixedPointCombMultiplier().Multiply(x9.G, d);

            return computed.Equals(q);
        }

        private static bool IsConsistentX25519(byte[] sk, byte[] pk)
        {
            byte[] r = new byte[X25519.PointSize];
            X25519.ScalarMultBase(sk, 0, r, 0);
            return Arrays.FixedTimeEquals(r, pk);
        }

        private static bool IsConsistentX448(byte[] sk, byte[] pk)
        {
            byte[] r = new byte[X448.PointSize];
            X448.ScalarMultBase(sk, 0, r, 0);
            return Arrays.FixedTimeEquals(r, pk);
        }

        private static bool IsConsistentEd25519(byte[] sk, byte[] pk)
        {
            byte[] r = new byte[Ed25519.PublicKeySize];
            Ed25519.GeneratePublicKey(sk, 0, r, 0);
            return Arrays.FixedTimeEquals(r, pk);
        }

        private static bool IsConsistentEd448(byte[] sk, byte[] pk)
        {
            byte[] r = new byte[Ed448.PublicKeySize];
            Ed448.GeneratePublicKey(sk, 0, r, 0);
            return Arrays.FixedTimeEquals(r, pk);
        }

        private static byte[] EncodedPoint(ECPublicBcpgKey pub) => BigIntegers.AsUnsignedByteArray(pub.EncodedPoint);

        private static bool IsInRange(BigInteger x, BigInteger bound) => x.SignValue > 0 && x.CompareTo(bound) < 0;
    }
}
