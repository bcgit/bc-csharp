using System;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cryptlib;
using Org.BouncyCastle.Asn1.EdEC;
using Org.BouncyCastle.Asn1.Gnu;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.TeleTrust;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Math.EC.Rfc7748;
using Org.BouncyCastle.Math.EC.Rfc8032;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    internal static class PgpKeyConverter
    {
        private static readonly PgpKdfParameters DefaultKdfParameters128 = new PgpKdfParameters(HashAlgorithmTag.Sha256,
            SymmetricKeyAlgorithmTag.Aes128);
        private static readonly PgpKdfParameters DefaultKdfParameters192 = new PgpKdfParameters(HashAlgorithmTag.Sha384,
            SymmetricKeyAlgorithmTag.Aes192);
        private static readonly PgpKdfParameters DefaultKdfParameters256 = new PgpKdfParameters(HashAlgorithmTag.Sha512,
            SymmetricKeyAlgorithmTag.Aes256);

        internal static PgpPrivateKey GetPgpPrivateKey(PgpPublicKey pubKey, AsymmetricKeyParameter privKey)
        {
            BcpgKeyObject privPk = GetPrivateBcpgKey(pubKey.PublicKeyPacket, privKey);

            return new PgpPrivateKey(pubKey.KeyId, pubKey.PublicKeyPacket, privPk);
        }

        /// <summary>
        /// Create a PgpPublicKey from the passed in AsymmetricKeyParameter.
        /// </summary>
        /// <remarks>
        /// Note: the time passed in affects the value of the key's keyID, so you probably only want to do this once for
        /// a given key, or make sure you keep track of the time you used.
        /// </remarks>
        /// <param name="version">Key version.</param>
        /// <param name="algorithm">Asymmetric algorithm type representing the public key.</param>
        /// <param name="pubKey">Actual public key to associate.</param>
        /// <param name="time">Date of creation.</param>
        /// <exception cref="PgpException">On key creation problem.</exception>
        // TODO Support IPgpAlgorithmParameters parameter
        internal static PgpPublicKey GetPgpPublicKey(byte version, PublicKeyAlgorithmTag algorithm,
            AsymmetricKeyParameter pubKey, DateTime time)
        {
            BcpgKeyObject bcpgKey = GetPublicBcpgKey(algorithm, pubKey);

            return new PgpPublicKey(new PublicKeyPacket(version, algorithm, time, bcpgKey));
        }

        internal static AsymmetricKeyParameter GetPrivateKey(PgpPrivateKey privKey) =>
            GetPrivateKey(privKey.PublicKeyPacket, privKey.PrivateKeyPacket);

        internal static AsymmetricKeyParameter GetPrivateKey(PublicKeyPacket pubPk, BcpgKeyObject privPk)
        {
            try
            {
                switch (pubPk.Algorithm)
                {
                case PublicKeyAlgorithmTag.Dsa:
                {
                    DsaPublicBcpgKey dsaPub = (DsaPublicBcpgKey)pubPk.Key;
                    DsaSecretBcpgKey dsaPriv = (DsaSecretBcpgKey)privPk;
                    return new DsaPrivateKeyParameters(dsaPriv.X, new DsaParameters(dsaPub.P, dsaPub.Q, dsaPub.G));
                }
                case PublicKeyAlgorithmTag.ECDH:
                {
                    ECDHPublicBcpgKey ecdhPub = (ECDHPublicBcpgKey)pubPk.Key;
                    var curveOid = ecdhPub.CurveOid;

                    // Legacy X25519
                    if (PgpUtilities.IsX25519(curveOid))
                    {
                        return PrivateKeyFactory.CreateKey(GetPrivateKeyInfo(EdECObjectIdentifiers.id_X25519,
                            Arrays.ReverseInPlace(BigIntegers.AsUnsignedByteArray(((ECSecretBcpgKey)privPk).X))));
                    }

                    // Legacy X448
                    if (PgpUtilities.IsX448(curveOid))
                    {
                        return PrivateKeyFactory.CreateKey(GetPrivateKeyInfo(EdECObjectIdentifiers.id_X448,
                            Arrays.ReverseInPlace(BigIntegers.AsUnsignedByteArray(((ECSecretBcpgKey)privPk).X))));
                    }

                    // NIST, Brainpool etc.
                    {
                        return ImplGetPrivateKeyEC("ECDH", ecdhPub, (ECSecretBcpgKey)privPk);
                    }
                }
                // Modern X25519
                case PublicKeyAlgorithmTag.X25519:
                {
                    return PrivateKeyFactory.CreateKey(GetPrivateKeyInfo(EdECObjectIdentifiers.id_X25519,
                        X25519SecretBcpgKey.Length, privPk.GetEncoded()));
                }
                // Modern X448
                case PublicKeyAlgorithmTag.X448:
                {
                    return PrivateKeyFactory.CreateKey(GetPrivateKeyInfo(EdECObjectIdentifiers.id_X448,
                        X448SecretBcpgKey.Length, privPk.GetEncoded()));
                }
                case PublicKeyAlgorithmTag.ECDsa:
                {
                    return ImplGetPrivateKeyEC("ECDSA", (ECDsaPublicBcpgKey)pubPk.Key, (ECSecretBcpgKey)privPk);
                }
                // Legacy EdDSA
                case PublicKeyAlgorithmTag.EdDsa_Legacy:
                {
                    EdDsaPublicBcpgKey eddsaK = (EdDsaPublicBcpgKey)pubPk.Key;
                    var curveOid = eddsaK.CurveOid;

                    // Legacy Ed25519
                    if (EdECObjectIdentifiers.id_Ed25519.Equals(curveOid) ||
                        GnuObjectIdentifiers.Ed25519.Equals(curveOid))
                    {
                        return ImplGetPrivateKeyPkcs8(EdECObjectIdentifiers.id_Ed25519, Ed25519.SecretKeySize, privPk);
                    }

                    // Legacy Ed448
                    if (EdECObjectIdentifiers.id_Ed448.Equals(curveOid))
                    {
                        return ImplGetPrivateKeyPkcs8(EdECObjectIdentifiers.id_Ed448, Ed448.SecretKeySize, privPk);
                    }

                    throw new ArgumentException("Invalid EdDSA public key packet", nameof(pubPk));
                }
                // Modern Ed22519
                case PublicKeyAlgorithmTag.Ed25519:
                {
                    return PrivateKeyFactory.CreateKey(GetPrivateKeyInfo(EdECObjectIdentifiers.id_Ed25519,
                        Ed25519SecretBcpgKey.Length, privPk.GetEncoded()));
                }
                // Modern Ed448
                case PublicKeyAlgorithmTag.Ed448:
                {
                    return PrivateKeyFactory.CreateKey(GetPrivateKeyInfo(EdECObjectIdentifiers.id_Ed448,
                        Ed448SecretBcpgKey.Length, privPk.GetEncoded()));
                }
                case PublicKeyAlgorithmTag.ElGamalEncrypt:
                case PublicKeyAlgorithmTag.ElGamalGeneral:
                {
                    ElGamalPublicBcpgKey elPub = (ElGamalPublicBcpgKey)pubPk.Key;
                    ElGamalSecretBcpgKey elPriv = (ElGamalSecretBcpgKey)privPk;
                    return new ElGamalPrivateKeyParameters(elPriv.X, new ElGamalParameters(elPub.P, elPub.G));
                }
                case PublicKeyAlgorithmTag.RsaEncrypt:
                case PublicKeyAlgorithmTag.RsaGeneral:
                case PublicKeyAlgorithmTag.RsaSign:
                {
                    RsaPublicBcpgKey rsaPub = (RsaPublicBcpgKey)pubPk.Key;
                    RsaSecretBcpgKey rsaPriv = (RsaSecretBcpgKey)privPk;
                    return new RsaPrivateCrtKeyParameters(rsaPriv.Modulus, rsaPub.PublicExponent,
                        rsaPriv.PrivateExponent, rsaPriv.PrimeP, rsaPriv.PrimeQ, rsaPriv.PrimeExponentP,
                        rsaPriv.PrimeExponentQ, rsaPriv.CrtCoefficient);
                }
                default:
                    throw new PgpException($"unknown public key algorithm encountered: {pubPk.Algorithm}");
                }
            }
            catch (Exception e) when (!(e is PgpException))
            {
                throw new PgpException("Exception constructing key", e);
            }
        }

        internal static AsymmetricKeyParameter GetPublicKey(PgpPublicKey pubKey) =>
            GetPublicKey(pubKey.PublicKeyPacket);

        internal static AsymmetricKeyParameter GetPublicKey(PublicKeyPacket publicKeyPacket)
        {
            try
            {
                var pubKey = publicKeyPacket.Key;

                switch (publicKeyPacket.Algorithm)
                {
                case PublicKeyAlgorithmTag.Dsa:
                {
                    DsaPublicBcpgKey dsaK = (DsaPublicBcpgKey)pubKey;
                    return new DsaPublicKeyParameters(dsaK.Y, new DsaParameters(dsaK.P, dsaK.Q, dsaK.G));
                }
                case PublicKeyAlgorithmTag.ECDH:
                {
                    ECDHPublicBcpgKey ecdhK = (ECDHPublicBcpgKey)pubKey;
                    var curveOid = ecdhK.CurveOid;

                    // Legacy X25519
                    if (PgpUtilities.IsX25519(curveOid))
                    {
                        byte[] pEnc = BigIntegers.AsUnsignedByteArray(1 + X25519.PointSize, ecdhK.EncodedPoint);
                        if (pEnc[0] != 0x40)
                            throw new ArgumentException("Invalid X25519 public key", nameof(publicKeyPacket));

                        return ImplGetPublicKeyX509(EdECObjectIdentifiers.id_X25519, pEnc, 1);
                    }

                    // Legacy X448
                    if (PgpUtilities.IsX448(curveOid))
                    {
                        byte[] pEnc = BigIntegers.AsUnsignedByteArray(1 + X448.PointSize, ecdhK.EncodedPoint);
                        if (pEnc[0] != 0x40)
                            throw new ArgumentException("Invalid X448 public key", nameof(publicKeyPacket));

                        return ImplGetPublicKeyX509(EdECObjectIdentifiers.id_X448, pEnc, 1);
                    }

                    // NIST, Brainpool etc.
                    {
                        return ImplGetPublicKeyEC("ECDH", ecdhK);
                    }
                }
                // Modern X25519
                case PublicKeyAlgorithmTag.X25519:
                {
                    return ImplGetPublicKeyX509((X25519PublicBcpgKey)pubKey, EdECObjectIdentifiers.id_X25519);
                }
                // Modern X448
                case PublicKeyAlgorithmTag.X448:
                {
                    return ImplGetPublicKeyX509((X448PublicBcpgKey)pubKey, EdECObjectIdentifiers.id_X448);
                }
                case PublicKeyAlgorithmTag.ECDsa:
                {
                    return ImplGetPublicKeyEC("ECDSA", (ECDsaPublicBcpgKey)pubKey);
                }
                // Legacy EdDSA
                case PublicKeyAlgorithmTag.EdDsa_Legacy:
                {
                    EdDsaPublicBcpgKey eddsaK = (EdDsaPublicBcpgKey)pubKey;
                    var curveOid = eddsaK.CurveOid;

                    // Legacy Ed25519
                    if (EdECObjectIdentifiers.id_Ed25519.Equals(curveOid) ||
                        GnuObjectIdentifiers.Ed25519.Equals(curveOid))
                    {
                        byte[] pEnc = BigIntegers.AsUnsignedByteArray(1 + Ed25519.PublicKeySize, eddsaK.EncodedPoint);
                        if (pEnc[0] != 0x40)
                            throw new ArgumentException("Invalid Ed25519 public key", nameof(publicKeyPacket));

                        return ImplGetPublicKeyX509(EdECObjectIdentifiers.id_Ed25519, pEnc, 1);
                    }

                    // Legacy Ed448
                    if (EdECObjectIdentifiers.id_Ed448.Equals(curveOid))
                    {
                        byte[] pEnc = BigIntegers.AsUnsignedByteArray(1 + Ed448.PublicKeySize, eddsaK.EncodedPoint);
                        if (pEnc[0] != 0x40)
                            throw new ArgumentException("Invalid Ed448 public key", nameof(publicKeyPacket));

                        return ImplGetPublicKeyX509(EdECObjectIdentifiers.id_Ed448, pEnc, 1);
                    }

                    throw new ArgumentException("Invalid EdDSA public key", nameof(publicKeyPacket));
                }
                // Modern Ed22519
                case PublicKeyAlgorithmTag.Ed25519:
                {
                    return ImplGetPublicKeyX509((Ed25519PublicBcpgKey)pubKey, EdECObjectIdentifiers.id_Ed25519);
                }
                // Modern Ed448
                case PublicKeyAlgorithmTag.Ed448:
                {
                    return ImplGetPublicKeyX509((Ed448PublicBcpgKey)pubKey, EdECObjectIdentifiers.id_Ed448);
                }
                case PublicKeyAlgorithmTag.ElGamalEncrypt:
                case PublicKeyAlgorithmTag.ElGamalGeneral:
                {
                    ElGamalPublicBcpgKey elK = (ElGamalPublicBcpgKey)pubKey;
                    return new ElGamalPublicKeyParameters(elK.Y, new ElGamalParameters(elK.P, elK.G));
                }
                case PublicKeyAlgorithmTag.RsaEncrypt:
                case PublicKeyAlgorithmTag.RsaGeneral:
                case PublicKeyAlgorithmTag.RsaSign:
                {
                    RsaPublicBcpgKey rsaK = (RsaPublicBcpgKey)pubKey;
                    return new RsaKeyParameters(isPrivate: false, rsaK.Modulus, rsaK.PublicExponent);
                }
                default:
                    throw new PgpException("unknown public key algorithm encountered: " + publicKeyPacket.Algorithm);
                }
            }
            catch (Exception e) when (!(e is PgpException))
            {
                throw new PgpException("exception constructing public key", e);
            }
        }

        internal static BcpgKeyObject GetPrivateBcpgKey(PublicKeyPacket pubKey, AsymmetricKeyParameter privKey)
        {
            switch (pubKey.Algorithm)
            {
            case PublicKeyAlgorithmTag.Dsa:
            {
                DsaPrivateKeyParameters dsK = (DsaPrivateKeyParameters)privKey;
                return new DsaSecretBcpgKey(dsK.X);
            }
            case PublicKeyAlgorithmTag.ECDH:
            {
                // Legacy X25519
                if (privKey is X25519PrivateKeyParameters x25519PrivateKey)
                {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                    return new ECSecretBcpgKey(new BigInteger(1, x25519PrivateKey.DataSpan, bigEndian: false));
#else
                    return new ECSecretBcpgKey(new BigInteger(1, x25519PrivateKey.GetEncoded(), bigEndian: false));
#endif
                }

                // Legacy X448
                if (privKey is X448PrivateKeyParameters x448PrivateKey)
                {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                    return new ECSecretBcpgKey(new BigInteger(1, x448PrivateKey.DataSpan, bigEndian: false));
#else
                    return new ECSecretBcpgKey(new BigInteger(1, x448PrivateKey.GetEncoded(), bigEndian: false));
#endif
                }

                // NIST, Brainpool etc.
                {
                    ECPrivateKeyParameters ecK = (ECPrivateKeyParameters)privKey;
                    return new ECSecretBcpgKey(ecK.D);
                }
            }
            // Modern X25519
            case PublicKeyAlgorithmTag.X25519:
            {
                return new X25519SecretBcpgKey(((X25519PrivateKeyParameters)privKey).GetEncoded());
            }
            // Modern X448
            case PublicKeyAlgorithmTag.X448:
            {
                return new X448SecretBcpgKey(((X448PrivateKeyParameters)privKey).GetEncoded());
            }
            case PublicKeyAlgorithmTag.ECDsa:
            {
                ECPrivateKeyParameters ecK = (ECPrivateKeyParameters)privKey;
                return new ECSecretBcpgKey(ecK.D);
            }
            // Legacy EdDSA
            case PublicKeyAlgorithmTag.EdDsa_Legacy:
            {
                // Legacy Ed25519
                if (privKey is Ed25519PrivateKeyParameters ed25519PrivateKey)
                {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                    return new EdSecretBcpgKey(new BigInteger(1, ed25519PrivateKey.DataSpan));
#else
                    return new EdSecretBcpgKey(new BigInteger(1, ed25519PrivateKey.GetEncoded()));
#endif
                }

                // Legacy Ed448
                if (privKey is Ed448PrivateKeyParameters ed448PrivateKey)
                {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                    return new EdSecretBcpgKey(new BigInteger(1, ed448PrivateKey.DataSpan));
#else
                    return new EdSecretBcpgKey(new BigInteger(1, ed448PrivateKey.GetEncoded()));
#endif
                }

                throw new PgpException($"Unknown Legacy EdDSA private key type: {Platform.GetTypeName(privKey)}");
            }
            // Modern Ed22519
            case PublicKeyAlgorithmTag.Ed25519:
            {
                return new Ed25519SecretBcpgKey(((Ed25519PrivateKeyParameters)privKey).GetEncoded());
            }
            // Modern Ed448
            case PublicKeyAlgorithmTag.Ed448:
            {
                return new Ed448SecretBcpgKey(((Ed448PrivateKeyParameters)privKey).GetEncoded());
            }
            case PublicKeyAlgorithmTag.ElGamalEncrypt:
            case PublicKeyAlgorithmTag.ElGamalGeneral:
            {
                ElGamalPrivateKeyParameters esK = (ElGamalPrivateKeyParameters)privKey;
                return new ElGamalSecretBcpgKey(esK.X);
            }
            case PublicKeyAlgorithmTag.RsaEncrypt:
            case PublicKeyAlgorithmTag.RsaGeneral:
            case PublicKeyAlgorithmTag.RsaSign:
            {
                RsaPrivateCrtKeyParameters rsK = (RsaPrivateCrtKeyParameters)privKey;
                return new RsaSecretBcpgKey(rsK.Exponent, rsK.P, rsK.Q);
            }

            default:
                throw new PgpException("unknown public key algorithm encountered: " + pubKey.Algorithm);
            }
        }

        // TODO Support IPgpAlgorithmParameters parameter
        internal static BcpgKeyObject GetPublicBcpgKey(PublicKeyAlgorithmTag algorithm, AsymmetricKeyParameter pubKey)
        {
            switch (algorithm)
            {
            case PublicKeyAlgorithmTag.RsaGeneral:
            case PublicKeyAlgorithmTag.RsaEncrypt:
            case PublicKeyAlgorithmTag.RsaSign:
            {
                RsaKeyParameters rK = (RsaKeyParameters)pubKey;
                return new RsaPublicBcpgKey(rK.Modulus, rK.Exponent);
            }
            case PublicKeyAlgorithmTag.Dsa:
            {
                DsaPublicKeyParameters dK = (DsaPublicKeyParameters)pubKey;
                DsaParameters dP = dK.Parameters;
                return new DsaPublicBcpgKey(dP.P, dP.Q, dP.G, dK.Y);
            }
            case PublicKeyAlgorithmTag.ElGamalEncrypt:
            case PublicKeyAlgorithmTag.ElGamalGeneral:
            {
                ElGamalPublicKeyParameters eK = (ElGamalPublicKeyParameters)pubKey;
                ElGamalParameters eS = eK.Parameters;
                return new ElGamalPublicBcpgKey(eS.P, eS.G, eK.Y);
            }
            case PublicKeyAlgorithmTag.ECDH:
            {
                // Legacy X25519
                if (pubKey is X25519PublicKeyParameters x25519PublicKey)
                {
                    byte[] pointEnc = new byte[1 + X25519PublicKeyParameters.KeySize];
                    pointEnc[0] = 0x40;
                    x25519PublicKey.Encode(pointEnc, 1);

                    PgpKdfParameters kdfParams = ImplGetKdfParameters(CryptlibObjectIdentifiers.curvey25519);

                    return new ECDHPublicBcpgKey(CryptlibObjectIdentifiers.curvey25519, new BigInteger(1, pointEnc),
                        kdfParams.HashAlgorithm, kdfParams.SymmetricWrapAlgorithm);
                }

                // Legacy X448
                if (pubKey is X448PublicKeyParameters x448PublicKey)
                {
                    byte[] pointEnc = new byte[1 + X448PublicKeyParameters.KeySize];
                    pointEnc[0] = 0x40;
                    x448PublicKey.Encode(pointEnc, 1);

                    PgpKdfParameters kdfParams = ImplGetKdfParameters(EdECObjectIdentifiers.id_X448);

                    return new ECDHPublicBcpgKey(EdECObjectIdentifiers.id_X448, new BigInteger(1, pointEnc),
                        kdfParams.HashAlgorithm, kdfParams.SymmetricWrapAlgorithm);
                }

                // NIST, Brainpool etc.
                {
                    ECPublicKeyParameters ecK = (ECPublicKeyParameters)pubKey;
                    DerObjectIdentifier curveOid = ecK.PublicKeyParamSet;
                    PgpKdfParameters kdfParams = ImplGetKdfParameters(curveOid);

                    return new ECDHPublicBcpgKey(curveOid, ecK.Q, kdfParams.HashAlgorithm,
                        kdfParams.SymmetricWrapAlgorithm);
                }
            }
            case PublicKeyAlgorithmTag.ECDsa:
            {
                ECPublicKeyParameters ecK = (ECPublicKeyParameters)pubKey;
                return new ECDsaPublicBcpgKey(ecK.PublicKeyParamSet, ecK.Q);
            }
            // Legacy EdDSA
            case PublicKeyAlgorithmTag.EdDsa_Legacy:
            {
                // Legacy Ed25519
                if (pubKey is Ed25519PublicKeyParameters ed25519PublicKey)
                {
                    byte[] pointEnc = new byte[1 + Ed25519PublicKeyParameters.KeySize];
                    pointEnc[0] = 0x40;
                    ed25519PublicKey.Encode(pointEnc, 1);
                    return new EdDsaPublicBcpgKey(GnuObjectIdentifiers.Ed25519, new BigInteger(1, pointEnc));
                }

                // Legacy Ed448
                if (pubKey is Ed448PublicKeyParameters ed448PublicKey)
                {
                    byte[] pointEnc = new byte[1 + Ed448PublicKeyParameters.KeySize];
                    pointEnc[0] = 0x40;
                    ed448PublicKey.Encode(pointEnc, 1);
                    return new EdDsaPublicBcpgKey(EdECObjectIdentifiers.id_Ed448, new BigInteger(1, pointEnc));
                }

                throw new PgpException($"Unknown Legacy EdDSA public key type: {Platform.GetTypeName(pubKey)}");
            }
            // Modern Ed22519
            case PublicKeyAlgorithmTag.Ed25519:
            {
                byte[] pointEnc = new byte[Ed25519PublicKeyParameters.KeySize];
                ((Ed25519PublicKeyParameters)pubKey).Encode(pointEnc, 0);
                return new Ed25519PublicBcpgKey(pointEnc);
            }
            // Modern Ed448
            case PublicKeyAlgorithmTag.Ed448:
            {
                byte[] pointEnc = new byte[Ed448PublicKeyParameters.KeySize];
                ((Ed448PublicKeyParameters)pubKey).Encode(pointEnc, 0);
                return new Ed448PublicBcpgKey(pointEnc);
            }
            // Modern X25519
            case PublicKeyAlgorithmTag.X25519:
            {
                byte[] pointEnc = new byte[X25519PublicKeyParameters.KeySize];
                ((X25519PublicKeyParameters)pubKey).Encode(pointEnc, 0);
                return new X25519PublicBcpgKey(pointEnc);
            }
            // Modern X448
            case PublicKeyAlgorithmTag.X448:
            {
                byte[] pointEnc = new byte[X448PublicKeyParameters.KeySize];
                ((X448PublicKeyParameters)pubKey).Encode(pointEnc, 0);
                return new X448PublicBcpgKey(pointEnc);
            }
            default:
                throw new PgpException($"unknown public key algorithm encountered: {algorithm}");
            }
        }

        private static PgpKdfParameters ImplGetKdfParameters(DerObjectIdentifier curveOid)
        {
            if (PgpUtilities.IsX25519(curveOid) ||
                SecObjectIdentifiers.SecP256r1.Equals(curveOid) ||
                SecObjectIdentifiers.SecP256k1.Equals(curveOid) ||
                TeleTrusTObjectIdentifiers.BrainpoolP256R1.Equals(curveOid))
            {
                return DefaultKdfParameters128;
            }

            if (SecObjectIdentifiers.SecP384r1.Equals(curveOid) ||
                TeleTrusTObjectIdentifiers.BrainpoolP384R1.Equals(curveOid))
            {
                return DefaultKdfParameters192;
            }

            if (PgpUtilities.IsX448(curveOid) ||
                SecObjectIdentifiers.SecP521r1.Equals(curveOid) ||
                TeleTrusTObjectIdentifiers.BrainpoolP512R1.Equals(curveOid))
            {
                return DefaultKdfParameters256;
            }

            throw new ArgumentException($"unknown curve: {curveOid}", nameof(curveOid));
        }

        private static AsymmetricKeyParameter ImplGetPublicKeyX509(OctetArrayBcpgKey eddsaK,
            DerObjectIdentifier algorithm)
        {
            return PublicKeyFactory.CreateKey(new SubjectPublicKeyInfo(new AlgorithmIdentifier(algorithm),
                eddsaK.GetKey()));
        }

        private static AsymmetricKeyParameter ImplGetPublicKeyX509(DerObjectIdentifier algorithm, byte[] pEnc,
            int pEncOff)
        {
            return PublicKeyFactory.CreateKey(new SubjectPublicKeyInfo(new AlgorithmIdentifier(algorithm),
                Arrays.CopyOfRange(pEnc, pEncOff, pEnc.Length)));
        }

        private static ECNamedDomainParameters ImplGetParametersEC(ECPublicBcpgKey ecPub) =>
            ECNamedDomainParameters.LookupOid(ecPub.CurveOid);

        private static AsymmetricKeyParameter ImplGetPrivateKeyEC(string algorithm, ECPublicBcpgKey ecPub,
            ECSecretBcpgKey ecPriv)
        {
            ECNamedDomainParameters parameters = ImplGetParametersEC(ecPub);
            return new ECPrivateKeyParameters(algorithm, ecPriv.X, parameters);
        }

        private static AsymmetricKeyParameter ImplGetPrivateKeyPkcs8(DerObjectIdentifier algorithm, int keySize,
            IBcpgKey privPk)
        {
            return PrivateKeyFactory.CreateKey(
                GetPrivateKeyInfo(algorithm, BigIntegers.AsUnsignedByteArray(keySize, ((EdSecretBcpgKey)privPk).X)));
        }

        private static AsymmetricKeyParameter ImplGetPublicKeyEC(string algorithm, ECPublicBcpgKey ecPub)
        {
            ECNamedDomainParameters parameters = ImplGetParametersEC(ecPub);
            ECPoint pubPoint = PgpUtilities.DecodePoint(ecPub.EncodedPoint, parameters.Curve);
            return new ECPublicKeyParameters(algorithm, pubPoint, parameters);
        }

        private static PrivateKeyInfo GetPrivateKeyInfo(DerObjectIdentifier algorithm, int keySize, byte[] key) =>
            GetPrivateKeyInfo(algorithm, BigIntegers.AsUnsignedByteArray(keySize, new BigInteger(1, key)));

        private static PrivateKeyInfo GetPrivateKeyInfo(DerObjectIdentifier algorithm, byte[] key) =>
            new PrivateKeyInfo(new AlgorithmIdentifier(algorithm), DerOctetString.WithContents(key));
    }
}
