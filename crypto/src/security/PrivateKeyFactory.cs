using System;
using System.Collections.Generic;
using System.IO;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cryptlib;
using Org.BouncyCastle.Asn1.CryptoPro;
using Org.BouncyCastle.Asn1.EdEC;
using Org.BouncyCastle.Asn1.Gnu;
using Org.BouncyCastle.Asn1.Oiw;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Rosstandart;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.UA;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Kems.MLKem;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Security
{
    /// <summary>Factory for private keys, creating the appropriate key parameters from a PKCS#8 encoding.</summary>
    public static class PrivateKeyFactory
    {
        private delegate AsymmetricKeyParameter Converter(PrivateKeyInfo keyInfo);

        private static readonly Dictionary<DerObjectIdentifier, Converter> Converters =
            new Dictionary<DerObjectIdentifier, Converter>();

        static PrivateKeyFactory()
        {
            // TODO See RSAUtil.isRsaOid in Java build
            Converters.Add(PkcsObjectIdentifiers.RsaEncryption, RsaConverter);
            Converters.Add(X509ObjectIdentifiers.IdEARsa, RsaConverter);
            Converters.Add(PkcsObjectIdentifiers.IdRsassaPss, RsaConverter);
            Converters.Add(PkcsObjectIdentifiers.IdRsaesOaep, RsaConverter);

            // TODO? X9ObjectIdentifiers.DHPublicNumber
            Converters.Add(PkcsObjectIdentifiers.DhKeyAgreement, PkcsDHConverter);

            Converters.Add(OiwObjectIdentifiers.ElGamalAlgorithm, ElGamalConverter);

            Converters.Add(X9ObjectIdentifiers.IdDsa, DsaConverter);
            // TODO? OiwObjectIdentifiers.DsaWithSha1 (only because PublicKeyFactory has it)

            /*
             * TODO id-ecDH (SecObjectIdentifiers.ecdh) and/or id-ecMQV (SecObjectIdentifiers.ecmqv) could be supported
             * if we could properly restrict usage of the resulting key.
             */
            Converters.Add(X9ObjectIdentifiers.IdECPublicKey, ECConverter);

            Converters.Add(CryptoProObjectIdentifiers.GostR3410x2001, ECGost3410Converter);
            Converters.Add(RosstandartObjectIdentifiers.id_tc26_gost_3410_12_256, ECGost3410Converter);
            Converters.Add(RosstandartObjectIdentifiers.id_tc26_gost_3410_12_512, ECGost3410Converter);
            Converters.Add(RosstandartObjectIdentifiers.id_tc26_agreement_gost_3410_12_256, ECGost3410Converter);
            Converters.Add(RosstandartObjectIdentifiers.id_tc26_agreement_gost_3410_12_512, ECGost3410Converter);

            Converters.Add(CryptoProObjectIdentifiers.GostR3410x94, Gost3410Converter);

            Converters.Add(EdECObjectIdentifiers.id_X25519, X25519Converter);
            Converters.Add(CryptlibObjectIdentifiers.curvey25519, X25519Converter);
            Converters.Add(EdECObjectIdentifiers.id_X448, X448Converter);
            Converters.Add(EdECObjectIdentifiers.id_Ed25519, Ed25519Converter);
            Converters.Add(GnuObjectIdentifiers.Ed25519, Ed25519Converter);
            Converters.Add(EdECObjectIdentifiers.id_Ed448, Ed448Converter);

            foreach (var entry in MLDsaParameters.ByOid)
            {
                MLDsaParameters parameters = entry.Value;
                Converters.Add(entry.Key, keyInfo => MLDsaConverter(keyInfo, parameters));
            }
            foreach (var entry in CompositeMLDsaParameters.ByOid)
            {
                CompositeMLDsaParameters parameters = entry.Value;
                Converters.Add(entry.Key, keyInfo => CompositeMLDsaConverter(keyInfo, parameters));
            }
            foreach (var entry in MLKemParameters.ByOid)
            {
                MLKemParameters parameters = entry.Value;
                Converters.Add(entry.Key, keyInfo => MLKemConverter(keyInfo, parameters));
            }
            foreach (var entry in SlhDsaParameters.ByOid)
            {
                SlhDsaParameters parameters = entry.Value;
                Converters.Add(entry.Key, keyInfo => SlhDsaConverter(keyInfo, parameters));
            }

            Converters.Add(UAObjectIdentifiers.dstu4145be, keyInfo => Dstu4145Converter(keyInfo, bigEndian: true));
            Converters.Add(UAObjectIdentifiers.dstu4145le, keyInfo => Dstu4145Converter(keyInfo, bigEndian: false));
        }

        /// <summary>Create a private key from an encoded PrivateKeyInfo.</summary>
        /// <param name="privateKeyInfoData">The encoded PrivateKeyInfo.</param>
        public static AsymmetricKeyParameter CreateKey(byte[] privateKeyInfoData) =>
            CreateKey(PrivateKeyInfo.GetInstance(privateKeyInfoData));

        /// <summary>Create a private key from an encoded PrivateKeyInfo read from a stream.</summary>
        /// <param name="inStr">The stream to read from.</param>
        public static AsymmetricKeyParameter CreateKey(Stream inStr) =>
            CreateKey(PrivateKeyInfo.GetInstance(Asn1Object.FromStream(inStr)));

        /// <summary>Create a private key from a PrivateKeyInfo.</summary>
        /// <param name="keyInfo">The PrivateKeyInfo.</param>
        /// <exception cref="SecurityUtilityException">The key algorithm is not recognised.</exception>
        /// <exception cref="ArgumentException">The key data is invalid for its algorithm.</exception>
        public static AsymmetricKeyParameter CreateKey(PrivateKeyInfo keyInfo)
        {
            DerObjectIdentifier algOid = keyInfo.PrivateKeyAlgorithm.Algorithm;

            if (!Converters.TryGetValue(algOid, out var converter))
                throw new SecurityUtilityException("algorithm identifier in private key not recognised");

            return converter(keyInfo);
        }

        private static AsymmetricKeyParameter RsaConverter(PrivateKeyInfo keyInfo)
        {
            RsaPrivateKeyStructure keyStructure = RsaPrivateKeyStructure.GetInstance(keyInfo.ParsePrivateKey());

            return new RsaPrivateCrtKeyParameters(
                keyStructure.Modulus,
                keyStructure.PublicExponent,
                keyStructure.PrivateExponent,
                keyStructure.Prime1,
                keyStructure.Prime2,
                keyStructure.Exponent1,
                keyStructure.Exponent2,
                keyStructure.Coefficient);
        }

        private static AsymmetricKeyParameter PkcsDHConverter(PrivateKeyInfo keyInfo)
        {
            AlgorithmIdentifier algID = keyInfo.PrivateKeyAlgorithm;

            DHParameter para = DHParameter.GetInstance(algID.Parameters);
            DerInteger derX = (DerInteger)keyInfo.ParsePrivateKey();

            BigInteger lVal = para.L;
            int l = lVal == null ? 0 : lVal.IntValueExact;
            DHParameters dhParams = new DHParameters(para.P, para.G, null, l);

            return new DHPrivateKeyParameters(derX.Value, dhParams, algID.Algorithm);
        }

        private static AsymmetricKeyParameter ElGamalConverter(PrivateKeyInfo keyInfo)
        {
            ElGamalParameter para = ElGamalParameter.GetInstance(keyInfo.PrivateKeyAlgorithm.Parameters);
            DerInteger derX = (DerInteger)keyInfo.ParsePrivateKey();

            return new ElGamalPrivateKeyParameters(derX.Value, new ElGamalParameters(para.P, para.G));
        }

        private static AsymmetricKeyParameter DsaConverter(PrivateKeyInfo keyInfo)
        {
            DerInteger derX = (DerInteger)keyInfo.ParsePrivateKey();
            Asn1Encodable ae = keyInfo.PrivateKeyAlgorithm.Parameters;

            DsaParameters parameters = null;
            if (ae != null)
            {
                DsaParameter para = DsaParameter.GetInstance(ae.ToAsn1Object());
                parameters = new DsaParameters(para.P, para.Q, para.G);
            }

            return new DsaPrivateKeyParameters(derX.Value, parameters);
        }

        private static AsymmetricKeyParameter ECConverter(PrivateKeyInfo keyInfo)
        {
            /*
             * TODO Consistency checks in case parameters and/or public key are specified at both the
             * PrivateKeyInfo and ECPrivateKey levels?
             */
            ECPrivateKeyStructure ecPrivateKey = ECPrivateKeyStructure.GetInstance(keyInfo.ParsePrivateKey());
            X962Parameters parameters = X962Parameters.GetInstance(keyInfo.PrivateKeyAlgorithm.Parameters);
            ECDomainParameters domainParameters = ECDomainParameters.FromX962Parameters(parameters);
            return new ECPrivateKeyParameters("EC", ecPrivateKey.GetKey(), domainParameters);
        }

        private static AsymmetricKeyParameter ECGost3410Converter(PrivateKeyInfo keyInfo)
        {
            AlgorithmIdentifier algID = keyInfo.PrivateKeyAlgorithm;

            var ecGost3410Parameters = ECGost3410Utilities.CreateECGost3410Parameters(algID);

            BigInteger d;

            /*
             * TODO[ecgost3410] The raw and ASN.1 forms are ambiguous:
             * 1. If we check for raw first, then we might mistake a short ASN.1 encoding for raw.
             * 2. If we check for ASN.1 first, we might accidentally parse a raw key successfully.
             */
            int fieldSize = ECGost3410Utilities.GetFieldElementEncodingLength(ecGost3410Parameters);
            if ((fieldSize == 32 || fieldSize == 64) && keyInfo.PrivateKeyLength == fieldSize)
            {
                d = new BigInteger(1, keyInfo.PrivateKey.GetOctets(), bigEndian: false);
            }
            else
            {
                Asn1Object privateKey = keyInfo.ParsePrivateKey();

                if (DerInteger.GetOptional(privateKey) is DerInteger integer)
                {
                    d = integer.PositiveValue;
                }
                else if (Asn1OctetString.GetOptional(privateKey) is Asn1OctetString octetString)
                {
                    d = new BigInteger(1, octetString.GetOctets(), bigEndian: false);
                }
                else
                {
                    d = ECPrivateKeyStructure.GetInstance(privateKey).GetKey();
                }
            }

            string algorithm = ECGost3410Utilities.GetAlgorithmName(algID.Algorithm, ecGost3410Parameters);

            return new ECPrivateKeyParameters(algorithm, d, ecGost3410Parameters);
        }

        private static AsymmetricKeyParameter Gost3410Converter(PrivateKeyInfo keyInfo)
        {
            Gost3410PublicKeyAlgParameters gostParams = Gost3410PublicKeyAlgParameters.GetInstance(
                keyInfo.PrivateKeyAlgorithm.Parameters);

            Asn1Object privKey = keyInfo.ParsePrivateKey();
            BigInteger x;

            if (privKey is DerInteger)
            {
                x = DerInteger.GetInstance(privKey).PositiveValue;
            }
            else
            {
                x = new BigInteger(1, Asn1OctetString.GetInstance(privKey).GetOctets(), bigEndian: false);
            }

            return new Gost3410PrivateKeyParameters(x, gostParams.PublicKeyParamSet);
        }

        private static AsymmetricKeyParameter X25519Converter(PrivateKeyInfo keyInfo)
        {
            // Java 11 bug: exact length of X25519/X448 secret used in Java 11
            if (X25519PrivateKeyParameters.KeySize == keyInfo.PrivateKeyLength)
                return new X25519PrivateKeyParameters(keyInfo.PrivateKey.GetOctets());

            return new X25519PrivateKeyParameters(GetRawKey(keyInfo));
        }

        private static AsymmetricKeyParameter X448Converter(PrivateKeyInfo keyInfo)
        {
            // Java 11 bug: exact length of X25519/X448 secret used in Java 11
            if (X448PrivateKeyParameters.KeySize == keyInfo.PrivateKeyLength)
                return new X448PrivateKeyParameters(keyInfo.PrivateKey.GetOctets());

            return new X448PrivateKeyParameters(GetRawKey(keyInfo));
        }

        private static AsymmetricKeyParameter Ed25519Converter(PrivateKeyInfo keyInfo) =>
            new Ed25519PrivateKeyParameters(GetRawKey(keyInfo));

        private static AsymmetricKeyParameter Ed448Converter(PrivateKeyInfo keyInfo) =>
            new Ed448PrivateKeyParameters(GetRawKey(keyInfo));

        private static AsymmetricKeyParameter MLDsaConverter(PrivateKeyInfo keyInfo, MLDsaParameters parameters)
        {
            // NOTE: We ignore the publicKey field since the private key already includes the public key
            // TODO[pqc] Validate the public key if it is included?
            try
            {
                var privateKey = keyInfo.PrivateKey;
                int length = privateKey.GetOctetsLength();

                // TODO[api] Eventually remove legacy support for raw octets
                {
                    var parameterSet = parameters.ParameterSet;

                    if (length == parameterSet.SeedLength)
                        return MLDsaPrivateKeyParameters.FromSeed(parameters, seed: privateKey.GetOctets());

                    if (length == parameterSet.PrivateKeyLength)
                        return MLDsaPrivateKeyParameters.FromEncoding(parameters, encoding: privateKey.GetOctets());
                }

                var asn1Object = Asn1Object.FromByteArray(privateKey.GetOctets());

                if (asn1Object is Asn1TaggedObject taggedSeedOnly)
                {
                    // SeedOnly is a [CONTEXT 0] IMPLICIT OCTET STRING
                    if (taggedSeedOnly.HasContextTag(0))
                    {
                        var seed = Asn1OctetString.GetTagged(taggedSeedOnly, declaredExplicit: false).GetOctets();
                        return MLDsaPrivateKeyParameters.FromSeed(parameters, seed);
                    }
                }
                else if (asn1Object is Asn1OctetString encodingOnly)
                {
                    // EncodingOnly is an OCTET STRING
                    var encoding = encodingOnly.GetOctets();
                    return MLDsaPrivateKeyParameters.FromEncoding(parameters, encoding);
                }
                else if (asn1Object is Asn1Sequence seedAndEncoding)
                {
                    // SeedAndEncoding is a SEQUENCE containing a seed OCTET STRING and an encoding OCTET STRING
                    if (seedAndEncoding.Count == 2)
                    {
                        var seed = Asn1OctetString.GetInstance(seedAndEncoding[0]).GetOctets();
                        var encoding = Asn1OctetString.GetInstance(seedAndEncoding[1]).GetOctets();

                        var fromSeed = MLDsaPrivateKeyParameters.FromSeed(parameters, seed,
                            preferredFormat: MLDsaPrivateKeyParameters.Format.SeedAndEncoding);

                        /*
                         * RFC 9881 8.2. When receiving a private key that contains both the seed and the
                         * expandedKey, the recipient SHOULD perform a seed consistency check to ensure that the
                         * sender properly generated the private key. [..] If the check is done and the seed and the
                         * expandedKey are not consistent, the recipient MUST reject the private key as malformed.
                         */
                        if (!Arrays.FixedTimeEquals(fromSeed.GetEncoded(), encoding))
                            throw new ArgumentException("inconsistent " + parameters.Name + " private key");

                        return fromSeed;
                    }
                }
            }
            catch (Exception)
            {
                // Ignore
            }

            throw new ArgumentException("invalid " + parameters.Name + " private key");
        }

        private static AsymmetricKeyParameter CompositeMLDsaConverter(PrivateKeyInfo keyInfo,
            CompositeMLDsaParameters compositeMLDsaParameters)
        {
            // NOTE: We ignore the publicKey field since both components are recoverable from the private key
            return CompositeMLDsaPrivateKeyParameters.FromEncoding(compositeMLDsaParameters,
                keyInfo.PrivateKey.GetOctets());
        }

        private static AsymmetricKeyParameter MLKemConverter(PrivateKeyInfo keyInfo, MLKemParameters parameters)
        {
            // NOTE: We ignore the publicKey field since the private key already includes the public key
            // TODO[pqc] Validate the public key if it is included?
            try
            {
                var privateKey = keyInfo.PrivateKey;
                int length = privateKey.GetOctetsLength();

                // TODO[api] Eventually remove legacy support for raw octets
                {
                    if (length == MLKemEngine.SeedBytes)
                        return MLKemPrivateKeyParameters.FromSeed(parameters, seed: privateKey.GetOctets());

                    if (length == parameters.ParameterSet.Engine.SecretKeyBytes)
                        return MLKemPrivateKeyParameters.FromEncoding(parameters, encoding: privateKey.GetOctets());
                }

                var asn1Object = Asn1Object.FromByteArray(privateKey.GetOctets());

                if (asn1Object is Asn1TaggedObject taggedSeedOnly)
                {
                    // SeedOnly is a [CONTEXT 0] IMPLICIT OCTET STRING
                    if (taggedSeedOnly.HasContextTag(0))
                    {
                        var seed = Asn1OctetString.GetTagged(taggedSeedOnly, declaredExplicit: false).GetOctets();
                        return MLKemPrivateKeyParameters.FromSeed(parameters, seed);
                    }
                }
                else if (asn1Object is Asn1OctetString encodingOnly)
                {
                    // EncodingOnly is an OCTET STRING
                    var encoding = encodingOnly.GetOctets();
                    return MLKemPrivateKeyParameters.FromEncoding(parameters, encoding);
                }
                else if (asn1Object is Asn1Sequence seedAndEncoding)
                {
                    // SeedAndEncoding is a SEQUENCE containing a seed OCTET STRING and an encoding OCTET STRING
                    if (seedAndEncoding.Count == 2)
                    {
                        var seed = Asn1OctetString.GetInstance(seedAndEncoding[0]).GetOctets();
                        var encoding = Asn1OctetString.GetInstance(seedAndEncoding[1]).GetOctets();

                        var fromSeed = MLKemPrivateKeyParameters.FromSeed(parameters, seed,
                            preferredFormat: MLKemPrivateKeyParameters.Format.SeedAndEncoding);

                        if (!Arrays.FixedTimeEquals(fromSeed.GetEncoded(), encoding))
                            throw new ArgumentException("inconsistent " + parameters.Name + " private key");

                        return fromSeed;
                    }
                }
            }
            catch (Exception)
            {
                // Ignore
            }

            throw new ArgumentException("invalid " + parameters.Name + " private key");
        }

        private static AsymmetricKeyParameter SlhDsaConverter(PrivateKeyInfo keyInfo, SlhDsaParameters parameters)
        {
            // NOTE: We ignore the publicKey field since the private key already includes the public key
            // TODO[pqc] Validate the public key if it is included?
            try
            {
                int privateKeyLength = parameters.ParameterSet.PrivateKeyLength;

                var privateKey = keyInfo.PrivateKey;
                int octetsLength = privateKey.GetOctetsLength();

                if (octetsLength == privateKeyLength)
                {
                    var encoding = privateKey.GetOctets();
                    return SlhDsaPrivateKeyParameters.FromEncoding(parameters, encoding);
                }

                // TODO[api] Eventually remove legacy support for OCTET STRING encoding
                if (octetsLength > privateKeyLength)
                {
                    var asn1Object = Asn1Object.FromByteArray(privateKey.GetOctets());

                    if (asn1Object is Asn1OctetString octetString)
                    {
                        var encoding = octetString.GetOctets();
                        return SlhDsaPrivateKeyParameters.FromEncoding(parameters, encoding);
                    }
                }
            }
            catch (Exception)
            {
                // Ignore
            }

            throw new ArgumentException("invalid " + parameters.Name + " private key");
        }

        private static AsymmetricKeyParameter Dstu4145Converter(PrivateKeyInfo keyInfo, bool bigEndian)
        {
            Asn1Object paramsObject = keyInfo.PrivateKeyAlgorithm.Parameters?.ToAsn1Object()
                ?? throw new ArgumentException("missing algorithm parameters for DSTU 4145 private key");

            /*
             * bc-java's provider writes X9.62 parameters here (a bare curve OID, or explicit X9ECParameters), and
             * reads those as well as Dstu4145Params, so we accept all three. Unlike bc-java, a bare OID must name a
             * DSTU 4145 curve.
             */
            ECDomainParameters ecDomain;
            if (paramsObject is DerObjectIdentifier namedCurve)
            {
                ecDomain = Dstu4145Utilities.GetNamedDomainParameters(namedCurve);
            }
            else if (paramsObject is Asn1Sequence seq && seq.Count > 0 && seq[0] is DerInteger)
            {
                // X9ECParameters starts with a version INTEGER; Dstu4145Params never does
                ecDomain = ECDomainParameters.FromX9ECParameters(X9ECParameters.GetInstance(seq));
                Dstu4145Utilities.CheckBinaryCurve(ecDomain.Curve);
            }
            else
            {
                Dstu4145Params dstuParams = Dstu4145Params.GetInstance(paramsObject);
                ecDomain = Dstu4145Utilities.CreateDomainParameters(dstuParams, bigEndian);
            }

            Asn1Object privateKey = keyInfo.ParsePrivateKey();

            BigInteger d = DerInteger.GetOptional(privateKey) is DerInteger integer
                ? integer.Value
                : ECPrivateKeyStructure.GetInstance(privateKey).GetKey();

            return new ECPrivateKeyParameters(d, ecDomain);
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static ReadOnlySpan<byte> GetRawKey(PrivateKeyInfo keyInfo)
        {
            return Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctetsSpan();
        }
#else
        private static byte[] GetRawKey(PrivateKeyInfo keyInfo)
        {
            return Asn1OctetString.GetInstance(keyInfo.ParsePrivateKey()).GetOctets();
        }
#endif

        /// <summary>Decrypt and create a private key from an EncryptedPrivateKeyInfo.</summary>
        /// <param name="passPhrase">The password.</param>
        /// <param name="encInfo">The encrypted private key info.</param>
        public static AsymmetricKeyParameter DecryptKey(char[] passPhrase, EncryptedPrivateKeyInfo encInfo) =>
            CreateKey(PrivateKeyInfoFactory.CreatePrivateKeyInfo(passPhrase, encInfo));

        /// <summary>Decrypt and create a private key from an encoded EncryptedPrivateKeyInfo.</summary>
        /// <param name="passPhrase">The password.</param>
        /// <param name="encryptedPrivateKeyInfoData">The encoded encrypted private key info.</param>
        public static AsymmetricKeyParameter DecryptKey(char[] passPhrase, byte[] encryptedPrivateKeyInfoData) =>
            DecryptKey(passPhrase, EncryptedPrivateKeyInfo.GetInstance(encryptedPrivateKeyInfoData));

        /// <summary>Decrypt and create a private key from an encoded EncryptedPrivateKeyInfo read from a stream.
        /// </summary>
        /// <param name="passPhrase">The password.</param>
        /// <param name="encryptedPrivateKeyInfoStream">The stream to read from.</param>
        public static AsymmetricKeyParameter DecryptKey(char[] passPhrase, Stream encryptedPrivateKeyInfoStream)
        {
            return DecryptKey(passPhrase,
                EncryptedPrivateKeyInfo.GetInstance(Asn1Object.FromStream(encryptedPrivateKeyInfoStream)));
        }

        /// <summary>Encrypt a private key with a password-based encryption algorithm.</summary>
        /// <param name="algorithm">The object identifier of the algorithm.</param>
        /// <param name="passPhrase">The password.</param>
        /// <param name="salt">The salt.</param>
        /// <param name="iterationCount">The iteration count.</param>
        /// <param name="key">The private key.</param>
        /// <returns>The encoded EncryptedPrivateKeyInfo.</returns>
        public static byte[] EncryptKey(
            DerObjectIdentifier algorithm,
            char[] passPhrase,
            byte[] salt,
            int iterationCount,
            AsymmetricKeyParameter key)
        {
            return EncryptedPrivateKeyInfoFactory.CreateEncryptedPrivateKeyInfo(
                algorithm, passPhrase, salt, iterationCount, key).GetEncoded();
        }

        /// <summary>Encrypt a private key with a password-based encryption algorithm.</summary>
        /// <param name="algorithm">The name or object identifier (as a string) of the algorithm.</param>
        /// <param name="passPhrase">The password.</param>
        /// <param name="salt">The salt.</param>
        /// <param name="iterationCount">The iteration count.</param>
        /// <param name="key">The private key.</param>
        /// <returns>The encoded EncryptedPrivateKeyInfo.</returns>
        public static byte[] EncryptKey(
            string algorithm,
            char[] passPhrase,
            byte[] salt,
            int iterationCount,
            AsymmetricKeyParameter key)
        {
            return EncryptedPrivateKeyInfoFactory.CreateEncryptedPrivateKeyInfo(
                algorithm, passPhrase, salt, iterationCount, key).GetEncoded();
        }
    }
}
