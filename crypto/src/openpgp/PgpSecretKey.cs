using System;
using System.Collections.Generic;
using System.IO;

using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    /// <summary>General class to handle a PGP secret key object.</summary>
    public class PgpSecretKey
        : PgpObject
    {
        private readonly SecretKeyPacket secret;
        private readonly PgpPublicKey pub;

        internal PgpSecretKey(SecretKeyPacket secret, PgpPublicKey pub)
        {
            this.secret = secret;
            this.pub = pub;
        }

        // TODO[api] Rename 'isMasterKey' to 'isPrimaryKey'
        internal PgpSecretKey(PgpPrivateKey privKey, PgpPublicKey pubKey, SymmetricKeyAlgorithmTag encAlgorithm,
            byte[] rawPassPhrase, bool clearPassPhrase, bool useSha1, SecureRandom rand, bool isMasterKey)
        {
            this.pub = BuildPublicKey(isMasterKey, pubKey);
            this.secret = BuildSecretKeyPacket(isMasterKey, privKey, pubKey, encAlgorithm, rawPassPhrase,
                clearPassPhrase, useSha1, rand);
        }

        private static PgpPublicKey BuildPublicKey(bool isPrimaryKey, PgpPublicKey pubKey)
        {
            PublicKeyPacket pubPacket = pubKey.publicPk;

            // make sure we can actually do what's wanted
            if (isPrimaryKey && !(pubKey.IsEncryptionKey && pubPacket.Algorithm != PublicKeyAlgorithmTag.RsaGeneral))
            {
                PgpPublicKey primaryKey = new PgpPublicKey(pubKey);
                primaryKey.publicPk = new PublicKeyPacket(pubPacket.VersionByte, pubPacket.Algorithm,
                    pubPacket.GetTime(), pubPacket.Key);
                return primaryKey;
            }
            else
            {
                PgpPublicKey subKey = new PgpPublicKey(pubKey);
                subKey.publicPk = new PublicSubkeyPacket(pubPacket.VersionByte, pubPacket.Algorithm,
                    pubPacket.GetTime(), pubPacket.Key);
                return subKey;
            }
        }

        private static SecretKeyPacket BuildSecretKeyPacket(bool isPrimaryKey, PgpPrivateKey privKey,
            PgpPublicKey pubKey, SymmetricKeyAlgorithmTag encAlgorithm, byte[] rawPassPhrase, bool clearPassPhrase,
            bool useSha1, SecureRandom random)
        {
            BcpgKeyObject secKey = privKey.PrivateKeyPacket;

            if (secKey == null)
            {
                return GenerateSecretKeyPacket(isPrimaryKey, pubKey.publicPk, SymmetricKeyAlgorithmTag.Null,
                    Array.Empty<byte>());
            }

            try
            {
                byte[] keyData = BcpgOutputStream.GetEncoded(secKey);

                if (encAlgorithm != SymmetricKeyAlgorithmTag.Null)
                {
                    byte[] checksumData = Checksum(useSha1, keyData, keyData.Length);
                    keyData = Arrays.Concatenate(keyData, checksumData);

                    S2k s2k;
                    byte[] iv;

                    byte[] encData;
                    if (pubKey.Version >= 4)
                    {
                        encData = EncryptKeyDataV4(keyData, encAlgorithm, HashAlgorithmTag.Sha1, rawPassPhrase,
                            clearPassPhrase, random, out s2k, out iv);
                    }
                    else
                    {
                        encData = EncryptKeyDataV3(keyData, encAlgorithm, rawPassPhrase, clearPassPhrase, random,
                            out s2k, out iv);
                    }

                    // TODO[openpgp] AEAD
                    //if (keyEncryptor.getAeadAlgorithm() != 0)
                    //{
                    //    return GenerateSecretKeyPacket(isPrimaryKey, pubKey.publicPk, encAlgorithm,
                    //        keyEncryptor.getAeadAlgorithm(), SecretKeyPacket.UsageAead, s2k, iv, encData);
                    //}

                    int s2kUsage = useSha1 ? SecretKeyPacket.UsageSha1 : SecretKeyPacket.UsageChecksum;

                    return GenerateSecretKeyPacket(isPrimaryKey, pubKey.publicPk, encAlgorithm, s2kUsage, s2k, iv,
                        encData);
                }

                if (pubKey.Version != PublicKeyPacket.Version6)
                {
                    // NOTE: useSha1 forced to false for SymmetricKeyAlgorithmTag.Null
                    byte[] checksumData = Checksum(useSha1: false, keyData, keyData.Length);
                    keyData = Arrays.Concatenate(keyData, checksumData);
                }

                return GenerateSecretKeyPacket(isPrimaryKey, pubKey.publicPk, encAlgorithm, keyData);
            }
            catch (Exception e) when (!(e is PgpException))
            {
                throw new PgpException("Exception encrypting key", e);
            }
        }

        private static SecretKeyPacket GenerateSecretKeyPacket(bool isPrimaryKey, PublicKeyPacket pubKey,
            SymmetricKeyAlgorithmTag encAlgorithm, byte[] secKeyData)
        {
            if (isPrimaryKey)
            {
                return new SecretKeyPacket(pubKey, encAlgorithm, null, null, secKeyData);
            }
            else
            {
                return new SecretSubkeyPacket(pubKey, encAlgorithm, null, null, secKeyData);
            }
        }

        private static SecretKeyPacket GenerateSecretKeyPacket(bool isPrimaryKey, PublicKeyPacket pubKey,
            SymmetricKeyAlgorithmTag encAlgorithm, int s2kUsage, S2k s2k, byte[] iv, byte[] secKeyData)
        {
            if (isPrimaryKey)
            {
                return new SecretKeyPacket(pubKey, encAlgorithm, s2kUsage, s2k, iv, secKeyData);
            }
            else
            {
                return new SecretSubkeyPacket(pubKey, encAlgorithm, s2kUsage, s2k, iv, secKeyData);
            }
        }

        // TODO[openpgp] AEAD
        //private static SecretKeyPacket GenerateSecretKeyPacket(bool isPrimaryKey, PublicKeyPacket pubKey,
        //    SymmetricKeyAlgorithmTag encAlgorithm, AeadAlgorithmTag aeadAlgorithm, int s2kUsage, S2k s2k, byte[] iv,
        //    byte[] secKeyData)
        //{
        //    if (isPrimaryKey)
        //    {
        //        return new SecretKeyPacket(pubKey, encAlgorithm, aeadAlgorithm, s2kUsage, s2k, iv, secKeyData);
        //    }
        //    else
        //    {
        //        return new SecretSubkeyPacket(pubKey, encAlgorithm, aeadAlgorithm, s2kUsage, s2k, iv, secKeyData);
        //    }
        //}

        /// <remarks>
        /// Conversion of the passphrase characters to bytes is performed using Convert.ToByte(), which is
        /// the historical behaviour of the library (1.7 and earlier).
        /// </remarks>
        public PgpSecretKey(int certificationLevel, PgpKeyPair keyPair, string id,
            SymmetricKeyAlgorithmTag encAlgorithm, char[] passPhrase, bool useSha1,
            PgpSignatureSubpacketVector hashedPackets, PgpSignatureSubpacketVector unhashedPackets,
            SecureRandom rand)
            : this(certificationLevel, keyPair, id, encAlgorithm, false, passPhrase, useSha1, hashedPackets, unhashedPackets, rand)
        {
        }

        /// <remarks>
        /// If utf8PassPhrase is true, conversion of the passphrase to bytes uses UTF8, otherwise the conversion
        /// is performed using Convert.ToByte(), which is the historical behaviour of the library (1.7 and earlier).
        /// </remarks>
        public PgpSecretKey(int certificationLevel, PgpKeyPair keyPair, string id,
            SymmetricKeyAlgorithmTag encAlgorithm, bool utf8PassPhrase, char[] passPhrase, bool useSha1,
            PgpSignatureSubpacketVector hashedPackets, PgpSignatureSubpacketVector unhashedPackets, SecureRandom rand)
            : this(certificationLevel, keyPair, id, encAlgorithm,
                PgpUtilities.EncodePassPhrase(passPhrase, utf8PassPhrase), true, useSha1, hashedPackets,
                unhashedPackets, rand)
        {
        }

        /// <remarks>
        /// Allows the caller to handle the encoding of the passphrase to bytes.
        /// </remarks>
        public PgpSecretKey(int certificationLevel, PgpKeyPair keyPair, string id,
            SymmetricKeyAlgorithmTag encAlgorithm, byte[] rawPassPhrase, bool useSha1,
            PgpSignatureSubpacketVector hashedPackets, PgpSignatureSubpacketVector unhashedPackets, SecureRandom rand)
            : this(certificationLevel, keyPair, id, encAlgorithm, rawPassPhrase, false, useSha1, hashedPackets,
                unhashedPackets, rand)
        {
        }

        internal PgpSecretKey(int certificationLevel, PgpKeyPair keyPair, string id,
            SymmetricKeyAlgorithmTag encAlgorithm, byte[] rawPassPhrase, bool clearPassPhrase, bool useSha1,
            PgpSignatureSubpacketVector hashedPackets, PgpSignatureSubpacketVector unhashedPackets, SecureRandom rand)
            : this(keyPair.PrivateKey,
                CertifiedPublicKey(certificationLevel, keyPair, id, hashedPackets, unhashedPackets), encAlgorithm,
                rawPassPhrase, clearPassPhrase, useSha1, rand, true)
        {
        }

        /// <remarks>
        /// Conversion of the passphrase characters to bytes is performed using Convert.ToByte(), which is
        /// the historical behaviour of the library (1.7 and earlier).
        /// </remarks>
        public PgpSecretKey(int certificationLevel, PgpKeyPair keyPair, string id,
            SymmetricKeyAlgorithmTag encAlgorithm, HashAlgorithmTag hashAlgorithm, char[] passPhrase,
            bool useSha1, PgpSignatureSubpacketVector hashedPackets, PgpSignatureSubpacketVector unhashedPackets,
            SecureRandom rand)
            : this(certificationLevel, keyPair, id, encAlgorithm, hashAlgorithm, false, passPhrase, useSha1,
                hashedPackets, unhashedPackets, rand)
        {
        }

        /// <remarks>
        /// If utf8PassPhrase is true, conversion of the passphrase to bytes uses UTF8, otherwise
        /// the conversion is performed using Convert.ToByte(), which is the historical behaviour of the library (1.7
        /// and earlier).
        /// </remarks>
        public PgpSecretKey(int certificationLevel, PgpKeyPair keyPair, string id,
            SymmetricKeyAlgorithmTag encAlgorithm, HashAlgorithmTag hashAlgorithm, bool utf8PassPhrase,
            char[] passPhrase, bool useSha1, PgpSignatureSubpacketVector hashedPackets,
            PgpSignatureSubpacketVector unhashedPackets, SecureRandom rand)
            : this(certificationLevel, keyPair, id, encAlgorithm, hashAlgorithm,
                PgpUtilities.EncodePassPhrase(passPhrase, utf8PassPhrase), true, useSha1, hashedPackets,
                unhashedPackets, rand)
        {
        }

        /// <remarks>
        /// Allows the caller to handle the encoding of the passphrase to bytes.
        /// </remarks>
        public PgpSecretKey(int certificationLevel, PgpKeyPair keyPair, string id,
            SymmetricKeyAlgorithmTag encAlgorithm, HashAlgorithmTag hashAlgorithm, byte[] rawPassPhrase,
            bool useSha1, PgpSignatureSubpacketVector hashedPackets, PgpSignatureSubpacketVector unhashedPackets,
            SecureRandom rand)
            : this(certificationLevel, keyPair, id, encAlgorithm, hashAlgorithm, rawPassPhrase, false, useSha1,
                hashedPackets, unhashedPackets, rand)
        {
        }

        internal PgpSecretKey(int certificationLevel, PgpKeyPair keyPair, string id,
            SymmetricKeyAlgorithmTag encAlgorithm, HashAlgorithmTag hashAlgorithm, byte[] rawPassPhrase,
            bool clearPassPhrase, bool useSha1, PgpSignatureSubpacketVector hashedPackets,
            PgpSignatureSubpacketVector unhashedPackets, SecureRandom rand)
            : this(keyPair.PrivateKey,
                CertifiedPublicKey(certificationLevel, keyPair, id, hashedPackets, unhashedPackets, hashAlgorithm),
                encAlgorithm, rawPassPhrase, clearPassPhrase, useSha1, rand, true)
        {
        }

        private static PgpPublicKey CertifiedPublicKey(int certificationLevel, PgpKeyPair keyPair, string id,
            PgpSignatureSubpacketVector hashedPackets, PgpSignatureSubpacketVector unhashedPackets)
        {
            PgpSignatureGenerator sGen;
            try
            {
                sGen = new PgpSignatureGenerator(keyPair.PublicKey.Algorithm, HashAlgorithmTag.Sha1);
            }
            catch (Exception e)
            {
                throw new PgpException("Creating signature generator: " + e.Message, e);
            }

            //
            // Generate the certification
            //
            sGen.InitSign(certificationLevel, keyPair.PrivateKey);

            sGen.SetHashedSubpackets(hashedPackets);
            sGen.SetUnhashedSubpackets(unhashedPackets);

            try
            {
                PgpSignature certification = sGen.GenerateCertification(id, keyPair.PublicKey);
                return PgpPublicKey.AddCertification(keyPair.PublicKey, id, certification);
            }
            catch (Exception e)
            {
                throw new PgpException("Exception doing certification: " + e.Message, e);
            }
        }

        private static PgpPublicKey CertifiedPublicKey(int certificationLevel, PgpKeyPair keyPair, string id,
            PgpSignatureSubpacketVector hashedPackets, PgpSignatureSubpacketVector unhashedPackets,
            HashAlgorithmTag hashAlgorithm)
        {
            PgpSignatureGenerator sGen;
            try
            {
                sGen = new PgpSignatureGenerator(keyPair.PublicKey.Algorithm, hashAlgorithm);
            }
            catch (Exception e)
            {
                throw new PgpException("Creating signature generator: " + e.Message, e);
            }

            //
            // Generate the certification
            //
            sGen.InitSign(certificationLevel, keyPair.PrivateKey);

            sGen.SetHashedSubpackets(hashedPackets);
            sGen.SetUnhashedSubpackets(unhashedPackets);

            try
            {
                PgpSignature certification = sGen.GenerateCertification(id, keyPair.PublicKey);
                return PgpPublicKey.AddCertification(keyPair.PublicKey, id, certification);
            }
            catch (Exception e)
            {
                throw new PgpException("Exception doing certification: " + e.Message, e);
            }
        }

        /// <summary>Create a new <see cref="PgpSecretKey"/>.</summary>
        /// <param name="certificationLevel">The certification level.</param>
        /// <param name="algorithm">The algorithm.</param>
        /// <param name="pubKey">The public key.</param>
        /// <param name="privKey">The private key.</param>
        /// <param name="time">The time.</param>
        /// <param name="id">The id.</param>
        /// <param name="encAlgorithm">The enc algorithm.</param>
        /// <param name="passPhrase">The password.</param>
        /// <param name="hashedPackets">The hashed packets.</param>
        /// <param name="unhashedPackets">The unhashed packets.</param>
        /// <param name="rand">The rand.</param>
        public PgpSecretKey(int certificationLevel, PublicKeyAlgorithmTag algorithm, AsymmetricKeyParameter pubKey,
            AsymmetricKeyParameter privKey, DateTime time, string id, SymmetricKeyAlgorithmTag encAlgorithm,
            char[] passPhrase, PgpSignatureSubpacketVector hashedPackets, PgpSignatureSubpacketVector unhashedPackets,
            SecureRandom rand)
            : this(certificationLevel, new PgpKeyPair(algorithm, pubKey, privKey, time), id, encAlgorithm, passPhrase,
                false, hashedPackets, unhashedPackets, rand)
        {
        }

        /// <summary>Create a new <see cref="PgpSecretKey"/>.</summary>
        /// <param name="certificationLevel">The certification level.</param>
        /// <param name="algorithm">The algorithm.</param>
        /// <param name="pubKey">The public key.</param>
        /// <param name="privKey">The private key.</param>
        /// <param name="time">The time.</param>
        /// <param name="id">The id.</param>
        /// <param name="encAlgorithm">The enc algorithm.</param>
        /// <param name="passPhrase">The password.</param>
        /// <param name="useSha1">true if use sha 1, false otherwise.</param>
        /// <param name="hashedPackets">The hashed packets.</param>
        /// <param name="unhashedPackets">The unhashed packets.</param>
        /// <param name="rand">The rand.</param>
        public PgpSecretKey(int certificationLevel, PublicKeyAlgorithmTag algorithm, AsymmetricKeyParameter pubKey,
            AsymmetricKeyParameter privKey, DateTime time, string id, SymmetricKeyAlgorithmTag encAlgorithm,
            char[] passPhrase, bool useSha1, PgpSignatureSubpacketVector hashedPackets,
            PgpSignatureSubpacketVector unhashedPackets, SecureRandom rand)
            : this(certificationLevel, new PgpKeyPair(algorithm, pubKey, privKey, time), id, encAlgorithm, passPhrase,
                useSha1, hashedPackets, unhashedPackets, rand)
        {
        }

        /// <summary>
        /// Check if this key has an algorithm type that makes it suitable to use for signing.
        /// </summary>
        /// <remarks>
        /// Note: with version 4 keys KeyFlags subpackets should also be considered when present for
        /// determining the preferred use of the key.
        /// </remarks>
        /// <returns>
        /// <c>true</c> if this key algorithm is suitable for use with signing.
        /// </returns>
        public bool IsSigningKey
        {
            get
            {
                switch (pub.Algorithm)
                {
                case PublicKeyAlgorithmTag.RsaGeneral:
                case PublicKeyAlgorithmTag.RsaSign:
                case PublicKeyAlgorithmTag.Dsa:
                case PublicKeyAlgorithmTag.ECDsa:
                case PublicKeyAlgorithmTag.EdDsa_Legacy:
                case PublicKeyAlgorithmTag.ElGamalGeneral:
                    return true;
                default:
                    return false;
                }
            }
        }

        /// <summary>True, if this is a master key.</summary>
        public bool IsMasterKey => pub.IsMasterKey;

        /// <summary>Detect if the Secret Key's Private Key is empty or not</summary>
        public bool IsPrivateKeyEmpty
        {
            get
            {
                byte[] secKeyData = secret.GetSecretKeyData();

                return secKeyData == null || secKeyData.Length < 1;
            }
        }

        /// <summary>The algorithm the key is encrypted with.</summary>
        public SymmetricKeyAlgorithmTag KeyEncryptionAlgorithm => secret.EncAlgorithm;

        /// <summary>The Key ID of the public key associated with this key.</summary>
        /// <remarks>
        /// A Key ID is an 8-octet scalar. We convert it (big-endian) to an Int64 (UInt64 is not CLS compliant).
        /// </remarks>
        public long KeyId => pub.KeyId;

        /// <summary>The fingerprint of the public key associated with this key.</summary>
        public byte[] GetFingerprint() => pub.GetFingerprint();

        /// <summary>Return the S2K usage associated with this key.</summary>
        public int S2kUsage => secret.S2kUsage;

        /// <summary>Return the S2K used to process this key.</summary>
        public S2k S2k => secret.S2k;

        /// <summary>The public key associated with this key.</summary>
        public PgpPublicKey PublicKey => pub;

        /// <summary>Allows enumeration of any user IDs associated with the key.</summary>
        /// <returns>An <c>IEnumerable</c> of <c>string</c> objects.</returns>
        public IEnumerable<string> UserIds => pub.GetUserIds();

        /// <summary>Allows enumeration of any user attribute vectors associated with the key.</summary>
        /// <returns>An <c>IEnumerable</c> of <c>string</c> objects.</returns>
        public IEnumerable<PgpUserAttributeSubpacketVector> UserAttributes => pub.GetUserAttributes();

        private byte[] ExtractKeyData(byte[] rawPassPhrase, bool clearPassPhrase)
        {
            byte[] encData = secret.GetSecretKeyData();

            SymmetricKeyAlgorithmTag encAlgorithm = secret.EncAlgorithm;
            if (encAlgorithm == SymmetricKeyAlgorithmTag.Null)
                return encData;

            // TODO Factor this block out as 'decryptData'
            try
            {
                KeyParameter key = PgpUtilities.DoMakeKeyFromPassPhrase(encAlgorithm, secret.S2k, rawPassPhrase,
                    clearPassPhrase);
                byte[] iv = secret.GetIV();
                byte[] data;

                if (secret.PublicKeyPacket.Version >= 4)
                {
                    data = RecoverKeyData(encAlgorithm, "/CFB/NoPadding", key, iv, encData, 0, encData.Length);

                    bool useSha1 = secret.S2kUsage == SecretKeyPacket.UsageSha1;
                    byte[] check = Checksum(useSha1, data, useSha1 ? data.Length - 20 : data.Length - 2);

                    if (!Arrays.FixedTimeEquals(check.Length, check, 0, data, data.Length - check.Length))
                        throw new PgpException("Checksum mismatch in checksum of " + check.Length + " bytes");
                }
                else // version 2 or 3, RSA only.
                {
                    data = new byte[encData.Length];

                    iv = Arrays.Clone(iv);

                    //
                    // read in the four numbers
                    //
                    int pos = 0;

                    for (int i = 0; i != 4; i++)
                    {
                        int encLen = ((((encData[pos] & 0xff) << 8) | (encData[pos + 1] & 0xff)) + 7) / 8;

                        data[pos] = encData[pos];
                        data[pos + 1] = encData[pos + 1];
                        pos += 2;

                        if (encLen > (encData.Length - pos))
                            throw new PgpException("out of range encLen found in encData");

                        byte[] tmp = RecoverKeyData(encAlgorithm, "/CFB/NoPadding", key, iv, encData, pos, encLen);
                        Array.Copy(tmp, 0, data, pos, encLen);
                        pos += encLen;

                        if (i != 3)
                        {
                            Array.Copy(encData, pos - iv.Length, iv, 0, iv.Length);
                        }
                    }

                    //
                    // verify and copy checksum
                    //

                    data[pos] = encData[pos];
                    data[pos + 1] = encData[pos + 1];

                    int cs = ((encData[pos] << 8) & 0xff00) | (encData[pos + 1] & 0xff);
                    int calcCs = 0;
                    for (int j = 0; j < pos; j++)
                    {
                        calcCs += data[j] & 0xff;
                    }

                    calcCs &= 0xffff;
                    if (calcCs != cs)
                    {
                        throw new PgpException("Checksum mismatch: passphrase wrong, expected "
                            + cs.ToString("X")
                            + " found " + calcCs.ToString("X"));
                    }
                }

                return data;
            }
            catch (Exception e) when (!(e is PgpException))
            {
                throw new PgpException("Exception decrypting key", e);
            }
        }

        private static byte[] RecoverKeyData(SymmetricKeyAlgorithmTag encAlgorithm, string modeAndPadding,
            KeyParameter key, byte[] iv, byte[] keyData, int keyOff, int keyLen)
        {
            IBufferedCipher c;
            try
            {
                string cName = PgpUtilities.GetSymmetricCipherName(encAlgorithm);
                c = CipherUtilities.GetCipher(cName + modeAndPadding);
            }
            catch (Exception e)
            {
                throw new PgpException("Exception creating cipher", e);
            }

            c.Init(forEncryption: false, new ParametersWithIV(key, iv));

            return c.DoFinal(keyData, keyOff, keyLen);
        }

        /// <summary>Extract a <c>PgpPrivateKey</c> from this secret key's encrypted contents.</summary>
        /// <remarks>
        /// Conversion of the passphrase characters to bytes is performed using Convert.ToByte(), which is
        /// the historical behaviour of the library (1.7 and earlier).
        /// <para>
        /// Unless the key is AEAD protected (S2K usage 253), which authenticates the public key, the decrypted secret
        /// is checked against the public key stored with it, as nothing else stops a modified public key being used
        /// with the secret (RFC 9580 sec. 13.7).
        /// </para>
        /// </remarks>
        /// <exception cref="PgpException">
        /// On failure, including a secret key that does not match its public key.
        /// </exception>
        public PgpPrivateKey ExtractPrivateKey(char[] passPhrase) =>
            ImplExtractPrivateKey(PgpUtilities.EncodePassPhrase(passPhrase, utf8: false), clearPassPhrase: true);

        /// <summary>Extract a <c>PgpPrivateKey</c> from this secret key's encrypted contents.</summary>
        /// <remarks>
        /// The passphrase is encoded to bytes using UTF8.
        /// <para>
        /// Unless the key is AEAD protected (S2K usage 253), which authenticates the public key, the decrypted secret
        /// is checked against the public key stored with it, as nothing else stops a modified public key being used
        /// with the secret (RFC 9580 sec. 13.7).
        /// </para>
        /// </remarks>
        /// <exception cref="PgpException">
        /// On failure, including a secret key that does not match its public key.
        /// </exception>
        public PgpPrivateKey ExtractPrivateKeyUtf8(char[] passPhrase) =>
            ImplExtractPrivateKey(PgpUtilities.EncodePassPhrase(passPhrase, utf8: true), clearPassPhrase: true);

        /// <summary>Extract a <c>PgpPrivateKey</c> from this secret key's encrypted contents.</summary>
        /// <remarks>
        /// Allows the caller to handle the encoding of the passphrase to bytes.
        /// <para>
        /// Unless the key is AEAD protected (S2K usage 253), which authenticates the public key, the decrypted secret
        /// is checked against the public key stored with it, as nothing else stops a modified public key being used
        /// with the secret (RFC 9580 sec. 13.7).
        /// </para>
        /// </remarks>
        /// <exception cref="PgpException">
        /// On failure, including a secret key that does not match its public key.
        /// </exception>
        public PgpPrivateKey ExtractPrivateKeyRaw(byte[] rawPassPhrase) =>
            ImplExtractPrivateKey(rawPassPhrase, clearPassPhrase: false);

        internal PgpPrivateKey ImplExtractPrivateKey(byte[] rawPassPhrase, bool clearPassPhrase)
        {
            PgpPrivateKey privKey = DoExtractPrivateKey(rawPassPhrase, clearPassPhrase);

            if (privKey != null && secret.S2kUsage != SecretKeyPacket.UsageAead)
            {
                SecretKeyConsistency.Check(privKey.PublicKeyPacket, privKey.PrivateKeyPacket);
            }

            return privKey;
        }

        private PgpPrivateKey DoExtractPrivateKey(byte[] rawPassPhrase, bool clearPassPhrase)
        {
            if (IsPrivateKeyEmpty)
                return null;

            return ParsePrivateKey(ExtractKeyData(rawPassPhrase, clearPassPhrase));
        }

        private PgpPrivateKey ParsePrivateKey(byte[] data)
        {
            PublicKeyPacket pubPk = secret.PublicKeyPacket;

            try
            {
                BcpgInputStream bcpgIn = BcpgInputStream.Wrap(new MemoryStream(data, false));

                switch (pubPk.Algorithm)
                {
                case PublicKeyAlgorithmTag.RsaEncrypt:
                case PublicKeyAlgorithmTag.RsaGeneral:
                case PublicKeyAlgorithmTag.RsaSign:
                    return new PgpPrivateKey(KeyId, pubPk, new RsaSecretBcpgKey(bcpgIn));

                case PublicKeyAlgorithmTag.Dsa:
                    return new PgpPrivateKey(KeyId, pubPk, new DsaSecretBcpgKey(bcpgIn));

                case PublicKeyAlgorithmTag.ElGamalEncrypt:
                case PublicKeyAlgorithmTag.ElGamalGeneral:
                    return new PgpPrivateKey(KeyId, pubPk, new ElGamalSecretBcpgKey(bcpgIn));

                case PublicKeyAlgorithmTag.ECDH:
                case PublicKeyAlgorithmTag.ECDsa:
                    return new PgpPrivateKey(KeyId, pubPk, new ECSecretBcpgKey(bcpgIn));

                case PublicKeyAlgorithmTag.EdDsa_Legacy:
                    return new PgpPrivateKey(KeyId, pubPk, new EdSecretBcpgKey(bcpgIn));

                case PublicKeyAlgorithmTag.Ed25519:
                    return new PgpPrivateKey(KeyId, pubPk, new Ed25519SecretBcpgKey(bcpgIn));

                case PublicKeyAlgorithmTag.Ed448:
                    return new PgpPrivateKey(KeyId, pubPk, new Ed448SecretBcpgKey(bcpgIn));

                case PublicKeyAlgorithmTag.X25519:
                    return new PgpPrivateKey(KeyId, pubPk, new X25519SecretBcpgKey(bcpgIn));

                case PublicKeyAlgorithmTag.X448:
                    return new PgpPrivateKey(KeyId, pubPk, new X448SecretBcpgKey(bcpgIn));

                default:
                    throw new PgpException("unknown public key algorithm encountered");
                }
            }
            catch (Exception e) when (!(e is PgpException))
            {
                throw new PgpException("Exception constructing key", e);
            }
        }

        private static byte[] Checksum(bool useSha1, byte[] bytes, int length)
        {
            if (useSha1)
            {
                try
                {
                    var digest = PgpUtilities.CreateDigest(HashAlgorithmTag.Sha1);

                    return DigestUtilities.DoFinal(digest, bytes, 0, length);
                }
                catch (Exception e)
                {
                    throw new PgpException("Can't find SHA-1", e);
                }
            }
            else
            {
                int checkSum = 0;
                for (int i = 0; i != length; i++)
                {
                    checkSum += bytes[i];
                }

                return Pack.UInt16_To_BE((ushort)checkSum);
            }
        }

        /// <summary>Return the encoded.</summary>
        public byte[] GetEncoded()
        {
            MemoryStream bOut = new MemoryStream();
            Encode(bOut);
            return bOut.ToArray();
        }

        /// <summary>Write the encoding of this object.</summary>
        /// <param name="outStr">The stream to write to.</param>
        public void Encode(Stream outStr)
        {
            BcpgOutputStream bcpgOut = BcpgOutputStream.Wrap(outStr);

            secret.Encode(bcpgOut);

            pub.trustPk?.Encode(bcpgOut);

            if (pub.subSigs == null) // is not a sub key
            {
                foreach (PgpSignature keySig in pub.keySigs)
                {
                    keySig.Encode(bcpgOut);
                }

                for (int i = 0; i != pub.ids.Count; i++)
                {
                    var pubID = pub.ids[i];
                    if (pubID is UserIdPacket id)
                    {
                        id.Encode(bcpgOut);
                    }
                    else if (pubID is PgpUserAttributeSubpacketVector v)
                    {
                        new UserAttributePacket(v.ToSubpacketArray()).Encode(bcpgOut);
                    }
                    else
                    {
                        throw new InvalidOperationException();
                    }

                    pub.idTrusts[i]?.Encode(bcpgOut);

                    foreach (PgpSignature sig in pub.idSigs[i])
                    {
                        sig.Encode(bcpgOut);
                    }
                }
            }
            else
            {
                foreach (PgpSignature subSig in pub.subSigs)
                {
                    subSig.Encode(bcpgOut);
                }
            }

            // For clarity; really only required if using partial body lengths
            bcpgOut.Finish();
        }

        /// <summary>
        /// Return a copy of the passed in secret key, encrypted using a new password
        /// and the passed in algorithm.
        /// </summary>
        /// <remarks>
        /// Conversion of the passphrase characters to bytes is performed using Convert.ToByte(), which is
        /// the historical behaviour of the library (1.7 and earlier).
        /// </remarks>
        /// <param name="key">The PgpSecretKey to be copied.</param>
        /// <param name="oldPassPhrase">The current password for the key.</param>
        /// <param name="newPassPhrase">The new password for the key.</param>
        /// <param name="newEncAlgorithm">The algorithm to be used for the encryption.</param>
        /// <param name="rand">Source of randomness.</param>
        public static PgpSecretKey CopyWithNewPassword(PgpSecretKey key, char[] oldPassPhrase, char[] newPassPhrase,
            SymmetricKeyAlgorithmTag newEncAlgorithm, SecureRandom rand)
        {
            var rawOldPassPhrase = PgpUtilities.EncodePassPhrase(oldPassPhrase, utf8: false);
            var rawNewPassPhrase = PgpUtilities.EncodePassPhrase(newPassPhrase, utf8: false);

            return DoCopyWithNewPassword(key, rawOldPassPhrase, rawNewPassPhrase, clearPassPhrase: true,
                newEncAlgorithm, rand);
        }

        /// <summary>
        /// Return a copy of the passed in secret key, encrypted using a new password
        /// and the passed in algorithm.
        /// </summary>
        /// <remarks>
        /// The passphrase is encoded to bytes using UTF8.
        /// </remarks>
        /// <param name="key">The PgpSecretKey to be copied.</param>
        /// <param name="oldPassPhrase">The current password for the key.</param>
        /// <param name="newPassPhrase">The new password for the key.</param>
        /// <param name="newEncAlgorithm">The algorithm to be used for the encryption.</param>
        /// <param name="rand">Source of randomness.</param>
        public static PgpSecretKey CopyWithNewPasswordUtf8(PgpSecretKey key, char[] oldPassPhrase, char[] newPassPhrase,
            SymmetricKeyAlgorithmTag newEncAlgorithm, SecureRandom rand)
        {
            var rawOldPassPhrase = PgpUtilities.EncodePassPhrase(oldPassPhrase, utf8: true);
            var rawNewPassPhrase = PgpUtilities.EncodePassPhrase(newPassPhrase, utf8: true);

            return DoCopyWithNewPassword(key, rawOldPassPhrase, rawNewPassPhrase, clearPassPhrase: true,
                newEncAlgorithm, rand);
        }

        /// <summary>
        /// Return a copy of the passed in secret key, encrypted using a new password
        /// and the passed in algorithm.
        /// </summary>
        /// <remarks>
        /// Allows the caller to handle the encoding of the passphrase to bytes.
        /// </remarks>
        /// <param name="key">The PgpSecretKey to be copied.</param>
        /// <param name="rawOldPassPhrase">The current password for the key.</param>
        /// <param name="rawNewPassPhrase">The new password for the key.</param>
        /// <param name="newEncAlgorithm">The algorithm to be used for the encryption.</param>
        /// <param name="rand">Source of randomness.</param>
        public static PgpSecretKey CopyWithNewPasswordRaw(PgpSecretKey key, byte[] rawOldPassPhrase,
            byte[] rawNewPassPhrase, SymmetricKeyAlgorithmTag newEncAlgorithm, SecureRandom rand)
        {
            return DoCopyWithNewPassword(key, rawOldPassPhrase, rawNewPassPhrase, clearPassPhrase: false,
                newEncAlgorithm, rand);
        }

        internal static PgpSecretKey DoCopyWithNewPassword(PgpSecretKey key, byte[] rawOldPassPhrase,
            byte[] rawNewPassPhrase, bool clearPassPhrase, SymmetricKeyAlgorithmTag newEncAlgorithm, SecureRandom rand)
        {
            if (key.IsPrivateKeyEmpty)
                throw new PgpException("no private key in this SecretKey - public key present only.");

            byte[] rawKeyData = key.ExtractKeyData(rawOldPassPhrase, clearPassPhrase);
            int s2kUsage = key.secret.S2kUsage;

            // the new protection may authenticate the public key, so it must be the secret's own
            if (s2kUsage != SecretKeyPacket.UsageAead && SecretKeyConsistency.IsChecked(key.PublicKey.Algorithm))
            {
                PgpPrivateKey privKey = key.ParsePrivateKey(rawKeyData);
                SecretKeyConsistency.Check(privKey.PublicKeyPacket, privKey.PrivateKeyPacket);
            }

            byte[] iv = null;
            S2k s2k = null;
            byte[] keyData;
            PublicKeyPacket pubKeyPacket = key.secret.PublicKeyPacket;

            if (newEncAlgorithm == SymmetricKeyAlgorithmTag.Null)
            {
                s2kUsage = SecretKeyPacket.UsageNone;
                if (key.secret.S2kUsage == SecretKeyPacket.UsageSha1)   // SHA-1 hash, need to rewrite Checksum
                {
                    keyData = new byte[rawKeyData.Length - 18];

                    Array.Copy(rawKeyData, 0, keyData, 0, keyData.Length - 2);

                    byte[] check = Checksum(useSha1: false, keyData, keyData.Length - 2);

                    keyData[keyData.Length - 2] = check[0];
                    keyData[keyData.Length - 1] = check[1];
                }
                else
                {
                    keyData = rawKeyData;
                }
            }
            else
            {
                if (s2kUsage == SecretKeyPacket.UsageNone)
                {
                    s2kUsage = SecretKeyPacket.UsageChecksum;
                }

                try
                {
                    if (pubKeyPacket.Version >= 4)
                    {
                        keyData = EncryptKeyDataV4(rawKeyData, newEncAlgorithm, HashAlgorithmTag.Sha1, rawNewPassPhrase, clearPassPhrase, rand, out s2k, out iv);
                    }
                    else
                    {
                        keyData = EncryptKeyDataV3(rawKeyData, newEncAlgorithm, rawNewPassPhrase, clearPassPhrase, rand, out s2k, out iv);
                    }
                }
                catch (Exception e) when (!(e is PgpException))
                {
                    throw new PgpException("Exception encrypting key", e);
                }
            }

            SecretKeyPacket secret;
            if (key.secret is SecretSubkeyPacket)
            {
                secret = new SecretSubkeyPacket(pubKeyPacket, newEncAlgorithm, s2kUsage, s2k, iv, keyData);
            }
            else
            {
                secret = new SecretKeyPacket(pubKeyPacket, newEncAlgorithm, s2kUsage, s2k, iv, keyData);
            }

            return new PgpSecretKey(secret, key.pub);
        }

        /// <summary>Replace the passed the public key on the passed in secret key.</summary>
        /// <param name="secretKey">Secret key to change.</param>
        /// <param name="publicKey">New public key.</param>
        /// <returns>A new secret key.</returns>
        /// <exception cref="ArgumentException">If KeyId's do not match.</exception>
        public static PgpSecretKey ReplacePublicKey(PgpSecretKey secretKey, PgpPublicKey publicKey)
        {
            if (publicKey.KeyId != secretKey.KeyId)
                throw new ArgumentException("KeyId's do not match");

            return new PgpSecretKey(secretKey.secret, publicKey);
        }

        private static byte[] EncryptKeyDataV3(byte[] rawKeyData, SymmetricKeyAlgorithmTag encAlgorithm,
            byte[] rawPassPhrase, bool clearPassPhrase, SecureRandom random, out S2k s2k, out byte[] iv)
        {
            // Version 2 or 3 - RSA Keys only

            s2k = null;
            iv = null;

            KeyParameter encKey = PgpUtilities.DoMakeKeyFromPassPhrase(encAlgorithm, s2k, rawPassPhrase,
                clearPassPhrase);

            byte[] keyData = new byte[rawKeyData.Length];

            //
            // process 4 numbers
            //
            int pos = 0;
            for (int i = 0; i != 4; i++)
            {
                int encLen = ((((rawKeyData[pos] & 0xff) << 8) | (rawKeyData[pos + 1] & 0xff)) + 7) / 8;

                keyData[pos] = rawKeyData[pos];
                keyData[pos + 1] = rawKeyData[pos + 1];

                if (encLen > (rawKeyData.Length - (pos + 2)))
                    throw new PgpException("out of range encLen found in rawKeyData");

                byte[] tmp;
                if (i == 0)
                {
                    tmp = EncryptData(encAlgorithm, encKey, rawKeyData, pos + 2, encLen, random, ref iv);
                }
                else
                {
                    byte[] tmpIv = Arrays.CopyOfRange(keyData, pos - iv.Length, pos);

                    tmp = EncryptData(encAlgorithm, encKey, rawKeyData, pos + 2, encLen, random, ref tmpIv);
                }

                Array.Copy(tmp, 0, keyData, pos + 2, tmp.Length);
                pos += 2 + encLen;
            }

            //
            // copy in checksum.
            //
            keyData[pos] = rawKeyData[pos];
            keyData[pos + 1] = rawKeyData[pos + 1];

            return keyData;
        }

        private static byte[] EncryptKeyDataV4(byte[] rawKeyData, SymmetricKeyAlgorithmTag encAlgorithm,
            HashAlgorithmTag hashAlgorithm, byte[] rawPassPhrase, bool clearPassPhrase, SecureRandom random,
            out S2k s2k, out byte[] iv)
        {
            // TODO Configurable iterations?
            s2k = S2k.GenerateSaltedAndIterated(random, hashAlgorithm, 0x60);

            KeyParameter key = PgpUtilities.DoMakeKeyFromPassPhrase(encAlgorithm, s2k, rawPassPhrase, clearPassPhrase);

            iv = null;
            return EncryptData(encAlgorithm, key, rawKeyData, 0, rawKeyData.Length, random, ref iv);
        }

        private static byte[] EncryptData(SymmetricKeyAlgorithmTag encAlgorithm, KeyParameter key, byte[] data,
            int dataOff, int dataLen, SecureRandom random, ref byte[] iv)
        {
            IBufferedCipher c;
            try
            {
                string cName = PgpUtilities.GetSymmetricCipherName(encAlgorithm);
                c = CipherUtilities.GetCipher(cName + "/CFB/NoPadding");
            }
            catch (Exception e)
            {
                throw new PgpException("Exception creating cipher", e);
            }

            if (iv == null)
            {
                iv = SecureRandom.GetNextBytes(random, c.GetBlockSize());
            }

            c.Init(true, new ParametersWithRandom(new ParametersWithIV(key, iv), random));

            return c.DoFinal(data, dataOff, dataLen);
        }

        /// <summary>
        /// Parse a secret key from one of the GPG S expression keys associating it with the passed in public key.
        /// </summary>
        /// <remarks>
        /// Conversion of the passphrase characters to bytes is performed using Convert.ToByte(), which is
        /// the historical behaviour of the library (1.7 and earlier).
        /// </remarks>
        public static PgpSecretKey ParseSecretKeyFromSExpr(Stream inputStream, char[] passPhrase, PgpPublicKey pubKey)
        {
            var rawPassPhrase = PgpUtilities.EncodePassPhrase(passPhrase, utf8: false);

            return DoParseSecretKeyFromSExpr(inputStream, rawPassPhrase, clearPassPhrase: true, pubKey);
        }

        /// <summary>
        /// Parse a secret key from one of the GPG S expression keys associating it with the passed in public key.
        /// </summary>
        /// <remarks>
        /// The passphrase is encoded to bytes using UTF8.
        /// </remarks>
        public static PgpSecretKey ParseSecretKeyFromSExprUtf8(Stream inputStream, char[] passPhrase,
            PgpPublicKey pubKey)
        {
            var rawPassPhrase = PgpUtilities.EncodePassPhrase(passPhrase, utf8: true);

            return DoParseSecretKeyFromSExpr(inputStream, rawPassPhrase, clearPassPhrase: true, pubKey);
        }

        /// <summary>
        /// Parse a secret key from one of the GPG S expression keys associating it with the passed in public key.
        /// </summary>
        /// <remarks>
        /// Allows the caller to handle the encoding of the passphrase to bytes.
        /// </remarks>
        public static PgpSecretKey ParseSecretKeyFromSExprRaw(Stream inputStream, byte[] rawPassPhrase,
            PgpPublicKey pubKey)
        {
            return DoParseSecretKeyFromSExpr(inputStream, rawPassPhrase, clearPassPhrase: false, pubKey);
        }

        internal static PgpSecretKey DoParseSecretKeyFromSExpr(Stream inputStream, byte[] rawPassPhrase,
            bool clearPassPhrase, PgpPublicKey pubKey)
        {
            SXprUtilities.SkipOpenParenthesis(inputStream);

            string type = SXprUtilities.ReadString(inputStream, inputStream.ReadByte());
            if (type.Equals("protected-private-key"))
            {
                SXprUtilities.SkipOpenParenthesis(inputStream);

                string curveName;

                string keyType = SXprUtilities.ReadString(inputStream, inputStream.ReadByte());
                if (keyType.Equals("ecc"))
                {
                    SXprUtilities.SkipOpenParenthesis(inputStream);

                    string curveID = SXprUtilities.ReadString(inputStream, inputStream.ReadByte());
                    curveName = SXprUtilities.ReadString(inputStream, inputStream.ReadByte());

                    SXprUtilities.SkipCloseParenthesis(inputStream);
                }
                else
                {
                    throw new PgpException("no curve details found");
                }

                byte[] qVal;

                SXprUtilities.SkipOpenParenthesis(inputStream);

                type = SXprUtilities.ReadString(inputStream, inputStream.ReadByte());
                if (type.Equals("q"))
                {
                    qVal = SXprUtilities.ReadBytes(inputStream, inputStream.ReadByte());
                }
                else
                {
                    throw new PgpException("no q value found");
                }

                SXprUtilities.SkipCloseParenthesis(inputStream);

                byte[] dValue = GetDValue(inputStream, rawPassPhrase, clearPassPhrase, curveName);
                // TODO: check SHA-1 hash.

                return CreateECSecretKey(pubKey, dValue);
            }

            throw new PgpException("unknown key type found");
        }

        /// <summary>
        /// Parse a secret key from one of the GPG S expression keys.
        /// </summary>
        /// <remarks>
        /// Conversion of the passphrase characters to bytes is performed using Convert.ToByte(), which is
        /// the historical behaviour of the library (1.7 and earlier).
        /// </remarks>
        public static PgpSecretKey ParseSecretKeyFromSExpr(Stream inputStream, char[] passPhrase)
        {
            var rawPassPhrase = PgpUtilities.EncodePassPhrase(passPhrase, utf8: false);

            return DoParseSecretKeyFromSExpr(inputStream, rawPassPhrase, clearPassPhrase: true);
        }

        /// <summary>
        /// Parse a secret key from one of the GPG S expression keys.
        /// </summary>
        /// <remarks>
        /// The passphrase is encoded to bytes using UTF8.
        /// </remarks>
        public static PgpSecretKey ParseSecretKeyFromSExprUtf8(Stream inputStream, char[] passPhrase)
        {
            var rawPassPhrase = PgpUtilities.EncodePassPhrase(passPhrase, utf8: true);

            return DoParseSecretKeyFromSExpr(inputStream, rawPassPhrase, clearPassPhrase: true);
        }

        /// <summary>
        /// Parse a secret key from one of the GPG S expression keys.
        /// </summary>
        /// <remarks>
        /// Allows the caller to handle the encoding of the passphrase to bytes.
        /// </remarks>
        public static PgpSecretKey ParseSecretKeyFromSExprRaw(Stream inputStream, byte[] rawPassPhrase) =>
            DoParseSecretKeyFromSExpr(inputStream, rawPassPhrase, clearPassPhrase: false);

        /// <summary>
        /// Parse a secret key from one of the GPG S expression keys.
        /// </summary>
        internal static PgpSecretKey DoParseSecretKeyFromSExpr(Stream inputStream, byte[] rawPassPhrase,
            bool clearPassPhrase)
        {
            SXprUtilities.SkipOpenParenthesis(inputStream);

            string type = SXprUtilities.ReadString(inputStream, inputStream.ReadByte());
            if (type.Equals("protected-private-key"))
            {
                SXprUtilities.SkipOpenParenthesis(inputStream);

                string curveName;

                string keyType = SXprUtilities.ReadString(inputStream, inputStream.ReadByte());
                if (keyType.Equals("ecc"))
                {
                    SXprUtilities.SkipOpenParenthesis(inputStream);

                    string curveID = SXprUtilities.ReadString(inputStream, inputStream.ReadByte());
                    curveName = SXprUtilities.ReadString(inputStream, inputStream.ReadByte());

                    if (Platform.StartsWith(curveName, "NIST "))
                    {
                        curveName = curveName.Substring("NIST ".Length);
                    }

                    SXprUtilities.SkipCloseParenthesis(inputStream);
                }
                else
                {
                    throw new PgpException("no curve details found");
                }

                byte[] qVal;

                SXprUtilities.SkipOpenParenthesis(inputStream);

                type = SXprUtilities.ReadString(inputStream, inputStream.ReadByte());
                if (type.Equals("q"))
                {
                    qVal = SXprUtilities.ReadBytes(inputStream, inputStream.ReadByte());
                }
                else
                {
                    throw new PgpException("no q value found");
                }

                IBcpgKey key = new ECDsaPublicBcpgKey(ECNamedCurveTable.GetOid(curveName), new BigInteger(1, qVal));

                PublicKeyPacket pubPacket = new PublicKeyPacket(PublicKeyPacket.Version4, PublicKeyAlgorithmTag.ECDsa,
                    DateTime.UtcNow, key);

                SXprUtilities.SkipCloseParenthesis(inputStream);

                byte[] dValue = GetDValue(inputStream, rawPassPhrase, clearPassPhrase, curveName);
                // TODO: check SHA-1 hash.

                return CreateECSecretKey(new PgpPublicKey(pubPacket), dValue);
            }

            throw new PgpException("unknown key type found");
        }

        private static PgpSecretKey CreateECSecretKey(PgpPublicKey pubKey, byte[] dValue)
        {
            byte[] secKeyData = new ECSecretBcpgKey(new BigInteger(1, dValue)).GetEncoded();
            var secretKeyPacket = new SecretKeyPacket(pubKey.PublicKeyPacket, SymmetricKeyAlgorithmTag.Null, s2k: null,
                iv: null, secKeyData);
            return new PgpSecretKey(secretKeyPacket, pubKey);
        }

        private static byte[] GetDValue(Stream inStr, byte[] rawPassPhrase, bool clearPassPhrase, string curveName)
        {
            string type;
            SXprUtilities.SkipOpenParenthesis(inStr);

            string protection;
            S2k s2k;
            byte[] iv;
            byte[] secKeyData;

            type = SXprUtilities.ReadString(inStr, inStr.ReadByte());
            if (type.Equals("protected"))
            {
                protection = SXprUtilities.ReadString(inStr, inStr.ReadByte());

                SXprUtilities.SkipOpenParenthesis(inStr);

                s2k = SXprUtilities.ParseS2k(inStr);

                iv = SXprUtilities.ReadBytes(inStr, inStr.ReadByte());

                SXprUtilities.SkipCloseParenthesis(inStr);

                secKeyData = SXprUtilities.ReadBytes(inStr, inStr.ReadByte());
            }
            else
            {
                throw new PgpException("protected block not found");
            }

            // TODO: recognise other algorithms
            KeyParameter key = PgpUtilities.DoMakeKeyFromPassPhrase(SymmetricKeyAlgorithmTag.Aes128, s2k, rawPassPhrase,
                clearPassPhrase);

            byte[] data = RecoverKeyData(SymmetricKeyAlgorithmTag.Aes128, "/CBC/NoPadding", key, iv, secKeyData, 0,
                secKeyData.Length);

            //
            // parse the secret key S-expr
            //
            Stream keyIn = new MemoryStream(data, false);

            SXprUtilities.SkipOpenParenthesis(keyIn);
            SXprUtilities.SkipOpenParenthesis(keyIn);
            SXprUtilities.SkipOpenParenthesis(keyIn);
            //string name =
            SXprUtilities.ReadString(keyIn, keyIn.ReadByte());
            return SXprUtilities.ReadBytes(keyIn, keyIn.ReadByte());
        }
    }
}
