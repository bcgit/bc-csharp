using System;
using System.Collections.Generic;
using System.IO;

using NUnit.Framework;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Misc;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Oiw;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Test;

namespace Org.BouncyCastle.Pkcs.Tests
{
    [TestFixture]
    public class EncryptedPrivateKeyInfoTest
    {
        [Test]
        public void Basic()
        {
            IAsymmetricCipherKeyPairGenerator pGen = GeneratorUtilities.GetKeyPairGenerator("RSA");
            RsaKeyGenerationParameters genParam = new RsaKeyGenerationParameters(
                BigInteger.ValueOf(0x10001), new SecureRandom(), 512, 25);

            pGen.Init(genParam);

            AsymmetricCipherKeyPair pair = pGen.GenerateKeyPair();

            //
            // set up the parameters
            //
            byte[] salt = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
            int iterationCount = 100;

            //
            // set up the key
            //
            char[] password1 = { 'h', 'e', 'l', 'l', 'o' };

            EncryptedPrivateKeyInfo encInfo = EncryptedPrivateKeyInfoFactory.CreateEncryptedPrivateKeyInfo(
                PkcsObjectIdentifiers.PbeWithShaAnd3KeyTripleDesCbc.Id, password1, salt, iterationCount,
                PrivateKeyInfoFactory.CreatePrivateKeyInfo(pair.Private));

            PrivateKeyInfo info = PrivateKeyInfoFactory.CreatePrivateKeyInfo(password1, encInfo);

            AsymmetricKeyParameter key = PrivateKeyFactory.CreateKey(info);

            Assert.AreEqual(key, pair.Private, "Key corrupted");
        }

        [Test]
        public void Pbkdf2IterationCountBound()
        {
            IAsymmetricCipherKeyPairGenerator pGen = GeneratorUtilities.GetKeyPairGenerator("RSA");
            pGen.Init(new RsaKeyGenerationParameters(BigInteger.ValueOf(0x10001), new SecureRandom(), 512, 25));
            AsymmetricCipherKeyPair pair = pGen.GenerateKeyPair();
            PrivateKeyInfo pkInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(pair.Private);

            char[] password = { 'h', 'e', 'l', 'l', 'o' };
            byte[] salt = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
            int iterationCount = 2048;

            // The PBES2/PBKDF2 iteration count travels in the unauthenticated encrypted-key container,
            // so it must be bounded before the key-derivation runs. Encrypt with a normal count, then
            // decrypt with the bound lowered below it: decryption must be rejected before the derivation.
            EncryptedPrivateKeyInfo encInfo = EncryptedPrivateKeyInfoFactory.CreateEncryptedPrivateKeyInfo(
                NistObjectIdentifiers.IdAes256Cbc, PkcsObjectIdentifiers.IdHmacWithSha256, password, salt,
                iterationCount, new SecureRandom(), pkInfo);

            Properties.WithThreadProperty(Properties.PbeMaxIterationCount, "1", () =>
            {
                try
                {
                    PrivateKeyInfoFactory.CreatePrivateKeyInfo(password, encInfo);
                    Assert.Fail("excessive PBKDF2 iteration count accepted");
                }
                catch (ArgumentException e)
                {
                    Assert.That(e.Message.IndexOf("greater than 1") >= 0, "unexpected message: " + e.Message);
                }
            });
        }

        [Test]
        public void Pkcs5V1PbeIterationCountBound()
        {
            IAsymmetricCipherKeyPairGenerator pGen = GeneratorUtilities.GetKeyPairGenerator("RSA");
            pGen.Init(new RsaKeyGenerationParameters(BigInteger.ValueOf(0x10001), new SecureRandom(), 512, 25));
            PrivateKeyInfo pkInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(pGen.GenerateKeyPair().Private);

            char[] password = { 'h', 'e', 'l', 'l', 'o' };
            byte[] salt = { 1, 2, 3, 4, 5, 6, 7, 8 };

            // The PKCS#5 v1.5 PBE iteration count (sibling of the PBES2 path) is likewise read from the
            // unauthenticated PKCS#8 container and must be bounded before the key derivation runs.
            EncryptedPrivateKeyInfo encInfo = EncryptedPrivateKeyInfoFactory.CreateEncryptedPrivateKeyInfo(
                PkcsObjectIdentifiers.PbeWithSha1AndDesCbc.Id, password, salt, 2048, pkInfo);

            Properties.WithThreadProperty(Properties.PbeMaxIterationCount, "1", () =>
            {
                try
                {
                    PrivateKeyInfoFactory.CreatePrivateKeyInfo(password, encInfo);
                    Assert.Fail("excessive PKCS#5 v1.5 PBE iteration count accepted");
                }
                catch (ArgumentException e)
                {
                    Assert.That(e.Message.IndexOf("greater than 1") >= 0, "unexpected message: " + e.Message);
                }
            });
        }

        [Test]
        public void Pbkdf2KeyLengthMatchingScheme()
        {
            char[] password = { 'h', 'e', 'l', 'l', 'o' };
            PrivateKeyInfo pkInfo = CreateRsaPrivateKeyInfo();
            EncryptedPrivateKeyInfo encInfo = CreatePbes2Aes256(password, pkInfo);

            // An explicit keyLength equal to the AES-256 key size derives the same key as an absent one.
            EncryptedPrivateKeyInfo explicitInfo = WithKeyDerivationFunc(encInfo, PkcsObjectIdentifiers.IdPbkdf2,
                new DerInteger(32));

            Assert.AreEqual(pkInfo, PrivateKeyInfoFactory.CreatePrivateKeyInfo(password, explicitInfo));
        }

        [TestCase(16L)]
        [TestCase(33L)]
        [TestCase(320L)]
        [TestCase(268435456L)]
        [TestCase(2147483648L)]
        public void Pbkdf2KeyLengthMismatch(long keyLength)
        {
            char[] password = { 'h', 'e', 'l', 'l', 'o' };
            EncryptedPrivateKeyInfo encInfo = CreatePbes2Aes256(password, CreateRsaPrivateKeyInfo());

            // PBKDF2 work grows with keyLength, which travels in the unauthenticated container, so a keyLength
            // that AES-256 cannot use must be rejected before the derivation runs (and without overflowing).
            EncryptedPrivateKeyInfo badInfo = WithKeyDerivationFunc(encInfo, PkcsObjectIdentifiers.IdPbkdf2,
                new DerInteger(keyLength));

            ArgumentException e = Assert.Throws<ArgumentException>(
                () => PrivateKeyInfoFactory.CreatePrivateKeyInfo(password, badInfo));
            Assert.IsTrue(e.Message.IndexOf("PBKDF2 key length") >= 0, "unexpected message: " + e.Message);
        }

        [Test]
        public void Pbes2NonPbkdf2KeyDerivationFunc()
        {
            char[] password = { 'h', 'e', 'l', 'l', 'o' };
            EncryptedPrivateKeyInfo encInfo = CreatePbes2Aes256(password, CreateRsaPrivateKeyInfo());

            // PBKDF2-shaped parameters under another KDF identifier must not be derived as PBKDF2.
            EncryptedPrivateKeyInfo badInfo = WithKeyDerivationFunc(encInfo, MiscObjectIdentifiers.id_scrypt, null);

            Assert.Throws<SecurityUtilityException>(() => PrivateKeyInfoFactory.CreatePrivateKeyInfo(password, badInfo));
        }

        private static readonly DerObjectIdentifier BlowfishCbcLegacy =
            MiscObjectIdentifiers.cryptlib_algorithm_blowfish_CBC_legacy;

        private static IEnumerable<TestCaseData> VariableKeyLengthsValid()
        {
            yield return VariableKeyLengthCase("RC2", PkcsObjectIdentifiers.RC2Cbc, 5);
            yield return VariableKeyLengthCase("RC2", PkcsObjectIdentifiers.RC2Cbc, 16);
            yield return VariableKeyLengthCase("RC2", PkcsObjectIdentifiers.RC2Cbc, 128);
            yield return VariableKeyLengthCase("CAST5", MiscObjectIdentifiers.cast5CBC, 5);
            yield return VariableKeyLengthCase("CAST5", MiscObjectIdentifiers.cast5CBC, 16);
            yield return VariableKeyLengthCase("Blowfish", MiscObjectIdentifiers.cryptlib_algorithm_blowfish_CBC, 5);
            yield return VariableKeyLengthCase("Blowfish", MiscObjectIdentifiers.cryptlib_algorithm_blowfish_CBC, 56);
            yield return VariableKeyLengthCase("BlowfishLegacy", BlowfishCbcLegacy, 5);
            yield return VariableKeyLengthCase("BlowfishLegacy", BlowfishCbcLegacy, 16);
            yield return VariableKeyLengthCase("BlowfishLegacy", BlowfishCbcLegacy, 56);
        }

        private static IEnumerable<TestCaseData> VariableKeyLengthsInvalid()
        {
            yield return VariableKeyLengthCase("RC2", PkcsObjectIdentifiers.RC2Cbc, 129);
            yield return VariableKeyLengthCase("RC2", PkcsObjectIdentifiers.RC2Cbc, 4096);
            yield return VariableKeyLengthCase("CAST5", MiscObjectIdentifiers.cast5CBC, 4);
            yield return VariableKeyLengthCase("CAST5", MiscObjectIdentifiers.cast5CBC, 17);
            yield return VariableKeyLengthCase("Blowfish", MiscObjectIdentifiers.cryptlib_algorithm_blowfish_CBC, 3);
            yield return VariableKeyLengthCase("Blowfish", MiscObjectIdentifiers.cryptlib_algorithm_blowfish_CBC, 57);
            yield return VariableKeyLengthCase("BlowfishLegacy", BlowfishCbcLegacy, 3);
            yield return VariableKeyLengthCase("BlowfishLegacy", BlowfishCbcLegacy, 57);
        }

        private static TestCaseData VariableKeyLengthCase(string name, DerObjectIdentifier encOid, int keyLength) =>
            new TestCaseData(encOid, keyLength).SetArgDisplayNames(name, keyLength.ToString());

        [TestCaseSource(nameof(VariableKeyLengthsValid))]
        public void Pbkdf2KeyLengthVariable(DerObjectIdentifier encOid, int keyLength)
        {
            // Variable-length ciphers take their key length from the PBKDF2 parameters (RFC 8018 B.2.3 for RC2).
            ICipherParameters parameters = PbeUtilities.GenerateCipherParameters(
                PkcsObjectIdentifiers.IdPbeS2.GetID(), "hello".ToCharArray(), CreatePbes2(encOid, keyLength));

            KeyParameter key = (KeyParameter)((ParametersWithIV)parameters).Parameters;
            Assert.AreEqual(keyLength, key.KeyLength);
        }

        [TestCaseSource(nameof(VariableKeyLengthsInvalid))]
        public void Pbkdf2KeyLengthVariableOutOfRange(DerObjectIdentifier encOid, int keyLength)
        {
            ArgumentException e = Assert.Throws<ArgumentException>(() => PbeUtilities.GenerateCipherParameters(
                PkcsObjectIdentifiers.IdPbeS2.GetID(), "hello".ToCharArray(), CreatePbes2(encOid, keyLength)));
            Assert.IsTrue(e.Message.IndexOf("PBKDF2 key length") >= 0, "unexpected message: " + e.Message);
        }

        private static IEnumerable<TestCaseData> VariableKeyLengthsBelowMinimum()
        {
            yield return VariableKeyLengthCase("RC2", PkcsObjectIdentifiers.RC2Cbc, 1);
            yield return VariableKeyLengthCase("RC2", PkcsObjectIdentifiers.RC2Cbc, 4);
            yield return VariableKeyLengthCase("Blowfish", MiscObjectIdentifiers.cryptlib_algorithm_blowfish_CBC, 4);
            yield return VariableKeyLengthCase("BlowfishLegacy", BlowfishCbcLegacy, 4);
        }

        [TestCaseSource(nameof(VariableKeyLengthsBelowMinimum))]
        public void Pbkdf2KeyLengthBelowMinimum(DerObjectIdentifier encOid, int keyLength)
        {
            // Legal for the cipher, but a short key derives a prefix of a longer one: a key-recovery oracle.
            ArgumentException e = Assert.Throws<ArgumentException>(() => PbeUtilities.GenerateCipherParameters(
                PkcsObjectIdentifiers.IdPbeS2.GetID(), "hello".ToCharArray(), CreatePbes2(encOid, keyLength)));
            Assert.IsTrue(e.Message.IndexOf("less than 5") >= 0, "unexpected message: " + e.Message);

            // The minimum can be lowered to read legacy files.
            Properties.WithThreadProperty(Properties.PbeMinKeyLength, "1", () =>
            {
                ICipherParameters parameters = PbeUtilities.GenerateCipherParameters(
                    PkcsObjectIdentifiers.IdPbeS2.GetID(), "hello".ToCharArray(), CreatePbes2(encOid, keyLength));

                KeyParameter key = (KeyParameter)((ParametersWithIV)parameters).Parameters;
                Assert.AreEqual(keyLength, key.KeyLength);
            });
        }

        [Test]
        public void Pbkdf2KeyLengthMinimumRaised()
        {
            Properties.WithThreadProperty(Properties.PbeMinKeyLength, "16", () =>
            {
                ArgumentException e = Assert.Throws<ArgumentException>(() => PbeUtilities.GenerateCipherParameters(
                    PkcsObjectIdentifiers.IdPbeS2.GetID(), "hello".ToCharArray(),
                    CreatePbes2(PkcsObjectIdentifiers.RC2Cbc, 8)));
                Assert.IsTrue(e.Message.IndexOf("less than 16") >= 0, "unexpected message: " + e.Message);

                PbeUtilities.GenerateCipherParameters(PkcsObjectIdentifiers.IdPbeS2.GetID(), "hello".ToCharArray(),
                    CreatePbes2(PkcsObjectIdentifiers.RC2Cbc, 16));
            });
        }

        [Test]
        public void Pbkdf2KeyLengthMinimumAppliesToDefault()
        {
            // With no keyLength the scheme's default size is used; the scheme is unauthenticated too, so DES (8 bytes)
            // must not slip under a raised minimum.
            var noKeyLength = new Pbkdf2Params(new byte[]{ 1, 2, 3, 4, 5, 6, 7, 8 }, 1024);

            Properties.WithThreadProperty(Properties.PbeMinKeyLength, "16", () =>
            {
                ArgumentException e = Assert.Throws<ArgumentException>(() => PbeUtilities.GenerateCipherParameters(
                    PkcsObjectIdentifiers.IdPbeS2.GetID(), "hello".ToCharArray(),
                    CreatePbes2(OiwObjectIdentifiers.DesCbc, noKeyLength)));
                Assert.IsTrue(e.Message.IndexOf("less than 16") >= 0, "unexpected message: " + e.Message);

                PbeUtilities.GenerateCipherParameters(PkcsObjectIdentifiers.IdPbeS2.GetID(), "hello".ToCharArray(),
                    CreatePbes2(NistObjectIdentifiers.IdAes256Cbc, noKeyLength));
            });

            PbeUtilities.GenerateCipherParameters(PkcsObjectIdentifiers.IdPbeS2.GetID(), "hello".ToCharArray(),
                CreatePbes2(OiwObjectIdentifiers.DesCbc, noKeyLength));
        }

        [Test]
        public void OpensslTestKeys()
        {
            string[] names = SimpleTest.GetTestDataEntries("keys");
            foreach (string name in names)
            {
                if (!name.EndsWith(".key"))
                    continue;

                Stream data = SimpleTest.GetTestDataAsStream(name);
                AsymmetricKeyParameter key = PrivateKeyFactory.DecryptKey("12345678a".ToCharArray(), data);

                Assert.True(key is RsaPrivateCrtKeyParameters, "Sample key could not be decrypted: " + name);
            }
        }

        private static PrivateKeyInfo CreateRsaPrivateKeyInfo()
        {
            IAsymmetricCipherKeyPairGenerator pGen = GeneratorUtilities.GetKeyPairGenerator("RSA");
            pGen.Init(new RsaKeyGenerationParameters(BigInteger.ValueOf(0x10001), new SecureRandom(), 512, 25));
            return PrivateKeyInfoFactory.CreatePrivateKeyInfo(pGen.GenerateKeyPair().Private);
        }

        private static EncryptedPrivateKeyInfo CreatePbes2Aes256(char[] password, PrivateKeyInfo pkInfo)
        {
            byte[] salt = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
            return EncryptedPrivateKeyInfoFactory.CreateEncryptedPrivateKeyInfo(NistObjectIdentifiers.IdAes256Cbc,
                PkcsObjectIdentifiers.IdHmacWithSha256, password, salt, 2048, new SecureRandom(), pkInfo);
        }

        // RC2 parameters per RFC 8018 B.2.3; other schemes get a bare IV, as OpenSSL writes them (CAST5 included).
        private static PbeS2Parameters CreatePbes2(DerObjectIdentifier encOid, int keyLength) =>
            CreatePbes2(encOid, new Pbkdf2Params(new byte[]{ 1, 2, 3, 4, 5, 6, 7, 8 }, 1024, keyLength));

        private static PbeS2Parameters CreatePbes2(DerObjectIdentifier encOid, Pbkdf2Params pbkdf2Params)
        {
            var kdf = new KeyDerivationFunc(PkcsObjectIdentifiers.IdPbkdf2, pbkdf2Params);

            byte[] iv = { 1, 2, 3, 4, 5, 6, 7, 8 };
            Asn1Encodable encParams = PkcsObjectIdentifiers.RC2Cbc.Equals(encOid)
                ?   (Asn1Encodable)new RC2CbcParameter(iv)
                :   new DerOctetString(iv);
            return new PbeS2Parameters(kdf, new EncryptionScheme(encOid, encParams));
        }

        // Re-encode encInfo with the PBES2 key derivation function replaced by one with the given OID, the original
        // salt, iteration count and PRF, and the given (possibly absent) keyLength. The ciphertext is unchanged.
        private static EncryptedPrivateKeyInfo WithKeyDerivationFunc(EncryptedPrivateKeyInfo encInfo,
            DerObjectIdentifier kdfOid, DerInteger keyLength)
        {
            PbeS2Parameters s2p = PbeS2Parameters.GetInstance(encInfo.EncryptionAlgorithm.Parameters);
            Pbkdf2Params pbkdf2 = Pbkdf2Params.GetInstance(s2p.KeyDerivationFunc.Parameters);

            Asn1EncodableVector v = new Asn1EncodableVector(4);
            v.Add(new DerOctetString(pbkdf2.GetSalt()));
            v.Add(pbkdf2.IterationCountObject);
            v.AddOptional(keyLength);
            v.Add(pbkdf2.Prf);

            var kdf = new KeyDerivationFunc(kdfOid, new DerSequence(v));
            var algID = new AlgorithmIdentifier(PkcsObjectIdentifiers.IdPbeS2,
                new PbeS2Parameters(kdf, s2p.EncryptionScheme));
            return new EncryptedPrivateKeyInfo(algID, encInfo.EncryptedData);
        }
    }
}
