using System;
using System.IO;

using NUnit.Framework;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Bcpg.OpenPgp.Tests
{
    /// <summary>
    /// A CFB protected secret key (S2K usage 254) does not protect the public key stored with it, so unlocking checks
    /// that the decrypted secret matches it (RFC 9580 sec. 13.7, "Victory by KO").
    /// </summary>
    [TestFixture]
    [Parallelizable(ParallelScope.All)]
    public class SecretKeyConsistencyTest
    {
        private static readonly SecureRandom Random = new SecureRandom();
        private static readonly char[] PassPhrase = "hello world".ToCharArray();
        private static readonly string Mismatch = "secret key does not match its public key";

        // Two 1024-bit groups (p, q, g) with 160-bit q, from DsaParametersGenerator (certainty 100)
        private static readonly DsaParameters DsaParams = new DsaParameters(
            new BigInteger(
                "d910570cc91a2185a4059d861af3370bf4294f9d18bc280a4eadcefbd2f0c18d" +
                "07e8a8b52a6901257f5e2af790d4c1485868fe93541f3ceef44735a5f3823c21" +
                "6b6f05d37399720e38a7ebe682348983f060fc74c4b93da8d9324eeb74ef73b8" +
                "6f20e19a7a96147149915c63dffe7a5bad2f6c8f6eb363fd3d1a1e4e653aaeb5", 16),
            new BigInteger("f48c5134aad9e8877f1ef5c1e3b1f6e3718c4911", 16),
            new BigInteger(
                "5b531833b0e88a30801533d5339060dc17caaa722f4461b1dadd6735621deb8e" +
                "8c8ea23b430f8d212a5802321ad14b251499c19d541655f70b753f237a3fb36e" +
                "32ae0be69682f9d8ad0c6514a612a7609a5598a58ea0a4d7d12ee864c8f37587" +
                "5ae1b02758237d707fa52d49cb371e0e3b8a8c5040fdf9c32fd4039d6b5b2c36", 16));

        private static readonly DsaParameters DsaParamsOther = new DsaParameters(
            new BigInteger(
                "d44a8282a1e147b9204e521130b4fdaf63b0c2ef08d5621fb53edd00967d21cd" +
                "ae2395d1dd91edbbc09e14f1710a19590166d99e64cb99f3c62c3292c9a0ad7b" +
                "d1e71cba1cf7a4169c5bd0c3c312d7e6df01bf09e47e4ef46ecf759e05cab9aa" +
                "f5d52287fa01b703de0bc1ade2786416634c2f62ffea4e90567a8a6c0a4a57eb", 16),
            new BigInteger("f962ce79d1d040c7b9f1717289fde064fc0df195", 16),
            new BigInteger(
                "8da57b96f235f402a98b28bf2ad3124e60dd936d02364727cded28a8ff62af80" +
                "3647220bbf0812e51da1a56ba847665c9fcf673c2fb307bce4ca24e71efd1eaf" +
                "0b75da6f1d485bbde0cde555bad8e74f16b8f9c1e06a890bffa79cb0b71d24a3" +
                "9f179f72d423f0a8a20cbbe55f58d46532d3cd532d9741bb6b87ed5a574bee87", 16));

        // A 1024-bit safe prime p for which 2 has order (p - 1)/2, from ElGamalParametersGenerator (certainty 100)
        private static readonly ElGamalParameters ElGamalParams = new ElGamalParameters(
            new BigInteger(
                "84d6fd525135b629c18b71df9401875c904f5554d8f62534fc732f288b737b8c" +
                "d6b5b14b33c11aff488a993a97a74b609332d1150a6fb06861dd994a77bfd6a7" +
                "658ac3a83f1d99843ad27ad97865f71c6877e815c169b139a9dc004580181d7d" +
                "d7745149b2bd60d502c2ef73fd71fb9190c9fc3c195cd239c36d4b090292d4af", 16),
            BigInteger.Two);

        [Test]
        public void CheckDsa()
        {
            var kpGen = GeneratorUtilities.GetKeyPairGenerator("DSA");
            kpGen.Init(new DsaKeyGenerationParameters(Random, DsaParams));

            CheckAlgorithm("DSA", PublicKeyAlgorithmTag.Dsa, kpGen);
        }

        [Test]
        public void CheckECDH() => CheckECAlgorithm("brainpoolP256r1", PublicKeyAlgorithmTag.ECDH);

        [Test]
        public void CheckECDsa() => CheckECAlgorithm("P-256", PublicKeyAlgorithmTag.ECDsa);

        [Test]
        public void CheckEd25519()
        {
            var kpGen = GeneratorUtilities.GetKeyPairGenerator("Ed25519");
            kpGen.Init(new Ed25519KeyGenerationParameters(Random));

            CheckAlgorithm("Ed25519", PublicKeyAlgorithmTag.EdDsa_Legacy, kpGen);
            CheckAlgorithm("Ed25519", PublicKeyAlgorithmTag.Ed25519, kpGen);
        }

        [Test]
        public void CheckEd448()
        {
            var kpGen = GeneratorUtilities.GetKeyPairGenerator("Ed448");
            kpGen.Init(new Ed448KeyGenerationParameters(Random));

            CheckAlgorithm("Ed448", PublicKeyAlgorithmTag.EdDsa_Legacy, kpGen);
            CheckAlgorithm("Ed448", PublicKeyAlgorithmTag.Ed448, kpGen);
        }

        [Test]
        public void CheckElGamal()
        {
            var kpGen = GeneratorUtilities.GetKeyPairGenerator("ElGamal");
            kpGen.Init(new ElGamalKeyGenerationParameters(Random, ElGamalParams));

            CheckAlgorithm("ElGamal", PublicKeyAlgorithmTag.ElGamalEncrypt, kpGen);
        }

        [Test]
        public void CheckRsa() => CheckAlgorithm("RSA", PublicKeyAlgorithmTag.RsaGeneral, 1024);

        [Test]
        public void CheckX25519()
        {
            var kpGen = GeneratorUtilities.GetKeyPairGenerator("X25519");
            kpGen.Init(new X25519KeyGenerationParameters(Random));

            CheckAlgorithm("X25519", PublicKeyAlgorithmTag.ECDH, kpGen);
            CheckAlgorithm("X25519", PublicKeyAlgorithmTag.X25519, kpGen);
        }

        [Test]
        public void CheckX448()
        {
            var kpGen = GeneratorUtilities.GetKeyPairGenerator("X448");
            kpGen.Init(new X448KeyGenerationParameters(Random));

            CheckAlgorithm("X448", PublicKeyAlgorithmTag.ECDH, kpGen);
            CheckAlgorithm("X448", PublicKeyAlgorithmTag.X448, kpGen);
        }

        /// <summary>
        /// p, q and g from another group with y and the secret left alone; and q alone replaced.
        /// </summary>
        [Test]
        public void DsaGroupSubstitution()
        {
            var kpGen = GeneratorUtilities.GetKeyPairGenerator("DSA");
            kpGen.Init(new DsaKeyGenerationParameters(Random, DsaParams));

            DateTime now = DateTime.UtcNow;
            PgpKeyPair victim = CreateV4KeyPair(PublicKeyAlgorithmTag.Dsa, kpGen.GenerateKeyPair(), now);

            var otherGen = GeneratorUtilities.GetKeyPairGenerator("DSA");
            otherGen.Init(new DsaKeyGenerationParameters(Random, DsaParamsOther));

            PgpKeyPair other = CreateV4KeyPair(PublicKeyAlgorithmTag.Dsa, otherGen.GenerateKeyPair(), now);

            DsaPublicBcpgKey vPub = (DsaPublicBcpgKey)victim.PublicKey.PublicKeyPacket.Key;
            DsaPublicBcpgKey oPub = (DsaPublicBcpgKey)other.PublicKey.PublicKeyPacket.Key;
            Assert.True(!vPub.P.Equals(oPub.P) && !vPub.Q.Equals(oPub.Q), "fresh group");
            PgpSecretKey secKey = Protect(victim);

            ExpectMismatch("DSA group", WithPublicKey(secKey, new DsaPublicBcpgKey(oPub.P, oPub.Q, oPub.G, vPub.Y)));

            BigInteger otherQ = vPub.Q.NextProbablePrime();
            ExpectMismatch("DSA q", WithPublicKey(secKey, new DsaPublicBcpgKey(vPub.P, otherQ, vPub.G, vPub.Y)));
        }

        // an intact key unlocks; the same encrypted secret beside another key's public key does not
        private void CheckAlgorithm(string name, PublicKeyAlgorithmTag algorithm, int size)
        {
            var kpGen = GeneratorUtilities.GetKeyPairGenerator(name);
            kpGen.Init(new KeyGenerationParameters(Random, size));

            CheckAlgorithm(name, algorithm, kpGen);
        }

        // an intact key unlocks; the same encrypted secret beside another key's public key does not
        private void CheckAlgorithm(string name, PublicKeyAlgorithmTag algorithm, IAsymmetricCipherKeyPairGenerator kpGen)
        {
            string label = name + "/" + algorithm;

            DateTime now = DateTime.UtcNow;
            PgpKeyPair victim = CreateV4KeyPair(algorithm, kpGen.GenerateKeyPair(), now);
            PgpKeyPair other = CreateV4KeyPair(algorithm, kpGen.GenerateKeyPair(), now);

            PgpSecretKey secKey = Protect(victim);
            Assert.NotNull(secKey.ExtractPrivateKeyUtf8(PassPhrase), label + ": intact key");

            PgpSecretKey tampered = WithPublicKey(secKey, other.PublicKey.PublicKeyPacket.Key);
            ExpectMismatch(label, tampered);
        }

        // an intact key unlocks; the same encrypted secret beside another key's public key does not
        private void CheckECAlgorithm(string curve, PublicKeyAlgorithmTag algorithm)
        {
            string label = "EC/" + algorithm;
            var kpGen = GeneratorUtilities.GetKeyPairGenerator("EC");
            kpGen.Init(new ECKeyGenerationParameters(ECDomainParameters.LookupName(curve), Random));

            CheckAlgorithm("EC", algorithm, kpGen);
        }

        private void ExpectMismatch(string label, PgpSecretKey tampered)
        {
            try
            {
                tampered.ExtractPrivateKeyUtf8(PassPhrase);
                Assert.Fail(label + ": substituted public key accepted on unlock");
            }
            catch (PgpException e)
            {
                Assert.AreEqual(Mismatch, e.Message, label);
            }

            // re-protecting must not carry the substituted public key over either
            try
            {
                PgpSecretKey.CopyWithNewPasswordUtf8(tampered, oldPassPhrase: PassPhrase, newPassPhrase: PassPhrase,
                    SymmetricKeyAlgorithmTag.Aes256, Random);
                Assert.Fail(label + ": substituted public key accepted on change of password");
            }
            catch (PgpException e)
            {
                Assert.AreEqual(Mismatch, e.Message, label);
            }
        }

        private PgpSecretKey Protect(PgpKeyPair kp)
        {
            byte[] rawPassPhrase = PgpUtilities.EncodePassPhrase(PassPhrase, utf8: true);
            PgpSecretKey secKey = new PgpSecretKey(kp.PrivateKey, kp.PublicKey, SymmetricKeyAlgorithmTag.Aes256,
                rawPassPhrase, clearPassPhrase: true, useSha1: true, Random, isMasterKey: true);
            Assert.AreEqual(SecretKeyPacket.UsageSha1, secKey.S2kUsage);
            return secKey;
        }

        private static PgpKeyPair CreateV4KeyPair(PublicKeyAlgorithmTag algorithm, AsymmetricCipherKeyPair keyPair,
            DateTime time)
        {
            // TODO[openpgp] Support explicit version here
            //return new PgpKeyPair(PublicKeyPacket.Version4, algorithm, keyPair, time);
            return new PgpKeyPair(algorithm, keyPair, time);
        }

        // the stored packet with its public key replaced and the encrypted secret kept byte for byte
        private static PgpSecretKey WithPublicKey(PgpSecretKey secKey, IBcpgKey newPubKey)
        {
            SecretKeyPacket sp = (SecretKeyPacket)new BcpgInputStream(new MemoryStream(secKey.GetEncoded()))
                .ReadPacket();
            PublicKeyPacket pp = sp.PublicKeyPacket;
            PublicKeyPacket newPp = new PublicKeyPacket(pp.VersionByte, pp.Algorithm, pp.GetTime(), newPubKey);
            SecretKeyPacket newSp = new SecretKeyPacket(newPp, sp.EncAlgorithm, sp.S2kUsage, sp.S2k, sp.GetIV(),
                sp.GetSecretKeyData());

            return new PgpSecretKey(newSp, new PgpPublicKey(newPp));
        }
    }
}
