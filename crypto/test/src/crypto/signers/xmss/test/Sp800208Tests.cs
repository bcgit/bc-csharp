using System;

using NUnit.Framework;

using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Signers.Xmss.Tests
{
    /// <summary>
    /// The NIST SP 800-208 hash functions and WOTS+ key derivation, written out from the standard and checked against
    /// what the signing engine builds: the toByte(x, 4) prefix of the n = 24 sets (sec. 5.2 and 5.4), PRF_keygen
    /// (sec. 5), and the derivation of a one-time key's secret values from it (sec. 6.2).
    /// </summary>
    /// <remarks>The XMSS half of bc-java's <c>SP800208Tests</c>; the XMSS^MT one arrives with the XMSS^MT signer.
    /// </remarks>
    [TestFixture]
    public class Sp800208Tests
    {
        /// <summary>
        /// F, H, H_msg, PRF and PRF_keygen of each n = 24 set as SP 800-208 sec. 5.2 and 5.4 give them, for example
        /// F(KEY, M) = T192(SHA-256(toByte(0, 4) || KEY || M)), against the functions the signing engine builds for
        /// the registered parameter set. An n = 32 set of each family is checked too, where the prefix stays
        /// toByte(x, 32) (sec. 5.1 and 5.3).
        /// </summary>
        [Test]
        public void TestKeyedHashFunctions()
        {
            CheckKeyedHashFunctions("XMSS-SHA2_10_192", Khf(0x0000000d), false, 24, 4);
            CheckKeyedHashFunctions("XMSS-SHAKE256_10_192", Khf(0x00000013), true, 24, 4);

            CheckKeyedHashFunctions("XMSS-SHA2_10_256", Khf(0x00000001), false, 32, 32);
            CheckKeyedHashFunctions("XMSS-SHAKE256_10_256", Khf(0x00000010), true, 32, 32);
        }

        /// <summary>
        /// The secret values of a one-time key, as SP 800-208 sec. 6.2 and Algorithm 10' derive them - sk[j] =
        /// PRF_keygen(S_XMSS, SEED || ADRS), ADRS the key's OTS hash address with chain address j and hash address
        /// and key-and-mask zero - for each SP 800-208 family, and for the RFC 8391 families SP 800-208 does not
        /// approve, which a new key derives the same way. The legacy derivation, PRF(PRF(SK_SEED, ADRS),
        /// toByte(j, 32)), is written out too: it is what every key bc-java 1.87 and earlier generated was built
        /// from, so it must not move either. A layer and tree address other than zero are used, so that the words an
        /// XMSS^MT layer adds are seen to take part.
        /// </summary>
        [Test]
        public void TestWotsPlusKeyDerivation()
        {
            CheckKeyDerivation("XMSS-SHA2_10_256", XmssParameters.LookupByOid(0x00000001), new Sha256Digest(), 32, 32);
            CheckKeyDerivation("XMSS-SHA2_10_192", XmssParameters.LookupByOid(0x0000000d), new Sha256Digest(), 24, 4);
            CheckKeyDerivation("XMSS-SHAKE256_10_256", XmssParameters.LookupByOid(0x00000010), new ShakeDigest(256),
                32, 32);
            CheckKeyDerivation("XMSS-SHAKE256_10_192", XmssParameters.LookupByOid(0x00000013), new ShakeDigest(256),
                24, 4);

            CheckKeyDerivation("XMSS-SHA2_10_512", XmssParameters.LookupByOid(0x00000004), new Sha512Digest(), 64, 64);
            CheckKeyDerivation("XMSS-SHAKE_10_256", XmssParameters.LookupByOid(0x00000007), new ShakeDigest(128), 32,
                32);
        }

        /// <summary>
        /// A new key has to go on signing the SP 800-208 way once it has been stored and read back. How a key derives
        /// its one-time keys, and at n = 24 which prefix it hashes with, is recorded in its traversal state (version 2
        /// of the state encoding), not in its parameter set, so a key whose stored state lost that record would come
        /// back as a legacy key and sign from one-time keys its tree was not built from - signatures that do not
        /// verify. The key is stored and read back before every signature.
        /// </summary>
        [Test]
        public void TestNewKeysSignAfterReload()
        {
            CheckSignsAfterReload(new XmssParameters(4, NistObjectIdentifiers.IdSha256, 24));
            CheckSignsAfterReload(new XmssParameters(4, NistObjectIdentifiers.IdShake256Len, 24));
            CheckSignsAfterReload(new XmssParameters(4, NistObjectIdentifiers.IdSha256));
            CheckSignsAfterReload(new XmssParameters(4, NistObjectIdentifiers.IdSha512));
        }

        /// <summary>
        /// The parameter set of a legacy key exists only so that the key goes on signing: handed back to the key pair
        /// generator it is refused rather than used to make another key of the kind SP 800-208 does not allow.
        /// </summary>
        [Test]
        public void TestLegacyParametersRefusedForKeyGeneration()
        {
            XmssParameters parameters = new XmssParameters(4, NistObjectIdentifiers.IdSha256, 24);
            Assert.IsFalse(parameters.HasLegacyKeyDerivation);
            Assert.IsFalse(parameters.HasLegacyHashPrefix);
            Assert.IsFalse(XmssParameters.LookupByOid(0x0000000d).HasLegacyKeyDerivation);

            XmssParameters legacy = parameters.WithLegacy(true);
            Assert.IsTrue(legacy.HasLegacyKeyDerivation);
            Assert.IsTrue(legacy.HasLegacyHashPrefix);
            // the prefix is legacy only at n = 24
            Assert.IsFalse(new XmssParameters(4, NistObjectIdentifiers.IdSha256).WithLegacy(true).HasLegacyHashPrefix);

            XmssKeyPairGenerator gen = new XmssKeyPairGenerator();
            gen.Init(new XmssKeyGenerationParameters(new SecureRandom(), legacy));
            ArgumentException e = Assert.Throws<ArgumentException>(() => gen.GenerateKeyPair());
            StringAssert.StartsWith("cannot generate a key with legacy parameters", e.Message);
        }

        private static void CheckSignsAfterReload(XmssParameters parameters)
        {
            string label = "XMSS " + parameters.TreeDigest + " n = " + parameters.TreeDigestSize;
            XmssKeyPairGenerator gen = new XmssKeyPairGenerator();
            gen.Init(new XmssKeyGenerationParameters(new SecureRandom(), parameters));
            AsymmetricCipherKeyPair kp = gen.GenerateKeyPair();
            XmssPublicKeyParameters pub = (XmssPublicKeyParameters)kp.Public;
            XmssPrivateKeyParameters key = (XmssPrivateKeyParameters)kp.Private;
            Assert.IsFalse(key.Parameters.HasLegacyKeyDerivation, label + ": generated as legacy");

            for (int i = 0; i != 6; i++)
            {
                XmssPrivateKeyParameters read = new XmssPrivateKeyParameters.Builder(parameters)
                    .WithPrivateKey(key.GetEncoded()).Build();
                Assert.IsFalse(read.Parameters.HasLegacyKeyDerivation, label + " leaf " + i + ": read back as legacy");

                XmssSigner signer = new XmssSigner();
                signer.Init(true, read);
                byte[] message = Strings.ToByteArray("reload " + i);
                byte[] signature = XmssHarnessTests.Sign(signer, message);

                XmssSigner verifier = new XmssSigner();
                verifier.Init(false, pub);
                Assert.IsTrue(XmssHarnessTests.Verify(verifier, message, signature),
                    label + " leaf " + i + ": did not verify");
                key = (XmssPrivateKeyParameters)signer.GetUpdatedPrivateKey();
            }
        }

        private static KeyedHashFunctions Khf(int oid) => XmssEngine.NewWotsPlus(XmssParameters.LookupByOid(oid)).Khf;

        private static void CheckKeyDerivation(string name, XmssParameters parameters, IDigest digest, int n,
            int prefixSize)
        {
            byte[] secretKeySeed = Fill(n, 0x11);
            byte[] publicSeed = Fill(n, 0x22);
            byte[] address = XmssAddress.OtsHashAddress(1, 3L, 5);

            WotsPlus wotsPlus = XmssEngine.NewWotsPlus(parameters);
            Assert.IsFalse(wotsPlus.Params.HasLegacyKeyDerivation, name + ": registered parameter set is legacy");
            byte[][] values = SecretValues(wotsPlus, secretKeySeed, publicSeed, address);

            for (int j = 0; j != values.Length; j++)
            {
                byte[] adrs = Arrays.Clone(address);
                Pack.UInt32_To_BE((uint)j, adrs, XmssAddress.ChainAddressOffset);

                Assert.IsTrue(Arrays.AreEqual(
                    KeyedHash(digest, n, prefixSize, 4, secretKeySeed, Arrays.Concatenate(publicSeed, adrs)),
                    values[j]), name + ": sk[" + j + "]");
            }

            WotsPlus legacy = new WotsPlus(new WotsPlusParameters(parameters.TreeDigestOid, n, true));
            values = SecretValues(legacy, secretKeySeed, publicSeed, address);

            int legacyPrefixSize = legacy.Params.HashPrefixSize;
            Assert.AreEqual(n, legacyPrefixSize, name + ": legacy prefix");
            byte[] keySeed = KeyedHash(digest, n, legacyPrefixSize, 3, secretKeySeed, address);
            for (int j = 0; j != values.Length; j++)
            {
                byte[] toByte = new byte[32];
                Pack.UInt32_To_BE((uint)j, toByte, 28);

                Assert.IsTrue(Arrays.AreEqual(KeyedHash(digest, n, legacyPrefixSize, 3, keySeed, toByte), values[j]),
                    name + ": legacy sk[" + j + "]");
            }
        }

        /// <summary>
        /// The first len1 secret values of the one-time key at the address, read off a signature of the all-zero
        /// digest: every base-w digit of it is zero, so those blocks take no chain steps and are the secret values
        /// themselves.
        /// </summary>
        private static byte[][] SecretValues(WotsPlus wotsPlus, byte[] secretKeySeed, byte[] publicSeed,
            byte[] address)
        {
            byte[] addr = Arrays.Clone(address);
            wotsPlus.ImportSecretKey(secretKeySeed, addr, publicSeed);
            // what the steps of a previous chain leave in the address: the derivation has to set both words to zero
            // itself, which a fresh address would not show
            Pack.UInt32_To_BE(0xFFFFFFFFU, addr, XmssAddress.HashAddressOffset);
            Pack.UInt32_To_BE(1U, addr, XmssAddress.KeyAndMaskOffset);

            byte[][] signature = wotsPlus.Sign(new byte[wotsPlus.Params.TreeDigestSize], addr);
            byte[][] values = new byte[wotsPlus.Params.Len1][];
            Array.Copy(signature, 0, values, 0, values.Length);
            return values;
        }

        private static void CheckKeyedHashFunctions(string name, KeyedHashFunctions khf, bool shake256, int n,
            int prefixSize)
        {
            byte[] key = Fill(n, 0x01);
            byte[] input = Fill(n, 0x02);
            byte[] input2 = Fill(2 * n, 0x03);
            byte[] msgKey = Fill(3 * n, 0x04);
            byte[] message = Strings.ToByteArray("keyed hash prefix");
            byte[] address = Fill(32, 0x05);

            byte[] output = new byte[n];
            khf.F(key, input, output);
            Assert.IsTrue(Arrays.AreEqual(KeyedHash(shake256, n, prefixSize, 0, key, input), output), name + ": F");

            khf.H(key, input2, output);
            Assert.IsTrue(Arrays.AreEqual(KeyedHash(shake256, n, prefixSize, 1, key, input2), output), name + ": H");

            Assert.IsTrue(Arrays.AreEqual(KeyedHash(shake256, n, prefixSize, 2, msgKey, message),
                khf.HMsg(msgKey, message)), name + ": H_msg");

            Assert.IsTrue(Arrays.AreEqual(KeyedHash(shake256, n, prefixSize, 3, key, address), khf.Prf(key, address)),
                name + ": PRF");

            byte[] seedAndAddress = Fill(n + 32, 0x06);
            khf.PrfKeygen(key, seedAndAddress, output);
            Assert.IsTrue(Arrays.AreEqual(KeyedHash(shake256, n, prefixSize, 4, key, seedAndAddress), output),
                name + ": PRF_keygen");
        }

        private static byte[] KeyedHash(bool shake256, int n, int prefixSize, int i, byte[] key, byte[] input) =>
            KeyedHash(shake256 ? (IDigest)new ShakeDigest(256) : new Sha256Digest(), n, prefixSize, i, key, input);

        /// <summary>
        /// toByte(i, prefixSize) || key || input, hashed with the digest and truncated to n bytes, or for an XOF
        /// squeezed to n bytes. The digest is reset by the hash, so one instance serves every call.
        /// </summary>
        private static byte[] KeyedHash(IDigest digest, int n, int prefixSize, int i, byte[] key, byte[] input)
        {
            byte[] toByte = new byte[prefixSize];
            toByte[prefixSize - 1] = (byte)i;

            digest.BlockUpdate(toByte, 0, toByte.Length);
            digest.BlockUpdate(key, 0, key.Length);
            digest.BlockUpdate(input, 0, input.Length);

            if (digest is IXof xof)
            {
                byte[] output = new byte[n];
                xof.OutputFinal(output, 0, n);
                return output;
            }

            byte[] full = new byte[digest.GetDigestSize()];
            digest.DoFinal(full, 0);
            return Arrays.CopyOfRange(full, 0, n);
        }

        /// <summary>Bytes counting up from <paramref name="start"/>, so that reordered input shows.</summary>
        private static byte[] Fill(int length, int start)
        {
            byte[] bytes = new byte[length];
            for (int i = 0; i != length; i++)
            {
                bytes[i] = (byte)(start + i);
            }
            return bytes;
        }
    }
}
