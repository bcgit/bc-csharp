using System;
using System.IO;

using NUnit.Framework;

using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;
using Org.BouncyCastle.Utilities.Test;

namespace Org.BouncyCastle.Crypto.Signers.Xmss.Tests
{
    /// <summary>Test cases for XmssMTPrivateKeyParameters class.</summary>
    /// <remarks>
    /// <para>
    /// The methods after <see cref="TestPrivateKeyParsingSha256"/> compare what this key and the engine under it
    /// produce with what bc-java produces for the same seeds.
    /// </para>
    /// </remarks>
    [TestFixture]
    public class XmssMTPrivateKeyTests
    {
        private static readonly byte[] Message = new byte[]{ 1, 2, 3, 4 };

        /// <summary>
        /// A stored XMSS^MT private key whose index has been rolled back while its BDS traversal state stayed
        /// advanced is refused at decode: it would otherwise sign a second message under a one-time key already
        /// used (RFC 8391 sec. 1.1), and the signature would verify.
        /// </summary>
        [Test]
        public void TestIndexRollbackRejected()
        {
            int height = 6, layers = 2;
            XmssMTParameters parameters = new XmssMTParameters(height, layers, new Sha256Digest());
            AsymmetricCipherKeyPair kp = Generate(parameters, new SecureRandom());

            XmssMTSigner signer = new XmssMTSigner();
            signer.Init(true, kp.Private);
            for (int i = 0; i != 5; i++)
            {
                XmssHarnessTests.Sign(signer, Strings.ToByteArray("message"));
            }
            XmssMTPrivateKeyParameters advanced = (XmssMTPrivateKeyParameters)signer.GetUpdatedPrivateKey();
            Assert.AreEqual(5, advanced.Index);

            byte[] enc = advanced.GetEncoded();

            // the encoding opens with the index, in ceil(totalHeight / 8) octets
            int indexSize = (height + 7) / 8;
            for (int roll = 0; roll != 5; roll++)
            {
                byte[] rolled = Arrays.Clone(enc);
                for (int i = 0; i != indexSize; i++)
                {
                    rolled[i] = 0;
                }
                rolled[indexSize - 1] = (byte)roll;

                ArgumentException e = Assert.Throws<ArgumentException>(
                    () => new XmssMTPrivateKeyParameters.Builder(parameters).WithPrivateKey(rolled).Build(),
                    "no exception on index rolled back to " + roll);
                StringAssert.StartsWith("BDS state has wrong index for layer", e.Message);
            }

            // the untouched encoding still decodes, and still signs verifiably
            XmssMTPrivateKeyParameters decoded =
                new XmssMTPrivateKeyParameters.Builder(parameters).WithPrivateKey(enc).Build();
            Assert.AreEqual(5, decoded.Index);

            XmssMTSigner s2 = new XmssMTSigner();
            s2.Init(true, decoded);
            byte[] sig = XmssHarnessTests.Sign(s2, Strings.ToByteArray("message"));
            XmssMTSigner v = new XmssMTSigner();
            v.Init(false, kp.Public);
            Assert.IsTrue(XmssHarnessTests.Verify(v, Strings.ToByteArray("message"), sig));
        }

        /// <summary>
        /// An index outside 0 to maxIndex + 1 is refused whatever the traversal state came from. With a state map
        /// the per-layer check compares only the low bits of each position, so these two indices, 2^h away from
        /// the key's own, agree with the map on every layer and need the bound of their own.
        /// </summary>
        [Test]
        public void TestIndexOutOfRangeRejectedWithAStateMap()
        {
            XmssMTParameters parameters = new XmssMTParameters(4, 2, new Sha256Digest());
            XmssMTPrivateKeyParameters key =
                (XmssMTPrivateKeyParameters)Generate(parameters, new SecureRandom()).Private;

            XmssEngine.GenerateMTSignature(key, Message);

            long span = 1L << parameters.Height;
            foreach (long index in new long[]{ key.Index - span, key.Index + span })
            {
                XmssMTPrivateKeyParameters.Builder builder = new XmssMTPrivateKeyParameters.Builder(parameters)
                    .WithSecretKeySeed(key.GetSecretKeySeed()).WithSecretKeyPrf(key.GetSecretKeyPrf())
                    .WithPublicSeed(key.GetPublicSeed()).WithRoot(key.GetRoot())
                    .WithIndex(index).WithBdsState(key.GetBdsState());

                ArgumentException e = Assert.Throws<ArgumentException>(() => builder.Build(), "index " + index);
                Assert.AreEqual("index out of bounds", e.Message);
            }
        }

        /// <summary>
        /// Every index a key can reach still encodes and decodes, and the decoded key still signs verifiably - the
        /// compatibility half of <see cref="TestIndexRollbackRejected"/>. A layer whose leaf index is zero
        /// legitimately carries the previous subtree's final index, and walking the whole key space is what proves
        /// the binding tolerates that one position.
        /// </summary>
        [Test]
        [Explicit] // slow: ~15s
        public void TestEveryIndexRoundTrips()
        {
            int height = 6, layers = 3;
            XmssMTParameters parameters = new XmssMTParameters(height, layers, new Sha256Digest());
            AsymmetricCipherKeyPair kp = Generate(parameters, new SecureRandom());
            XmssMTPrivateKeyParameters key = (XmssMTPrivateKeyParameters)kp.Private;
            XmssMTSigner signer = new XmssMTSigner();

            int total = 1 << height;
            for (int i = 0; i != total; i++)
            {
                XmssMTPrivateKeyParameters decoded = new XmssMTPrivateKeyParameters.Builder(parameters)
                    .WithPrivateKey(key.GetEncoded()).Build();
                Assert.AreEqual(key.Index, decoded.Index);

                XmssMTSigner ds = new XmssMTSigner();
                ds.Init(true, decoded);
                byte[] sig = XmssHarnessTests.Sign(ds, Strings.ToByteArray("message"));
                XmssMTSigner v = new XmssMTSigner();
                v.Init(false, kp.Public);
                Assert.IsTrue(XmssHarnessTests.Verify(v, Strings.ToByteArray("message"), sig), "index " + key.Index);

                if (i == total - 1)
                {
                    break;
                }
                signer.Init(true, key);
                XmssHarnessTests.Sign(signer, Strings.ToByteArray("message"));
                key = (XmssMTPrivateKeyParameters)signer.GetUpdatedPrivateKey();
            }
        }

        /// <summary>
        /// A Java object-serialization gadget in place of the BDS state of an XMSS key is refused, with the codec's
        /// <see cref="IOException"/> as the cause: nothing in this port reads Java serialization at all.
        /// </summary>
        /// <remarks>
        /// The Java method lives in this fixture although it is about an XMSS key. Its second half hands the same bytes
        /// to the private key factory, which refuses them as a PrivateKeyInfo before any key is built; Java generates
        /// an unrelated height 10 key pair there and does nothing with it, which is left out.
        /// </remarks>
        [Test]
        public void TestPrivateKeySerialisation()
        {
            string stream =
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAArO0ABXNyACJzdW4u"
                + "cm1pLnNlcnZlci5BY3RpdmF0aW9uR3JvdXBJbXBsT+r9SAwuMqcCAARaAA1ncm91cEluYWN0aXZlTAAGYWN0aXZldAAVTGph"
                + "dmEvdXRpbC9IYXNodGFibGU7TAAHZ3JvdXBJRHQAJ0xqYXZhL3JtaS9hY3RpdmF0aW9uL0FjdGl2YXRpb25Hcm91cElEO0wA"
                + "CWxvY2tlZElEc3QAEExqYXZhL3V0aWwvTGlzdDt4cgAjamF2YS5ybWkuYWN0aXZhdGlvbi5BY3RpdmF0aW9uR3JvdXCVLvKw"
                + "BSnVVAIAA0oAC2luY2FybmF0aW9uTAAHZ3JvdXBJRHEAfgACTAAHbW9uaXRvcnQAJ0xqYXZhL3JtaS9hY3RpdmF0aW9uL0Fj"
                + "dGl2YXRpb25Nb25pdG9yO3hyACNqYXZhLnJtaS5zZXJ2ZXIuVW5pY2FzdFJlbW90ZU9iamVjdEUJEhX14n4xAgADSQAEcG9y"
                + "dEwAA2NzZnQAKExqYXZhL3JtaS9zZXJ2ZXIvUk1JQ2xpZW50U29ja2V0RmFjdG9yeTtMAANzc2Z0AChMamF2YS9ybWkvc2Vy"
                + "dmVyL1JNSVNlcnZlclNvY2tldEZhY3Rvcnk7eHIAHGphdmEucm1pLnNlcnZlci5SZW1vdGVTZXJ2ZXLHGQcSaPM5+wIAAHhy"
                + "ABxqYXZhLnJtaS5zZXJ2ZXIuUmVtb3RlT2JqZWN002G0kQxhMx4DAAB4cHcSABBVbmljYXN0U2VydmVyUmVmeAAAFbNwcAAA"
                + "AAAAAAAAcHAAcHBw";

            XmssParameters parameters = new XmssParameters(10, new Sha256Digest());

            byte[] output = Base64.Decode(Strings.ToUtf8ByteArray(stream));

            ArgumentException e = Assert.Throws<ArgumentException>(
                () => new XmssPrivateKeyParameters.Builder(parameters).WithPrivateKey(output).Build());
            Assert.IsInstanceOf<IOException>(e.InnerException);

            // same exploit, other method
            Assert.Catch<ArgumentException>(() => PrivateKeyFactory.CreateKey(output));
        }

        /// <summary>A generated key's encoding reads back to a key that encodes the same.</summary>
        [Test]
        public void TestPrivateKeyParsingSha256()
        {
            XmssMTParameters parameters = new XmssMTParameters(20, 10, new Sha256Digest());
            AsymmetricCipherKeyPair kp = Generate(parameters, new SecureRandom());
            byte[] privateKey = ((XmssMTPrivateKeyParameters)kp.Private).GetEncoded();
            byte[] publicKey = ((XmssMTPublicKeyParameters)kp.Public).GetEncoded();

            XmssMTPrivateKeyParameters priv = new XmssMTPrivateKeyParameters.Builder(parameters)
                .WithPrivateKey(privateKey).Build();
            XmssMTPublicKeyParameters pub = new XmssMTPublicKeyParameters.Builder(parameters)
                .WithPublicKey(publicKey).Build();

            Assert.IsTrue(Arrays.AreEqual(priv.GetRoot(), pub.GetRoot()));
            Assert.IsTrue(Arrays.AreEqual(priv.GetPublicSeed(), pub.GetPublicSeed()));
            Assert.IsTrue(Arrays.AreEqual(privateKey, priv.GetEncoded()));
        }

        /*
         * Java vectors: XMSSEngine.generateMTKeyPair over a SecureRandom handing out 0, 1, 2, ... in turn, then
         * generateMTSignature(key, {1, 2, 3, 4}), extractKeyShard(3), generateMTSignature again, a key recovered
         * through the builder at index 5 from the same seeds, and the key rolled on to its exhausted index. Every key
         * encoding is compared in full - each carries the BDS state map - and each signature by its SHA-256.
         * Index 4 is the first leaf of the second layer-zero subtree, so sig4 and priv5 cover a layer transition.
         * The JavaVectors_ ones are bc-java 70ece0fdc's, whose keys derive their WOTS+ private keys with PRF_keygen
         * (SP 800-208 sec. 6.2) and at n = 24 hash with the toByte(x, 4) prefix (sec. 5.2 and 5.4), and whose state
         * map is version 2. The JavaVectors_Legacy_ ones are bc-java e40316b's, which did neither and wrote version 1:
         * a key stored that way has to go on signing the way it did.
         */

        [Test]
        public void JavaVectors_Sha256_H4D2()
        {
            CheckJavaVectors(new XmssMTParameters(4, 2, NistObjectIdentifiers.IdSha256), false, Sha256H4D2Pub,
                Sha256H4D2Priv0, "3ebb061f4304d1e9562cc9bdeb2734ca74dda8613c722ca554809093753ff355", Sha256H4D2Priv1, Sha256H4D2Shard, Sha256H4D2Priv4, "0a015b72c822adeaf4c59a3d6dcd166a15aa94335ca431067dbdc4861fc2ae1d",
                Sha256H4D2Priv5, Sha256H4D2Exhausted);
        }

        [Test]
        public void JavaVectors_Shake256_192_H4D2()
        {
            CheckJavaVectors(new XmssMTParameters(4, 2, NistObjectIdentifiers.IdShake256Len, 24), false,
                Shake256_192H4D2Pub, Shake256_192H4D2Priv0, "cc6c34ac44b469943c4a9e109b840f7b5a42eb5ff5d93ef9236dfd438aa30999", Shake256_192H4D2Priv1, Shake256_192H4D2Shard,
                Shake256_192H4D2Priv4, "70f3d2f8249d59eea209625f770713e2904b53bb57d03bb31c5d30ca5e1db8fe", Shake256_192H4D2Priv5, Shake256_192H4D2Exhausted);
        }

        [Test]
        public void JavaVectors_Legacy_Sha256_H4D2()
        {
            CheckJavaVectors(new XmssMTParameters(4, 2, NistObjectIdentifiers.IdSha256), true, LegacySha256H4D2Pub,
                LegacySha256H4D2Priv0, "0e701127b5fd457ff7dcf3f53645e1dca2ba413a2395ade1086eb4316ba7330a",
                LegacySha256H4D2Priv1, LegacySha256H4D2Shard, LegacySha256H4D2Priv4,
                "75c3b7ae428cfbce0eca9119f17ae0f0fa1c519b4ae2d5783a2f1ead6b903686", LegacySha256H4D2Priv5,
                LegacySha256H4D2Exhausted);
        }

        [Test]
        public void JavaVectors_Legacy_Shake256_192_H4D2()
        {
            CheckJavaVectors(new XmssMTParameters(4, 2, NistObjectIdentifiers.IdShake256Len, 24), true,
                LegacyShake256_192H4D2Pub, LegacyShake256_192H4D2Priv0,
                "69c33cd440c498f83948753e6b8b56d4ddb81fcf0b9f1eb34469ea020aba8bca",
                LegacyShake256_192H4D2Priv1, LegacyShake256_192H4D2Shard, LegacyShake256_192H4D2Priv4,
                "130f6b5d0092cbdf358342ef4d05ed2b17bbeac78b8b3d779fc448ec0ba96661",
                LegacyShake256_192H4D2Priv5, LegacyShake256_192H4D2Exhausted);
        }

        /// <summary>
        /// A registered parameter set carries its four byte identifier in front of the public key, and its private
        /// key's state map holds the top layer's state from generation on.
        /// </summary>
        [Test]
        public void JavaVectors_XmssMTSha2_20_4_256()
        {
            CheckRegisteredSet(false, XmssMTSha2_20_4_256Pub, XmssMTSha2_20_4_256Priv);
        }

        [Test]
        public void JavaVectors_Legacy_XmssMTSha2_20_4_256()
        {
            CheckRegisteredSet(true, LegacyXmssMTSha2_20_4_256Pub, LegacyXmssMTSha2_20_4_256Priv);
        }

        private static void CheckRegisteredSet(bool legacy, string pub, string priv)
        {
            XmssMTParameters parameters = XmssMTParameters.LookupByOid(2);
            AsymmetricCipherKeyPair kp = legacy
                ? GenerateLegacy(parameters, CountingRandom(parameters.TreeDigestSize))
                : Generate(parameters, CountingRandom(parameters.TreeDigestSize));

            Assert.AreEqual(pub, Hex.ToHexString(((XmssMTPublicKeyParameters)kp.Public).GetEncoded()));
            Assert.AreEqual(priv, Hex.ToHexString(((XmssMTPrivateKeyParameters)kp.Private).GetEncoded()));

            XmssMTPrivateKeyParameters decoded = new XmssMTPrivateKeyParameters.Builder(parameters)
                .WithPrivateKey(Hex.Decode(priv)).Build();
            Assert.AreEqual(legacy, decoded.Parameters.HasLegacyKeyDerivation);
            Assert.AreEqual(priv, Hex.ToHexString(decoded.GetEncoded()));
        }

        private static void CheckJavaVectors(XmssMTParameters parameters, bool legacy, string pub, string priv0,
            string sig0, string priv1, string shard, string priv4, string sig4, string priv5, string exhausted)
        {
            AsymmetricCipherKeyPair kp = legacy
                ? GenerateLegacy(parameters, CountingRandom(parameters.TreeDigestSize))
                : Generate(parameters, CountingRandom(parameters.TreeDigestSize));
            XmssMTPrivateKeyParameters priv = (XmssMTPrivateKeyParameters)kp.Private;
            XmssMTPublicKeyParameters pubKey = (XmssMTPublicKeyParameters)kp.Public;
            Assert.AreEqual(legacy, priv.Parameters.HasLegacyKeyDerivation);

            Assert.AreEqual(pub, Hex.ToHexString(pubKey.GetEncoded()), "pub");
            Assert.AreEqual(priv0, Hex.ToHexString(priv.GetEncoded()), "priv0");

            byte[] signature0 = XmssEngine.GenerateMTSignature(priv, Message);
            Assert.AreEqual(sig0, XmssTestData.Sha256Hex(signature0), "sig0");
            Assert.AreEqual(priv1, Hex.ToHexString(priv.GetEncoded()), "priv1");
            Assert.IsTrue(XmssEngine.VerifyMTSignature(pubKey, Message, signature0));

            XmssMTPrivateKeyParameters shardKey = priv.ExtractKeyShard(3);
            Assert.AreEqual(shard, Hex.ToHexString(shardKey.GetEncoded()), "shard");
            Assert.AreEqual(priv4, Hex.ToHexString(priv.GetEncoded()), "priv4");

            byte[] signature4 = XmssEngine.GenerateMTSignature(priv, Message);
            Assert.AreEqual(sig4, XmssTestData.Sha256Hex(signature4), "sig4");
            Assert.IsTrue(XmssEngine.VerifyMTSignature(pubKey, Message, signature4));
            Assert.AreEqual(priv5, Hex.ToHexString(priv.GetEncoded()), "priv5");

            // recovery through the builder at an index, which walks the hypertree to it: under the parameter set as
            // registered, the root alone tells a legacy key apart
            XmssMTPrivateKeyParameters recovered = new XmssMTPrivateKeyParameters.Builder(parameters)
                .WithSecretKeySeed(priv.GetSecretKeySeed()).WithSecretKeyPrf(priv.GetSecretKeyPrf())
                .WithPublicSeed(priv.GetPublicSeed()).WithRoot(priv.GetRoot()).WithIndex(5).Build();
            Assert.AreEqual(legacy, recovered.Parameters.HasLegacyKeyDerivation, "rec5 derivation");
            Assert.AreEqual(priv5, Hex.ToHexString(recovered.GetEncoded()), "rec5");
            Assert.AreEqual(priv, recovered);

            for (int i = 0; i != 11; i++)
            {
                priv.RollKey();
            }
            Assert.AreEqual(16, priv.Index);
            Assert.AreEqual(exhausted, Hex.ToHexString(priv.GetEncoded()), "exhausted");
            // an exhausted key's map has no layers left, and still says how the key was generated
            Assert.AreEqual(legacy, priv.Parameters.HasLegacyKeyDerivation, "exhausted derivation");

            // and the Java encodings read back to keys that encode the same, under the parameter set as registered
            foreach (string encoding in new string[]{ priv0, priv1, shard, priv4, priv5, exhausted })
            {
                XmssMTPrivateKeyParameters decoded = new XmssMTPrivateKeyParameters.Builder(parameters)
                    .WithPrivateKey(Hex.Decode(encoding)).Build();
                Assert.AreEqual(legacy, decoded.Parameters.HasLegacyKeyDerivation);
                Assert.AreEqual(encoding, Hex.ToHexString(decoded.GetEncoded()));
            }
        }

        private static SecureRandom CountingRandom(int n)
        {
            byte[] data = new byte[3 * n];
            for (int i = 0; i != data.Length; i++)
            {
                data[i] = (byte)i;
            }
            return FixedSecureRandom.From(data);
        }

        /// <summary>
        /// A key pair as bc-java 1.87 and earlier generated it, from seeds drawn in the generator's order: the top
        /// layer's tree alone, as key generation builds it. The public key carries the private key's legacy parameter
        /// set, so that at n = 24 it verifies with the legacy prefix the key signs with.
        /// </summary>
        private static AsymmetricCipherKeyPair GenerateLegacy(XmssMTParameters parameters, SecureRandom random)
        {
            XmssMTParameters legacy = parameters.WithLegacy(true);
            int n = parameters.TreeDigestSize;
            byte[] secretKeySeed = SecureRandom.GetNextBytes(random, n);
            byte[] secretKeyPrf = SecureRandom.GetNextBytes(random, n);
            byte[] publicSeed = SecureRandom.GetNextBytes(random, n);

            BdsStateMap bdsState = new BdsStateMap(legacy, 0L, publicSeed, secretKeySeed);
            byte[] root = XmssEngine.GetRootFromSeeds(legacy, publicSeed, secretKeySeed);

            XmssMTPrivateKeyParameters privateKey = new XmssMTPrivateKeyParameters.Builder(legacy)
                .WithSecretKeySeed(secretKeySeed).WithSecretKeyPrf(secretKeyPrf).WithPublicSeed(publicSeed)
                .WithRoot(root).WithBdsState(bdsState).Build();
            XmssMTPublicKeyParameters publicKey = new XmssMTPublicKeyParameters.Builder(legacy).WithRoot(root)
                .WithPublicSeed(publicSeed).Build();
            return new AsymmetricCipherKeyPair(publicKey, privateKey);
        }

        private static AsymmetricCipherKeyPair Generate(XmssMTParameters parameters, SecureRandom random)
        {
            XmssMTKeyPairGenerator kpGen = new XmssMTKeyPairGenerator();
            kpGen.Init(new XmssMTKeyGenerationParameters(random, parameters));
            return kpGen.GenerateKeyPair();
        }

        // the same flows under bc-java 70ece0fdc, SP 800-208 key derivation and n = 24 prefix
        private const string Sha256H4D2Pub =
            "4754046657b88546756b43dfe1d3ba595990a5dbb08c3ad732ecf2fa48f50cb9404142434445464748494a4b4c4d4e4f" +
            "505152535455565758595a5b5c5d5e5f";

        private const string Sha256H4D2Priv0 =
            "00000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e" +
            "5f4754046657b88546756b43dfe1d3ba595990a5dbb08c3ad732ecf2fa48f50cb942444d000000000200000000000000" +
            "0f000000010000000100000002000000020000000300000000000100000002000000204754046657b88546756b43dfe1" +
            "d3ba595990a5dbb08c3ad732ecf2fa48f50cb9000000020000000000000020bcd0e2a8fa5b8fbcfb9d13ccf6765b79fd" +
            "cb9fea3a5cd3644f668fab422e4e2b0000000100000020147eb735e5267f74efd72fc98c25a67e65cc759de26fa06ed5" +
            "df89438cefc0cf000000010000000000000001000000000000002073a5dd43d0ebe0466464de7c106f6cca0ab275a307" +
            "ba54ea5d4cae01ccd1b8c30000000000000000000000003575cdb5d0c8ff2b58551ef0dd294afe21b18a3a8d74ab34bb" +
            "fc101ba5c5db94";

        private const string Sha256H4D2Priv1 =
            "01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e" +
            "5f4754046657b88546756b43dfe1d3ba595990a5dbb08c3ad732ecf2fa48f50cb942444d000000000200000000000000" +
            "0f0000000200000000000000020000000200000003000000010001000000020000002008716fd60cef6ff802b665f1ef" +
            "c2e8587f9f2b09117d9a3ec2749dc73a6fd03c000000020000000000000020c6a3fcd5b7c3048a3063dadc1f4fc42979" +
            "6c12365009651c174226e2d5baf4c00000000100000020cefe1c92752f4bfd78cd0def71f15478f8c74388d8a430a481" +
            "f4137833110f66000000010000000000000001000000000000002013176f9bafe7d8bbb6936f59119d18d5c29f503363" +
            "0d57ba8a03e775e7ad5fc10000000000000000000000010000000000000000000000209221f8c38d423ba9d07078692d" +
            "30d7ea3a8fd86bb7d79a8df17b1b2756c7b9840000000100000002000000020000000300000000000100000002000000" +
            "204754046657b88546756b43dfe1d3ba595990a5dbb08c3ad732ecf2fa48f50cb9000000020000000000000020bcd0e2" +
            "a8fa5b8fbcfb9d13ccf6765b79fdcb9fea3a5cd3644f668fab422e4e2b0000000100000020147eb735e5267f74efd72f" +
            "c98c25a67e65cc759de26fa06ed5df89438cefc0cf000000010000000000000001000000000000002073a5dd43d0ebe0" +
            "466464de7c106f6cca0ab275a307ba54ea5d4cae01ccd1b8c300000000000000000000000065bfe5e59481a192f88218" +
            "34be171838631b77b74c5af910868fd1de19d61fca";

        private const string Sha256H4D2Shard =
            "01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e" +
            "5f4754046657b88546756b43dfe1d3ba595990a5dbb08c3ad732ecf2fa48f50cb942444d000000000200000000000000" +
            "030000000200000000000000020000000200000003000000010001000000020000002008716fd60cef6ff802b665f1ef" +
            "c2e8587f9f2b09117d9a3ec2749dc73a6fd03c000000020000000000000020c6a3fcd5b7c3048a3063dadc1f4fc42979" +
            "6c12365009651c174226e2d5baf4c00000000100000020cefe1c92752f4bfd78cd0def71f15478f8c74388d8a430a481" +
            "f4137833110f66000000010000000000000001000000000000002013176f9bafe7d8bbb6936f59119d18d5c29f503363" +
            "0d57ba8a03e775e7ad5fc10000000000000000000000010000000000000000000000209221f8c38d423ba9d07078692d" +
            "30d7ea3a8fd86bb7d79a8df17b1b2756c7b9840000000100000002000000020000000300000000000100000002000000" +
            "204754046657b88546756b43dfe1d3ba595990a5dbb08c3ad732ecf2fa48f50cb9000000020000000000000020bcd0e2" +
            "a8fa5b8fbcfb9d13ccf6765b79fdcb9fea3a5cd3644f668fab422e4e2b0000000100000020147eb735e5267f74efd72f" +
            "c98c25a67e65cc759de26fa06ed5df89438cefc0cf000000010000000000000001000000000000002073a5dd43d0ebe0" +
            "466464de7c106f6cca0ab275a307ba54ea5d4cae01ccd1b8c300000000000000000000000088690747407ba26dce2a38" +
            "b3b7ca0fff7fb88e45d4c462423b129a2efbeffc3b";

        private const string Sha256H4D2Priv4 =
            "04000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e" +
            "5f4754046657b88546756b43dfe1d3ba595990a5dbb08c3ad732ecf2fa48f50cb942444d000000000200000000000000" +
            "0f0000000200000000000000020000000200000003000000030001000000020000002008716fd60cef6ff802b665f1ef" +
            "c2e8587f9f2b09117d9a3ec2749dc73a6fd03c00000002000000000000002021b818b5f8afdef08bf456b7323b1a7754" +
            "16d75532e24dde73666c01da523ab70000000100000020ca7abea5a84d0d2f872b3ebf73b170e8b16e7d8440fd5246bb" +
            "adcda3b2aacbd80000000100000000000000000000000000000000000000000000000100000002000000020000000300" +
            "000001000100000002000000204754046657b88546756b43dfe1d3ba595990a5dbb08c3ad732ecf2fa48f50cb9000000" +
            "020000000000000020c290f08d1c02a0e7d139107cd891bd8a330c1acc0657e335670a6b12a337095900000001000000" +
            "20147eb735e5267f74efd72fc98c25a67e65cc759de26fa06ed5df89438cefc0cf000000010000000000000001000000" +
            "000000002073a5dd43d0ebe0466464de7c106f6cca0ab275a307ba54ea5d4cae01ccd1b8c30000000000000000000000" +
            "01000000000000000000000020bcd0e2a8fa5b8fbcfb9d13ccf6765b79fdcb9fea3a5cd3644f668fab422e4e2b6f661c" +
            "51025ee31d7bd4901a714b9c766c3177efa6d33ea1a0fea27cc4c1203c";

        private const string Sha256H4D2Priv5 =
            "05000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e" +
            "5f4754046657b88546756b43dfe1d3ba595990a5dbb08c3ad732ecf2fa48f50cb942444d000000000200000000000000" +
            "0f0000000200000000000000020000000200000003000000010001000000020000002041bbaeebdeb43878749e78a601" +
            "a12f6d8a2d044d1bd61924248bce6f7ba4cbe9000000020000000000000020f2306c53be3a8b62650f054ab6b1c8e006" +
            "07a9c5dbb65c371edaac24d52823f500000001000000200aefe335496dd273168b9db09ba75a920ebdcf076cc4d568e7" +
            "a2c79a3bdfc14200000001000000000000000100000000000000202e70bfdca6d34a2680e40027f5ed0b1996d7949b83" +
            "53e5c9dcaabc25c655da74000000000000000000000001000000000000000000000020bb2e2e0cf4ddf6068127ac3d2c" +
            "863ce60d75584468c9252d3e849e8f86f77f030000000100000002000000020000000300000001000100000002000000" +
            "204754046657b88546756b43dfe1d3ba595990a5dbb08c3ad732ecf2fa48f50cb9000000020000000000000020c290f0" +
            "8d1c02a0e7d139107cd891bd8a330c1acc0657e335670a6b12a33709590000000100000020147eb735e5267f74efd72f" +
            "c98c25a67e65cc759de26fa06ed5df89438cefc0cf000000010000000000000001000000000000002073a5dd43d0ebe0" +
            "466464de7c106f6cca0ab275a307ba54ea5d4cae01ccd1b8c30000000000000000000000010000000000000000000000" +
            "20bcd0e2a8fa5b8fbcfb9d13ccf6765b79fdcb9fea3a5cd3644f668fab422e4e2b1e5d64c99c8f3d76a0928387940006" +
            "e4542d7d5a820a31fe7f5e2f1b808458c8";

        private const string Sha256H4D2Exhausted =
            "10000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e" +
            "5f4754046657b88546756b43dfe1d3ba595990a5dbb08c3ad732ecf2fa48f50cb942444d000000000200000000000000" +
            "0f0000000099b6fcdcb4130d05312275dc3ea9dde45ee676ea0c9057c8d61cfca58e9506fb";

        private const string Shake256_192H4D2Pub =
            "b7887441e5f00082eedc71071c3a3e41f24345e55fea9163303132333435363738393a3b3c3d3e3f4041424344454647";

        private const string Shake256_192H4D2Priv0 =
            "00000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f4041424344454647b7887441e5f00082eedc71071c3a3e41f24345e55fea91" +
            "6342444d0000000002000000000000000f00000001000000010000000200000002000000030000000000010000000200" +
            "000018b7887441e5f00082eedc71071c3a3e41f24345e55fea9163000000020000000000000018f5b3c54472324aa366" +
            "116b20a3b93e06e2619666be33c81d00000001000000180e2372f58aba5f44ee20b4a7e8590bf07268687acf12c1af00" +
            "00000100000000000000010000000000000018b877f72eb599c1fe2e465ccf56acf4f34e23d47586a4bb7f0000000000" +
            "00000000000000a140d6cca0af4e92208b46e1fd4bf7750bcea96378cb30413a2038399453b156";

        private const string Shake256_192H4D2Priv1 =
            "01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f4041424344454647b7887441e5f00082eedc71071c3a3e41f24345e55fea91" +
            "6342444d0000000002000000000000000f00000002000000000000000200000002000000030000000100010000000200" +
            "000018132cdcb3e09e6d0296025c75a1f6af8d511add2145c07cce000000020000000000000018a42ff832a26c5cd12b" +
            "2c9e658ec4f1c4ce616407bf735ff40000000100000018d5a47306a9dbc110dbd53829103d21b8f8c441c7eb87640c00" +
            "00000100000000000000010000000000000018521d1062443a2006ed768a2660d67171dccbba0e1dec22d70000000000" +
            "00000000000001000000000000000000000018a19dfdf04a1d0ee75f03a3d5721e7ef926de9f151bd6074a0000000100" +
            "00000200000002000000030000000000010000000200000018b7887441e5f00082eedc71071c3a3e41f24345e55fea91" +
            "63000000020000000000000018f5b3c54472324aa366116b20a3b93e06e2619666be33c81d00000001000000180e2372" +
            "f58aba5f44ee20b4a7e8590bf07268687acf12c1af0000000100000000000000010000000000000018b877f72eb599c1" +
            "fe2e465ccf56acf4f34e23d47586a4bb7f000000000000000000000000fd966013e719df8d8e04109f8d890c6b2f7c03" +
            "11d1e0e9c117636af5a550d0ca";

        private const string Shake256_192H4D2Shard =
            "01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f4041424344454647b7887441e5f00082eedc71071c3a3e41f24345e55fea91" +
            "6342444d0000000002000000000000000300000002000000000000000200000002000000030000000100010000000200" +
            "000018132cdcb3e09e6d0296025c75a1f6af8d511add2145c07cce000000020000000000000018a42ff832a26c5cd12b" +
            "2c9e658ec4f1c4ce616407bf735ff40000000100000018d5a47306a9dbc110dbd53829103d21b8f8c441c7eb87640c00" +
            "00000100000000000000010000000000000018521d1062443a2006ed768a2660d67171dccbba0e1dec22d70000000000" +
            "00000000000001000000000000000000000018a19dfdf04a1d0ee75f03a3d5721e7ef926de9f151bd6074a0000000100" +
            "00000200000002000000030000000000010000000200000018b7887441e5f00082eedc71071c3a3e41f24345e55fea91" +
            "63000000020000000000000018f5b3c54472324aa366116b20a3b93e06e2619666be33c81d00000001000000180e2372" +
            "f58aba5f44ee20b4a7e8590bf07268687acf12c1af0000000100000000000000010000000000000018b877f72eb599c1" +
            "fe2e465ccf56acf4f34e23d47586a4bb7f000000000000000000000000b4d36dd0d4e279c59bcda0b7136a28140c665d" +
            "d2bc5206b60ac2c1f13b523efb";

        private const string Shake256_192H4D2Priv4 =
            "04000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f4041424344454647b7887441e5f00082eedc71071c3a3e41f24345e55fea91" +
            "6342444d0000000002000000000000000f00000002000000000000000200000002000000030000000300010000000200" +
            "000018132cdcb3e09e6d0296025c75a1f6af8d511add2145c07cce0000000200000000000000182f3d835f656805dce8" +
            "21bc7a2c5b1cc71d1b08671e016e0b0000000100000018062a9b1a79faa3ff9388fa0443876a30fc29e5b86a69849300" +
            "000001000000000000000000000000000000000000000000000001000000020000000200000003000000010001000000" +
            "0200000018b7887441e5f00082eedc71071c3a3e41f24345e55fea91630000000200000000000000186787f0c2f2de22" +
            "39a56bac12ae5aef4aa36c2119f161b68c00000001000000180e2372f58aba5f44ee20b4a7e8590bf07268687acf12c1" +
            "af0000000100000000000000010000000000000018b877f72eb599c1fe2e465ccf56acf4f34e23d47586a4bb7f000000" +
            "000000000000000001000000000000000000000018f5b3c54472324aa366116b20a3b93e06e2619666be33c81ddbf3ae" +
            "2edd8f3eeb392ee62d041b7d176b5968fed2049171bb2ae8e4dbbed41e";

        private const string Shake256_192H4D2Priv5 =
            "05000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f4041424344454647b7887441e5f00082eedc71071c3a3e41f24345e55fea91" +
            "6342444d0000000002000000000000000f00000002000000000000000200000002000000030000000100010000000200" +
            "0000188a7f79c45d97f49b60db8f82bb7dc4a9fc692e46e1cecea200000002000000000000001831950ed4fee10444ba" +
            "0332e7f8470d6f6769953f6b900bb400000001000000183b7258327fe8026c5be4c7a68cb1f3ef3b42a8e86ac84a8f00" +
            "000001000000000000000100000000000000180cd7c7f100ebe8cb290aa4f81435f00ee85280c2b2f7ebc10000000000" +
            "000000000000010000000000000000000000180fe8e0202fb5e5bae488a07666d23c8e43f6ea1e69d1f8120000000100" +
            "00000200000002000000030000000100010000000200000018b7887441e5f00082eedc71071c3a3e41f24345e55fea91" +
            "630000000200000000000000186787f0c2f2de2239a56bac12ae5aef4aa36c2119f161b68c00000001000000180e2372" +
            "f58aba5f44ee20b4a7e8590bf07268687acf12c1af0000000100000000000000010000000000000018b877f72eb599c1" +
            "fe2e465ccf56acf4f34e23d47586a4bb7f000000000000000000000001000000000000000000000018f5b3c54472324a" +
            "a366116b20a3b93e06e2619666be33c81d067cfa1518ed19541cca296137d4246eedcb59f57013e8bf72a0e3233bac03" +
            "d6";

        private const string Shake256_192H4D2Exhausted =
            "10000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f4041424344454647b7887441e5f00082eedc71071c3a3e41f24345e55fea91" +
            "6342444d0000000002000000000000000f000000008b77ad339db3349efb343aaef79714898ccba4bf08b2858429a3d9" +
            "3e5a5263ee";

        private const string XmssMTSha2_20_4_256Pub =
            "000000022063c0b3ddf86940b17f60d5f607b1af8a2a8be6281ce5121012291e66a1f83a404142434445464748494a4b" +
            "4c4d4e4f505152535455565758595a5b5c5d5e5f";

        private const string XmssMTSha2_20_4_256Priv =
            "000000000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c" +
            "2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c" +
            "5d5e5f2063c0b3ddf86940b17f60d5f607b1af8a2a8be6281ce5121012291e66a1f83a42444d00000000020000000000" +
            "0fffff000000010000000300000005000000030000001f00000000000100000005000000202063c0b3ddf86940b17f60" +
            "d5f607b1af8a2a8be6281ce5121012291e66a1f83a000000050000000000000020cbfc77becf1a0c0df36f359f006f42" +
            "6fb5f2448c3d889615eb2998ab3fe0eaaf0000000100000020fbe00857174889a672abdd6db0cbe20190912782649d60" +
            "745a940e919896f5e8000000020000002020dcdb5584c4eda7c9b2842d16097ab3393c672d51609de34060d121f7aff7" +
            "de00000003000000203be03e0fcd0080164c037d532696161d1f566e8b06af8c283a224ce39e8d52eb00000004000000" +
            "20885513f669bfaeadcce81ce57953968aa4f502c6e96616b288a242d4ab356000000000020000000200000003000000" +
            "0200000020bc09d4882ed4ede67e28b200ca58a6551dc4fef960b460247eb7420a3eca18ba00000002000000204ffbee" +
            "405d719e4c7e1f75595530ac0320e073229cc52d53e3dcc017fef86b210000000200000020bfad2979424946c3e092a0" +
            "31b485f2aab2483753b97baff661070990787bbf7600000003000000010000000300000020146ae4de916acb33bad91b" +
            "a7d2ed870b654928ee37e7c51ac98c50398caeb321000000000000000200000000000000000000000000010100000000" +
            "000000203e42e89d9681035041bf0195c1d3043ec5fc7c5ea13ed7ef4f2f172bb072049c000000010000000100000000" +
            "00010100000001000000203cff34f92c2f9192dcaf8a225a0929f5bbf295f8377f311a0d690b8fb6d29d6a000000000f" +
            "8d86348faf0208e8a09ac0d7c0aec3bb56d92d64c52d1ddc67bed1b7182121";

        // bc-java e40316b: version 1, the key derivation and n = 24 prefix of bc-java 1.87 and earlier
        private const string LegacySha256H4D2Pub =
            "cf4057feb3275804643c06acdfb79de6a4eacb58b0f5791c7b9d204237621799404142434445464748494a4b4c4d4e4f" +
            "505152535455565758595a5b5c5d5e5f";

        private const string LegacySha256H4D2Priv0 =
            "00000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e" +
            "5fcf4057feb3275804643c06acdfb79de6a4eacb58b0f5791c7b9d20423762179942444d000000000100000000000000" +
            "0f00000001000000010000000200000002000000030000000000010000000200000020cf4057feb3275804643c06acdf" +
            "b79de6a4eacb58b0f5791c7b9d20423762179900000002000000000000002033f925bca69b9e81c6153d57b8346b23cc" +
            "eca97a2b851b81f598b06e6b1144140000000100000020403421e4177823bbbc1b3c7056f9a5949f7d5721fecad65c64" +
            "ea4f7b64fb73690000000100000000000000010000000000000020e12c101fd563e637d92ff2794e16d2c827dffe463f" +
            "3f2f328b903f5c0375f64c000000000000000000000000d5b3b5df42b369e4a18aad21baf4275a43b35d763eca77284f" +
            "12c83703a745f9";

        private const string LegacySha256H4D2Priv1 =
            "01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e" +
            "5fcf4057feb3275804643c06acdfb79de6a4eacb58b0f5791c7b9d20423762179942444d000000000100000000000000" +
            "0f00000002000000000000000200000002000000030000000100010000000200000020459a423afd247679ab8102df23" +
            "c4e781f3a8df70a3d54403bffbed62bce8d3730000000200000000000000200c9f44bad769c5866af8d63b5f84adaa6a" +
            "404aacddef42ebc96f7e9f7460b07f0000000100000020e27018bee1e998af861210b1037bfd8ac9b74df3f14a76d407" +
            "21e9059be195f500000001000000000000000100000000000000201c004781827c563cab8ad5b6ac41dcd569d3c0a611" +
            "5417692b8fd580680ab2180000000000000000000000010000000000000000000000202caf15d3d48449094727d18cab" +
            "e762d012b82643b52ddbeed788b06e37bb91630000000100000002000000020000000300000000000100000002000000" +
            "20cf4057feb3275804643c06acdfb79de6a4eacb58b0f5791c7b9d20423762179900000002000000000000002033f925" +
            "bca69b9e81c6153d57b8346b23cceca97a2b851b81f598b06e6b1144140000000100000020403421e4177823bbbc1b3c" +
            "7056f9a5949f7d5721fecad65c64ea4f7b64fb73690000000100000000000000010000000000000020e12c101fd563e6" +
            "37d92ff2794e16d2c827dffe463f3f2f328b903f5c0375f64c00000000000000000000000097195a6d78234c5c77c320" +
            "49afd776f9a68a466dfccf0210c813d2fe9b7917dc";

        private const string LegacySha256H4D2Shard =
            "01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e" +
            "5fcf4057feb3275804643c06acdfb79de6a4eacb58b0f5791c7b9d20423762179942444d000000000100000000000000" +
            "0300000002000000000000000200000002000000030000000100010000000200000020459a423afd247679ab8102df23" +
            "c4e781f3a8df70a3d54403bffbed62bce8d3730000000200000000000000200c9f44bad769c5866af8d63b5f84adaa6a" +
            "404aacddef42ebc96f7e9f7460b07f0000000100000020e27018bee1e998af861210b1037bfd8ac9b74df3f14a76d407" +
            "21e9059be195f500000001000000000000000100000000000000201c004781827c563cab8ad5b6ac41dcd569d3c0a611" +
            "5417692b8fd580680ab2180000000000000000000000010000000000000000000000202caf15d3d48449094727d18cab" +
            "e762d012b82643b52ddbeed788b06e37bb91630000000100000002000000020000000300000000000100000002000000" +
            "20cf4057feb3275804643c06acdfb79de6a4eacb58b0f5791c7b9d20423762179900000002000000000000002033f925" +
            "bca69b9e81c6153d57b8346b23cceca97a2b851b81f598b06e6b1144140000000100000020403421e4177823bbbc1b3c" +
            "7056f9a5949f7d5721fecad65c64ea4f7b64fb73690000000100000000000000010000000000000020e12c101fd563e6" +
            "37d92ff2794e16d2c827dffe463f3f2f328b903f5c0375f64c0000000000000000000000004276efb04fa0b5cdb0fc86" +
            "fd1c1c27a73b3ebc1e2f786349279d614e6feb9804";

        private const string LegacySha256H4D2Priv4 =
            "04000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e" +
            "5fcf4057feb3275804643c06acdfb79de6a4eacb58b0f5791c7b9d20423762179942444d000000000100000000000000" +
            "0f00000002000000000000000200000002000000030000000300010000000200000020459a423afd247679ab8102df23" +
            "c4e781f3a8df70a3d54403bffbed62bce8d373000000020000000000000020f47cf5e9da530e2e7f8f416c56501f10da" +
            "566960db66f6bbed631df531969a6100000001000000206b070e08b3e8ab0b3fba824a35eaeff86ec5c0818ee034be8c" +
            "2ce282be33ed800000000100000000000000000000000000000000000000000000000100000002000000020000000300" +
            "00000100010000000200000020cf4057feb3275804643c06acdfb79de6a4eacb58b0f5791c7b9d204237621799000000" +
            "020000000000000020fdc539c5013b0318fb567893ac83e6ca40d39ebb477d2a2a16ef50935b6b323800000001000000" +
            "20403421e4177823bbbc1b3c7056f9a5949f7d5721fecad65c64ea4f7b64fb7369000000010000000000000001000000" +
            "0000000020e12c101fd563e637d92ff2794e16d2c827dffe463f3f2f328b903f5c0375f64c0000000000000000000000" +
            "0100000000000000000000002033f925bca69b9e81c6153d57b8346b23cceca97a2b851b81f598b06e6b114414d9d4ef" +
            "6c9dd7e325855269b07706eb041137ac0048b70300ef4c1d5b98661d7c";

        private const string LegacySha256H4D2Priv5 =
            "05000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e" +
            "5fcf4057feb3275804643c06acdfb79de6a4eacb58b0f5791c7b9d20423762179942444d000000000100000000000000" +
            "0f00000002000000000000000200000002000000030000000100010000000200000020d0a45fea03c7dd7d23ef70220c" +
            "2fef542562b54fc3278146dca6e28175c68fd9000000020000000000000020fa43b24d6ff309db5f3d4f1c3e7cd5898e" +
            "92e8e9cd837cfb35631eac6f44da930000000100000020945e8dae08dfb431ed428173c473a77ceb1f54a6182d78b940" +
            "9abd4c0d0830640000000100000000000000010000000000000020b09f83bc26c36611bfbb9f3959bc2cee86c1d55018" +
            "27e1d6703c8e97769568c70000000000000000000000010000000000000000000000202e8c1b719052b12a9f842d4931" +
            "63ef0995789c7efe005e7ef7ae81dc3f74ba420000000100000002000000020000000300000001000100000002000000" +
            "20cf4057feb3275804643c06acdfb79de6a4eacb58b0f5791c7b9d204237621799000000020000000000000020fdc539" +
            "c5013b0318fb567893ac83e6ca40d39ebb477d2a2a16ef50935b6b32380000000100000020403421e4177823bbbc1b3c" +
            "7056f9a5949f7d5721fecad65c64ea4f7b64fb73690000000100000000000000010000000000000020e12c101fd563e6" +
            "37d92ff2794e16d2c827dffe463f3f2f328b903f5c0375f64c0000000000000000000000010000000000000000000000" +
            "2033f925bca69b9e81c6153d57b8346b23cceca97a2b851b81f598b06e6b114414c76c6f44c896647f8087d2ce6b9156" +
            "d155ef693692c27c9146630f7a512ae1f0";

        private const string LegacySha256H4D2Exhausted =
            "10000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e" +
            "5fcf4057feb3275804643c06acdfb79de6a4eacb58b0f5791c7b9d20423762179942444d000000000100000000000000" +
            "0f0000000020260c6b2856fb14c3d714b52661b77223d84eac851fae6620d7548fffaf5c7b";

        private const string LegacyShake256_192H4D2Pub =
            "afeb13fa5de9505d5f2c747ee270c6bccb9637e06ad1873f303132333435363738393a3b3c3d3e3f4041424344454647";

        private const string LegacyShake256_192H4D2Priv0 =
            "00000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f4041424344454647afeb13fa5de9505d5f2c747ee270c6bccb9637e06ad187" +
            "3f42444d0000000001000000000000000f00000001000000010000000200000002000000030000000000010000000200" +
            "000018afeb13fa5de9505d5f2c747ee270c6bccb9637e06ad1873f000000020000000000000018d3bcdce27b4f31ec13" +
            "fa74fd23369a93a1a5eb612cc5a4f20000000100000018c29efb66d1d22df9c5ef1782b4da172c85e0d0b1ae491e3800" +
            "000001000000000000000100000000000000188a64513582c31dea0443ceaf34b3faf76630441977c9a2540000000000" +
            "00000000000000e1abec3cdd547e83213a199ba294b90bd82533ee78e62721f21b569806bf7cd8";

        private const string LegacyShake256_192H4D2Priv1 =
            "01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f4041424344454647afeb13fa5de9505d5f2c747ee270c6bccb9637e06ad187" +
            "3f42444d0000000001000000000000000f00000002000000000000000200000002000000030000000100010000000200" +
            "0000186a11c6b653e068d6198a7d3d164ddd848e2f4bcf9105654e0000000200000000000000181ef069c12d0b56f113" +
            "af21b90c40fdd6bab1b7cf89a8eef00000000100000018f9ddbfd73505b8e36377addb60c3da5ab885e5a164d8431800" +
            "00000100000000000000010000000000000018ad4442f7ad8b679ddafe50bd985ec06d3531dcdbe5eb38bb0000000000" +
            "000000000000010000000000000000000000183918c77f115da5d9233c0de77324ad7d6898f7f5f71fba560000000100" +
            "00000200000002000000030000000000010000000200000018afeb13fa5de9505d5f2c747ee270c6bccb9637e06ad187" +
            "3f000000020000000000000018d3bcdce27b4f31ec13fa74fd23369a93a1a5eb612cc5a4f20000000100000018c29efb" +
            "66d1d22df9c5ef1782b4da172c85e0d0b1ae491e3800000001000000000000000100000000000000188a64513582c31d" +
            "ea0443ceaf34b3faf76630441977c9a254000000000000000000000000152f16afa13f4011db6be6942c3888cfc9e1b7" +
            "e82a89bc965b4b1e90eb648b98";

        private const string LegacyShake256_192H4D2Shard =
            "01000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f4041424344454647afeb13fa5de9505d5f2c747ee270c6bccb9637e06ad187" +
            "3f42444d0000000001000000000000000300000002000000000000000200000002000000030000000100010000000200" +
            "0000186a11c6b653e068d6198a7d3d164ddd848e2f4bcf9105654e0000000200000000000000181ef069c12d0b56f113" +
            "af21b90c40fdd6bab1b7cf89a8eef00000000100000018f9ddbfd73505b8e36377addb60c3da5ab885e5a164d8431800" +
            "00000100000000000000010000000000000018ad4442f7ad8b679ddafe50bd985ec06d3531dcdbe5eb38bb0000000000" +
            "000000000000010000000000000000000000183918c77f115da5d9233c0de77324ad7d6898f7f5f71fba560000000100" +
            "00000200000002000000030000000000010000000200000018afeb13fa5de9505d5f2c747ee270c6bccb9637e06ad187" +
            "3f000000020000000000000018d3bcdce27b4f31ec13fa74fd23369a93a1a5eb612cc5a4f20000000100000018c29efb" +
            "66d1d22df9c5ef1782b4da172c85e0d0b1ae491e3800000001000000000000000100000000000000188a64513582c31d" +
            "ea0443ceaf34b3faf76630441977c9a25400000000000000000000000055b40550650e044b1d64c61611aa657d9bbc90" +
            "3e00890622e1dfc09745a19a12";

        private const string LegacyShake256_192H4D2Priv4 =
            "04000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f4041424344454647afeb13fa5de9505d5f2c747ee270c6bccb9637e06ad187" +
            "3f42444d0000000001000000000000000f00000002000000000000000200000002000000030000000300010000000200" +
            "0000186a11c6b653e068d6198a7d3d164ddd848e2f4bcf9105654e000000020000000000000018c50ad87b83c3b79a45" +
            "563cf754897e9a4b98f6f9773025a00000000100000018f32960774963a4d9b1240fcf7509d3a6f1de44114c063ce900" +
            "000001000000000000000000000000000000000000000000000001000000020000000200000003000000010001000000" +
            "0200000018afeb13fa5de9505d5f2c747ee270c6bccb9637e06ad1873f000000020000000000000018b4af1e586d6323" +
            "6df013fee56ea760445f31dff64432b1460000000100000018c29efb66d1d22df9c5ef1782b4da172c85e0d0b1ae491e" +
            "3800000001000000000000000100000000000000188a64513582c31dea0443ceaf34b3faf76630441977c9a254000000" +
            "000000000000000001000000000000000000000018d3bcdce27b4f31ec13fa74fd23369a93a1a5eb612cc5a4f2458e64" +
            "4ce77a88d8b3f274bfbfb23ccb51e4f2247f444b8145e04bf29ffab41a";

        private const string LegacyShake256_192H4D2Priv5 =
            "05000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f4041424344454647afeb13fa5de9505d5f2c747ee270c6bccb9637e06ad187" +
            "3f42444d0000000001000000000000000f00000002000000000000000200000002000000030000000100010000000200" +
            "000018329f519508aa5c5cbeb63d6289963228208108fc241ad86b000000020000000000000018ff8aca99c6aaf680b2" +
            "8c18172cf12713877ecea558caa5dd0000000100000018624ef9416b990e44c8e762580b885140874f35a87501599400" +
            "00000100000000000000010000000000000018aa7c2c22b67f928d367add1af7a9ef081249b67569c7cbae0000000000" +
            "000000000000010000000000000000000000186dd576e64de86d544baefb52a81120d0fd5a1925067986170000000100" +
            "00000200000002000000030000000100010000000200000018afeb13fa5de9505d5f2c747ee270c6bccb9637e06ad187" +
            "3f000000020000000000000018b4af1e586d63236df013fee56ea760445f31dff64432b1460000000100000018c29efb" +
            "66d1d22df9c5ef1782b4da172c85e0d0b1ae491e3800000001000000000000000100000000000000188a64513582c31d" +
            "ea0443ceaf34b3faf76630441977c9a254000000000000000000000001000000000000000000000018d3bcdce27b4f31" +
            "ec13fa74fd23369a93a1a5eb612cc5a4f2a218a6597b3d25bc51f8837e3352d7b2fc5fb92ffe8dc2f7a30872b3df9d96" +
            "73";

        private const string LegacyShake256_192H4D2Exhausted =
            "10000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e" +
            "2f303132333435363738393a3b3c3d3e3f4041424344454647afeb13fa5de9505d5f2c747ee270c6bccb9637e06ad187" +
            "3f42444d0000000001000000000000000f00000000fe9da593b437dac5fdc866f725d870e87115b023cac25720372baf" +
            "0557757aac";

        private const string LegacyXmssMTSha2_20_4_256Pub =
            "00000002e9faa5638cf84a5f2c66b9a8041f90ff2950b44aa01c381b06d89cfb0e8ce4de404142434445464748494a4b" +
            "4c4d4e4f505152535455565758595a5b5c5d5e5f";

        private const string LegacyXmssMTSha2_20_4_256Priv =
            "000000000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c" +
            "2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c" +
            "5d5e5fe9faa5638cf84a5f2c66b9a8041f90ff2950b44aa01c381b06d89cfb0e8ce4de42444d00000000010000000000" +
            "0fffff000000010000000300000005000000030000001f0000000000010000000500000020e9faa5638cf84a5f2c66b9" +
            "a8041f90ff2950b44aa01c381b06d89cfb0e8ce4de0000000500000000000000205c21d4a50ea036801ab575aba6682f" +
            "904f2f7b28c26070ed0626b34df2aed2ed00000001000000205e514ffb510a08a78617aa5a09687913e9212a9c5ce9a5" +
            "2375b0922303d7bec8000000020000002027564698e7a97ce6b34ef379ab498b8a23f46a0afe1996c8d8a831aa20e59e" +
            "ca00000003000000204b02756caa46ce739b1c8f3c39da4e3fa5f7b11ac103b62c120ecae3e0c053c600000004000000" +
            "200413f59abda6d20b10bd7b58caf45091b22f50f1137a73890e5442aec22fd471000000020000000200000003000000" +
            "020000002039107a991979a9c25a181bb952f85e158c0cda48cf8bea52dd8176ed30d415b000000002000000207321fa" +
            "cd1d4e96cd6390ef08df2c5d3f34f18a8dd53597ad720aedcb9ab3698300000002000000200e9b8d3bbe57559290acc0" +
            "e194da448f9554ebdd4b4ece5fd63175b20fc29b4500000003000000010000000300000020831d56af3417153f2d5914" +
            "ce06045ab90e9f74089dc59ff02c2d6f7d5fdb12a5000000000000000200000000000000000000000000010100000000" +
            "00000020f472c476513f88d2e6a6f4d67cb7c21991e747af740353ae9d918b17bd416c98000000010000000100000000" +
            "00010100000001000000201b531774bcb60c78a13d3b94a67bd7655cd8c40ed302f2dbbdc82abb2fe9adcb00000000e9" +
            "b8d44739792ebd479d501399a17fa4d250dbb699f9fbf383c9d4f9a004fa72";
    }
}
