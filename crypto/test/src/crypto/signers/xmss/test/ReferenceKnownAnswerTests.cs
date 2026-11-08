using System;
using System.Collections.Generic;
using System.IO;

using NUnit.Framework;

using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;
using Org.BouncyCastle.Utilities.Test;

namespace Org.BouncyCastle.Crypto.Signers.Xmss.Tests
{
    /// <summary>
    /// Known answers from the XMSS reference implementation (bc-test-data pqc/crypto/xmss/reference, with the driver
    /// that wrote them), which derives WOTS+ private keys with PRF_keygen as SP 800-208 sec. 6.2 requires and hashes
    /// the n = 24 sets with the toByte(x, 4) prefix of sec. 5.2 and 5.4.
    /// </summary>
    /// <remarks>
    /// From the same seed a new key must have the same public key, and sign the same way at every index - which a
    /// round trip between BC implementations cannot show, since they agree with each other either way. bc-java's
    /// <c>ReferenceKnownAnswerTests</c> reads the same file.
    /// </remarks>
    [TestFixture]
    public class ReferenceKnownAnswerTests
    {
        private static readonly byte[] Message = Strings.ToByteArray("SP 800-208 known answer");

        /// <summary>The XMSS parameter sets the file has a block for.</summary>
        private static readonly int[] XmssOids = { 0x01, 0x04, 0x07, 0x0a, 0x0d, 0x10, 0x13 };

        /// <summary>The XMSS^MT parameter sets the file has a block for, each a 20/2 hypertree.</summary>
        private static readonly int[] XmssMTOids = { 0x01, 0x21, 0x31 };

        /// <summary>
        /// The file has a block for each of the seven XMSS parameter sets and the three XMSS^MT ones, and nothing
        /// else, and the cases below check each.
        /// </summary>
        [Test]
        public void TestReferenceBlocks()
        {
            List<int> oids = new List<int>();
            List<int> mtOids = new List<int>();
            foreach (Dictionary<string, string> kat in ReadBlocks())
            {
                switch (kat["type"])
                {
                case "XMSS":
                    oids.Add(Convert.ToInt32(kat["oid"], 16));
                    break;
                case "XMSSMT":
                    mtOids.Add(Convert.ToInt32(kat["oid"], 16));
                    break;
                default:
                    Assert.Fail("unexpected block type " + kat["type"]);
                    break;
                }
            }
            CollectionAssert.AreEqual(XmssOids, oids, "XMSS parameter sets");
            CollectionAssert.AreEqual(XmssMTOids, mtOids, "XMSS^MT parameter sets");
        }

        /// <remarks>
        /// One height 10 key per case; every parameter set runs by default, since the SP 800-208 key derivation
        /// changes all of them and not only the n = 24 ones.
        /// </remarks>
        [TestCase(0x01)]
        [TestCase(0x04)]
        [TestCase(0x07)]
        [TestCase(0x0a)]
        [TestCase(0x0d)]
        [TestCase(0x10)]
        [TestCase(0x13)]
        public void TestReferenceKnownAnswer(int oid)
        {
            Check(FindBlock("XMSS", oid));
        }

        /// <remarks>
        /// One height 10 tree per case, the top layer's, as key generation builds; the signatures at indices 0 to 2
        /// build the bottom layer's too.
        /// </remarks>
        [TestCase(0x01)]
        [TestCase(0x21)]
        [TestCase(0x31)]
        public void TestReferenceKnownAnswerMT(int oid)
        {
            CheckMT(FindBlock("XMSSMT", oid));
        }

        private static Dictionary<string, string> FindBlock(string type, int oid)
        {
            foreach (Dictionary<string, string> kat in ReadBlocks())
            {
                if (kat["type"] == type && Convert.ToInt32(kat["oid"], 16) == oid)
                    return kat;
            }
            Assert.Fail("no known answer for " + type + " parameter set " + oid);
            return null;
        }

        private static void CheckMT(Dictionary<string, string> kat)
        {
            int oid = Convert.ToInt32(kat["oid"], 16);
            string label = kat["type"] + " " + kat["oid"];
            byte[] seed = Hex.Decode(kat["seed"]);

            XmssMTKeyPairGenerator gen = new XmssMTKeyPairGenerator();
            gen.Init(new XmssMTKeyGenerationParameters(FixedSecureRandom.From(seed),
                XmssMTParameters.LookupByOid(oid)));
            AsymmetricCipherKeyPair kp = gen.GenerateKeyPair();
            XmssMTPublicKeyParameters pub = (XmssMTPublicKeyParameters)kp.Public;
            Assert.AreEqual(kat["pk"], Hex.ToHexString(Arrays.Concatenate(pub.GetRoot(), pub.GetPublicSeed())),
                label + ": public key");

            XmssMTSigner signer = new XmssMTSigner();
            signer.Init(true, kp.Private);
            XmssMTSigner verifier = new XmssMTSigner();
            verifier.Init(false, kp.Public);
            for (int i = 0; i != 3; i++)
            {
                string expected = kat["sig" + i];
                Assert.AreEqual(expected, Hex.ToHexString(XmssHarnessTests.Sign(signer, Message)), label + ": sig" + i);
                Assert.IsTrue(XmssHarnessTests.Verify(verifier, Message, Hex.Decode(expected)),
                    label + ": sig" + i + " verifies");
            }
        }

        private static void Check(Dictionary<string, string> kat)
        {
            int oid = Convert.ToInt32(kat["oid"], 16);
            string label = kat["type"] + " " + kat["oid"];
            byte[] seed = Hex.Decode(kat["seed"]);

            XmssKeyPairGenerator gen = new XmssKeyPairGenerator();
            gen.Init(new XmssKeyGenerationParameters(FixedSecureRandom.From(seed), XmssParameters.LookupByOid(oid)));
            AsymmetricCipherKeyPair kp = gen.GenerateKeyPair();
            XmssPublicKeyParameters pub = (XmssPublicKeyParameters)kp.Public;
            Assert.AreEqual(kat["pk"], Hex.ToHexString(Arrays.Concatenate(pub.GetRoot(), pub.GetPublicSeed())),
                label + ": public key");

            XmssSigner signer = new XmssSigner();
            signer.Init(true, kp.Private);
            XmssSigner verifier = new XmssSigner();
            verifier.Init(false, kp.Public);
            for (int i = 0; i != 3; i++)
            {
                string expected = kat["sig" + i];
                Assert.AreEqual(expected, Hex.ToHexString(XmssHarnessTests.Sign(signer, Message)), label + ": sig" + i);
                Assert.IsTrue(XmssHarnessTests.Verify(verifier, Message, Hex.Decode(expected)),
                    label + ": sig" + i + " verifies");
            }
        }

        /// <summary>The file's blocks of <c>name = value</c> lines, one per parameter set.</summary>
        private static List<Dictionary<string, string>> ReadBlocks()
        {
            List<Dictionary<string, string>> blocks = new List<Dictionary<string, string>>();
            Dictionary<string, string> kat = new Dictionary<string, string>();
            using (var src = new StreamReader(SimpleTest.FindTestResource("pqc/crypto/xmss/reference", "xmss_kat.txt")))
            {
                string line;
                while ((line = src.ReadLine()) != null)
                {
                    line = line.Trim();
                    if (line.StartsWith("#"))
                        continue;

                    if (line.Length == 0)
                    {
                        if (kat.Count > 0)
                        {
                            blocks.Add(kat);
                            kat = new Dictionary<string, string>();
                        }
                        continue;
                    }

                    int eq = line.IndexOf(" = ");
                    kat.Add(line.Substring(0, eq), line.Substring(eq + 3));
                }
            }
            if (kat.Count > 0)
            {
                blocks.Add(kat);
            }
            return blocks;
        }
    }
}
