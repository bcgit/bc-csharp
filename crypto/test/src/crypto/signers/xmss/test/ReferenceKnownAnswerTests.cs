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
    /// <c>ReferenceKnownAnswerTests</c> reads the same file; the XMSS^MT blocks in it arrive with the XMSS^MT signer.
    /// </remarks>
    [TestFixture]
    public class ReferenceKnownAnswerTests
    {
        private static readonly byte[] Message = Strings.ToByteArray("SP 800-208 known answer");

        /// <summary>The XMSS parameter sets the file has a block for.</summary>
        private static readonly int[] XmssOids = { 0x01, 0x04, 0x07, 0x0a, 0x0d, 0x10, 0x13 };

        /// <summary>The file has a block for each of the seven XMSS parameter sets, and the cases below check each.
        /// </summary>
        [Test]
        public void TestReferenceBlocks()
        {
            List<int> oids = new List<int>();
            foreach (Dictionary<string, string> kat in ReadBlocks())
            {
                if (kat["type"] == "XMSS")
                {
                    oids.Add(Convert.ToInt32(kat["oid"], 16));
                }
            }
            CollectionAssert.AreEqual(XmssOids, oids, "XMSS parameter sets");
        }

        /// <remarks>
        /// One height 10 key per case, so the default run takes SHA2_10_256 and the two n = 24 sets, whose prefix is
        /// where SP 800-208 departs from RFC 8391; the other four are slower and run on request.
        /// </remarks>
        [TestCase(0x01)]
        [TestCase(0x04, Explicit = true, Reason = "slow: ~35s")]
        [TestCase(0x07, Explicit = true, Reason = "slow: ~19s")]
        [TestCase(0x0a, Explicit = true, Reason = "slow: ~75s")]
        [TestCase(0x0d)]
        [TestCase(0x10, Explicit = true, Reason = "slow: ~19s")]
        [TestCase(0x13)]
        public void TestReferenceKnownAnswer(int oid)
        {
            foreach (Dictionary<string, string> kat in ReadBlocks())
            {
                if (kat["type"] == "XMSS" && Convert.ToInt32(kat["oid"], 16) == oid)
                {
                    Check(kat);
                    return;
                }
            }
            Assert.Fail("no known answer for XMSS parameter set " + oid);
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
