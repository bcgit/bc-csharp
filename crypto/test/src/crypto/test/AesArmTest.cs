#if NET6_0_OR_GREATER
using System;

using NUnit.Framework;

using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Crypto.Tests
{
    [TestFixture, TestOf(typeof(AesEngine_Arm))]
    public class AesArmTest
    {
        private readonly SecureRandom Random = new SecureRandom();

        [OneTimeSetUp]
        public void OneTimeSetUp()
        {
            if (!AesEngine_Arm.IsSupported)
            {
                Assert.Ignore();
            }
        }

        // FIPS-197 Appendix C.
        [TestCase("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a")]
        [TestCase("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191")]
        [TestCase("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "8ea2b7ca516745bfeafc49904b496089")]
        public void Fips197(string key, string ciphertext)
        {
            var k = new KeyParameter(Hex.DecodeStrict(key));
            byte[] p = Hex.DecodeStrict("00112233445566778899aabbccddeeff");
            byte[] c = Hex.DecodeStrict(ciphertext);
            byte[] buf = new byte[16];

            var engine = new AesEngine_Arm();

            engine.Init(true, k);
            engine.ProcessBlock(p, 0, buf, 0);
            Assert.IsTrue(Arrays.AreEqual(c, buf));

            engine.Init(false, k);
            engine.ProcessBlock(c, buf);
            Assert.IsTrue(Arrays.AreEqual(p, buf));
        }

        [TestCase(128)]
        [TestCase(192)]
        [TestCase(256)]
        public void MatchesSoftwareEngine(int keySize)
        {
            for (int round = 0; round < 100; ++round)
            {
                var key = KeyParameter.Create(keySize / 8, Random, SecureRandom.Fill);
                foreach (bool forEncryption in new bool[]{ true, false })
                {
                    var arm = new AesEngine_Arm();
                    var soft = new AesEngine();
                    arm.Init(forEncryption, key);
                    soft.Init(forEncryption, key);

                    byte[] a = SecureRandom.GetNextBytes(Random, 16);
                    byte[] b = (byte[])a.Clone();

                    // Chained, so a mismatch in any block propagates.
                    for (int i = 0; i < 100; ++i)
                    {
                        arm.ProcessBlock(a, 0, a, 0);
                        soft.ProcessBlock(b, 0, b, 0);
                    }

                    Assert.IsTrue(Arrays.AreEqual(b, a), "keySize={0} forEncryption={1}", keySize, forEncryption);
                }
            }
        }

        [TestCase(128, true)]
        [TestCase(192, true)]
        [TestCase(256, true)]
        [TestCase(128, false)]
        [TestCase(192, false)]
        [TestCase(256, false)]
        public void FourBlocks(int keySize, bool forEncryption)
        {
            byte[] data = new byte[64];
            byte[] fourBlockOutput = new byte[64];
            byte[] singleBlockOutput = new byte[64];

            for (int i = 0; i < 100; ++i)
            {
                Random.NextBytes(data);

                var engine = new AesEngine_Arm();
                engine.Init(forEncryption, KeyParameter.Create(keySize / 8, Random, SecureRandom.Fill));

                engine.ProcessFourBlocks(data, fourBlockOutput);

                for (int j = 0; j < 64; j += 16)
                {
                    engine.ProcessBlock(data, j, singleBlockOutput, j);
                }

                Assert.IsTrue(Arrays.AreEqual(singleBlockOutput, fourBlockOutput));
            }
        }

        [Test]
        public void InvalidKeyLength()
        {
            var engine = new AesEngine_Arm();
            Assert.Throws<ArgumentException>(() => engine.Init(true, new KeyParameter(new byte[20])));
        }

        [Test]
        public void NotInitialised()
        {
            var engine = new AesEngine_Arm();
            Assert.Throws<InvalidOperationException>(() => engine.ProcessBlock(new byte[16], 0, new byte[16], 0));
            Assert.Throws<InvalidOperationException>(() => engine.ProcessFourBlocks(new byte[64], new byte[64]));
        }
    }
}
#endif
