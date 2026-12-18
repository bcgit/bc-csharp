using System;
using System.Text;

using NUnit.Framework;

using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Signers.SlhDsa.Tests
{
    /// <summary>
    /// H_msg (FIPS 205 Sections 11.1 and 11.2) and the split of its output into the FORS message and the tree and
    /// leaf indices (FIPS 205 Algorithm 19, lines 6 to 10), computed independently here.
    /// </summary>
    [TestFixture]
    public class SlhDsaEngineTest
    {
        // n, d, a, k, h
        private static readonly object[] Shapes =
        {
            // FIPS 205: tree indices of 54, 63, 54, 63, 56 and 64 bits
            new object[]{ 16, 7, 12, 14, 63 },
            new object[]{ 16, 22, 6, 33, 66 },
            new object[]{ 24, 7, 14, 17, 63 },
            new object[]{ 24, 22, 8, 33, 66 },
            new object[]{ 32, 8, 14, 22, 64 },
            new object[]{ 32, 17, 9, 35, 68 },
            // SP 800-230 (initial public draft): a single-layer hypertree, so no tree index
            new object[]{ 16, 1, 24, 6, 22 },
            new object[]{ 24, 1, 25, 9, 21 },
            new object[]{ 32, 1, 25, 12, 21 },
        };

        [TestCaseSource(nameof(Shapes))]
        public void HMsgSha2(int n, int d, int a, int k, int h)
        {
            var engine = new SlhDsaEngine.Sha2Engine(n, w: 16, d, a, k, h);

            byte[] r, pkSeed, pkRoot, msg;
            ImplCreateInputs(n, out r, out pkSeed, out pkRoot, out msg);

            // MGF1-SHA-X(R || PK.seed || SHA-X(R || PK.seed || PK.root || M), m); X is 256 for n = 16, else 512
            IDigest digest = n == 16 ? (IDigest)new Sha256Digest() : new Sha512Digest();
            byte[] inner = new byte[digest.GetDigestSize()];
            digest.BlockUpdate(r, 0, n);
            digest.BlockUpdate(pkSeed, 0, n);
            digest.BlockUpdate(pkRoot, 0, n);
            digest.BlockUpdate(msg, 0, msg.Length);
            digest.DoFinal(inner, 0);

            byte[] expected = Mgf1(digest, Arrays.ConcatenateAll(r, pkSeed, inner), GetM(d, a, k, h));

            ImplCheckHMsg(engine, r, pkSeed, pkRoot, msg, expected);
        }

        [TestCaseSource(nameof(Shapes))]
        public void HMsgShake(int n, int d, int a, int k, int h)
        {
            var engine = new SlhDsaEngine.Shake256Engine(n, w: 16, d, a, k, h);

            byte[] r, pkSeed, pkRoot, msg;
            ImplCreateInputs(n, out r, out pkSeed, out pkRoot, out msg);

            // SHAKE256(R || PK.seed || PK.root || M, 8m)
            byte[] expected = new byte[GetM(d, a, k, h)];
            var xof = new ShakeDigest(256);
            xof.BlockUpdate(r, 0, n);
            xof.BlockUpdate(pkSeed, 0, n);
            xof.BlockUpdate(pkRoot, 0, n);
            xof.BlockUpdate(msg, 0, msg.Length);
            xof.OutputFinal(expected, 0, expected.Length);

            ImplCheckHMsg(engine, r, pkSeed, pkRoot, msg, expected);
        }

        // m (FIPS 205 Section 11)
        private static int GetM(int d, int a, int k, int h) => (k * a + 7) / 8 + (h - h / d + 7) / 8 + (h / d + 7) / 8;

        private static void ImplCheckHMsg(SlhDsaEngine engine, byte[] r, byte[] pkSeed, byte[] pkRoot, byte[] msg,
            byte[] expected)
        {
            int leafBits = engine.FH / engine.D;
            int treeBits = engine.FH - leafBits;
            int mdBytes = (engine.K * engine.A + 7) / 8;
            int treeBytes = (treeBits + 7) / 8;
            int leafBytes = (leafBits + 7) / 8;

            engine.Init(pkSeed);
            IndexedDigest actual = engine.HMsg(r, 0, pkSeed, pkRoot, msg, 0, msg.Length);

            Assert.IsTrue(Arrays.AreEqual(Arrays.CopyOfRange(expected, 0, mdBytes), actual.Digest));
            Assert.AreEqual(ToIntMod(expected, mdBytes, treeBytes, treeBits), actual.IdxTree);
            Assert.AreEqual(ToIntMod(expected, mdBytes + treeBytes, leafBytes, leafBits), (ulong)actual.IdxLeaf);
        }

        private static void ImplCreateInputs(int n, out byte[] r, out byte[] pkSeed, out byte[] pkRoot,
            out byte[] msg)
        {
            byte[] seed = Encoding.ASCII.GetBytes("SlhDsaEngineTest.HMsg");

            var xof = new ShakeDigest(256);
            xof.BlockUpdate(seed, 0, seed.Length);

            r = new byte[n];
            pkSeed = new byte[n];
            pkRoot = new byte[n];
            msg = new byte[33];
            xof.Output(r, 0, r.Length);
            xof.Output(pkSeed, 0, pkSeed.Length);
            xof.Output(pkRoot, 0, pkRoot.Length);
            xof.Output(msg, 0, msg.Length);
        }

        // MGF1 (RFC 8017 Appendix B.2.1)
        private static byte[] Mgf1(IDigest digest, byte[] seed, int length)
        {
            int digestSize = digest.GetDigestSize();
            byte[] block = new byte[digestSize];
            byte[] result = new byte[length];

            for (int counter = 0, pos = 0; pos < length; ++counter, pos += digestSize)
            {
                digest.BlockUpdate(seed, 0, seed.Length);
                digest.Update((byte)(counter >> 24));
                digest.Update((byte)(counter >> 16));
                digest.Update((byte)(counter >> 8));
                digest.Update((byte)counter);
                digest.DoFinal(block, 0);

                Array.Copy(block, 0, result, pos, System.Math.Min(digestSize, length - pos));
            }

            return result;
        }

        // toInt(X[off..off + len), len) mod 2^bits (FIPS 205 Algorithm 2), for bits <= 64
        private static ulong ToIntMod(byte[] x, int off, int len, int bits)
        {
            ulong total = 0UL;
            for (int i = 0; i < len; ++i)
            {
                total = (total << 8) | x[off + i];
            }
            return bits >= 64 ? total : total & ((1UL << bits) - 1UL);
        }
    }
}
