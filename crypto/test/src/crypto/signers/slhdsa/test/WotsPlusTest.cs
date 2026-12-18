using System.Text;

using NUnit.Framework;

using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Signers.SlhDsa.Tests
{
    /// <summary>
    /// WOTS+ chain lengths against FIPS 205 Algorithms 1, 4 and 7 (computed independently here), and the WOTS+
    /// signature round trip.
    /// </summary>
    [TestFixture]
    public class WotsPlusTest
    {
        // The FIPS 205 parameter sets: a 12-bit checksum
        [TestCase(4, 16)]
        [TestCase(4, 24)]
        [TestCase(4, 32)]
        // The SP 800-230 (initial public draft) parameter sets: checksums of 8, 9 and 10 bits
        [TestCase(2, 16)]
        [TestCase(3, 24)]
        [TestCase(2, 32)]
        // Other shapes: checksums that fill whole bytes (16, 16, 8 and 8 bits), and lg_w = 6, which doesn't divide 8
        [TestCase(8, 16)]
        [TestCase(8, 32)]
        [TestCase(4, 8)]
        [TestCase(1, 16)]
        [TestCase(6, 24)]
        public void ChainLengthsMatchFips205(int lgW, int n)
        {
            int len1 = (8 * n + lgW - 1) / lgW;
            int len2 = GenLen2(n, lgW);

            IXof xof = CreateXof("ChainLengths");

            for (int count = 0; count < 100; ++count)
            {
                byte[] m = new byte[n];
                xof.Output(m, 0, n);
                ImplCheckChainLengths(m, lgW, len1, len2);
            }

            // The extremes: the largest checksum, and a checksum of zero
            ImplCheckChainLengths(new byte[n], lgW, len1, len2);

            byte[] ones = new byte[n];
            Arrays.Fill(ones, 0xFF);
            ImplCheckChainLengths(ones, lgW, len1, len2);
        }

        [TestCase(16)]
        [TestCase(256)]
        public void RoundTrip(int w)
        {
            ImplRoundTrip(new SlhDsaEngine.Sha2Engine(n: 16, w, d: 1, a: 4, k: 4, h: 4));
            ImplRoundTrip(new SlhDsaEngine.Sha2Engine(n: 32, w, d: 1, a: 4, k: 4, h: 4));
            ImplRoundTrip(new SlhDsaEngine.Shake256Engine(n: 16, w, d: 1, a: 4, k: 4, h: 4));
        }

        private static IXof CreateXof(string label)
        {
            byte[] seed = Encoding.ASCII.GetBytes("WotsPlusTest." + label);

            var xof = new ShakeDigest(256);
            xof.BlockUpdate(seed, 0, seed.Length);
            return xof;
        }

        private static void ImplCheckChainLengths(byte[] m, int lgW, int len1, int len2)
        {
            uint[] expected = Fips205ChainLengths(m, lgW, len1, len2);

            uint[] actual = new uint[len1 + len2];
            WotsPlus.ChainLengths(m, lgW, len1, actual);

            CollectionAssert.AreEqual(expected, actual);
        }

        private static void ImplRoundTrip(SlhDsaEngine engine)
        {
            int n = engine.N;

            IXof xof = CreateXof("RoundTrip");

            byte[] skSeed = new byte[n];
            byte[] pkSeed = new byte[n];
            byte[] m = new byte[n];
            xof.Output(skSeed, 0, n);
            xof.Output(pkSeed, 0, n);
            xof.Output(m, 0, n);

            engine.Init(pkSeed);
            var wots = new WotsPlus(engine);

            var adrs = new Adrs();
            adrs.SetKeyPairAddress(3U);

            byte[] pk = new byte[n];
            wots.PKGen(skSeed, pkSeed, new Adrs(adrs), pk, 0);

            byte[] sig = new byte[engine.WotsLen * n];
            wots.Sign(m, skSeed, pkSeed, new Adrs(adrs), sig, 0);

            byte[] pkFromSig = new byte[n];
            wots.PKFromSig(sig, 0, m, pkSeed, new Adrs(adrs), pkFromSig, 0);
            Assert.IsTrue(Arrays.AreEqual(pk, pkFromSig));

            m[0] ^= 1;
            wots.PKFromSig(sig, 0, m, pkSeed, new Adrs(adrs), pkFromSig, 0);
            Assert.IsFalse(Arrays.AreEqual(pk, pkFromSig));
        }

        // FIPS 205 Algorithm 1
        private static int GenLen2(int n, int lgW)
        {
            long w = 1L << lgW;
            long len1 = (8 * n + lgW - 1) / lgW;
            long maxChecksum = len1 * (w - 1);

            int len2 = 1;
            long capacity = w;
            while (capacity <= maxChecksum)
            {
                ++len2;
                capacity *= w;
            }
            return len2;
        }

        /// <summary>
        /// FIPS 205 Algorithms 4 and 7: the message in base 2^lgW, followed by the checksum, shifted left by
        /// (8 - ((len2 * lgW) mod 8)) mod 8 and encoded in ceil(len2 * lgW / 8) bytes, in base 2^lgW.
        /// </summary>
        private static uint[] Fips205ChainLengths(byte[] m, int lgW, int len1, int len2)
        {
            uint w = 1U << lgW;
            uint[] lengths = new uint[len1 + len2];

            uint csum = 0U;
            for (int i = 0; i < len1; ++i)
            {
                lengths[i] = Bits(m, i * lgW, lgW);
                csum += w - 1U - lengths[i];
            }

            csum <<= (8 - ((len2 * lgW) % 8)) % 8;

            byte[] csumBytes = new byte[(len2 * lgW + 7) / 8];
            for (int i = csumBytes.Length - 1; i >= 0; --i)
            {
                csumBytes[i] = (byte)csum;
                csum >>= 8;
            }

            for (int i = 0; i < len2; ++i)
            {
                lengths[len1 + i] = Bits(csumBytes, i * lgW, lgW);
            }

            return lengths;
        }

        // The 'count' bits of x starting at bit position 'pos', most significant bit first
        private static uint Bits(byte[] x, int pos, int count)
        {
            uint v = 0U;
            for (int i = pos; i < pos + count; ++i)
            {
                v = (v << 1) | (uint)((x[i / 8] >> (7 - (i % 8))) & 1);
            }
            return v;
        }
    }
}
