using System;

using NUnit.Framework;

namespace Org.BouncyCastle.Math.Raw.Tests
{
    /// <summary>
    /// Tests of the <see cref="Interleave"/> bit-spreading ("Expand") methods against a bit-at-a-time reference.
    /// </summary>
    [TestFixture]
    public class InterleaveTest
    {
        private const int RandomCount = 1000;

        private static ulong SimpleSpread(ulong x, int bits)
        {
            ulong z = 0UL;
            for (int i = 0; i < bits; ++i)
            {
                z |= ((x >> i) & 1UL) << (2 * i);
            }
            return z;
        }

        private static void SimpleExpand(ulong x, out ulong z0, out ulong z1)
        {
            z0 = SimpleSpread(x, 32);
            z1 = SimpleSpread(x >> 32, 32);
        }

        private static ulong[] TestValues()
        {
            var random = new Random(0x1E7EA5E);
            var values = new ulong[128 + RandomCount];
            int count = 0;
            for (int i = 0; i < 64; ++i)
            {
                values[count++] = 1UL << i;
                values[count++] = ~(1UL << i);
            }
            var buf = new byte[8];
            while (count < values.Length)
            {
                random.NextBytes(buf);
                values[count++] = BitConverter.ToUInt64(buf, 0);
            }
            return values;
        }

        private static ulong[] RandomWords(Random random, int count)
        {
            var buf = new byte[count * 8];
            random.NextBytes(buf);
            var words = new ulong[count];
            Buffer.BlockCopy(buf, 0, words, 0, buf.Length);
            return words;
        }

        [Test]
        public void Expand8to16()
        {
            for (int x = 0; x < 256; ++x)
            {
                Assert.AreEqual(SimpleSpread((ulong)x, 8), (ulong)Interleave.Expand8to16((byte)x), "x = " + x);
            }
        }

        [Test]
        public void Expand16to32()
        {
            for (int x = 0; x < 65536; ++x)
            {
                Assert.AreEqual(SimpleSpread((ulong)x, 16), (ulong)Interleave.Expand16to32((ushort)x), "x = " + x);
            }
        }

        [Test]
        public void Expand32to64()
        {
            foreach (ulong v in TestValues())
            {
                uint x = (uint)v;
                Assert.AreEqual(SimpleSpread(x, 32), Interleave.Expand32to64(x), "x = " + x.ToString("X8"));
            }
        }

        [Test]
        public void Expand64To128()
        {
            var z = new ulong[3];
            foreach (ulong x in TestValues())
            {
                SimpleExpand(x, out ulong e0, out ulong e1);
                string msg = "x = " + x.ToString("X16");

                z[0] = z[1] = z[2] = 0xA5A5A5A5A5A5A5A5UL;
                Interleave.Expand64To128(x, z, 1);
                Assert.AreEqual(0xA5A5A5A5A5A5A5A5UL, z[0], msg);
                Assert.AreEqual(e0, z[1], msg);
                Assert.AreEqual(e1, z[2], msg);

#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                Span<ulong> s = stackalloc ulong[2];
                Interleave.Expand64To128(x, s);
                Assert.AreEqual(e0, s[0], msg);
                Assert.AreEqual(e1, s[1], msg);
#endif
            }
        }

        [Test]
        public void Expand64To128Rev()
        {
            foreach (ulong x in TestValues())
            {
                SimpleExpand(x, out ulong e0, out ulong e1);
                string msg = "x = " + x.ToString("X16");

                ulong high = Interleave.Expand64To128Rev(x, out ulong low);
                Assert.AreEqual(e1 << 1, low, msg);
                Assert.AreEqual(e0 << 1, high, msg);
            }
        }

        [Test]
        public void Expand64To128Array([Range(0, 9)] int len, [Values(false, true)] bool inPlace)
        {
            var random = new Random(len);
            for (int iteration = 0; iteration < 100; ++iteration)
            {
                ulong[] xs = RandomWords(random, len);

                var expected = new ulong[2 + 2 * len];
                expected[0] = 0x5A5A5A5A5A5A5A5AUL;
                for (int i = 0; i < len; ++i)
                {
                    SimpleExpand(xs[i], out expected[1 + 2 * i], out expected[2 + 2 * i]);
                }
                expected[1 + 2 * len] = 0x5A5A5A5A5A5A5A5AUL;

                ulong[] zs = Fill(new ulong[2 + 2 * len]);
                if (inPlace)
                {
                    Array.Copy(xs, 0, zs, 1, len);
                    Interleave.Expand64To128(zs, 1, len, zs, 1);
                }
                else
                {
                    Interleave.Expand64To128(xs, 0, len, zs, 1);
                }
                CollectionAssert.AreEqual(expected, zs);

#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                zs = Fill(new ulong[2 + 2 * len]);
                if (inPlace)
                {
                    Array.Copy(xs, 0, zs, 1, len);
                    Interleave.Expand64To128(zs.AsSpan(1, len), zs.AsSpan(1, 2 * len));
                }
                else
                {
                    Interleave.Expand64To128(xs.AsSpan(), zs.AsSpan(1, 2 * len));
                }
                CollectionAssert.AreEqual(expected, zs);
#endif
            }
        }

        private static ulong[] Fill(ulong[] zs)
        {
            for (int i = 0; i < zs.Length; ++i)
            {
                zs[i] = 0x5A5A5A5A5A5A5A5AUL;
            }
            return zs;
        }
    }
}
