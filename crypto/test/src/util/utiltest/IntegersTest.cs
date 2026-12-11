using System;

using NUnit.Framework;

namespace Org.BouncyCastle.Utilities.UtilTests
{
    [TestFixture]
    public class IntegersTest
    {
        [Test]
        public void HighestOneBit()
        {
            for (int i = 0; i < 31; ++i)
            {
                Assert.AreEqual(1 << (31 - i), Integers.HighestOneBit((int)(0x80000000U >> i)));
                Assert.AreEqual(1 << (31 - i), Integers.HighestOneBit((int)(0xFFFFFFFFU >> i)));
            }

            Assert.AreEqual(1, Integers.HighestOneBit(1));
            Assert.AreEqual(0, Integers.HighestOneBit(0));
        }

        [Test]
        public void LowestOneBit()
        {
            for (int i = 0; i < 31; ++i)
            {
                Assert.AreEqual(1 << i, Integers.LowestOneBit((int)(0x00000001U << i)));
                Assert.AreEqual(1 << i, Integers.LowestOneBit((int)(0xFFFFFFFFU << i)));
            }

            Assert.AreEqual(1, Integers.LowestOneBit(1));
            Assert.AreEqual(0, Integers.LowestOneBit(0));
        }

        [Test]
        public void NumberOfLeadingZeros()
        {
            for (int i = 0; i < 31; ++i)
            {
                Assert.AreEqual(i, Integers.NumberOfLeadingZeros((int)(0x80000000U >> i)));
                Assert.AreEqual(i, Integers.NumberOfLeadingZeros((int)(0xFFFFFFFFU >> i)));
            }

            Assert.AreEqual(31, Integers.NumberOfLeadingZeros(1));
            Assert.AreEqual(32, Integers.NumberOfLeadingZeros(0));
        }

        [Test]
        public void NumberOfTrailingZeros()
        {
            for (int i = 0; i < 31; ++i)
            {
                Assert.AreEqual(i, Integers.NumberOfTrailingZeros(1 << i));
                Assert.AreEqual(i, Integers.NumberOfTrailingZeros(-1 << i));
            }

            Assert.AreEqual(31, Integers.NumberOfTrailingZeros(int.MinValue));
            Assert.AreEqual(32, Integers.NumberOfTrailingZeros(0));
        }

        [Test]
        public void PopCount()
        {
            Random random = new Random();

            for (int round = 0; round < 10; ++round)
            {
                int rand = random.Next() << 8;
                int init = SimpleBitCount(rand, 8, 32);

                for (int i = 0; i <= 0xFF; ++i)
                {
                    int pattern = rand | i;
                    int expected = init + SimpleBitCount(i, 0, 8);

                    for (int pos = 0; pos < 32; ++pos)
                    {
                        int input = Integers.RotateLeft(pattern, pos);

                        Assert.AreEqual(expected, Integers.PopCount(input));
                        Assert.AreEqual(expected, Integers.PopCount((uint)input));
                    }
                }
            }
        }

        [Test]
        public void Reverse()
        {
            for (int i = 0; i < 32; ++i)
            {
                Assert.AreEqual(1U << (31 - i), Integers.Reverse(1U << i));
                Assert.AreEqual(~(1U << (31 - i)), Integers.Reverse(~(1U << i)));
            }

            Random random = new Random();

            for (int round = 0; round < 1000; ++round)
            {
                uint x = ((uint)random.Next() << 16) ^ (uint)random.Next();
                uint expected = SimpleReverse(x);

                Assert.AreEqual(expected, Integers.Reverse(x));
                Assert.AreEqual((int)expected, Integers.Reverse((int)x));
            }
        }

        private static int SimpleBitCount(int n, int lo, int hi)
        {
            int count = 0;
            for (int i = lo; i < hi; ++i)
            {
                count += (n >> i) & 1;
            }
            return count;
        }

        private static uint SimpleReverse(uint x)
        {
            uint z = 0U;
            for (int i = 0; i < 32; ++i)
            {
                z |= ((x >> i) & 1U) << (31 - i);
            }
            return z;
        }
    }
}
