using NUnit.Framework;

using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Math.EC.Rfc7748.Tests
{
    using F = X448Field;

    [TestFixture]
    public class X448FieldTest
    {
        private static readonly BigInteger P =
            BigInteger.One.ShiftLeft(448).Subtract(BigInteger.One.ShiftLeft(224)).Subtract(BigInteger.One);

        private readonly SecureRandom Random = new SecureRandom();

        [Test]
        public void TestMulSmall()
        {
            // The constants that the library uses, then some much larger ones
            uint[] ys = { 1U, 2U, 4U, 39081U, 39082U, 156326U, (1U << 26) + 1U, 0x7FFFFFFFU, 0xC0000000U,
                uint.MaxValue };

            foreach (uint y in ys)
            {
                bool isSmall = y < (1U << 20);

                for (int k = 0; k < 200; ++k)
                {
                    uint[] x = RandomLimbs(1 + (k & 1));
                    BigInteger expected = ToBigInteger(x).Multiply(BigInteger.ValueOf(y)).Mod(P);
                    string text = "y = " + y + ", x = " + string.Join(",", x);

                    uint[] z = F.Create();
                    F.Mul(x, y, z);
                    Assert.AreEqual(expected, ToBigInteger(z).Mod(P), text);

                    if (isSmall)
                    {
                        // The result is as for Carry: only limbs 1, 5, 9, 13 can be out of range, and only by one
                        for (int i = 0; i < F.Size; ++i)
                        {
                            uint slack = (i & 3) == 1 ? 1U : 0U;
                            Assert.IsTrue(z[i] <= 0x0FFFFFFFU + slack, text);
                        }
                    }

                    // The result may overwrite the input
                    F.Mul(x, y, x);
                    Assert.IsTrue(Arrays.AreEqual(z, x), text);
                }
            }
        }

        private uint[] RandomLimbs(int magnitude)
        {
            // Unsigned limbs, each up to the given multiple of a fully reduced one (and often exactly that)
            uint[] x = F.Create();
            int bound = magnitude * ((1 << 28) - 1);
            for (int i = 0; i < F.Size; ++i)
            {
                x[i] = (uint)(Random.Next(3) == 0 ? Random.Next(bound) : bound);
            }
            return x;
        }

        private static BigInteger ToBigInteger(uint[] x)
        {
            // The value of the limbs as they are, which need not be reduced
            BigInteger v = BigInteger.Zero;
            for (int i = 0; i < F.Size; ++i)
            {
                v = v.Add(BigInteger.ValueOf(x[i]).ShiftLeft(28 * i));
            }
            return v;
        }
    }
}
