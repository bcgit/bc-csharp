using NUnit.Framework;

using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Math.EC.Rfc7748.Tests
{
    using F = X25519Field;

    [TestFixture]
    public class X25519FieldTest
    {
        private static readonly BigInteger P =
            BigInteger.One.ShiftLeft(255).Subtract(BigInteger.ValueOf(19));

        // The position and size in bits of each limb
        private static readonly int[] LimbOffsets = { 0, 26, 52, 77, 103, 128, 154, 180, 205, 231 };
        private static readonly int[] LimbBits = { 26, 26, 25, 26, 25, 26, 26, 25, 26, 25 };

        private readonly SecureRandom Random = new SecureRandom();

        [Test]
        public void TestMulSmall()
        {
            // The constants that the library uses, then some much larger ones
            int[] ys = { 1, 2, 19, 38, 121665, 121666, 486662, -486662, (1 << 24) + 1, int.MaxValue >> 1 };

            foreach (int y in ys)
            {
                bool isSmall = y > -(1 << 20) && y < (1 << 20);

                for (int k = 0; k < 200; ++k)
                {
                    int[] x = RandomLimbs(isSmall ? 1 + (k & 1) : 1);
                    BigInteger expected = ToBigInteger(x).Multiply(BigInteger.ValueOf(y)).Mod(P);
                    string text = "y = " + y + ", x = " + string.Join(",", x);

                    int[] z = F.Create();
                    F.Mul(x, y, z);
                    Assert.AreEqual(expected, ToBigInteger(z).Mod(P), text);

                    if (isSmall)
                    {
                        // The result is as for Carry: only limbs 2, 4, 7, 9 can be out of range, and only by one
                        for (int i = 0; i < F.Size; ++i)
                        {
                            int slack = LimbBits[i] == 25 ? 1 : 0;
                            Assert.IsTrue(z[i] >= -slack && z[i] <= (1 << LimbBits[i]) - 1 + slack, text);
                        }
                    }

                    // The result may overwrite the input
                    F.Mul(x, y, x);
                    Assert.IsTrue(Arrays.AreEqual(z, x), text);
                }
            }
        }

        private int[] RandomLimbs(int magnitude)
        {
            // Limbs of either sign, each up to the given multiple of a fully reduced one (and often exactly that)
            int[] x = F.Create();
            int sign = Random.Next(3) - 1;
            for (int i = 0; i < F.Size; ++i)
            {
                int bound = magnitude * ((1 << LimbBits[i]) - 1);
                int limb = Random.Next(3) == 0 ? Random.Next(bound) : bound;
                x[i] = (sign == 0 ? Random.Next(2) * 2 - 1 : sign) * limb;
            }
            return x;
        }

        private static BigInteger ToBigInteger(int[] x)
        {
            // The value of the limbs as they are, which need not be reduced (or non-negative)
            BigInteger v = BigInteger.Zero;
            for (int i = 0; i < F.Size; ++i)
            {
                v = v.Add(BigInteger.ValueOf(x[i]).ShiftLeft(LimbOffsets[i]));
            }
            return v;
        }
    }
}
