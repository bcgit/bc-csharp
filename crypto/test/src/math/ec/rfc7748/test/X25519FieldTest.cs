using NUnit.Framework;

using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;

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

        // i == 2^((p - 1)/4), the square root of -1 that SqrtRatio is documented to use
        private const string RootNegOne = "2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0";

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

        [Test]
        public void TestSqrtRatio()
        {
            int[] i = F.Create();
            F.Decode255(Arrays.Reverse(Hex.DecodeStrict(RootNegOne)), i);

            int squares = 0, nonSquares = 0;
            for (int k = 0; k < 1000; ++k)
            {
                int[] u = RandomElement();
                int[] v = RandomElement();
                string text = "u = " + Encode(u) + ", v = " + Encode(v);

                int[] z = F.Create();
                int isSquare = F.SqrtRatio(u, v, z);
                Assert.IsTrue(isSquare == 0 || isSquare == -1, text);

                int[] t = F.Create();
                Assert.AreEqual(F.SqrtRatioVar(u, v, t), isSquare != 0, text);

                // v * z^2 == u if u/v is a square, otherwise v * z^2 == i * u
                int[] expected = F.Create();
                if (isSquare != 0)
                {
                    F.Copy(u, 0, expected, 0);
                    ++squares;
                }
                else
                {
                    F.Mul(u, i, expected);
                    ++nonSquares;
                }

                F.Sqr(z, t);
                F.Mul(t, v, t);
                Assert.AreEqual(Encode(expected), Encode(t), text);

                // The result may overwrite either input
                int[] a = F.Create();
                F.Copy(u, 0, a, 0);
                Assert.AreEqual(isSquare, F.SqrtRatio(a, v, a), text);
                Assert.AreEqual(Encode(z), Encode(a), text);

                F.Copy(v, 0, a, 0);
                Assert.AreEqual(isSquare, F.SqrtRatio(u, a, a), text);
                Assert.AreEqual(Encode(z), Encode(a), text);
            }

            Assert.IsTrue(squares > 0 && nonSquares > 0);
        }

        [Test]
        public void TestSqrtRatioUnreduced()
        {
            // Sums, differences and negations of reduced values, so with larger limbs of either sign
            for (int k = 0; k < 300; ++k)
            {
                int[] a = RandomElement();
                int[] b = RandomElement();
                int[] c = RandomElement();

                int[] u = F.Create();
                int[] v = F.Create();
                switch (k % 3)
                {
                case 0:
                    F.Add(a, b, u);
                    break;
                case 1:
                    F.Sub(a, b, u);
                    break;
                default:
                    F.Negate(a, u);
                    break;
                }
                if ((k & 1) == 0)
                {
                    F.Copy(c, 0, v, 0);
                }
                else
                {
                    F.Sub(c, a, v);
                }

                // The same values, fully reduced
                int[] ru = F.Create();
                int[] rv = F.Create();
                F.Copy(u, 0, ru, 0);
                F.Copy(v, 0, rv, 0);
                F.Normalize(ru);
                F.Normalize(rv);
                string text = "u = " + Encode(ru) + ", v = " + Encode(rv) + ", k = " + k;

                int[] z = F.Create();
                int[] rz = F.Create();
                int isSquare = F.SqrtRatio(u, v, z);
                Assert.AreEqual(F.SqrtRatio(ru, rv, rz), isSquare, text);
                Assert.AreEqual(Encode(rz), Encode(z), text);
            }
        }

        [Test]
        public void TestSqrtRatioZero()
        {
            int[] zero = F.Create();
            int[] one = F.Create();
            F.One(one);
            int[] u = RandomElement();
            int[] z = F.Create();

            // 0/v is a square, with root zero (also if v is zero)
            Assert.AreEqual(-1, F.SqrtRatio(zero, one, z));
            Assert.IsTrue(F.IsZeroVar(z));
            Assert.AreEqual(-1, F.SqrtRatio(zero, u, z));
            Assert.IsTrue(F.IsZeroVar(z));
            F.One(z);
            Assert.AreEqual(-1, F.SqrtRatio(zero, zero, z));
            Assert.IsTrue(F.IsZeroVar(z));

            // u/0 is reported as not a square, with result zero
            F.One(z);
            Assert.AreEqual(0, F.SqrtRatio(one, zero, z));
            Assert.IsTrue(F.IsZeroVar(z));
            F.One(z);
            Assert.AreEqual(0, F.SqrtRatio(u, zero, z));
            Assert.IsTrue(F.IsZeroVar(z));
        }

        private static string Encode(int[] x)
        {
            int[] t = F.Create();
            F.Copy(x, 0, t, 0);
            F.Normalize(t);

            byte[] bs = new byte[32];
            F.Encode(t, bs);
            return Hex.ToHexString(Arrays.Reverse(bs));
        }

        private int[] RandomElement()
        {
            byte[] bs = new byte[32];
            int[] x = F.Create();
            do
            {
                Random.NextBytes(bs);
                F.Decode255(bs, x);

                int[] t = F.Create();
                F.Copy(x, 0, t, 0);
                F.Normalize(t);
                if (!F.IsZeroVar(t))
                    return x;
            }
            while (true);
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
