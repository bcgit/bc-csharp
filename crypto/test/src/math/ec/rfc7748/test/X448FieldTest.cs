using System;

using NUnit.Framework;

using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;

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

        [Test]
        public void TestNormalize()
        {
            uint[] p = ToLimbs(P);

            // Values from P to 2^448 - 1 (both included), whose limbs are all in range without being reduced
            BigInteger gap = BigInteger.One.ShiftLeft(224);
            BigInteger[] ds = { BigInteger.Zero, BigInteger.One, gap.Subtract(BigInteger.One), gap };
            foreach (BigInteger d in ds)
            {
                CheckNormalize(ToLimbs(P.Add(d)));
            }

            // Values at either end of the range, held as limbs that are far from reduced
            for (int k = 0; k < 2000; ++k)
            {
                BigInteger v = BigInteger.ValueOf(Random.Next(64));
                if ((k & 1) != 0)
                {
                    v = P.Subtract(BigInteger.One).Subtract(v);
                }

                // Add a small multiple of P, then move part of each limb into the one before it
                uint[] x = ToLimbs(v);
                uint m = (uint)Random.Next(16);
                for (int i = 0; i < F.Size; ++i)
                {
                    x[i] += m * p[i];
                }
                for (int i = 0; i < F.Size - 1; ++i)
                {
                    uint room = System.Math.Min((uint.MaxValue - x[i]) >> 28, x[i + 1]);
                    uint c = (uint)Random.Next((int)System.Math.Min(room, 15U) + 1);
                    x[i] += c << 28;
                    x[i + 1] -= c;
                }

                CheckNormalize(x);
            }

            // Any limbs at all, favouring the extremes
            uint[] extremes = { 0U, 1U, 0x0FFFFFFFU, 0x10000000U, 0x7FFFFFFFU, 0x80000000U, uint.MaxValue - 1U,
                uint.MaxValue };

            foreach (uint extreme in extremes)
            {
                uint[] x = F.Create();
                for (int i = 0; i < F.Size; ++i)
                {
                    x[i] = extreme;
                }

                CheckNormalize(x);
            }

            for (int k = 0; k < 2000; ++k)
            {
                uint[] x = F.Create();
                for (int i = 0; i < F.Size; ++i)
                {
                    x[i] = Random.Next(2) == 0 ? (uint)Random.NextInt() : extremes[Random.Next(extremes.Length)];
                }

                CheckNormalize(x);
            }
        }

        [Test]
        public void TestSqrtRatio()
        {
            int squares = 0, nonSquares = 0;
            for (int k = 0; k < 1000; ++k)
            {
                uint[] u = RandomElement();
                uint[] v = RandomElement();
                string text = "u = " + Encode(u) + ", v = " + Encode(v);

                uint[] z = F.Create();
                int isSquare = F.SqrtRatio(u, v, z);
                Assert.IsTrue(isSquare == 0 || isSquare == -1, text);

                uint[] t = F.Create();
                Assert.AreEqual(F.SqrtRatioVar(u, v, t), isSquare != 0, text);

                // v * z^2 == u if u/v is a square, otherwise v * z^2 == -u
                uint[] expected = F.Create();
                if (isSquare != 0)
                {
                    F.Copy(u, 0, expected, 0);
                    ++squares;
                }
                else
                {
                    F.Negate(u, expected);
                    ++nonSquares;
                }

                F.Sqr(z, t);
                F.Mul(t, v, t);
                Assert.AreEqual(Encode(expected), Encode(t), text);

                // The result may overwrite either input
                uint[] a = F.Create();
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
            // Sums of reduced values, so with larger limbs
            for (int k = 0; k < 300; ++k)
            {
                uint[] a = RandomElement();
                uint[] b = RandomElement();
                uint[] c = RandomElement();

                uint[] u = F.Create();
                uint[] v = F.Create();
                F.Add(a, b, u);
                if ((k & 1) == 0)
                {
                    F.Copy(c, 0, v, 0);
                }
                else
                {
                    F.Add(c, a, v);
                }

                // The same values, fully reduced
                uint[] ru = F.Create();
                uint[] rv = F.Create();
                F.Copy(u, 0, ru, 0);
                F.Copy(v, 0, rv, 0);
                F.Normalize(ru);
                F.Normalize(rv);
                string text = "u = " + Encode(ru) + ", v = " + Encode(rv) + ", k = " + k;

                uint[] z = F.Create();
                uint[] rz = F.Create();
                int isSquare = F.SqrtRatio(u, v, z);
                Assert.AreEqual(F.SqrtRatio(ru, rv, rz), isSquare, text);
                Assert.AreEqual(Encode(rz), Encode(z), text);
            }
        }

        [Test]
        public void TestSqrtRatioZero()
        {
            uint[] zero = F.Create();
            uint[] one = F.Create();
            F.One(one);
            uint[] u = RandomElement();
            uint[] z = F.Create();

            // 0/v is a square, with root zero (also if v is zero)
            Assert.AreEqual(-1, F.SqrtRatio(zero, one, z));
            F.Normalize(z);
            Assert.IsTrue(F.IsZeroVar(z));
            Assert.AreEqual(-1, F.SqrtRatio(zero, u, z));
            F.Normalize(z);
            Assert.IsTrue(F.IsZeroVar(z));
            F.One(z);
            Assert.AreEqual(-1, F.SqrtRatio(zero, zero, z));
            F.Normalize(z);
            Assert.IsTrue(F.IsZeroVar(z));

            // u/0 is reported as not a square, with result zero
            F.One(z);
            Assert.AreEqual(0, F.SqrtRatio(one, zero, z));
            F.Normalize(z);
            Assert.IsTrue(F.IsZeroVar(z));
            F.One(z);
            Assert.AreEqual(0, F.SqrtRatio(u, zero, z));
            F.Normalize(z);
            Assert.IsTrue(F.IsZeroVar(z));
        }

        private static void CheckNormalize(uint[] x)
        {
            // The result must be the one fully reduced representation, limb for limb
            string text = "x = " + string.Join(",", x);
            uint[] expected = ToLimbs(ToBigInteger(x).Mod(P));

            uint[] z = F.Create();
            F.Copy(x, 0, z, 0);
            F.Normalize(z);
            Assert.IsTrue(Arrays.AreEqual(expected, z), text);

#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            F.Copy(x, 0, z, 0);
            F.Normalize(z.AsSpan());
            Assert.IsTrue(Arrays.AreEqual(expected, z), text);
#endif
        }

        private static string Encode(uint[] x)
        {
            uint[] t = F.Create();
            F.Copy(x, 0, t, 0);
            F.Normalize(t);

            byte[] bs = new byte[56];
            F.Encode(t, bs);
            return Hex.ToHexString(Arrays.Reverse(bs));
        }

        private uint[] RandomElement()
        {
            byte[] bs = new byte[56];
            uint[] x = F.Create();
            do
            {
                Random.NextBytes(bs);
                F.Decode448(bs, x);

                uint[] t = F.Create();
                F.Copy(x, 0, t, 0);
                F.Normalize(t);
                if (!F.IsZeroVar(t))
                    return x;
            }
            while (true);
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

        private static uint[] ToLimbs(BigInteger v)
        {
            // The limbs, all in range, for a value in [0, 2^448); they are the fully reduced ones if it is below P
            uint[] x = F.Create();
            for (int i = 0; i < F.Size; ++i)
            {
                x[i] = (uint)v.ShiftRight(28 * i).IntValue & 0x0FFFFFFFU;
            }
            return x;
        }
    }
}
