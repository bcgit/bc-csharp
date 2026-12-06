using NUnit.Framework;

using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.EC;
using Org.BouncyCastle.Math.Raw;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Math.EC.Custom.Sec.Tests
{
    [TestFixture]
    public class SecP384R1FieldTest
    {
        private static readonly SecureRandom Random = new SecureRandom();

        private static readonly X9ECParameters X9 = CustomNamedCurves.GetByOid(SecObjectIdentifiers.SecP384r1);
        private static readonly BigInteger Q = X9.Curve.Field.Characteristic;

        [Test]
        public void Multiply1()
        {
            int COUNT = 100;

            for (int i = 0; i < COUNT; ++i)
            {
                ECFieldElement x = GenerateMultiplyInput_Random();
                ECFieldElement y = GenerateMultiplyInput_Random();

                BigInteger X = x.ToBigInteger(), Y = y.ToBigInteger();
                BigInteger R = X.Multiply(Y).Mod(Q);

                ECFieldElement z = x.Multiply(y);
                BigInteger Z = z.ToBigInteger();

                Assert.AreEqual(R, Z);
            }
        }

        [Test]
        public void Multiply2()
        {
            int COUNT = 10;
            ECFieldElement[] inputs = new ECFieldElement[COUNT];
            BigInteger[] INPUTS = new BigInteger[COUNT];

            for (int i = 0; i < inputs.Length; ++i)
            {
                inputs[i] = GenerateMultiplyInput_Random();
                INPUTS[i] = inputs[i].ToBigInteger();
            }

            for (int j = 0; j < inputs.Length; ++j)
            {
                for (int k = 0; k < inputs.Length; ++k)
                {
                    BigInteger R = INPUTS[j].Multiply(INPUTS[k]).Mod(Q);

                    ECFieldElement z = inputs[j].Multiply(inputs[k]);
                    BigInteger Z = z.ToBigInteger();

                    Assert.AreEqual(R, Z);
                }
            }
        }

        [Test]
        public void Square()
        {
            int COUNT = 100;

            for (int i = 0; i < COUNT; ++i)
            {
                ECFieldElement x = GenerateMultiplyInput_Random();

                BigInteger X = x.ToBigInteger();
                BigInteger R = X.Multiply(X).Mod(Q);

                ECFieldElement z = x.Square();
                BigInteger Z = z.ToBigInteger();

                Assert.AreEqual(R, Z);
            }
        }

        [Test]
        public void Square_CarryBug()
        {
            int COUNT = 10;

            for (int i = 0; i < COUNT; ++i)
            {
                ECFieldElement x = GenerateSquareInput_CarryBug();

                BigInteger X = x.ToBigInteger();
                BigInteger R = X.Multiply(X).Mod(Q);

                ECFieldElement z = x.Square();
                BigInteger Z = z.ToBigInteger();

                Assert.AreEqual(R, Z);
            }
        }

        /// <summary>
        /// Based on another example input demonstrating the carry propagation bug in Nat192.Square, as reported by
        /// Joseph Friel on dev-crypto.
        /// </summary>
        [Test]
        public void Square_CarryBug_Reported()
        {
            ECFieldElement x = FE(
                new BigInteger("2fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd",
                    16));

            BigInteger X = x.ToBigInteger();
            BigInteger R = X.Multiply(X).Mod(Q);

            ECFieldElement z = x.Square();
            BigInteger Z = z.ToBigInteger();

            Assert.AreEqual(R, Z);
        }

        private ECFieldElement FE(BigInteger x) => X9.Curve.FromBigInteger(x);

        private ECFieldElement GenerateMultiplyInput_Random() =>
            FE(new BigInteger(X9.Curve.FieldSize + 32, Random).Mod(Q));

        private ECFieldElement GenerateSquareInput_CarryBug()
        {
            uint[] x = Nat.Create(12);
            x[0] = (uint)Random.NextInt() >> 1;
            x[6] = 2;
            x[10] = 0xFFFF0000;
            x[11] = 0xFFFFFFFF;

            return FE(Nat.ToBigInteger(12, x));
        }
    }
}
