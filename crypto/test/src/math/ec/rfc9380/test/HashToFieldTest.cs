using NUnit.Framework;

using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Math.EC.Rfc9380.Tests
{
    [TestFixture]
    public class HashToFieldTest
    {
        // RFC 9380 J.4.1 and J.5.1 (u[0], u[1]), J.4.2 and J.5.2 (u[0])
        [Test]
        public void TestForCurve25519Vectors()
        {
            CheckForCurve25519("QUUX-V01-CS02-with-curve25519_XMD:SHA-512_ELL2_RO_", "",
                "005fe8a7b8fef0a16c105e6cadf5a6740b3365e18692a9c05bfbb4d97f645a6a",
                "1347edbec6a2b5d8c02e058819819bee177077c9d10a4ce165aab0fd0252261a");
            CheckForCurve25519("QUUX-V01-CS02-with-curve25519_XMD:SHA-512_ELL2_RO_", "abc",
                "49bed021c7a3748f09fa8cdfcac044089f7829d3531066ac9e74e0994e05bc7d",
                "5c36525b663e63389d886105cee7ed712325d5a97e60e140aba7e2ce5ae851b6");

            CheckForCurve25519("QUUX-V01-CS02-with-curve25519_XMD:SHA-512_ELL2_NU_", "",
                "608d892b641f0328523802a6603427c26e55e6f27e71a91a478148d45b5093cd");
            CheckForCurve25519("QUUX-V01-CS02-with-curve25519_XMD:SHA-512_ELL2_NU_", "abc",
                "46f5b22494bfeaa7f232cc8d054be68561af50230234d7d1d63d1d9abeca8da5");

            CheckForCurve25519("QUUX-V01-CS02-with-edwards25519_XMD:SHA-512_ELL2_RO_", "",
                "03fef4813c8cb5f98c6eef88fae174e6e7d5380de2b007799ac7ee712d203f3a",
                "780bdddd137290c8f589dc687795aafae35f6b674668d92bf92ae793e6a60c75");
            CheckForCurve25519("QUUX-V01-CS02-with-edwards25519_XMD:SHA-512_ELL2_RO_", "abc",
                "5081955c4141e4e7d02ec0e36becffaa1934df4d7a270f70679c78f9bd57c227",
                "005bdc17a9b378b6272573a31b04361f21c371b256252ae5463119aa0b925b76");

            CheckForCurve25519("QUUX-V01-CS02-with-edwards25519_XMD:SHA-512_ELL2_NU_", "",
                "7f3e7fb9428103ad7f52db32f9df32505d7b427d894c5093f7a0f0374a30641d");
            CheckForCurve25519("QUUX-V01-CS02-with-edwards25519_XMD:SHA-512_ELL2_NU_", "abc",
                "09cfa30ad79bd59456594a0f5d3a76f6b71c6787b04de98be5cd201a556e253b");
        }

        // Reduction of 48-byte (big-endian) values that no known message hashes to
        [Test]
        public void TestReduce25519()
        {
            string zero = new string('0', 96);
            CheckReduce25519(zero, 0, new string('0', 64));

            string two = new string('0', 94) + "02";
            CheckReduce25519(two, 0, new string('0', 62) + "02");

            // p, and a larger multiple of it
            string p = new string('0', 32) + "7f" + new string('f', 60) + "ed";
            CheckReduce25519(p, 0, new string('0', 64));

            string kp = new string('f', 62) + "da" + new string('0', 32);
            CheckReduce25519(kp, 0, new string('0', 64));

            // 2^256 + 2^255 + 5 == 38 + 19 + 5
            CheckReduce25519(new string('0', 31) + "18" + new string('0', 61) + "05", 0,
                new string('0', 62) + "3e");

            // 2^384 - 1 == 19 * 2^129 - 1
            string max = new string('f', 96);
            string maxResult = new string('0', 30) + "25" + new string('f', 32);
            CheckReduce25519(max, 0, maxResult);

            // The second element of two
            CheckReduce25519(two + max, 1, maxResult);
            CheckReduce25519(max + two, 1, new string('0', 62) + "02");
        }

        private static string DecodeFieldElement(byte[] fes, int index)
        {
            // From the little-endian encoding to big-endian hex
            return Hex.ToHexString(Arrays.Reverse(Arrays.CopyOfRange(fes, index * 32, (index + 1) * 32)));
        }

        private static void CheckReduce25519(string sUniformBytes, int index, string sFe)
        {
            byte[] uniformBytes = Hex.DecodeStrict(sUniformBytes);
            int count = uniformBytes.Length / 48;

            byte[] fes = HashToField.Reduce25519(uniformBytes, count);
            Assert.AreEqual(count * 32, fes.Length);
            Assert.AreEqual(sFe, DecodeFieldElement(fes, index));
        }

        private static void CheckForCurve25519(string dst, string msg, params string[] sFes)
        {
            byte[] dstBytes = Strings.ToAsciiByteArray(dst);
            byte[] m = Strings.ToAsciiByteArray(msg);

#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            byte[] fes = HashToField.ForCurve25519(dstBytes, m, sFes.Length);
#else
            byte[] fes = HashToField.ForCurve25519(dstBytes, m, 0, m.Length, sFes.Length);
#endif

            Assert.AreEqual(sFes.Length * 32, fes.Length);
            for (int i = 0; i < sFes.Length; ++i)
            {
                Assert.AreEqual(sFes[i], DecodeFieldElement(fes, i), "u[" + i + "]");
            }
        }
    }
}
