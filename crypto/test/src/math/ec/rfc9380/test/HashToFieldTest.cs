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

        // RFC 9380 J.6.1 and J.7.1 (u[0], u[1]), J.6.2 and J.7.2 (u[0])
        [Test]
        public void TestForCurve448Vectors()
        {
            CheckForCurve448("QUUX-V01-CS02-with-curve448_XOF:SHAKE256_ELL2_RO_", "",
                "c704c7b3d3b36614cf3eedd0324fe6fe7d1402c50efd16cff89ff63f"
                + "50938506280d3843478c08e24f7842f4e3ef45f6e3c4897f9d976148",
                "c25427dc97fff7a5ad0a78654e2c6c27b1c1127b5b53c7950cd1fd6e"
                + "dd2703646b25f341e73deedfebf022d1d3cecd02b93b4d585ead3ed7");
            CheckForCurve448("QUUX-V01-CS02-with-curve448_XOF:SHAKE256_ELL2_RO_", "abc",
                "2dd95593dfee26fe0d218d3d9a0a23d9e1a262fd1d0b602483d08415"
                + "213e75e2db3c69b0a5bc89e71bcefc8c723d2b6a0cf263f02ad2aa70",
                "272e4c79a1290cc6d2bc4f4f9d31bf7fbe956ca303c04518f117d77c"
                + "0e9d850796fc3e1e2bcb9c75e8eaaded5e150333cae9931868047c9d");

            CheckForCurve448("QUUX-V01-CS02-with-curve448_XOF:SHAKE256_ELL2_NU_", "",
                "242c70f74eac8184116c71630d284cf8a742fc463e710545847ff64d"
                + "8e9161cb9f599728a18a32dbd8b67c3bec5d64c9b1d2f2cde7b5888d");
            CheckForCurve448("QUUX-V01-CS02-with-curve448_XOF:SHAKE256_ELL2_NU_", "abc",
                "ef6dcb75b696d325fb36d66b104700df1480c4c17ea9190d447eee1e"
                + "7e4c9b7f36bbfb8ba7ba7c4cb6b07fed16531c1ac7a26a3618b40b34");

            CheckForCurve448("QUUX-V01-CS02-with-edwards448_XOF:SHAKE256_ELL2_RO_", "",
                "0847c5ebf957d3370b1f98fde499fb3e659996d9fc9b5707176ade78"
                + "5ba72cd84b8a5597c12b1024be5f510fa5ba99642c4cec7f3f69d3e7",
                "f8cbd8a7ae8c8deed071f3ac4b93e7cfcb8f1eac1645d699fd6d3881"
                + "cb295a5d3006d9449ed7cad412a77a1fe61e84a9e41d59ef384d6f9a");
            CheckForCurve448("QUUX-V01-CS02-with-edwards448_XOF:SHAKE256_ELL2_RO_", "abc",
                "04d975cd938ab49be3e81703d6a57cca84ed80d2ff6d4756d3f22947"
                + "fb5b70ab0231f0087cbfb4b7cae73b41b0c9396b356a4831d9a14322",
                "2547ca887ac3db7b5fad3a098aa476e90078afe1358af6c63d677d6e"
                + "dfd2100bc004e0f5db94dd2560fc5b308e223241d00488c9ca6b0ef2");

            CheckForCurve448("QUUX-V01-CS02-with-edwards448_XOF:SHAKE256_ELL2_NU_", "",
                "1368aefc0416867ea2cfc515416bcbeecc9ec81c4ecbd52ccdb91e06"
                + "996b3f359bc930eef6743c7a2dd7adb785bc7093ed044efed95086d7");
            CheckForCurve448("QUUX-V01-CS02-with-edwards448_XOF:SHAKE256_ELL2_NU_", "abc",
                "cda3b0ecfe054c4077007d7300969ec24f4c741300b630ec9188ebab"
                + "31a5ae0065612ee22d9f793733179ffc2e10c53ca5b539057aafdc2f");
        }

        // Reduction of 84-byte (big-endian) values that no known message hashes to
        [Test]
        public void TestReduce448()
        {
            string zero = new string('0', 168);
            CheckReduce448(zero, 0, new string('0', 112));

            string two = new string('0', 167) + "2";
            CheckReduce448(two, 0, new string('0', 111) + "2");

            // p, and a larger multiple of it (2^224 * p)
            string p = new string('0', 56) + new string('f', 55) + "e" + new string('f', 56);
            CheckReduce448(p, 0, new string('0', 112));

            string kp = new string('f', 55) + "e" + new string('f', 56) + new string('0', 56);
            CheckReduce448(kp, 0, new string('0', 112));

            // 2^448 + 5 == 2^224 + 6
            CheckReduce448(new string('0', 55) + "1" + new string('0', 111) + "5", 0,
                new string('0', 55) + "1" + new string('0', 55) + "6");

            // 2^672 - 1
            string max = new string('f', 168);
            string maxResult = "00000000000000000000000000000000000000000000000000000002"
                + "00000000000000000000000000000000000000000000000000000000";
            CheckReduce448(max, 0, maxResult);

            // The second element of two
            CheckReduce448(two + max, 1, maxResult);
            CheckReduce448(max + two, 1, new string('0', 111) + "2");
        }

        private static string DecodeFieldElement(byte[] fes, int index, int size)
        {
            // From the little-endian encoding to big-endian hex
            return Hex.ToHexString(Arrays.Reverse(Arrays.CopyOfRange(fes, index * size, (index + 1) * size)));
        }

        private static void CheckReduce25519(string sUniformBytes, int index, string sFe)
        {
            byte[] uniformBytes = Hex.DecodeStrict(sUniformBytes);
            int count = uniformBytes.Length / 48;

            byte[] fes = HashToField.Reduce25519(uniformBytes, count);
            Assert.AreEqual(count * 32, fes.Length);
            Assert.AreEqual(sFe, DecodeFieldElement(fes, index, 32));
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
                Assert.AreEqual(sFes[i], DecodeFieldElement(fes, i, 32), "u[" + i + "]");
            }
        }

        private static void CheckReduce448(string sUniformBytes, int index, string sFe)
        {
            byte[] uniformBytes = Hex.DecodeStrict(sUniformBytes);
            int count = uniformBytes.Length / 84;

            byte[] fes = HashToField.Reduce448(uniformBytes, count);
            Assert.AreEqual(count * 56, fes.Length);
            Assert.AreEqual(sFe, DecodeFieldElement(fes, index, 56));
        }

        private static void CheckForCurve448(string dst, string msg, params string[] sFes)
        {
            byte[] dstBytes = Strings.ToAsciiByteArray(dst);
            byte[] m = Strings.ToAsciiByteArray(msg);

#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            byte[] fes = HashToField.ForCurve448(dstBytes, m, sFes.Length);
#else
            byte[] fes = HashToField.ForCurve448(dstBytes, m, 0, m.Length, sFes.Length);
#endif

            Assert.AreEqual(sFes.Length * 56, fes.Length);
            for (int i = 0; i < sFes.Length; ++i)
            {
                Assert.AreEqual(sFes[i], DecodeFieldElement(fes, i, 56), "u[" + i + "]");
            }
        }
    }
}
