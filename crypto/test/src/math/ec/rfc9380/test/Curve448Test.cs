using System;

using NUnit.Framework;

using Org.BouncyCastle.Math.EC.Rfc7748;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Math.EC.Rfc9380.Tests
{
    [TestFixture]
    public class Curve448Test
    {
        // RFC 9380 J.6.1
        [Test]
        public void TestHashToCurveVectors()
        {
            string dst = "QUUX-V01-CS02-with-curve448_XOF:SHAKE256_ELL2_RO_";

            CheckToCurveVector(true, dst, "",
                "5ea5ff623d27c75e73717514134e73e419f831a875ca9e82915fdfc7"
                + "069d0a9f8b532cfb32b1d8dd04ddeedbe3fa1d0d681c01e825d6a9ea");
            CheckToCurveVector(true, dst, "abc",
                "9b2f7ce34878d7cebf34c582db14958308ea09366d1ec71f646411d3"
                + "de0ae564d082b06f40cd30dfc08d9fb7cb21df390cf207806ad9d0e4");
            CheckToCurveVector(true, dst, "abcdef0123456789",
                "f54ecd14b85a50eeeee0618452df3a75be7bfba11da5118774ae4ea5"
                + "5ac204e153f77285d780c4acee6c96abe3577a0c0b00be6e790cf194");
            CheckToCurveVector(true, dst, "q128_" + new string('q', 128),
                "5bd67c4f88adf6beb10f7e0d0054659776a55c97b809ec8b3101729e"
                + "104fd0f684e103792f267fd87cc4afc25a073956ef4f268fb02824d5");
            CheckToCurveVector(true, dst, "a512_" + new string('a', 512),
                "ea441c10b3636ecedd5c0dfcae96384cc40de8390a0ab648765b4508"
                + "da12c586d55dc981275776507ebca0e4d1bcaa302bb69dcfa31b3451");
        }

        // RFC 9380 J.6.2
        [Test]
        public void TestEncodeToCurveVectors()
        {
            string dst = "QUUX-V01-CS02-with-curve448_XOF:SHAKE256_ELL2_NU_";

            CheckToCurveVector(false, dst, "",
                "b65e8dbb279fd656f926f68d463b13ca7a982b32f5da9c7cc58afcf6"
                + "199e4729863fb75ca9ae3c95c6887d95a5102637a1c5c40ff0aafadc");
            CheckToCurveVector(false, dst, "abc",
                "51aceca4fa95854bbaba58d8a5e17a86c07acadef32e1188cafda262"
                + "32131800002cc2f27c7aec454e5e0c615bddffb7df6a5f7f0f14793f");
            CheckToCurveVector(false, dst, "abcdef0123456789",
                "c6d65987f146b8d0cb5d2c44e1872ac3af1f458f6a8bd8c232ffe8b9"
                + "d09496229a5a27f350eb7d97305bcc4e0f38328718352e8e3129ed71");
            CheckToCurveVector(false, dst, "q128_" + new string('q', 128),
                "9b8d008863beb4a02fb9e4efefd2eba867307fb1c7ce01746115d32e"
                + "1db551bb254e8e3e4532d5c74a83949a69a60519ecc9178083cbe943");
            CheckToCurveVector(false, dst, "a512_" + new string('a', 512),
                "8746dc34799112d1f20acda9d7f722c9abb29b1fb6b7e9e566983843"
                + "c20bd7c9bfad21b45c5166b808d2f5d44e188f1fdaf29cdee8a72e4c");
        }

        /*
         * RFC 9380 has no vectors for these suites with a DST longer than 255 bytes (which is replaced by its hash).
         * The expected values are from an independent implementation that reproduces the RFC 9380 vectors above.
         */
        [Test]
        public void TestToCurveLongDst()
        {
            byte[] m = Strings.ToAsciiByteArray("abc");

            CheckToCurve(true, CreateToCurveDst(255), m,
                Hex.DecodeStrict("2fa982a5d0e3fa3236e75c58769fa655a41ebcfdc8ea9f10bc0e704c"
                    + "e4083b491020045b181393480245a1d17464f5988ebc80b0cceacb31"));
            CheckToCurve(false, CreateToCurveDst(255), m,
                Hex.DecodeStrict("a92575819a7cad77dc952e85191695e2050cfef339fb8077f4864e82"
                    + "488b7f62a2191688c171e8841f556c08cf32693fe11ce0f36dedc43c"));
            CheckToCurve(true, CreateToCurveDst(256), m,
                Hex.DecodeStrict("25525c4420ada55254150dc6a4685b30916ef0377a590c425375feba"
                    + "346efcda4e506f8da9445840055ec6b81f0f7ba6e086c561ad24a544"));
            CheckToCurve(false, CreateToCurveDst(256), m,
                Hex.DecodeStrict("6c3a6c93adcc016ca86115d7c5a631aaa8a3bc30eed582a7f149c6f2"
                    + "8e6c80c01e4a479c1c045e417291abd89f53657cf9586c8ca1115b33"));
            CheckToCurve(true, CreateToCurveDst(300), m,
                Hex.DecodeStrict("294c22e32d1b452cf0735f7a0aad62357115729e52284a2871b79d93"
                    + "934e58ecd0606f573a69285b95e7889e8f05a999d8e7b22fe71519de"));
            CheckToCurve(false, CreateToCurveDst(300), m,
                Hex.DecodeStrict("e981a8814bbd6e1c4609753a6427073ebe163931fced10e8ae68b547"
                    + "10583afedd0fe4da254eb72433886dbb88ddd1957bafa04347fa70ea"));
        }

        [Test]
        public void TestToCurveArguments()
        {
            byte[] dst = Strings.ToAsciiByteArray("QUUX-V01-CS02-with-curve448_XOF:SHAKE256_ELL2_RO_");
            byte[] m = new byte[3];
            byte[] p = new byte[X448.PointSize];

            Assert.Throws<ArgumentNullException>(() => Curve448.HashToCurveX448(null, m, 0, m.Length, p, 0));
            Assert.Throws<ArgumentNullException>(() => Curve448.EncodeToCurveX448(null, m, 0, m.Length, p, 0));
            Assert.Throws<ArgumentNullException>(() => Curve448.HashToCurveX448(dst, null, 0, 0, p, 0));
            Assert.Throws<ArgumentNullException>(() => Curve448.EncodeToCurveX448(dst, null, 0, 0, p, 0));
            Assert.Throws<ArgumentException>(() => Curve448.HashToCurveX448(new byte[0], m, 0, m.Length, p, 0));
            Assert.Throws<ArgumentException>(() => Curve448.EncodeToCurveX448(new byte[0], m, 0, m.Length, p, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => Curve448.HashToCurveX448(dst, m, 1, m.Length, p, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => Curve448.EncodeToCurveX448(dst, m, 1, m.Length, p, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => Curve448.HashToCurveX448(dst, m, 0, m.Length, p, 1));
            Assert.Throws<ArgumentOutOfRangeException>(() => Curve448.EncodeToCurveX448(dst, m, 0, m.Length, p, 1));

#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            Assert.Throws<ArgumentException>(() => Curve448.HashToCurveX448(default, m, p));
            Assert.Throws<ArgumentException>(() => Curve448.EncodeToCurveX448(default, m, p));
            Assert.Throws<ArgumentException>(() => Curve448.HashToCurveX448(dst, m, new byte[p.Length - 1]));
            Assert.Throws<ArgumentException>(() => Curve448.EncodeToCurveX448(dst, m, new byte[p.Length - 1]));
            Assert.Throws<ArgumentException>(() => Curve448.HashToCurveX448(dst, m, new byte[p.Length + 1]));
            Assert.Throws<ArgumentException>(() => Curve448.EncodeToCurveX448(dst, m, new byte[p.Length + 1]));
#endif
        }

        private static byte[] CreateToCurveDst(int length)
        {
            byte[] dst = new byte[length];
            for (int i = 0; i < length; ++i)
            {
                dst[i] = (byte)(i * 7 + 1);
            }
            return dst;
        }

        private static void CheckToCurve(bool hashToCurve, byte[] dst, byte[] m, byte[] expected)
        {
            string text = (hashToCurve ? "HashToCurve" : "EncodeToCurve") + " (message length " + m.Length + ")";

            {
                byte[] mBuf = new byte[1 + m.Length + 1];
                Array.Copy(m, 0, mBuf, 1, m.Length);

                byte[] pBuf = new byte[1 + X448.PointSize + 1];
                if (hashToCurve)
                {
                    Curve448.HashToCurveX448(dst, mBuf, 1, m.Length, pBuf, 1);
                }
                else
                {
                    Curve448.EncodeToCurveX448(dst, mBuf, 1, m.Length, pBuf, 1);
                }

                Assert.IsTrue(Arrays.AreEqual(expected, 0, expected.Length, pBuf, 1, 1 + X448.PointSize), text);
                Assert.AreEqual(0, pBuf[0], text);
                Assert.AreEqual(0, pBuf[1 + X448.PointSize], text);
            }

#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            {
                byte[] p = new byte[X448.PointSize];
                if (hashToCurve)
                {
                    Curve448.HashToCurveX448(dst.AsSpan(), m.AsSpan(), p.AsSpan());
                }
                else
                {
                    Curve448.EncodeToCurveX448(dst.AsSpan(), m.AsSpan(), p.AsSpan());
                }

                Assert.IsTrue(Arrays.AreEqual(expected, p), text + " (span)");
            }
#endif
        }

        private static void CheckToCurveVector(bool hashToCurve, string dst, string msg, string sPx)
        {
            // The RFC 7748 encoding of the u-coordinate (given as big-endian hex)
            byte[] expected = Arrays.Reverse(Hex.DecodeStrict(sPx));

            CheckToCurve(hashToCurve, Strings.ToAsciiByteArray(dst), Strings.ToAsciiByteArray(msg), expected);
        }
    }
}
