using System;

using NUnit.Framework;

using Org.BouncyCastle.Math.EC.Rfc7748;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Math.EC.Rfc9380.Tests
{
    [TestFixture]
    public class Curve25519Test
    {
        // RFC 9380 J.4.1
        [Test]
        public void TestHashToCurveVectors()
        {
            string dst = "QUUX-V01-CS02-with-curve25519_XMD:SHA-512_ELL2_RO_";

            CheckToCurveVector(true, dst, "",
                "2de3780abb67e861289f5749d16d3e217ffa722192d16bbd9d1bfb9d112b98c0");
            CheckToCurveVector(true, dst, "abc",
                "2b4419f1f2d48f5872de692b0aca72cc7b0a60915dd70bde432e826b6abc526d");
            CheckToCurveVector(true, dst, "abcdef0123456789",
                "68ca1ea5a6acf4e9956daa101709b1eee6c1bb0df1de3b90d4602382a104c036");
            CheckToCurveVector(true, dst, "q128_" + new string('q', 128),
                "096e9c8bae6c06b554c1ee69383bb0e82267e064236b3a30608d4ed20b73ac5a");
            CheckToCurveVector(true, dst, "a512_" + new string('a', 512),
                "1bc61845a138e912f047b5e70ba9606ba2a447a4dade024c8ef3dd42b7bbc5fe");
        }

        // RFC 9380 J.4.2
        [Test]
        public void TestEncodeToCurveVectors()
        {
            string dst = "QUUX-V01-CS02-with-curve25519_XMD:SHA-512_ELL2_NU_";

            CheckToCurveVector(false, dst, "",
                "1bb913f0c9daefa0b3375378ffa534bda5526c97391952a7789eb976edfe4d08");
            CheckToCurveVector(false, dst, "abc",
                "7c22950b7d900fa866334262fcaea47a441a578df43b894b4625c9b450f9a026");
            CheckToCurveVector(false, dst, "abcdef0123456789",
                "31ad08a8b0deeb2a4d8b0206ca25f567ab4e042746f792f4b7973f3ae2096c52");
            CheckToCurveVector(false, dst, "q128_" + new string('q', 128),
                "027877759d155b1997d0d84683a313eb78bdb493271d935b622900459d52ceaa");
            CheckToCurveVector(false, dst, "a512_" + new string('a', 512),
                "5fd892c0958d1a75f54c3182a18d286efab784e774d1e017ba2fb252998b5dc1");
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
                Hex.DecodeStrict("53877f11a123d4c22340348bda286178f9187646080b309a77a8f67bee26e707"));
            CheckToCurve(false, CreateToCurveDst(255), m,
                Hex.DecodeStrict("f44247965d74da74c772871c9e248fb6e2b4e5cf3089a512ce849ef6106de762"));
            CheckToCurve(true, CreateToCurveDst(256), m,
                Hex.DecodeStrict("c209d4f9a97c70751ad8d9c3eb682d5f2cb8cbd50f24dce9ead2ff6265b44204"));
            CheckToCurve(false, CreateToCurveDst(256), m,
                Hex.DecodeStrict("d7d501dca79694f380b9ae2f1babc6ea89c97249d8c40baff082cf5781993938"));
            CheckToCurve(true, CreateToCurveDst(300), m,
                Hex.DecodeStrict("f58f43c126a2da1435b212c4e77954b5d37992d9338da3e23889a8524e2c1c28"));
            CheckToCurve(false, CreateToCurveDst(300), m,
                Hex.DecodeStrict("2b0f79447581b4f51df3e1ef37668a5fa8edb5cb9274c36feb28f10d67d11c2b"));
        }

        [Test]
        public void TestToCurveArguments()
        {
            byte[] dst = Strings.ToAsciiByteArray("QUUX-V01-CS02-with-curve25519_XMD:SHA-512_ELL2_RO_");
            byte[] m = new byte[3];
            byte[] p = new byte[X25519.PointSize];

            Assert.Throws<ArgumentNullException>(() => Curve25519.HashToCurveX25519(null, m, 0, m.Length, p, 0));
            Assert.Throws<ArgumentNullException>(() => Curve25519.EncodeToCurveX25519(null, m, 0, m.Length, p, 0));
            Assert.Throws<ArgumentNullException>(() => Curve25519.HashToCurveX25519(dst, null, 0, 0, p, 0));
            Assert.Throws<ArgumentNullException>(() => Curve25519.EncodeToCurveX25519(dst, null, 0, 0, p, 0));
            Assert.Throws<ArgumentException>(() => Curve25519.HashToCurveX25519(new byte[0], m, 0, m.Length, p, 0));
            Assert.Throws<ArgumentException>(() => Curve25519.EncodeToCurveX25519(new byte[0], m, 0, m.Length, p, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => Curve25519.HashToCurveX25519(dst, m, 1, m.Length, p, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => Curve25519.EncodeToCurveX25519(dst, m, 1, m.Length, p, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => Curve25519.HashToCurveX25519(dst, m, 0, m.Length, p, 1));
            Assert.Throws<ArgumentOutOfRangeException>(() => Curve25519.EncodeToCurveX25519(dst, m, 0, m.Length, p, 1));

#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            Assert.Throws<ArgumentException>(() => Curve25519.HashToCurveX25519(default, m, p));
            Assert.Throws<ArgumentException>(() => Curve25519.EncodeToCurveX25519(default, m, p));
            Assert.Throws<ArgumentException>(() => Curve25519.HashToCurveX25519(dst, m, new byte[p.Length - 1]));
            Assert.Throws<ArgumentException>(() => Curve25519.EncodeToCurveX25519(dst, m, new byte[p.Length - 1]));
            Assert.Throws<ArgumentException>(() => Curve25519.HashToCurveX25519(dst, m, new byte[p.Length + 1]));
            Assert.Throws<ArgumentException>(() => Curve25519.EncodeToCurveX25519(dst, m, new byte[p.Length + 1]));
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

                byte[] pBuf = new byte[1 + X25519.PointSize + 1];
                if (hashToCurve)
                {
                    Curve25519.HashToCurveX25519(dst, mBuf, 1, m.Length, pBuf, 1);
                }
                else
                {
                    Curve25519.EncodeToCurveX25519(dst, mBuf, 1, m.Length, pBuf, 1);
                }

                Assert.IsTrue(Arrays.AreEqual(expected, 0, expected.Length, pBuf, 1, 1 + X25519.PointSize), text);
                Assert.AreEqual(0, pBuf[0], text);
                Assert.AreEqual(0, pBuf[1 + X25519.PointSize], text);
            }

#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            {
                byte[] p = new byte[X25519.PointSize];
                if (hashToCurve)
                {
                    Curve25519.HashToCurveX25519(dst.AsSpan(), m.AsSpan(), p.AsSpan());
                }
                else
                {
                    Curve25519.EncodeToCurveX25519(dst.AsSpan(), m.AsSpan(), p.AsSpan());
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
