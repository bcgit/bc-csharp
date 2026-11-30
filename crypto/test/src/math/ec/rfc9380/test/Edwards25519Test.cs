using System;

using NUnit.Framework;

using Org.BouncyCastle.Math.EC.Rfc8032;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Math.EC.Rfc9380.Tests
{
    [TestFixture]
    public class Edwards25519Test
    {
        // RFC 9380 J.5.1
        [Test]
        public void TestHashToCurveVectors()
        {
            string dst = "QUUX-V01-CS02-with-edwards25519_XMD:SHA-512_ELL2_RO_";

            CheckToCurveVector(true, dst, "",
                "3c3da6925a3c3c268448dcabb47ccde5439559d9599646a8260e47b1e4822fc6",
                "09a6c8561a0b22bef63124c588ce4c62ea83a3c899763af26d795302e115dc21");
            CheckToCurveVector(true, dst, "abc",
                "608040b42285cc0d72cbb3985c6b04c935370c7361f4b7fbdb1ae7f8c1a8ecad",
                "1a8395b88338f22e435bbd301183e7f20a5f9de643f11882fb237f88268a5531");
            CheckToCurveVector(true, dst, "abcdef0123456789",
                "6d7fabf47a2dc03fe7d47f7dddd21082c5fb8f86743cd020f3fb147d57161472",
                "53060a3d140e7fbcda641ed3cf42c88a75411e648a1add71217f70ea8ec561a6");
            CheckToCurveVector(true, dst, "q128_" + new string('q', 128),
                "5fb0b92acedd16f3bcb0ef83f5c7b7a9466b5f1e0d8d217421878ea3686f8524",
                "2eca15e355fcfa39d2982f67ddb0eea138e2994f5956ed37b7f72eea5e89d2f7");
            CheckToCurveVector(true, dst, "a512_" + new string('a', 512),
                "0efcfde5898a839b00997fbe40d2ebe950bc81181afbd5cd6b9618aa336c1e8c",
                "6dc2fc04f266c5c27f236a80b14f92ccd051ef1ff027f26a07f8c0f327d8f995");
        }

        // RFC 9380 J.5.2
        [Test]
        public void TestEncodeToCurveVectors()
        {
            string dst = "QUUX-V01-CS02-with-edwards25519_XMD:SHA-512_ELL2_NU_";

            CheckToCurveVector(false, dst, "",
                "1ff2b70ecf862799e11b7ae744e3489aa058ce805dd323a936375a84695e76da",
                "222e314d04a4d5725e9f2aff9fb2a6b69ef375a1214eb19021ceab2d687f0f9b");
            CheckToCurveVector(false, dst, "abc",
                "5f13cc69c891d86927eb37bd4afc6672360007c63f68a33ab423a3aa040fd2a8",
                "67732d50f9a26f73111dd1ed5dba225614e538599db58ba30aaea1f5c827fa42");
            CheckToCurveVector(false, dst, "abcdef0123456789",
                "1dd2fefce934ecfd7aae6ec998de088d7dd03316aa1847198aecf699ba6613f1",
                "2f8a6c24dd1adde73909cada6a4a137577b0f179d336685c4a955a0a8e1a86fb");
            CheckToCurveVector(false, dst, "q128_" + new string('q', 128),
                "35fbdc5143e8a97afd3096f2b843e07df72e15bfca2eaf6879bf97c5d3362f73",
                "2af6ff6ef5ebba128b0774f4296cb4c2279a074658b083b8dcca91f57a603450");
            CheckToCurveVector(false, dst, "a512_" + new string('a', 512),
                "6e5e1f37e99345887fc12111575fc1c3e36df4b289b8759d23af14d774b66bff",
                "2c90c3d39eb18ff291d33441b35f3262cdd307162cc97c31bfcc7a4245891a37");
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
                Hex.DecodeStrict("001a869f7db86d050d99dfde09b9dfa7ca0eb52db8a3a332495e932a5f8737c1"));
            CheckToCurve(false, CreateToCurveDst(255), m,
                Hex.DecodeStrict("cb814cdd791521bc3b504a914302e5f8429b12167f7865c68546ccdb5c875ba9"));
            CheckToCurve(true, CreateToCurveDst(256), m,
                Hex.DecodeStrict("239188cf2d59fa6286bc1e6487a7942485b7f09a31467995591a85e7276749b5"));
            CheckToCurve(false, CreateToCurveDst(256), m,
                Hex.DecodeStrict("8e8f853d27ff0b8ddca5e7a183bb1e58ad3235a5df47c6bbf726411ec159d61c"));
            CheckToCurve(true, CreateToCurveDst(300), m,
                Hex.DecodeStrict("06bf090b0a136d3ac2d2292af654d85fa61958d0b7adf0c0a41ef838281d0346"));
            CheckToCurve(false, CreateToCurveDst(300), m,
                Hex.DecodeStrict("ee664c487b2fede700301bc553fc4ab2220f4db660d55fb659abb0d0afbd6f9c"));
        }

        [Test]
        public void TestToCurveArguments()
        {
            byte[] dst = Strings.ToAsciiByteArray("QUUX-V01-CS02-with-edwards25519_XMD:SHA-512_ELL2_RO_");
            byte[] m = new byte[3];
            byte[] p = new byte[Edwards25519.PointSize];

            Assert.Throws<ArgumentNullException>(() => Edwards25519.HashToCurve(null, m, 0, m.Length, p, 0));
            Assert.Throws<ArgumentNullException>(() => Edwards25519.EncodeToCurve(null, m, 0, m.Length, p, 0));
            Assert.Throws<ArgumentNullException>(() => Edwards25519.HashToCurve(dst, null, 0, 0, p, 0));
            Assert.Throws<ArgumentNullException>(() => Edwards25519.EncodeToCurve(dst, null, 0, 0, p, 0));
            Assert.Throws<ArgumentException>(() => Edwards25519.HashToCurve(new byte[0], m, 0, m.Length, p, 0));
            Assert.Throws<ArgumentException>(() => Edwards25519.EncodeToCurve(new byte[0], m, 0, m.Length, p, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => Edwards25519.HashToCurve(dst, m, 1, m.Length, p, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => Edwards25519.EncodeToCurve(dst, m, 1, m.Length, p, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => Edwards25519.HashToCurve(dst, m, 0, m.Length, p, 1));
            Assert.Throws<ArgumentOutOfRangeException>(() => Edwards25519.EncodeToCurve(dst, m, 0, m.Length, p, 1));

#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            Assert.Throws<ArgumentException>(() => Edwards25519.HashToCurve(default, m, p));
            Assert.Throws<ArgumentException>(() => Edwards25519.EncodeToCurve(default, m, p));
            Assert.Throws<ArgumentException>(() => Edwards25519.HashToCurve(dst, m, new byte[p.Length - 1]));
            Assert.Throws<ArgumentException>(() => Edwards25519.EncodeToCurve(dst, m, new byte[p.Length - 1]));
            Assert.Throws<ArgumentException>(() => Edwards25519.HashToCurve(dst, m, new byte[p.Length + 1]));
            Assert.Throws<ArgumentException>(() => Edwards25519.EncodeToCurve(dst, m, new byte[p.Length + 1]));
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

                byte[] pBuf = new byte[1 + Edwards25519.PointSize + 1];
                if (hashToCurve)
                {
                    Edwards25519.HashToCurve(dst, mBuf, 1, m.Length, pBuf, 1);
                }
                else
                {
                    Edwards25519.EncodeToCurve(dst, mBuf, 1, m.Length, pBuf, 1);
                }

                Assert.IsTrue(Arrays.AreEqual(expected, 0, expected.Length, pBuf, 1, 1 + Edwards25519.PointSize), text);
                Assert.AreEqual(0, pBuf[0], text);
                Assert.AreEqual(0, pBuf[1 + Edwards25519.PointSize], text);
                Assert.IsTrue(Ed25519.ValidatePublicKeyFull(pBuf, 1), text);
            }

#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            {
                byte[] p = new byte[Edwards25519.PointSize];
                if (hashToCurve)
                {
                    Edwards25519.HashToCurve(dst.AsSpan(), m.AsSpan(), p.AsSpan());
                }
                else
                {
                    Edwards25519.EncodeToCurve(dst.AsSpan(), m.AsSpan(), p.AsSpan());
                }

                Assert.IsTrue(Arrays.AreEqual(expected, p), text + " (span)");
            }
#endif
        }

        private static void CheckToCurveVector(bool hashToCurve, string dst, string msg, string sPx, string sPy)
        {
            // The RFC 8032 encoding of the point (given by its coordinates as big-endian hex)
            byte[] expected = Arrays.Reverse(Hex.DecodeStrict(sPy));
            expected[expected.Length - 1] |= (byte)((Hex.DecodeStrict(sPx)[31] & 1) << 7);

            CheckToCurve(hashToCurve, Strings.ToAsciiByteArray(dst), Strings.ToAsciiByteArray(msg), expected);
        }
    }
}
