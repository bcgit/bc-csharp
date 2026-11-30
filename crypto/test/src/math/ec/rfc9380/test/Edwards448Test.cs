using System;

using NUnit.Framework;

using Org.BouncyCastle.Math.EC.Rfc8032;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Math.EC.Rfc9380.Tests
{
    [TestFixture]
    public class Edwards448Test
    {
        // RFC 9380 J.7.1
        [Test]
        public void TestHashToCurveVectors()
        {
            string dst = "QUUX-V01-CS02-with-edwards448_XOF:SHAKE256_ELL2_RO_";

            CheckToCurveVector(true, dst, "",
                "73036d4a88949c032f01507005c133884e2f0d81f9a950826245dda9"
                + "e844fc78186c39daaa7147ead3e462cff60e9c6340b58134480b4d17",
                "94c1d61b43728e5d784ef4fcb1f38e1075f3aef5e99866911de5a234"
                + "f1aafdc26b554344742e6ba0420b71b298671bbeb2b7736618634610");
            CheckToCurveVector(true, dst, "abc",
                "4e0158acacffa545adb818a6ed8e0b870e6abc24dfc1dc45cf9a052e"
                + "98469275d9ff0c168d6a5ac7ec05b742412ee090581f12aa398f9f8c",
                "894d3fa437b2d2e28cdc3bfaade035430f350ec5239b6b406b5501da"
                + "6f6d6210ff26719cad83b63e97ab26a12df6dec851d6bf38e294af9a");
            CheckToCurveVector(true, dst, "abcdef0123456789",
                "2c25b4503fadc94b27391933b557abdecc601c13ed51c5de68389484"
                + "f93dbd6c22e5f962d9babf7a39f39f994312f8ca23344847e1fbf176",
                "d5e6f5350f430e53a110f5ac7fcc82a96cb865aeca982029522d3260"
                + "1e41c042a9dfbdfbefa2b0bdcdc3bc58cca8a7cd546803083d3a8548");
            CheckToCurveVector(true, dst, "q128_" + new string('q', 128),
                "a1861a9464ae31249a0e60bf38791f3663049a3f5378998499a83292"
                + "e159a2fecff838eb9bc6939e5c6ae76eb074ad4aae39b55b72ca0b9a",
                "580a2798c5b904f8adfec5bd29fb49b4633cd9f8c2935eb4a0f12e5d"
                + "fa0285680880296bb729c6405337525fb5ed3dff930c137314f60401");
            CheckToCurveVector(true, dst, "a512_" + new string('a', 512),
                "987c5ac19dd4b47835466a50b2d9feba7c8491b8885a04edf577e15a"
                + "9f2c98b203ec2cd3e5390b3d20bba0fa6fc3eecefb5029a317234401",
                "5e273fcfff6b007bb6771e90509275a71ff1480c459ded26fc7b1066"
                + "4db0a68aaa98bc7ecb07e49cf05b80ae5ac653fbdd14276bbd35ccbc");
        }

        // RFC 9380 J.7.2
        [Test]
        public void TestEncodeToCurveVectors()
        {
            string dst = "QUUX-V01-CS02-with-edwards448_XOF:SHAKE256_ELL2_NU_";

            CheckToCurveVector(false, dst, "",
                "eb5a1fc376fd73230af2de0f3374087cc7f279f0460114cf0a6c12d6"
                + "d044c16de34ec2350c34b26bf110377655ab77936869d085406af71e",
                "df5dcea6d42e8f494b279a500d09e895d26ac703d75ca6d118e8ca58"
                + "bf6f608a2a383f292fce1563ff995dce75aede1fdc8e7c0c737ae9ad");
            CheckToCurveVector(false, dst, "abc",
                "4623a64bceaba3202df76cd8b6e3daf70164f3fcbda6d6e340f7fab5"
                + "cdf89140d955f722524f5fe4d968fef6ba2853ff4ea086c2f67d8110",
                "abaac321a169761a8802ab5b5d10061fec1a83c670ac6bc959547003"
                + "17ee5f82870120e0e2c5a21b12a0c7ad17ebd343363604c4bcecafd1");
            CheckToCurveVector(false, dst, "abcdef0123456789",
                "e9eb562e76db093baa43a31b7edd04ec4aadcef3389a7b9c58a19cf8"
                + "7f8ae3d154e134b6b3ed45847a741e33df51903da681629a4b8bcc2e",
                "0cf6606927ad7eb15dbc193993bc7e4dda744b311a8ec4274c8f738f"
                + "74f605934582474c79260f60280fe35bd37d4347e59184cbfa12cbc4");
            CheckToCurveVector(false, dst, "q128_" + new string('q', 128),
                "122a3234d34b26c69749f23356452bf9501efa2d94859d5ef741fef0"
                + "24156d9d191a03a2ad24c38186f93e02d05572575968b083d8a39738",
                "ddf55e74eb4414c2c1fa4aa6bc37c4ab470a3fed6bb5af1e43570309"
                + "b162fb61879bb15f9ea49c712efd42d0a71666430f9f0d4a20505050");
            CheckToCurveVector(false, dst, "a512_" + new string('a', 512),
                "221704949b1ce1ab8dd174dc9b8c56fcffa27179569ce9219c0c2fe1"
                + "83d3d23343a4c42a0e2e9d6b9d0feb1df3883ec489b6671d1fa64089",
                "ebdecfdc87142d1a919034bf22ecfad934c9a85effff14b594ae2c00"
                + "943ca62a39d6ee3be9df0bb504ce8a9e1669bc6959c42ad6a1d3b686");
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
                Hex.DecodeStrict("7aafcfc7dd417a2d08557702e500f30ca7c32aa9c2190435fd1775bc"
                    + "e904eb6e8dfd23f11dfef5b821e81f4d4953d31dc4f3b4279bbc2f1c"
                    + "00"));
            CheckToCurve(false, CreateToCurveDst(255), m,
                Hex.DecodeStrict("9d36871433b8e1e28f2d7e58a8a605ef2064fe89060dfdd02c684a14"
                    + "8c24e1c01610d343c00e857f2fa2779133fe2b030acaa019a3279b92"
                    + "00"));
            CheckToCurve(true, CreateToCurveDst(256), m,
                Hex.DecodeStrict("cd1310c4800ec88a4337e79d2c60ec12f5a9011b22c26913c2217c34"
                    + "cf32158bc619e12787faf5e460f89c55b1b034972b79dda05f63c723"
                    + "80"));
            CheckToCurve(false, CreateToCurveDst(256), m,
                Hex.DecodeStrict("093f3883b96407ada70e73f13b47de61b821cf29b32c376ce961a15a"
                    + "672190538d93f21fa07285c822cbabade4bdd4e8fbc6d1e1a5040d5d"
                    + "80"));
            CheckToCurve(true, CreateToCurveDst(300), m,
                Hex.DecodeStrict("34ee9e5cd4246b058cbfede3fb3af0279921c96d760c63fb43e97dc8"
                    + "72aaf8da6666036dd9203b5b9baea5cc240da15146f543053b8b277b"
                    + "80"));
            CheckToCurve(false, CreateToCurveDst(300), m,
                Hex.DecodeStrict("366648dedf706a19a0a684411d90cae2a77ccbc799572a87b82f9033"
                    + "d654e3afa518be83ac5bc6f5e47746638b97cbb156c75c74b960bae1"
                    + "00"));
        }

        [Test]
        public void TestToCurveArguments()
        {
            byte[] dst = Strings.ToAsciiByteArray("QUUX-V01-CS02-with-edwards448_XOF:SHAKE256_ELL2_RO_");
            byte[] m = new byte[3];
            byte[] p = new byte[Edwards448.PointSize];

            Assert.Throws<ArgumentNullException>(() => Edwards448.HashToCurve(null, m, 0, m.Length, p, 0));
            Assert.Throws<ArgumentNullException>(() => Edwards448.EncodeToCurve(null, m, 0, m.Length, p, 0));
            Assert.Throws<ArgumentNullException>(() => Edwards448.HashToCurve(dst, null, 0, 0, p, 0));
            Assert.Throws<ArgumentNullException>(() => Edwards448.EncodeToCurve(dst, null, 0, 0, p, 0));
            Assert.Throws<ArgumentException>(() => Edwards448.HashToCurve(new byte[0], m, 0, m.Length, p, 0));
            Assert.Throws<ArgumentException>(() => Edwards448.EncodeToCurve(new byte[0], m, 0, m.Length, p, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => Edwards448.HashToCurve(dst, m, 1, m.Length, p, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => Edwards448.EncodeToCurve(dst, m, 1, m.Length, p, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => Edwards448.HashToCurve(dst, m, 0, m.Length, p, 1));
            Assert.Throws<ArgumentOutOfRangeException>(() => Edwards448.EncodeToCurve(dst, m, 0, m.Length, p, 1));

#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            Assert.Throws<ArgumentException>(() => Edwards448.HashToCurve(default, m, p));
            Assert.Throws<ArgumentException>(() => Edwards448.EncodeToCurve(default, m, p));
            Assert.Throws<ArgumentException>(() => Edwards448.HashToCurve(dst, m, new byte[p.Length - 1]));
            Assert.Throws<ArgumentException>(() => Edwards448.EncodeToCurve(dst, m, new byte[p.Length - 1]));
            Assert.Throws<ArgumentException>(() => Edwards448.HashToCurve(dst, m, new byte[p.Length + 1]));
            Assert.Throws<ArgumentException>(() => Edwards448.EncodeToCurve(dst, m, new byte[p.Length + 1]));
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

                byte[] pBuf = new byte[1 + Edwards448.PointSize + 1];
                if (hashToCurve)
                {
                    Edwards448.HashToCurve(dst, mBuf, 1, m.Length, pBuf, 1);
                }
                else
                {
                    Edwards448.EncodeToCurve(dst, mBuf, 1, m.Length, pBuf, 1);
                }

                Assert.IsTrue(Arrays.AreEqual(expected, 0, expected.Length, pBuf, 1, 1 + Edwards448.PointSize), text);
                Assert.AreEqual(0, pBuf[0], text);
                Assert.AreEqual(0, pBuf[1 + Edwards448.PointSize], text);
                Assert.IsTrue(Ed448.ValidatePublicKeyFull(pBuf, 1), text);
            }

#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            {
                byte[] p = new byte[Edwards448.PointSize];
                if (hashToCurve)
                {
                    Edwards448.HashToCurve(dst.AsSpan(), m.AsSpan(), p.AsSpan());
                }
                else
                {
                    Edwards448.EncodeToCurve(dst.AsSpan(), m.AsSpan(), p.AsSpan());
                }

                Assert.IsTrue(Arrays.AreEqual(expected, p), text + " (span)");
            }
#endif
        }

        private static void CheckToCurveVector(bool hashToCurve, string dst, string msg, string sPx, string sPy)
        {
            // The RFC 8032 encoding of the point (given by its coordinates as big-endian hex)
            byte[] expected = new byte[Edwards448.PointSize];
            Arrays.Reverse(Hex.DecodeStrict(sPy)).CopyTo(expected, 0);
            expected[expected.Length - 1] = (byte)((Hex.DecodeStrict(sPx)[55] & 1) << 7);

            CheckToCurve(hashToCurve, Strings.ToAsciiByteArray(dst), Strings.ToAsciiByteArray(msg), expected);
        }
    }
}
