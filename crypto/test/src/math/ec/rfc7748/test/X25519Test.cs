using System;

using NUnit.Framework;

using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Math.EC.Rfc7748.Tests
{
    [TestFixture]
    public class X25519Test
    {
        private readonly SecureRandom Random = new SecureRandom();

        [OneTimeSetUp]
        public void OneTimeSetUp()
        {
            X25519.Precompute();
        }

        [Test]
        public void TestConsistency()
        {
            byte[] u = new byte[X25519.PointSize];      u[0] = 9;
            byte[] k = new byte[X25519.ScalarSize];
            byte[] rF = new byte[X25519.PointSize];
            byte[] rV = new byte[X25519.PointSize];

            for (int i = 1; i <= 100; ++i)
            {
                Random.NextBytes(k);
                X25519.ScalarMultBase(k, 0, rF, 0);
                X25519.ScalarMult(k, 0, u, 0, rV, 0);
                Assert.IsTrue(Arrays.AreEqual(rF, rV), "Consistency #" + i);
            }
        }

        [Test]
        public void TestECDH()
        {
            byte[] kA = new byte[X25519.ScalarSize];
            byte[] kB = new byte[X25519.ScalarSize];
            byte[] qA = new byte[X25519.PointSize];
            byte[] qB = new byte[X25519.PointSize];
            byte[] sA = new byte[X25519.PointSize];
            byte[] sB = new byte[X25519.PointSize];

            for (int i = 1; i <= 100; ++i)
            {
                // Each party generates an ephemeral private key, ...
                X25519.GeneratePrivateKey(Random, kA);
                X25519.GeneratePrivateKey(Random, kB);

                // ... publishes their public key, ...
                X25519.GeneratePublicKey(kA, 0, qA, 0);
                X25519.GeneratePublicKey(kB, 0, qB, 0);

                // ... computes the shared secret, ...
                bool rA = X25519.CalculateAgreement(kA, 0, qB, 0, sA, 0);
                bool rB = X25519.CalculateAgreement(kB, 0, qA, 0, sB, 0);

                // ... which is the same for both parties.
                Assert.IsTrue(rA == rB && Arrays.AreEqual(sA, sB), "ECDH #" + i);
            }
        }

        [Test]
        public void TestECDHVector1()
        {
            CheckECDHVector(
                "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
                "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
                "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
                "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
                "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
                "ECDH Vector #1");
        }

        [Test]
        public void TestX25519Iterated()
        {
            CheckIterated(1000);
        }

        [Test, Explicit]
        public void TestX25519IteratedFull()
        {
            CheckIterated(1000000);
        }

        [Test]
        public void TestX25519Vector1()
        {
            CheckX25519Vector(
                "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
                "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
                "Vector #1");
        }

        [Test]
        public void TestX25519Vector2()
        {
            CheckX25519Vector(
                "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
                "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
                "Vector #2");
        }

        private static void CheckECDHVector(string sA, string sAPub, string sB, string sBPub, string sK, string text)
        {
            byte[] a = Hex.Decode(sA);
            Assert.AreEqual(X25519.ScalarSize, a.Length);

            byte[] b = Hex.Decode(sB);
            Assert.AreEqual(X25519.ScalarSize, b.Length);

            byte[] aPub = new byte[X25519.PointSize];
            X25519.ScalarMultBase(a, 0, aPub, 0);
            CheckValue(aPub, text, sAPub);

            byte[] bPub = new byte[X25519.PointSize];
            X25519.ScalarMultBase(b, 0, bPub, 0);
            CheckValue(bPub, text, sBPub);

            byte[] aK = new byte[X25519.PointSize];
            X25519.ScalarMult(a, 0, bPub, 0, aK, 0);
            CheckValue(aK, text, sK);

            byte[] bK = new byte[X25519.PointSize];
            X25519.ScalarMult(b, 0, aPub, 0, bK, 0);
            CheckValue(bK, text, sK);
        }

        private static void CheckIterated(int count)
        {
            Assert.AreEqual(X25519.PointSize, X25519.ScalarSize);

            byte[] k = new byte[X25519.PointSize];     k[0] = 9;
            byte[] u = new byte[X25519.PointSize];     u[0] = 9;
            byte[] r = new byte[X25519.PointSize];

            int iterations = 0;
            while (iterations < count)
            {
                X25519.ScalarMult(k, 0, u, 0, r, 0);

                Array.Copy(k, 0, u, 0, X25519.PointSize);
                Array.Copy(r, 0, k, 0, X25519.PointSize);

                switch (++iterations)
                {
                case 1:
                    CheckValue(k, "Iterated @1", "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079");
                    break;
                case 1000:
                    CheckValue(k, "Iterated @1000", "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");
                    break;
                case 1000000:
                    CheckValue(k, "Iterated @1000000", "7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424");
                    break;
                default:
                    break;
                }
            }
        }

        [Test]
        public void TestElligator2()
        {
            // RFC 9380 J.4.2: u[0] and the encoding of P.x
            CheckElligator2("608d892b641f0328523802a6603427c26e55e6f27e71a91a478148d45b5093cd", null,
                "084dfeed76b99e78a7521939976c52a5bd34a5ff785337b3a0efdac9f013b91b");
            CheckElligator2("46f5b22494bfeaa7f232cc8d054be68561af50230234d7d1d63d1d9abeca8da5", null,
                "26a0f950b4c925464b893bf48d571a447aa4aefc62423366a80f907d0b95227c");

            // RFC 9380 J.4.1: u[0], u[1] and the encoding of P.x
            CheckElligator2("005fe8a7b8fef0a16c105e6cadf5a6740b3365e18692a9c05bfbb4d97f645a6a",
                "1347edbec6a2b5d8c02e058819819bee177077c9d10a4ce165aab0fd0252261a",
                "c0982b119dfb1b9dbd6bd1922172fa7f213e6dd149579f2861e867bb0a78e32d");
            CheckElligator2("49bed021c7a3748f09fa8cdfcac044089f7829d3531066ac9e74e0994e05bc7d",
                "5c36525b663e63389d886105cee7ed712325d5a97e60e140aba7e2ce5ae851b6",
                "6d52bc6a6b822e43de0bd75d91600a7bcc72ca0a2b69de72588fd4f2f119442b");

            /*
             * The remaining expected values are from an independent implementation that reproduces the RFC 9380
             * vectors.
             */
            string zero = new string('0', 64);
            string two = new string('0', 63) + "2";
            string minusTwo = "7f" + new string('f', 60) + "eb";
            string neutral = zero;
            string twoResult = "b7dfa6a0a3698b2aff78c3eea356022051922cb9f4461a1c7289b75cc4d26509";
            string twoTwoResult = "d487516494454b877c96e5bae8ac86527b401af73b32c4bf2e5136fd6a66ea44";
            string eighteenResult = "52deb987bbbe5773011791619a5d1ee2e4a7268e7ade7ec5bf0bf05cfd23944c";

            // The exceptional case of the map: zero maps to the neutral element, which is output as zero
            CheckElligator2(zero, null, neutral);
            CheckElligator2(two, null, twoResult);

            // Field elements that map to a point of order 4, and so also give the neutral element
            CheckElligator2("1da0ae5153d3232c14bad53a1857bb1df41b5c2c7d28df04d247c924546c39ce", null, neutral);
            CheckElligator2("1f37fd2f5eac5656057f400002dbc6f24da23fec04680301517878a8aad3eb0f", null, neutral);

            // Adding the neutral element (in either position) changes nothing
            CheckElligator2(zero, zero, neutral);
            CheckElligator2(zero, two, twoResult);
            CheckElligator2(two, zero, twoResult);

            // Ordinary field elements whose maps sum to the neutral element, and to points of order 2, 4 and 8,
            // all of which give the neutral element
            CheckElligator2("18f82dc8b51bd194725c1244aa7129a7339f8eca4c0b0f509bff8fc848ae2c25",
                "4b9c942095360a1de05f42be7588e44b4b079e9fff34c556ba115e2700730a2e", neutral);
            CheckElligator2("2b2d50c6745278598e9829cf6462ed2b972e3c6e03c57bcd9fbf459e6c010203",
                "6fc33a21b5466f4b5f7d94a7cf451487655f440e6f1165fcf6e530348b195e64", neutral);
            CheckElligator2("18f82dc8b51bd194725c1244aa7129a7339f8eca4c0b0f509bff8fc848ae2c25",
                "37d8f17144eed74d739fc4cb47222ccce518287dbaecbb7828bba3c2560942ad", neutral);
            CheckElligator2("18f82dc8b51bd194725c1244aa7129a7339f8eca4c0b0f509bff8fc848ae2c25",
                "542b0e778239b7804fe67e1650ac7ff14f55b92473665a520d7c7157e705eaf0", neutral);

            // A field element and its negative map to the same point, so both of these sums are doublings
            CheckElligator2(minusTwo, null, twoResult);
            CheckElligator2(two, two, twoTwoResult);
            CheckElligator2(two, minusTwo, twoTwoResult);

            // Values that are not fully reduced are accepted: p + 2
            CheckElligator2("7f" + new string('f', 60) + "ef", null, twoResult);

            // The top bit is ignored: 2^255 + 2, and 2^256 - 1 (which is then p + 18)
            CheckElligator2("8" + new string('0', 62) + "2", null, twoResult);
            CheckElligator2(new string('0', 62) + "12", null, eighteenResult);
            CheckElligator2(new string('f', 64), null, eighteenResult);
        }

        [Test]
        public void TestElligator2Arguments()
        {
            byte[] fe = new byte[32];
            byte[] fes = new byte[64];
            byte[] r = new byte[X25519.PointSize];

            Assert.Throws<ArgumentNullException>(() => X25519.Elligator2.MapToSubgroup(null, 0, r, 0));
            Assert.Throws<ArgumentNullException>(() => X25519.Elligator2.MapToSubgroup(fe, 0, null, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => X25519.Elligator2.MapToSubgroup(fe, 1, r, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => X25519.Elligator2.MapToSubgroup(fe, 0, r, 1));

            Assert.Throws<ArgumentNullException>(() => X25519.Elligator2.MapSumToSubgroup(null, 0, r, 0));
            Assert.Throws<ArgumentNullException>(() => X25519.Elligator2.MapSumToSubgroup(fes, 0, null, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => X25519.Elligator2.MapSumToSubgroup(fe, 0, r, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => X25519.Elligator2.MapSumToSubgroup(fes, 1, r, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => X25519.Elligator2.MapSumToSubgroup(fes, 0, r, 1));

#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            Assert.Throws<ArgumentException>(() => X25519.Elligator2.MapToSubgroup(fes.AsSpan(), r.AsSpan()));
            Assert.Throws<ArgumentException>(() => X25519.Elligator2.MapToSubgroup(fe.AsSpan(1), r.AsSpan()));
            Assert.Throws<ArgumentException>(() => X25519.Elligator2.MapToSubgroup(fe.AsSpan(), fes.AsSpan()));

            Assert.Throws<ArgumentException>(() => X25519.Elligator2.MapSumToSubgroup(fe.AsSpan(), r.AsSpan()));
            Assert.Throws<ArgumentException>(() => X25519.Elligator2.MapSumToSubgroup(fes.AsSpan(1), r.AsSpan()));
            Assert.Throws<ArgumentException>(() => X25519.Elligator2.MapSumToSubgroup(fes.AsSpan(), fes.AsSpan()));
#endif
        }

        private static byte[] DecodeFieldElements(string sFe0, string sFe1)
        {
            // From big-endian hex to the little-endian encodings, one after the other
            byte[] fe0 = Arrays.Reverse(Hex.DecodeStrict(sFe0));
            return sFe1 == null ? fe0 : Arrays.Concatenate(fe0, Arrays.Reverse(Hex.DecodeStrict(sFe1)));
        }

        private static void CheckElligator2(string sFe0, string sFe1, string sR)
        {
            byte[] fes = DecodeFieldElements(sFe0, sFe1);
            bool isSum = sFe1 != null;

            {
                byte[] feBuf = new byte[1 + fes.Length + 1];
                Array.Copy(fes, 0, feBuf, 1, fes.Length);

                byte[] rBuf = new byte[1 + X25519.PointSize + 1];
                if (isSum)
                {
                    X25519.Elligator2.MapSumToSubgroup(feBuf, 1, rBuf, 1);
                }
                else
                {
                    X25519.Elligator2.MapToSubgroup(feBuf, 1, rBuf, 1);
                }

                Assert.AreEqual(sR, Hex.ToHexString(rBuf, 1, X25519.PointSize));
                Assert.AreEqual(0, rBuf[0]);
                Assert.AreEqual(0, rBuf[1 + X25519.PointSize]);
            }

            // The output may overwrite the input
            {
                byte[] buf = Arrays.Clone(fes);
                if (isSum)
                {
                    X25519.Elligator2.MapSumToSubgroup(buf, 0, buf, 0);
                }
                else
                {
                    X25519.Elligator2.MapToSubgroup(buf, 0, buf, 0);
                }

                Assert.AreEqual(sR, Hex.ToHexString(buf, 0, X25519.PointSize));
            }

#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            {
                byte[] r = new byte[X25519.PointSize];
                if (isSum)
                {
                    X25519.Elligator2.MapSumToSubgroup(fes.AsSpan(), r.AsSpan());
                }
                else
                {
                    X25519.Elligator2.MapToSubgroup(fes.AsSpan(), r.AsSpan());
                }

                Assert.AreEqual(sR, Hex.ToHexString(r));
            }
#endif
        }

        private static void CheckValue(byte[] n, string text, string se)
        {
            byte[] e = Hex.Decode(se);
            Assert.IsTrue(Arrays.AreEqual(e, n), text);
        }

        private static void CheckX25519Vector(string sk, string su, string se, string text)
        {
            byte[] k = Hex.Decode(sk);
            Assert.AreEqual(X25519.ScalarSize, k.Length);

            byte[] u = Hex.Decode(su);
            Assert.AreEqual(X25519.PointSize, u.Length);

            byte[] r = new byte[X25519.PointSize];
            X25519.ScalarMult(k, 0, u, 0, r, 0);
            CheckValue(r, text, se);
        }
    }
}
