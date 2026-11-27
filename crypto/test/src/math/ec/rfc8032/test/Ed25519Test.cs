using System;

using NUnit.Framework;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Math.EC.Rfc8032.Tests
{
    [TestFixture]
    public class Ed25519Test
    {
        private readonly SecureRandom Random = new SecureRandom();

        [OneTimeSetUp]
        public void OneTimeSetUp()
        {
            Ed25519.Precompute();
        }

        [Test]
        public void TestEd25519Consistency()
        {
            byte[] sk = new byte[Ed25519.SecretKeySize];
            byte[] pk = new byte[Ed25519.PublicKeySize];
            byte[] pk2 = new byte[Ed25519.PublicKeySize];
            byte[] m = new byte[255];
            byte[] sig1 = new byte[Ed25519.SignatureSize];
            byte[] sig2 = new byte[Ed25519.SignatureSize];

            Random.NextBytes(m);

            for (int i = 0; i < 10; ++i)
            {
                Ed25519.GeneratePrivateKey(Random, sk);
                var publicPoint = Ed25519.GeneratePublicKey(sk, 0);
                Ed25519.EncodePublicPoint(publicPoint, pk, 0);

                {
                    Ed25519.GeneratePublicKey(sk, 0, pk2, 0);

                    Assert.IsTrue(Arrays.AreEqual(pk, pk2), "Ed25519 consistent generation #" + i);
                }

                int mLen = Random.NextInt() & 255;

                Ed25519.Sign(sk, 0, m, 0, mLen, sig1, 0);
                Ed25519.Sign(sk, 0, pk, 0, m, 0, mLen, sig2, 0);

                Assert.IsTrue(Arrays.AreEqual(sig1, sig2), "Ed25519 consistent signatures #" + i);

                {
                    bool shouldVerify = Ed25519.Verify(sig1, 0, pk, 0, m, 0, mLen);

                    Assert.IsTrue(shouldVerify, "Ed25519 consistent sign/verify #" + i);
                }
                {
                    bool shouldVerify = Ed25519.Verify(sig1, 0, publicPoint, m, 0, mLen);

                    Assert.IsTrue(shouldVerify, "Ed25519 consistent sign/verify #" + i);
                }

                sig1[Ed25519.PublicKeySize - 1] ^= 0x80;

                {
                    bool shouldNotVerify = Ed25519.Verify(sig1, 0, pk, 0, m, 0, mLen);

                    Assert.IsFalse(shouldNotVerify, "Ed25519 consistent verification failure #" + i);
                }
                {
                    bool shouldNotVerify = Ed25519.Verify(sig1, 0, publicPoint, m, 0, mLen);

                    Assert.IsFalse(shouldNotVerify, "Ed25519 consistent verification failure #" + i);
                }
            }
        }

        [Test]
        public void TestEd25519ConsistencyExpandedKey()
        {
            byte[] xk = new byte[Ed25519.ExpandedKey.ExpandedKeySize];
            byte[] pk = new byte[Ed25519.PublicKeySize];
            byte[] pk2 = new byte[Ed25519.PublicKeySize];
            byte[] m = new byte[255];
            byte[] sig1 = new byte[Ed25519.SignatureSize];
            byte[] sig2 = new byte[Ed25519.SignatureSize];

            Random.NextBytes(m);

            for (int i = 0; i < 10; ++i)
            {
                Ed25519.ExpandedKey.GeneratePrivateKey(Random, xk, 0);
                var publicPoint = Ed25519.ExpandedKey.GeneratePublicKey(xk, 0);
                Ed25519.EncodePublicPoint(publicPoint, pk, 0);

                {
                    Ed25519.ExpandedKey.GeneratePublicKey(xk, 0, pk2, 0);

                    Assert.IsTrue(Arrays.AreEqual(pk, pk2), "Ed25519.ExpandedKey consistent generation #" + i);
                }

                int mLen = Random.NextInt() & 255;

                Ed25519.ExpandedKey.Sign(xk, 0, m, 0, mLen, sig1, 0);
                Ed25519.ExpandedKey.Sign(xk, 0, pk, 0, m, 0, mLen, sig2, 0);

                Assert.IsTrue(Arrays.AreEqual(sig1, sig2), "Ed25519.ExpandedKey consistent signatures #" + i);

                {
                    bool shouldVerify = Ed25519.Verify(sig1, 0, pk, 0, m, 0, mLen);

                    Assert.IsTrue(shouldVerify, "Ed25519.ExpandedKey consistent sign/verify #" + i);
                }
                {
                    bool shouldVerify = Ed25519.Verify(sig1, 0, publicPoint, m, 0, mLen);

                    Assert.IsTrue(shouldVerify, "Ed25519.ExpandedKey consistent sign/verify #" + i);
                }

                sig1[Ed25519.PublicKeySize - 1] ^= 0x80;

                {
                    bool shouldNotVerify = Ed25519.Verify(sig1, 0, pk, 0, m, 0, mLen);

                    Assert.IsFalse(shouldNotVerify, "Ed25519.ExpandedKey consistent verification failure #" + i);
                }
                {
                    bool shouldNotVerify = Ed25519.Verify(sig1, 0, publicPoint, m, 0, mLen);

                    Assert.IsFalse(shouldNotVerify, "Ed25519.ExpandedKey consistent verification failure #" + i);
                }
            }
        }

        [Test]
        public void TestEd25519CrossConsistencyExpandedKey()
        {
            byte[] sk = new byte[Ed25519.SecretKeySize];
            byte[] xk = new byte[Ed25519.ExpandedKey.ExpandedKeySize];
            byte[] pk = new byte[Ed25519.PublicKeySize];
            byte[] pk2 = new byte[Ed25519.PublicKeySize];
            byte[] m = new byte[255];
            byte[] sig1 = new byte[Ed25519.SignatureSize];
            byte[] sig2 = new byte[Ed25519.SignatureSize];

            Random.NextBytes(m);

            for (int i = 0; i < 10; ++i)
            {
                Ed25519.GeneratePrivateKey(Random, sk);
                Ed25519.ExpandedKey.ExpandPrivateKey(sk, 0, xk, 0);

                Ed25519.GeneratePublicKey(sk, 0, pk, 0);

                {
                    Ed25519.ExpandedKey.GeneratePublicKey(xk, 0, pk2, 0);

                    Assert.IsTrue(Arrays.AreEqual(pk, pk2), "Ed25519.ExpandedKey cross-consistent generation #" + i);
                }
                {
                    var publicPoint = Ed25519.ExpandedKey.GeneratePublicKey(xk, 0);
                    Ed25519.EncodePublicPoint(publicPoint, pk2, 0);

                    Assert.IsTrue(Arrays.AreEqual(pk, pk2), "Ed25519.ExpandedKey cross-consistent generation #" + i);
                }

                int mLen = Random.NextInt() & 255;

                Ed25519.Sign(sk, 0, m, 0, mLen, sig1, 0);

                {
                    Ed25519.ExpandedKey.Sign(xk, 0, m, 0, mLen, sig2, 0);

                    Assert.IsTrue(Arrays.AreEqual(sig1, sig2), "Ed25519.ExpandedKey cross-consistent signatures #" + i);
                }
                {
                    Ed25519.ExpandedKey.Sign(xk, 0, pk, 0, m, 0, mLen, sig2, 0);

                    Assert.IsTrue(Arrays.AreEqual(sig1, sig2), "Ed25519.ExpandedKey cross-consistent signatures #" + i);
                }
            }
        }

        [Test]
        public void TestEd25519ctxConsistency()
        {
            byte[] sk = new byte[Ed25519.SecretKeySize];
            byte[] pk = new byte[Ed25519.PublicKeySize];
            byte[] pk2 = new byte[Ed25519.PublicKeySize];
            byte[] ctx = new byte[Random.NextInt() & 7];
            byte[] m = new byte[255];
            byte[] sig1 = new byte[Ed25519.SignatureSize];
            byte[] sig2 = new byte[Ed25519.SignatureSize];

            Random.NextBytes(ctx);
            Random.NextBytes(m);

            for (int i = 0; i < 10; ++i)
            {
                Ed25519.GeneratePrivateKey(Random, sk);
                var publicPoint = Ed25519.GeneratePublicKey(sk, 0);
                Ed25519.EncodePublicPoint(publicPoint, pk, 0);

                {
                    Ed25519.GeneratePublicKey(sk, 0, pk2, 0);

                    Assert.IsTrue(Arrays.AreEqual(pk, pk2), "Ed25519 consistent generation #" + i);
                }

                int mLen = Random.NextInt() & 255;

                Ed25519.Sign(sk, 0, ctx, m, 0, mLen, sig1, 0);
                Ed25519.Sign(sk, 0, pk, 0, ctx, m, 0, mLen, sig2, 0);

                Assert.IsTrue(Arrays.AreEqual(sig1, sig2), "Ed25519ctx consistent signatures #" + i);

                {
                    bool shouldVerify = Ed25519.Verify(sig1, 0, pk, 0, ctx, m, 0, mLen);

                    Assert.IsTrue(shouldVerify, "Ed25519ctx consistent sign/verify #" + i);
                }
                {
                    bool shouldVerify = Ed25519.Verify(sig1, 0, publicPoint, ctx, m, 0, mLen);

                    Assert.IsTrue(shouldVerify, "Ed25519ctx consistent sign/verify #" + i);
                }

                sig1[Ed25519.PublicKeySize - 1] ^= 0x80;

                {
                    bool shouldNotVerify = Ed25519.Verify(sig1, 0, pk, 0, ctx, m, 0, mLen);

                    Assert.IsFalse(shouldNotVerify, "Ed25519ctx consistent verification failure #" + i);
                }
                {
                    bool shouldNotVerify = Ed25519.Verify(sig1, 0, publicPoint, ctx, m, 0, mLen);

                    Assert.IsFalse(shouldNotVerify, "Ed25519ctx consistent verification failure #" + i);
                }
            }
        }

        [Test]
        public void TestEd25519phConsistency()
        {
            byte[] sk = new byte[Ed25519.SecretKeySize];
            byte[] pk = new byte[Ed25519.PublicKeySize];
            byte[] pk2 = new byte[Ed25519.PublicKeySize];
            byte[] ctx = new byte[Random.NextInt() & 7];
            byte[] m = new byte[255];
            byte[] ph = new byte[Ed25519.PrehashSize];
            byte[] sig1 = new byte[Ed25519.SignatureSize];
            byte[] sig2 = new byte[Ed25519.SignatureSize];

            Random.NextBytes(ctx);
            Random.NextBytes(m);

            for (int i = 0; i < 10; ++i)
            {
                Ed25519.GeneratePrivateKey(Random, sk);
                var publicPoint = Ed25519.GeneratePublicKey(sk, 0);
                Ed25519.EncodePublicPoint(publicPoint, pk, 0);

                {
                    Ed25519.GeneratePublicKey(sk, 0, pk2, 0);

                    Assert.IsTrue(Arrays.AreEqual(pk, pk2), "Ed25519 consistent generation #" + i);
                }

                int mLen = Random.NextInt() & 255;

                IDigest prehash = Ed25519.CreatePrehash();
                prehash.BlockUpdate(m, 0, mLen);
                prehash.DoFinal(ph, 0);

                Ed25519.SignPrehash(sk, 0, ctx, ph, 0, sig1, 0);
                Ed25519.SignPrehash(sk, 0, pk, 0, ctx, ph, 0, sig2, 0);

                Assert.IsTrue(Arrays.AreEqual(sig1, sig2), "Ed25519ph consistent signatures #" + i);

                {
                    bool shouldVerify = Ed25519.VerifyPrehash(sig1, 0, pk, 0, ctx, ph, 0);

                    Assert.IsTrue(shouldVerify, "Ed25519ph consistent sign/verify #" + i);
                }
                {
                    bool shouldVerify = Ed25519.VerifyPrehash(sig1, 0, publicPoint, ctx, ph, 0);

                    Assert.IsTrue(shouldVerify, "Ed25519ph consistent sign/verify #" + i);
                }

                sig1[Ed25519.PublicKeySize - 1] ^= 0x80;

                {
                    bool shouldNotVerify = Ed25519.VerifyPrehash(sig1, 0, pk, 0, ctx, ph, 0);

                    Assert.IsFalse(shouldNotVerify, "Ed25519ph consistent verification failure #" + i);
                }
                {
                    bool shouldNotVerify = Ed25519.VerifyPrehash(sig1, 0, publicPoint, ctx, ph, 0);

                    Assert.IsFalse(shouldNotVerify, "Ed25519ph consistent verification failure #" + i);
                }
            }
        }

        [Test]
        public void TestEd25519Vector1()
        {
            CheckEd25519Vector(
                ("9d61b19deffd5a60ba844af492ec2cc4"
                + "4449c5697b326919703bac031cae7f60"),
                ("d75a980182b10ab7d54bfed3c964073a"
                + "0ee172f3daa62325af021a68f707511a"),
                "",
                ("e5564300c360ac729086e2cc806e828a"
                + "84877f1eb8e5d974d873e06522490155"
                + "5fb8821590a33bacc61e39701cf9b46b"
                + "d25bf5f0595bbe24655141438e7a100b"),
                "Ed25519 Vector #1");
        }

        [Test]
        public void TestEd25519Vector2()
        {
            CheckEd25519Vector(
                ("4ccd089b28ff96da9db6c346ec114e0f"
                + "5b8a319f35aba624da8cf6ed4fb8a6fb"),
                ("3d4017c3e843895a92b70aa74d1b7ebc"
                + "9c982ccf2ec4968cc0cd55f12af4660c"),
                "72",
                ("92a009a9f0d4cab8720e820b5f642540"
                + "a2b27b5416503f8fb3762223ebdb69da"
                + "085ac1e43e15996e458f3613d0f11d8c"
                + "387b2eaeb4302aeeb00d291612bb0c00"),
                "Ed25519 Vector #2");
        }

        [Test]
        public void TestEd25519Vector3()
        {
            CheckEd25519Vector(
                ("c5aa8df43f9f837bedb7442f31dcb7b1"
                + "66d38535076f094b85ce3a2e0b4458f7"),
                ("fc51cd8e6218a1a38da47ed00230f058"
                + "0816ed13ba3303ac5deb911548908025"),
                "af82",
                ("6291d657deec24024827e69c3abe01a3"
                + "0ce548a284743a445e3680d7db5ac3ac"
                + "18ff9b538d16f290ae67f760984dc659"
                + "4a7c15e9716ed28dc027beceea1ec40a"),
                "Ed25519 Vector #3");
        }

        [Test]
        public void TestEd25519Vector1023()
        {
            string m =
                "08b8b2b733424243760fe426a4b54908" +
                "632110a66c2f6591eabd3345e3e4eb98" +
                "fa6e264bf09efe12ee50f8f54e9f77b1" +
                "e355f6c50544e23fb1433ddf73be84d8" +
                "79de7c0046dc4996d9e773f4bc9efe57" +
                "38829adb26c81b37c93a1b270b20329d" +
                "658675fc6ea534e0810a4432826bf58c" +
                "941efb65d57a338bbd2e26640f89ffbc" +
                "1a858efcb8550ee3a5e1998bd177e93a" +
                "7363c344fe6b199ee5d02e82d522c4fe" +
                "ba15452f80288a821a579116ec6dad2b" +
                "3b310da903401aa62100ab5d1a36553e" +
                "06203b33890cc9b832f79ef80560ccb9" +
                "a39ce767967ed628c6ad573cb116dbef" +
                "efd75499da96bd68a8a97b928a8bbc10" +
                "3b6621fcde2beca1231d206be6cd9ec7" +
                "aff6f6c94fcd7204ed3455c68c83f4a4" +
                "1da4af2b74ef5c53f1d8ac70bdcb7ed1" +
                "85ce81bd84359d44254d95629e9855a9" +
                "4a7c1958d1f8ada5d0532ed8a5aa3fb2" +
                "d17ba70eb6248e594e1a2297acbbb39d" +
                "502f1a8c6eb6f1ce22b3de1a1f40cc24" +
                "554119a831a9aad6079cad88425de6bd" +
                "e1a9187ebb6092cf67bf2b13fd65f270" +
                "88d78b7e883c8759d2c4f5c65adb7553" +
                "878ad575f9fad878e80a0c9ba63bcbcc" +
                "2732e69485bbc9c90bfbd62481d9089b" +
                "eccf80cfe2df16a2cf65bd92dd597b07" +
                "07e0917af48bbb75fed413d238f5555a" +
                "7a569d80c3414a8d0859dc65a46128ba" +
                "b27af87a71314f318c782b23ebfe808b" +
                "82b0ce26401d2e22f04d83d1255dc51a" +
                "ddd3b75a2b1ae0784504df543af8969b" +
                "e3ea7082ff7fc9888c144da2af58429e" +
                "c96031dbcad3dad9af0dcbaaaf268cb8" +
                "fcffead94f3c7ca495e056a9b47acdb7" +
                "51fb73e666c6c655ade8297297d07ad1" +
                "ba5e43f1bca32301651339e22904cc8c" +
                "42f58c30c04aafdb038dda0847dd988d" +
                "cda6f3bfd15c4b4c4525004aa06eeff8" +
                "ca61783aacec57fb3d1f92b0fe2fd1a8" +
                "5f6724517b65e614ad6808d6f6ee34df" +
                "f7310fdc82aebfd904b01e1dc54b2927" +
                "094b2db68d6f903b68401adebf5a7e08" +
                "d78ff4ef5d63653a65040cf9bfd4aca7" +
                "984a74d37145986780fc0b16ac451649" +
                "de6188a7dbdf191f64b5fc5e2ab47b57" +
                "f7f7276cd419c17a3ca8e1b939ae49e4" +
                "88acba6b965610b5480109c8b17b80e1" +
                "b7b750dfc7598d5d5011fd2dcc5600a3" +
                "2ef5b52a1ecc820e308aa342721aac09" +
                "43bf6686b64b2579376504ccc493d97e" +
                "6aed3fb0f9cd71a43dd497f01f17c0e2" +
                "cb3797aa2a2f256656168e6c496afc5f" +
                "b93246f6b1116398a346f1a641f3b041" +
                "e989f7914f90cc2c7fff357876e506b5" +
                "0d334ba77c225bc307ba537152f3f161" +
                "0e4eafe595f6d9d90d11faa933a15ef1" +
                "369546868a7f3a45a96768d40fd9d034" +
                "12c091c6315cf4fde7cb68606937380d" +
                "b2eaaa707b4c4185c32eddcdd306705e" +
                "4dc1ffc872eeee475a64dfac86aba41c" +
                "0618983f8741c5ef68d3a101e8a3b8ca" +
                "c60c905c15fc910840b94c00a0b9d0";

            CheckEd25519Vector(
                ("f5e5767cf153319517630f226876b86c"
                + "8160cc583bc013744c6bf255f5cc0ee5"),
                ("278117fc144c72340f67d0f2316e8386"
                + "ceffbf2b2428c9c51fef7c597f1d426e"),
                m,
                ("0aab4c900501b3e24d7cdf4663326a3a"
                + "87df5e4843b2cbdb67cbf6e460fec350"
                + "aa5371b1508f9f4528ecea23c436d94b"
                + "5e8fcd4f681e30a6ac00a9704a188a03"),
                "Ed25519 Vector #1023");
        }

        [Test]
        public void TestEd25519VectorSHAabc()
        {
            CheckEd25519Vector(
                ("833fe62409237b9d62ec77587520911e"
                + "9a759cec1d19755b7da901b96dca3d42"),
                ("ec172b93ad5e563bf4932c70e1245034"
                + "c35467ef2efd4d64ebf819683467e2bf"),
                ("ddaf35a193617abacc417349ae204131"
                + "12e6fa4e89a97ea20a9eeee64b55d39a"
                + "2192992a274fc1a836ba3c23a3feebbd"
                + "454d4423643ce80e2a9ac94fa54ca49f"),
                ("dc2a4459e7369633a52b1bf277839a00"
                + "201009a3efbf3ecb69bea2186c26b589"
                + "09351fc9ac90b3ecfdfbc7c66431e030"
                + "3dca179c138ac17ad9bef1177331a704"),
                "Ed25519 Vector SHA(abc)");
        }

        [Test]
        public void TestEd25519ctxVector1()
        {
            CheckEd25519ctxVector(
                ("0305334e381af78f141cb666f6199f57"
                + "bc3495335a256a95bd2a55bf546663f6"),
                ("dfc9425e4f968f7f0c29f0259cf5f9ae"
                + "d6851c2bb4ad8bfb860cfee0ab248292"),
                "f726936d19c800494e3fdaff20b276a8",
                "666f6f",
                ("55a4cc2f70a54e04288c5f4cd1e45a7b"
                + "b520b36292911876cada7323198dd87a"
                + "8b36950b95130022907a7fb7c4e9b2d5"
                + "f6cca685a587b4b21f4b888e4e7edb0d"),
                "Ed25519ctx Vector #1");
        }

        [Test]
        public void TestEd25519ctxVector2()
        {
            CheckEd25519ctxVector(
                ("0305334e381af78f141cb666f6199f57"
                + "bc3495335a256a95bd2a55bf546663f6"),
                ("dfc9425e4f968f7f0c29f0259cf5f9ae"
                + "d6851c2bb4ad8bfb860cfee0ab248292"),
                "f726936d19c800494e3fdaff20b276a8",
                "626172",
                ("fc60d5872fc46b3aa69f8b5b4351d580"
                + "8f92bcc044606db097abab6dbcb1aee3"
                + "216c48e8b3b66431b5b186d1d28f8ee1"
                + "5a5ca2df6668346291c2043d4eb3e90d"),
                "Ed25519ctx Vector #2");
        }

        [Test]
        public void TestEd25519ctxVector3()
        {
            CheckEd25519ctxVector(
                ("0305334e381af78f141cb666f6199f57"
                + "bc3495335a256a95bd2a55bf546663f6"),
                ("dfc9425e4f968f7f0c29f0259cf5f9ae"
                + "d6851c2bb4ad8bfb860cfee0ab248292"),
                "508e9e6882b979fea900f62adceaca35",
                "666f6f",
                ("8b70c1cc8310e1de20ac53ce28ae6e72"
                + "07f33c3295e03bb5c0732a1d20dc6490"
                + "8922a8b052cf99b7c4fe107a5abb5b2c"
                + "4085ae75890d02df26269d8945f84b0b"),
                "Ed25519ctx Vector #3");
        }

        [Test]
        public void TestEd25519ctxVector4()
        {
            CheckEd25519ctxVector(
                ("ab9c2853ce297ddab85c993b3ae14bca"
                + "d39b2c682beabc27d6d4eb20711d6560"),
                ("0f1d1274943b91415889152e893d80e9"
                + "3275a1fc0b65fd71b4b0dda10ad7d772"),
                "f726936d19c800494e3fdaff20b276a8",
                "666f6f",
                ("21655b5f1aa965996b3f97b3c849eafb"
                + "a922a0a62992f73b3d1b73106a84ad85"
                + "e9b86a7b6005ea868337ff2d20a7f5fb"
                + "d4cd10b0be49a68da2b2e0dc0ad8960f"),
                "Ed25519ctx Vector #4");
        }

        [Test]
        public void TestEd25519phVector1()
        {
            CheckEd25519phVector(
                ("833fe62409237b9d62ec77587520911e"
                + "9a759cec1d19755b7da901b96dca3d42"),
                ("ec172b93ad5e563bf4932c70e1245034"
                + "c35467ef2efd4d64ebf819683467e2bf"),
                "616263",
                "",
                ("98a70222f0b8121aa9d30f813d683f80"
                + "9e462b469c7ff87639499bb94e6dae41"
                + "31f85042463c2a355a2003d062adf5aa"
                + "a10b8c61e636062aaad11c2a26083406"),
                "Ed25519ph Vector #1");
        }

        [Test]
        public void TestElligator2()
        {
            // RFC 9380 J.5.2: u[0] and the encoding of P
            CheckElligator2("7f3e7fb9428103ad7f52db32f9df32505d7b427d894c5093f7a0f0374a30641d", null,
                "9b0f7f682dabce2190b14e21a175f39eb6a6b29fff2a9f5e72d5a4044d312e22");
            CheckElligator2("09cfa30ad79bd59456594a0f5d3a76f6b71c6787b04de98be5cd201a556e253b", null,
                "42fa27c8f5a1ae0aa38bb59d5938e5145622ba5dedd11d11736fa2f9502d7367");

            // RFC 9380 J.5.1: u[0], u[1] and the encoding of P
            CheckElligator2("03fef4813c8cb5f98c6eef88fae174e6e7d5380de2b007799ac7ee712d203f3a",
                "780bdddd137290c8f589dc687795aafae35f6b674668d92bf92ae793e6a60c75",
                "21dc15e10253796df23a7699c8a383ea624cce88c52431f6be220b1a56c8a609");
            CheckElligator2("5081955c4141e4e7d02ec0e36becffaa1934df4d7a270f70679c78f9bd57c227",
                "005bdc17a9b378b6272573a31b04361f21c371b256252ae5463119aa0b925b76",
                "31558a26887f23fb8218f143e69d5f0af2e7831130bd5b432ef23883b895839a");

            /*
             * The remaining expected values are from an independent implementation that reproduces the RFC 9380
             * vectors.
             */
            string zero = new string('0', 64);
            string two = new string('0', 63) + "2";
            string minusTwo = "7f" + new string('f', 60) + "eb";
            string neutral = "01" + new string('0', 62);
            string twoResult = "daf772089ebee374475ef92a03e3ae5c25f5977bf6cace54798cfb6ee9b018ec";
            string twoTwoResult = "d0a97a86604811a289b39df1bdeba9a3981aa5e66c5614840728372c88bdb9e1";
            string eighteenResult = "a154a939b79807aa59969afafe4e544a11a06eb2142b9adb249caec9c9825076";

            // The exceptional case of the map: zero maps to the neutral element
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
            byte[] p = new byte[Ed25519.PublicKeySize];

            Assert.Throws<ArgumentNullException>(() => Ed25519.Elligator2.MapToSubgroup(null, 0, p, 0));
            Assert.Throws<ArgumentNullException>(() => Ed25519.Elligator2.MapToSubgroup(fe, 0, null, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => Ed25519.Elligator2.MapToSubgroup(fe, 1, p, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => Ed25519.Elligator2.MapToSubgroup(fe, 0, p, 1));

            Assert.Throws<ArgumentNullException>(() => Ed25519.Elligator2.MapSumToSubgroup(null, 0, p, 0));
            Assert.Throws<ArgumentNullException>(() => Ed25519.Elligator2.MapSumToSubgroup(fes, 0, null, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => Ed25519.Elligator2.MapSumToSubgroup(fe, 0, p, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => Ed25519.Elligator2.MapSumToSubgroup(fes, 1, p, 0));
            Assert.Throws<ArgumentOutOfRangeException>(() => Ed25519.Elligator2.MapSumToSubgroup(fes, 0, p, 1));

#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            Assert.Throws<ArgumentException>(() => Ed25519.Elligator2.MapToSubgroup(fes.AsSpan(), p.AsSpan()));
            Assert.Throws<ArgumentException>(() => Ed25519.Elligator2.MapToSubgroup(fe.AsSpan(1), p.AsSpan()));
            Assert.Throws<ArgumentException>(() => Ed25519.Elligator2.MapToSubgroup(fe.AsSpan(), fes.AsSpan()));

            Assert.Throws<ArgumentException>(() => Ed25519.Elligator2.MapSumToSubgroup(fe.AsSpan(), p.AsSpan()));
            Assert.Throws<ArgumentException>(() => Ed25519.Elligator2.MapSumToSubgroup(fes.AsSpan(1), p.AsSpan()));
            Assert.Throws<ArgumentException>(() => Ed25519.Elligator2.MapSumToSubgroup(fes.AsSpan(), fes.AsSpan()));
#endif
        }

        [Test]
        public void TestPublicKeyValidationFull()
        {
            byte[] sk = new byte[Ed25519.SecretKeySize];
            byte[] pk = new byte[Ed25519.PublicKeySize];

            for (int i = 0; i < 10; ++i)
            {
                Ed25519.GeneratePrivateKey(Random, sk);
                Ed25519.GeneratePublicKey(sk, 0, pk, 0);
                Assert.IsTrue(Ed25519.ValidatePublicKeyFull(pk, 0));
            }

            // Small order points (canonical encodings)
            InvalidPublicKeyFull("0000000000000000000000000000000000000000000000000000000000000000");
            InvalidPublicKeyFull("0000000000000000000000000000000000000000000000000000000000000080");
            InvalidPublicKeyFull("0100000000000000000000000000000000000000000000000000000000000000");
            InvalidPublicKeyFull("ECFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7F");
            InvalidPublicKeyFull("C7176A703D4DD84FBA3C0B760D10670F2A2053FA2C39CCC64EC7FD7792AC037A");
            InvalidPublicKeyFull("C7176A703D4DD84FBA3C0B760D10670F2A2053FA2C39CCC64EC7FD7792AC03FA");
            InvalidPublicKeyFull("26E8958FC2B227B045C3F489F2EF98F0D5DFAC05D3C63339B13802886D53FC05");
            InvalidPublicKeyFull("26E8958FC2B227B045C3F489F2EF98F0D5DFAC05D3C63339B13802886D53FC85");

            // Small order points (non-canonical encodings)
            InvalidPublicKeyFull("0100000000000000000000000000000000000000000000000000000000000080");
            InvalidPublicKeyFull("ECFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");

            // Non-canonical encodings
            InvalidPublicKeyFull("EDFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7F");
            InvalidPublicKeyFull("EDFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
            InvalidPublicKeyFull("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7F");
            InvalidPublicKeyFull("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");

            InvalidPublicKeyFull("D73D6044821BD0DF4068AE1792F0851170F53062150AA70A87E2A58A05A26115");
            InvalidPublicKeyFull("F9D557BE0F3C700571CD8AD9CFDE0A2C67F88EE71830073C7756A0599311AD94");
            InvalidPublicKeyFull("7A772BBC08D53BF381B150D8411B9AF134BBF24B90A038EFD8DA4A17B32606A1");
            InvalidPublicKeyFull("DC6EF81316C08B91209A73FE8E208DD319F56C6A47956A03AF7D6D826A88AC87");
            InvalidPublicKeyFull("6EEDF105177868C9AD48DAF2C36EE3B169D892A02A3BF83101B1D50D86BFB19E");
            InvalidPublicKeyFull("4BAAB5711F22FF7479E6D9BD2C5BC4DCD3CFC9F36921971496907B1F2B62C6BA");
            InvalidPublicKeyFull("D96A46432581A80085F978F7FC0977E228C5A3FD2E64D588BB5F5E5A84E4ABAE");
            InvalidPublicKeyFull("10C326AE15FA5BA89EDDAB89C860797385298F4C7750BAEB94A5AAC9A876B538");
            InvalidPublicKeyFull("7808F3F6EB858E9BBD2570F20A9F7502175F312FA2DBE4C96EB5C683B384AA60");
            InvalidPublicKeyFull("0DE943C51E91AA3ED9FFA82D39A9813D94F59246452F6A7780D067BC61342FE1");

            InvalidPublicKeyFull("10026DBFB4C55628716BB0EF979A10DD5AC7AA970C229B5E68DD993E2C20E7D5");
            InvalidPublicKeyFull("68EC52D16C1DB4483AA8679277C34E0DC56EB7D064D302B9749F0D31A901D484");
            InvalidPublicKeyFull("6E54C8F00669422D5697E09C0575AE1E699841ACF1690A5DFAA25E3160F3A2EF");
            InvalidPublicKeyFull("CA66B62D361F790AA9658161BA0FFDC3CE60624151258C7301926DFE0C67EE64");
            InvalidPublicKeyFull("88D912C322AE3D0907B38ED08727FBF06D51C5D1DE622B5BC24DAB30078AE9FF");
            InvalidPublicKeyFull("F24683E044CE3F14BCA24F1356AE7767509E17EFA2606438BA275860819E14B8");
            InvalidPublicKeyFull("B2865F02E6D19A94CE6147B574095733B3628A2FBE2C84022262D88F7D6C4F7D");
            InvalidPublicKeyFull("FA4DA03321816C1C9066BD250982DDD1B4349C43C5E124D2B39F8DDA4E5364F8");
            InvalidPublicKeyFull("FCADF40DE51A943F3B7847DBEBA0627B33D020D81DFFABF2B3701BD9B746952A");
            InvalidPublicKeyFull("379B071E6F7E2479D5A8588AB708137808D63F689127D4A228E2C1681873C55E");
        }

        [Test]
        public void TestPublicKeyValidationPartial()
        {
            byte[] sk = new byte[Ed25519.SecretKeySize];
            byte[] pk = new byte[Ed25519.PublicKeySize];

            for (int i = 0; i < 10; ++i)
            {
                Ed25519.GeneratePrivateKey(Random, sk);
                Ed25519.GeneratePublicKey(sk, 0, pk, 0);
                Assert.IsTrue(Ed25519.ValidatePublicKeyPartial(pk, 0));
            }

            // Small order points (canonical encodings)
            InvalidPublicKeyPartial("0000000000000000000000000000000000000000000000000000000000000000");
            InvalidPublicKeyPartial("0000000000000000000000000000000000000000000000000000000000000080");
            InvalidPublicKeyPartial("0100000000000000000000000000000000000000000000000000000000000000");
            InvalidPublicKeyPartial("ECFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7F");
            InvalidPublicKeyPartial("C7176A703D4DD84FBA3C0B760D10670F2A2053FA2C39CCC64EC7FD7792AC037A");
            InvalidPublicKeyPartial("C7176A703D4DD84FBA3C0B760D10670F2A2053FA2C39CCC64EC7FD7792AC03FA");
            InvalidPublicKeyPartial("26E8958FC2B227B045C3F489F2EF98F0D5DFAC05D3C63339B13802886D53FC05");
            InvalidPublicKeyPartial("26E8958FC2B227B045C3F489F2EF98F0D5DFAC05D3C63339B13802886D53FC85");

            // Small order points (non-canonical encodings)
            InvalidPublicKeyPartial("0100000000000000000000000000000000000000000000000000000000000080");
            InvalidPublicKeyPartial("ECFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");

            // Non-canonical encodings
            InvalidPublicKeyPartial("EDFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7F");
            InvalidPublicKeyPartial("EDFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
            InvalidPublicKeyPartial("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7F");
            InvalidPublicKeyPartial("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");

            InvalidPublicKeyPartial("D73D6044821BD0DF4068AE1792F0851170F53062150AA70A87E2A58A05A26115");
            InvalidPublicKeyPartial("F9D557BE0F3C700571CD8AD9CFDE0A2C67F88EE71830073C7756A0599311AD94");
            InvalidPublicKeyPartial("7A772BBC08D53BF381B150D8411B9AF134BBF24B90A038EFD8DA4A17B32606A1");
            InvalidPublicKeyPartial("DC6EF81316C08B91209A73FE8E208DD319F56C6A47956A03AF7D6D826A88AC87");
            InvalidPublicKeyPartial("6EEDF105177868C9AD48DAF2C36EE3B169D892A02A3BF83101B1D50D86BFB19E");
            InvalidPublicKeyPartial("4BAAB5711F22FF7479E6D9BD2C5BC4DCD3CFC9F36921971496907B1F2B62C6BA");
            InvalidPublicKeyPartial("D96A46432581A80085F978F7FC0977E228C5A3FD2E64D588BB5F5E5A84E4ABAE");
            InvalidPublicKeyPartial("10C326AE15FA5BA89EDDAB89C860797385298F4C7750BAEB94A5AAC9A876B538");
            InvalidPublicKeyPartial("7808F3F6EB858E9BBD2570F20A9F7502175F312FA2DBE4C96EB5C683B384AA60");
            InvalidPublicKeyPartial("0DE943C51E91AA3ED9FFA82D39A9813D94F59246452F6A7780D067BC61342FE1");

            ValidPublicKeyPartial("10026DBFB4C55628716BB0EF979A10DD5AC7AA970C229B5E68DD993E2C20E7D5");
            ValidPublicKeyPartial("68EC52D16C1DB4483AA8679277C34E0DC56EB7D064D302B9749F0D31A901D484");
            ValidPublicKeyPartial("6E54C8F00669422D5697E09C0575AE1E699841ACF1690A5DFAA25E3160F3A2EF");
            ValidPublicKeyPartial("CA66B62D361F790AA9658161BA0FFDC3CE60624151258C7301926DFE0C67EE64");
            ValidPublicKeyPartial("88D912C322AE3D0907B38ED08727FBF06D51C5D1DE622B5BC24DAB30078AE9FF");
            ValidPublicKeyPartial("F24683E044CE3F14BCA24F1356AE7767509E17EFA2606438BA275860819E14B8");
            ValidPublicKeyPartial("B2865F02E6D19A94CE6147B574095733B3628A2FBE2C84022262D88F7D6C4F7D");
            ValidPublicKeyPartial("FA4DA03321816C1C9066BD250982DDD1B4349C43C5E124D2B39F8DDA4E5364F8");
            ValidPublicKeyPartial("FCADF40DE51A943F3B7847DBEBA0627B33D020D81DFFABF2B3701BD9B746952A");
            ValidPublicKeyPartial("379B071E6F7E2479D5A8588AB708137808D63F689127D4A228E2C1681873C55E");
        }

        #region Taming EdDSA

        /*
         * Test vectors from the paper "Taming the many EdDSAs" (https://ia.cr/2020/1244).
         */

        [Test]
        public void TamingNonRepudiation()
        {
            byte[] msg1 = Strings.ToUtf8ByteArray("Send 100 USD to Alice");
            byte[] msg2 = Strings.ToUtf8ByteArray("Send 100000 USD to Alice");
            byte[] pub = Hex.DecodeStrict("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
            byte[] sig = Hex.DecodeStrict("a9d55260f765261eb9b84e106f665e00b867287a761990d7135963ee0a7d59dc" +
                                          "a5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04");

            Assert.IsFalse(Ed25519.Verify(sig, 0, pub, 0, msg1, 0, msg1.Length));
            Assert.IsFalse(Ed25519.Verify(sig, 0, pub, 0, msg2, 0, msg2.Length));
        }

        [Test]
        public void TamingVector_00()
        {
            ImplTamingVector(0, false,
                "8c93255d71dcab10e8f379c26200f3c7bd5f09d9bc3068d3ef4edeb4853022b6",
                "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
                "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a" +
                "0000000000000000000000000000000000000000000000000000000000000000");
        }

        [Test]
        public void TamingVector_01()
        {
            ImplTamingVector(1, false,
                "9bd9f44f4dcc75bd531b56b2cd280b0bb38fc1cd6d1230e14861d861de092e79",
                "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
                "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43" +
                "a5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04");
        }

        [Test]
        public void TamingVector_02()
        {
            // NOTE: Algorithm 2 accepts this, although LibSodium rejects R as one of 8 small order points
            ImplTamingVector(2, true,
                "aebf3f2601a0c8c5d39cc7d8911642f740b78168218da8471772b35f9d35b9ab",
                "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43",
                "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa" +
                "8c4bd45aecaca5b24fb97bc10ac27ac8751a7dfe1baff8b953ec9f5833ca260e");
        }

        [Test]
        public void TamingVector_03()
        {
            // NOTE: Has mixed-order A and R; a full check could catch this, but is (too) expensive
            ImplTamingVector(3, true,
                "9bd9f44f4dcc75bd531b56b2cd280b0bb38fc1cd6d1230e14861d861de092e79",
                "cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d",
                "9046a64750444938de19f227bb80485e92b83fdb4b6506c160484c016cc1852f" +
                "87909e14428a7a1d62e9f22f3d3ad7802db02eb2e688b6c52fcd6648a98bd009");
        }

        [Test]
        public void TamingVector_04()
        {
            ImplTamingVector(4, true,
                "e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec4011eaccd55b53f56c",
                "cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d",
                "160a1cb0dc9c0258cd0a7d23e94d8fa878bcb1925f2c64246b2dee1796bed512" +
                "5ec6bc982a269b723e0668e540911a9a6a58921d6925e434ab10aa7940551a09");
        }

        [Test]
        public void TamingVector_05()
        {
            ImplTamingVector(5, true,
                "e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec4011eaccd55b53f56c",
                "cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d",
                "21122a84e0b5fca4052f5b1235c80a537878b38f3142356b2c2384ebad4668b7" +
                "e40bc836dac0f71076f9abe3a53f9c03c1ceeeddb658d0030494ace586687405");
        }

        [Test]
        public void TamingVector_06()
        {
            ImplTamingVector(6, false,
                "85e241a07d148b41e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec40",
                "442aad9f089ad9e14647b1ef9099a1ff4798d78589e66f28eca69c11f582a623",
                "e96f66be976d82e60150baecff9906684aebb1ef181f67a7189ac78ea23b6c0e" +
                "547f7690a0e2ddcd04d87dbc3490dc19b3b3052f7ff0538cb68afb369ba3a514");
        }

        [Test]
        public void TamingVector_07()
        {
            ImplTamingVector(7, false,
                "85e241a07d148b41e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec40",
                "442aad9f089ad9e14647b1ef9099a1ff4798d78589e66f28eca69c11f582a623",
                "8ce5b96c8f26d0ab6c47958c9e68b937104cd36e13c33566acd2fe8d38aa1942" +
                "7e71f98a4734e74f2f13f06f97c20d58cc3f54b8bd0d272f42b695dd7e89a8c22");
        }

        [Test]
        public void TamingVector_08()
        {
            ImplTamingVector(8, false,
                "9bedc267423725d473888631ebf45988bad3db83851ee85c85e241a07d148b41",
                "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43",
                "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" +
                "03be9678ac102edcd92b0210bb34d7428d12ffc5df5f37e359941266a4e35f0f");
        }

        [Test]
        public void TamingVector_09()
        {
            ImplTamingVector(9, false,
                "9bedc267423725d473888631ebf45988bad3db83851ee85c85e241a07d148b41",
                "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43",
                "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" +
                "ca8c5b64cd208982aa38d4936621a4775aa233aa0505711d8fdcfdaa943d4908");
        }

        [Test]
        public void TamingVector_10()
        {
            ImplTamingVector(10, false,
                "e96b7021eb39c1a163b6da4e3093dcd3f21387da4cc4572be588fafae23c155b",
                "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "a9d55260f765261eb9b84e106f665e00b867287a761990d7135963ee0a7d59dc" +
                "a5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04");
        }

        [Test]
        public void TamingVector_11()
        {
            ImplTamingVector(11, false,
                "39a591f5321bbe07fd5a23dc2f39d025d74526615746727ceefd6e82ae65c06f",
                "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "a9d55260f765261eb9b84e106f665e00b867287a761990d7135963ee0a7d59dc" +
                "a5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04");
        }

        private static void ImplTamingVector(int number, bool expected, string msgHex, string pubHex, string sigHex)
        {
            bool actual = ImplTamingVector(msgHex, pubHex, sigHex);

            Assert.AreEqual(expected, actual, "Failed Taming EdDSA Vector #" + number);
        }

        private static bool ImplTamingVector(string msgHex, string pubHex, string sigHex)
        {
            if (sigHex.Length != Ed25519.SignatureSize * 2)
                return false;

            byte[] msg = Hex.DecodeStrict(msgHex);
            byte[] pub = Hex.DecodeStrict(pubHex);
            byte[] sig = Hex.DecodeStrict(sigHex);

            try
            {
                return Ed25519.Verify(sig, 0, pub, 0, msg, 0, msg.Length);
            }
            catch (Exception)
            {
                return false;
            }
        }

        #endregion

        private static void InvalidPublicKeyFull(string sPK) =>
            Assert.IsFalse(Ed25519.ValidatePublicKeyFull(Hex.DecodeStrict(sPK), 0), sPK);

        private static void InvalidPublicKeyPartial(string sPK) =>
            Assert.IsFalse(Ed25519.ValidatePublicKeyPartial(Hex.DecodeStrict(sPK), 0), sPK);

        private static void ValidPublicKeyPartial(string sPK) =>
            Assert.IsTrue(Ed25519.ValidatePublicKeyPartial(Hex.DecodeStrict(sPK), 0), sPK);

        private static byte[] DecodeFieldElements(string sFe0, string sFe1)
        {
            // From big-endian hex to the little-endian encodings, one after the other
            byte[] fe0 = Arrays.Reverse(Hex.DecodeStrict(sFe0));
            return sFe1 == null ? fe0 : Arrays.Concatenate(fe0, Arrays.Reverse(Hex.DecodeStrict(sFe1)));
        }

        private static void CheckElligator2(string sFe0, string sFe1, string sP)
        {
            byte[] fes = DecodeFieldElements(sFe0, sFe1);
            bool isSum = sFe1 != null;

            {
                byte[] feBuf = new byte[1 + fes.Length + 1];
                Array.Copy(fes, 0, feBuf, 1, fes.Length);

                byte[] pBuf = new byte[1 + Ed25519.PublicKeySize + 1];
                if (isSum)
                {
                    Ed25519.Elligator2.MapSumToSubgroup(feBuf, 1, pBuf, 1);
                }
                else
                {
                    Ed25519.Elligator2.MapToSubgroup(feBuf, 1, pBuf, 1);
                }

                Assert.AreEqual(sP, Hex.ToHexString(pBuf, 1, Ed25519.PublicKeySize));
                Assert.AreEqual(0, pBuf[0]);
                Assert.AreEqual(0, pBuf[1 + Ed25519.PublicKeySize]);
            }

            // The output may overwrite the input
            {
                byte[] buf = Arrays.Clone(fes);
                if (isSum)
                {
                    Ed25519.Elligator2.MapSumToSubgroup(buf, 0, buf, 0);
                }
                else
                {
                    Ed25519.Elligator2.MapToSubgroup(buf, 0, buf, 0);
                }

                Assert.AreEqual(sP, Hex.ToHexString(buf, 0, Ed25519.PublicKeySize));
            }

#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            {
                byte[] p = new byte[Ed25519.PublicKeySize];
                if (isSum)
                {
                    Ed25519.Elligator2.MapSumToSubgroup(fes.AsSpan(), p.AsSpan());
                }
                else
                {
                    Ed25519.Elligator2.MapToSubgroup(fes.AsSpan(), p.AsSpan());
                }

                Assert.AreEqual(sP, Hex.ToHexString(p));
            }
#endif
        }

        private static void CheckEd25519Vector(string sSK, string sPK, string sM, string sSig, string text)
        {
            byte[] sk = Hex.Decode(sSK);
            byte[] pk = Hex.Decode(sPK);

            byte[] pkGen = new byte[Ed25519.PublicKeySize];
            Ed25519.GeneratePublicKey(sk, 0, pkGen, 0);
            Assert.IsTrue(Arrays.AreEqual(pk, pkGen), text);

            byte[] m = Hex.Decode(sM);
            byte[] sig = Hex.Decode(sSig);

            byte[] badsig = Arrays.Clone(sig);
            badsig[Ed25519.SignatureSize - 1] ^= 0x80;

            byte[] sigGen = new byte[Ed25519.SignatureSize];
            Ed25519.Sign(sk, 0, m, 0, m.Length, sigGen, 0);
            Assert.IsTrue(Arrays.AreEqual(sig, sigGen), text);

            Ed25519.Sign(sk, 0, pk, 0, m, 0, m.Length, sigGen, 0);
            Assert.IsTrue(Arrays.AreEqual(sig, sigGen), text);

            bool shouldVerify = Ed25519.Verify(sig, 0, pk, 0, m, 0, m.Length);
            Assert.IsTrue(shouldVerify, text);

            bool shouldNotVerify = Ed25519.Verify(badsig, 0, pk, 0, m, 0, m.Length);
            Assert.IsFalse(shouldNotVerify, text);

            byte[] xk = new byte[Ed25519.ExpandedKey.ExpandedKeySize];
            Ed25519.ExpandedKey.ExpandPrivateKey(sk, 0, xk, 0);

            Ed25519.ExpandedKey.GeneratePublicKey(xk, 0, pkGen, 0);
            Assert.IsTrue(Arrays.AreEqual(pk, pkGen), text);

            Ed25519.ExpandedKey.Sign(xk, 0, m, 0, m.Length, sigGen, 0);
            Assert.IsTrue(Arrays.AreEqual(sig, sigGen), text);

            Ed25519.ExpandedKey.Sign(xk, 0, pk, 0, m, 0, m.Length, sigGen, 0);
            Assert.IsTrue(Arrays.AreEqual(sig, sigGen), text);
        }

        private static void CheckEd25519ctxVector(string sSK, string sPK, string sM, string sCTX, string sSig, string text)
        {
            byte[] sk = Hex.Decode(sSK);
            byte[] pk = Hex.Decode(sPK);

            byte[] pkGen = new byte[Ed25519.PublicKeySize];
            Ed25519.GeneratePublicKey(sk, 0, pkGen, 0);
            Assert.IsTrue(Arrays.AreEqual(pk, pkGen), text);

            byte[] m = Hex.Decode(sM);
            byte[] ctx = Hex.Decode(sCTX);
            byte[] sig = Hex.Decode(sSig);

            byte[] badsig = Arrays.Clone(sig);
            badsig[Ed25519.SignatureSize - 1] ^= 0x80;

            byte[] sigGen = new byte[Ed25519.SignatureSize];
            Ed25519.Sign(sk, 0, ctx, m, 0, m.Length, sigGen, 0);
            Assert.IsTrue(Arrays.AreEqual(sig, sigGen), text);

            Ed25519.Sign(sk, 0, pk, 0, ctx, m, 0, m.Length, sigGen, 0);
            Assert.IsTrue(Arrays.AreEqual(sig, sigGen), text);

            bool shouldVerify = Ed25519.Verify(sig, 0, pk, 0, ctx, m, 0, m.Length);
            Assert.IsTrue(shouldVerify, text);

            bool shouldNotVerify = Ed25519.Verify(badsig, 0, pk, 0, ctx, m, 0, m.Length);
            Assert.IsFalse(shouldNotVerify, text);
        }

        private static void CheckEd25519phVector(string sSK, string sPK, string sM, string sCTX, string sSig, string text)
        {
            byte[] sk = Hex.Decode(sSK);
            byte[] pk = Hex.Decode(sPK);

            byte[] pkGen = new byte[Ed25519.PublicKeySize];
            Ed25519.GeneratePublicKey(sk, 0, pkGen, 0);
            Assert.IsTrue(Arrays.AreEqual(pk, pkGen), text);

            byte[] m = Hex.Decode(sM);
            byte[] ctx = Hex.Decode(sCTX);
            byte[] sig = Hex.Decode(sSig);

            byte[] badsig = Arrays.Clone(sig);
            badsig[Ed25519.SignatureSize - 1] ^= 0x80;

            byte[] sigGen = new byte[Ed25519.SignatureSize];

            {
                IDigest prehash = Ed25519.CreatePrehash();
                prehash.BlockUpdate(m, 0, m.Length);

                byte[] ph = new byte[Ed25519.PrehashSize];
                prehash.DoFinal(ph, 0);

                Ed25519.SignPrehash(sk, 0, ctx, ph, 0, sigGen, 0);
                Assert.IsTrue(Arrays.AreEqual(sig, sigGen), text);

                Ed25519.SignPrehash(sk, 0, pk, 0, ctx, ph, 0, sigGen, 0);
                Assert.IsTrue(Arrays.AreEqual(sig, sigGen), text);

                bool shouldVerify = Ed25519.VerifyPrehash(sig, 0, pk, 0, ctx, ph, 0);
                Assert.IsTrue(shouldVerify, text);

                bool shouldNotVerify = Ed25519.VerifyPrehash(badsig, 0, pk, 0, ctx, ph, 0);
                Assert.IsFalse(shouldNotVerify, text);
            }

            {
                IDigest ph = Ed25519.CreatePrehash();
                ph.BlockUpdate(m, 0, m.Length);

                Ed25519.SignPrehash(sk, 0, ctx, ph, sigGen, 0);
                Assert.IsTrue(Arrays.AreEqual(sig, sigGen), text);
            }

            {
                IDigest ph = Ed25519.CreatePrehash();
                ph.BlockUpdate(m, 0, m.Length);

                Ed25519.SignPrehash(sk, 0, pk, 0, ctx, ph, sigGen, 0);
                Assert.IsTrue(Arrays.AreEqual(sig, sigGen), text);
            }

            {
                IDigest ph = Ed25519.CreatePrehash();
                ph.BlockUpdate(m, 0, m.Length);

                bool shouldVerify = Ed25519.VerifyPrehash(sig, 0, pk, 0, ctx, ph);
                Assert.IsTrue(shouldVerify, text);
            }

            {
                IDigest ph = Ed25519.CreatePrehash();
                ph.BlockUpdate(m, 0, m.Length);

                bool shouldNotVerify = Ed25519.VerifyPrehash(badsig, 0, pk, 0, ctx, ph);
                Assert.IsFalse(shouldNotVerify, text);
            }
        }
    }
}
