using System;

using NUnit.Framework;

using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Tests
{
    /// <summary>
    /// HMac block length B: the explicit-block-length constructor, and the rejection of a B shorter than the digest
    /// output (RFC 2104 assumes L &lt;= B). HMac(IDigest) takes B from GetByteLength(), which for the small-rate
    /// sponge digests is shorter than their output.
    /// </summary>
    [TestFixture]
    public class HMacBlockLengthTest
    {
        [Test]
        public void ExplicitDefaultMatches()
        {
            ExplicitDefaultMatches(() => new Sha256Digest(), 64);
            ExplicitDefaultMatches(() => new Sha3Digest(256), 136);
        }

        [Test]
        public void DefaultRejected()
        {
            Rejected(new AsconHash256());
            Rejected(new AsconXof128());
            Rejected(new IsapDigest());
            Rejected(new PhotonBeetleDigest());
            Rejected(new XoodyakDigest());
        }

        [Test]
        public void ExplicitRejected()
        {
            Rejected(new Sha256Digest(), 31);
            Rejected(new AsconHash256(), 8);
        }

        [Test]
        public void ExplicitMatchesReference()
        {
            // B = 32 for Ascon-Hash256 is the choice of the libcose implementation of draft-ochkas-cose-ascon.
            ExplicitMatchesReference(() => new AsconHash256(), 32);
            ExplicitMatchesReference(() => new PhotonBeetleDigest(), 32);
            ExplicitMatchesReference(() => new Sha256Digest(), 32);
            ExplicitMatchesReference(() => new Sha256Digest(), 64);
        }

        private static void ExplicitDefaultMatches(Func<IDigest> createDigest, int blockLength)
        {
            string name = createDigest().AlgorithmName;
            int[] keyLengths = { 0, 16, blockLength, blockLength + 1 };
            for (int i = 0; i != keyLengths.Length; i++)
            {
                byte[] key = Pattern(keyLengths[i], 1);
                byte[] msg = Pattern(100, 2);

                byte[] a = Mac(new HMac(createDigest()), key, msg);
                byte[] b = Mac(new HMac(createDigest(), blockLength), key, msg);

                Assert.IsTrue(Arrays.AreEqual(a, b),
                    name + " explicit B=" + blockLength + " differs, key " + keyLengths[i]);
            }
        }

        private static void ExplicitMatchesReference(Func<IDigest> createDigest, int blockLength)
        {
            string name = createDigest().AlgorithmName;
            int[] keyLengths = { 0, 16, blockLength, blockLength + 1, 3 * blockLength };
            int[] msgLengths = { 0, 1, 7, 8, 33, 200 };
            for (int i = 0; i != keyLengths.Length; i++)
            {
                byte[] key = Pattern(keyLengths[i], 3);

                HMac hMac = new HMac(createDigest(), blockLength);
                hMac.Init(new KeyParameter(key));

                for (int j = 0; j != msgLengths.Length; j++)
                {
                    byte[] msg = Pattern(msgLengths[j], 4);

                    // reuse after DoFinal, so the saved ipad/opad states are exercised too
                    byte[] tag = new byte[hMac.GetMacSize()];
                    hMac.BlockUpdate(msg, 0, msg.Length);
                    hMac.DoFinal(tag, 0);

                    byte[] expected = Reference(createDigest(), blockLength, key, msg);

                    Assert.IsTrue(Arrays.AreEqual(expected, tag),
                        name + " B=" + blockLength + " key " + keyLengths[i] + " msg " + msgLengths[j]);
                }
            }
        }

        private static void Rejected(IDigest digest)
        {
            Assert.Throws<ArgumentException>(() => new HMac(digest),
                digest.AlgorithmName + " accepted with its own block length");
        }

        private static void Rejected(IDigest digest, int blockLength)
        {
            var e = Assert.Throws<ArgumentException>(() => new HMac(digest, blockLength),
                digest.AlgorithmName + " accepted with block length " + blockLength);
            Assert.IsTrue(e.Message.StartsWith("block length " + blockLength + " is less than"), e.Message);
        }

        /// <summary>
        /// RFC 2104 written out directly: H((K' ^ opad) || H((K' ^ ipad) || text)), K' the key (hashed if longer than
        /// B) zero-padded to B bytes.
        /// </summary>
        private static byte[] Reference(IDigest digest, int blockLength, byte[] key, byte[] msg)
        {
            byte[] k = new byte[blockLength];
            if (key.Length > blockLength)
            {
                digest.BlockUpdate(key, 0, key.Length);
                digest.DoFinal(k, 0);
            }
            else
            {
                Array.Copy(key, 0, k, 0, key.Length);
            }

            byte[] inner = new byte[digest.GetDigestSize()];
            for (int i = 0; i != blockLength; i++)
            {
                digest.Update((byte)(k[i] ^ 0x36));
            }
            digest.BlockUpdate(msg, 0, msg.Length);
            digest.DoFinal(inner, 0);

            byte[] outer = new byte[digest.GetDigestSize()];
            for (int i = 0; i != blockLength; i++)
            {
                digest.Update((byte)(k[i] ^ 0x5C));
            }
            digest.BlockUpdate(inner, 0, inner.Length);
            digest.DoFinal(outer, 0);

            return outer;
        }

        private static byte[] Mac(HMac hMac, byte[] key, byte[] msg)
        {
            hMac.Init(new KeyParameter(key));
            hMac.BlockUpdate(msg, 0, msg.Length);
            byte[] output = new byte[hMac.GetMacSize()];
            hMac.DoFinal(output, 0);
            return output;
        }

        private static byte[] Pattern(int len, int seed)
        {
            byte[] b = new byte[len];
            for (int i = 0; i != len; i++)
            {
                b[i] = (byte)(i * 7 + seed);
            }
            return b;
        }
    }
}
