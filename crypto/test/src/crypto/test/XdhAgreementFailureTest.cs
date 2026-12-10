using System;

using NUnit.Framework;

using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Crypto.Tests
{
    /// <summary>
    /// An X25519 / X448 agreement with a low-order peer key yields the all-zero secret and is refused. The
    /// caller's output buffer must be left as it was, so a caller that mishandles the exception does not end up
    /// holding an all-zero "shared secret" that anyone can predict.
    /// </summary>
    [TestFixture]
    public class XdhAgreementFailureTest
    {
        private static readonly SecureRandom Random = new SecureRandom();

        private const byte Fill = 0xAA;

        // Low-order u-coordinates, little-endian. Each gives the all-zero result for any private key.
        private static readonly string[] X25519LowOrderPeers =
        {
            "0000000000000000000000000000000000000000000000000000000000000000", // u = 0
            "0100000000000000000000000000000000000000000000000000000000000000", // u = 1
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // u = p - 1
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", // a point of order 8
        };

        private static readonly string[] X448LowOrderPeers =
        {
            // u = 0
            "00000000000000000000000000000000000000000000000000000000" +
            "00000000000000000000000000000000000000000000000000000000",
            // u = 1
            "01000000000000000000000000000000000000000000000000000000" +
            "00000000000000000000000000000000000000000000000000000000",
            // u = p - 1
            "feffffffffffffffffffffffffffffffffffffffffffffffffffffff" +
            "feffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        };

        [TestCaseSource(nameof(X25519LowOrderPeers))]
        public void X25519LowOrderPeerLeavesBufferUnchanged(string peer)
        {
            var agreement = new X25519Agreement();
            agreement.Init(new X25519PrivateKeyParameters(Random));

            CheckRefusedLeavingBufferUnchanged(agreement, new X25519PublicKeyParameters(Hex.Decode(peer)));
        }

        [TestCaseSource(nameof(X448LowOrderPeers))]
        public void X448LowOrderPeerLeavesBufferUnchanged(string peer)
        {
            var agreement = new X448Agreement();
            agreement.Init(new X448PrivateKeyParameters(Random));

            CheckRefusedLeavingBufferUnchanged(agreement, new X448PublicKeyParameters(Hex.Decode(peer)));
        }

        [Test]
        public void X25519ShortBufferLeavesBufferUnchanged()
        {
            var agreement = new X25519Agreement();
            agreement.Init(new X25519PrivateKeyParameters(Random));

            CheckShortBufferRefused(agreement, new X25519PrivateKeyParameters(Random).GeneratePublicKey());
        }

        [Test]
        public void X448ShortBufferLeavesBufferUnchanged()
        {
            var agreement = new X448Agreement();
            agreement.Init(new X448PrivateKeyParameters(Random));

            CheckShortBufferRefused(agreement, new X448PrivateKeyParameters(Random).GeneratePublicKey());
        }

        [Test]
        public void X25519AgreementStillMatches()
        {
            var a = new X25519PrivateKeyParameters(Random);
            var b = new X25519PrivateKeyParameters(Random);

            byte[] sa = new byte[X25519PrivateKeyParameters.SecretSize + 3];
            byte[] sb = new byte[X25519PrivateKeyParameters.SecretSize];
            a.GenerateSecret(b.GeneratePublicKey(), sa, 3);
            b.GenerateSecret(a.GeneratePublicKey(), sb, 0);

            Assert.IsTrue(Arrays.AreEqual(sb, Arrays.CopyOfRange(sa, 3, sa.Length)));
            Assert.IsFalse(Arrays.AreAllZeroes(sb, 0, sb.Length));
        }

        [Test]
        public void X448AgreementStillMatches()
        {
            var a = new X448PrivateKeyParameters(Random);
            var b = new X448PrivateKeyParameters(Random);

            byte[] sa = new byte[X448PrivateKeyParameters.SecretSize + 3];
            byte[] sb = new byte[X448PrivateKeyParameters.SecretSize];
            a.GenerateSecret(b.GeneratePublicKey(), sa, 3);
            b.GenerateSecret(a.GeneratePublicKey(), sb, 0);

            Assert.IsTrue(Arrays.AreEqual(sb, Arrays.CopyOfRange(sa, 3, sa.Length)));
            Assert.IsFalse(Arrays.AreAllZeroes(sb, 0, sb.Length));
        }

        private static void CheckRefusedLeavingBufferUnchanged(IRawAgreement agreement, ICipherParameters peer)
        {
            byte[] buf = Filled(agreement.AgreementSize + 7);
            Assert.Throws<InvalidOperationException>(() => agreement.CalculateAgreement(peer, buf, 7));
            Assert.IsTrue(Arrays.AreEqual(Filled(buf.Length), buf));

#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            buf = Filled(agreement.AgreementSize);
            Assert.Throws<InvalidOperationException>(() => agreement.CalculateAgreement(peer, buf.AsSpan()));
            Assert.IsTrue(Arrays.AreEqual(Filled(buf.Length), buf));
#endif
        }

        private static void CheckShortBufferRefused(IRawAgreement agreement, ICipherParameters peer)
        {
            // one byte short of the secret, after the offset
            byte[] buf = Filled(agreement.AgreementSize + 6);
            Assert.Throws<ArgumentOutOfRangeException>(() => agreement.CalculateAgreement(peer, buf, 7));
            Assert.IsTrue(Arrays.AreEqual(Filled(buf.Length), buf));

#if NET6_0_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            buf = Filled(agreement.AgreementSize - 1);
            Assert.Throws<ArgumentOutOfRangeException>(() => agreement.CalculateAgreement(peer, buf.AsSpan()));
            Assert.IsTrue(Arrays.AreEqual(Filled(buf.Length), buf));
#endif
        }

        private static byte[] Filled(int length)
        {
            byte[] buf = new byte[length];
            Arrays.Fill(buf, Fill);
            return buf;
        }
    }
}
