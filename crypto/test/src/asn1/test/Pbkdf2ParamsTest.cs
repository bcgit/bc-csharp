using System;

using NUnit.Framework;

using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Asn1.Tests
{
    /// <summary>
    /// Tests for <see cref="Pbkdf2Params"/>, whose iterationCount and keyLength are INTEGER (1..MAX) (RFC 8018).
    /// </summary>
    [TestFixture]
    public class Pbkdf2ParamsTest
    {
        private static readonly DerOctetString Salt = new DerOctetString(new byte[8]);

        [TestCase(1L)]
        [TestCase(2048L)]
        [TestCase(1L << 40)]
        public void DecodePositiveIterationCount(long iterationCount)
        {
            Pbkdf2Params p = Pbkdf2Params.GetInstance(new DerSequence(Salt, new DerInteger(iterationCount)));

            Assert.AreEqual(BigInteger.ValueOf(iterationCount), p.IterationCount);
            Assert.IsNull(p.KeyLengthObject);
        }

        [TestCase(0L)]
        [TestCase(-1L)]
        [TestCase(-(1L << 40))]
        public void DecodeNonPositiveIterationCount(long iterationCount)
        {
            var seq = new DerSequence(Salt, new DerInteger(iterationCount));

            ArgumentException e = Assert.Throws<ArgumentException>(() => Pbkdf2Params.GetInstance(seq));
            Assert.IsTrue(e.Message.IndexOf("iterationCount") >= 0, "unexpected message: " + e.Message);
        }

        [TestCase(1L)]
        [TestCase(32L)]
        [TestCase(1L << 40)]
        public void DecodePositiveKeyLength(long keyLength)
        {
            Pbkdf2Params p = Pbkdf2Params.GetInstance(
                new DerSequence(Salt, new DerInteger(2048), new DerInteger(keyLength)));

            Assert.AreEqual(BigInteger.ValueOf(keyLength), p.KeyLength);
        }

        [TestCase(0L)]
        [TestCase(-1L)]
        [TestCase(-(1L << 40))]
        public void DecodeNonPositiveKeyLength(long keyLength)
        {
            var seq = new DerSequence(Salt, new DerInteger(2048), new DerInteger(keyLength));

            ArgumentException e = Assert.Throws<ArgumentException>(() => Pbkdf2Params.GetInstance(seq));
            Assert.IsTrue(e.Message.IndexOf("keyLength") >= 0, "unexpected message: " + e.Message);
        }

        [TestCase(0)]
        [TestCase(-1)]
        public void ConstructNonPositiveIterationCount(int iterationCount)
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => new Pbkdf2Params(new byte[8], iterationCount));
            Assert.Throws<ArgumentOutOfRangeException>(() => new Pbkdf2Params(new byte[8], iterationCount, 32));
        }

        [TestCase(0)]
        [TestCase(-1)]
        public void ConstructNonPositiveKeyLength(int keyLength)
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => new Pbkdf2Params(new byte[8], 2048, keyLength));
        }

        [Test]
        public void RoundTrip()
        {
            var p = new Pbkdf2Params(new byte[8], 1, 1);
            Pbkdf2Params q = Pbkdf2Params.GetInstance(p.GetEncoded());

            Assert.AreEqual(p, q);
            Assert.IsTrue(q.IterationCountObject.HasValue(1));
            Assert.IsTrue(q.KeyLengthObject.HasValue(1));
        }
    }
}
