using System;

using NUnit.Framework;

using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Tests
{
    [TestFixture]
    public class RsaKeyParametersTest
    {
        // Real RSA test-vector moduli (also used in RSATest), needed since RsaKeyParameters validates its
        // modulus (rejects small prime factors, requires it be composite, etc).
        private static readonly BigInteger Modulus1 = new BigInteger(
            "b4a7e46170574f16a97082b22be58b6a2a629798419be12872a4bdba626cfae9900f76abfb12139dce5de56564fab2" +
            "b6543165a040c606887420e33d91ed7ed7", 16);
        private static readonly BigInteger Modulus2 = new BigInteger(
            "0100000000000000000000000000000000bba2d15dbb303c8a21c5ebbcbae52b7125087920dd7cdf358ea119fd66f" +
            "b064012ec8ce692f0a0b8e8321b041acd40b7", 16);

        private static readonly BigInteger Exponent1 = new BigInteger("11", 16);
        private static readonly BigInteger Exponent2 = new BigInteger("03", 16);

        [Test]
        public void GetHashCode_DiffersWhenOnlyExponentDiffers()
        {
            var a = new RsaKeyParameters(false, Modulus1, Exponent1);
            var b = new RsaKeyParameters(false, Modulus1, Exponent2);

            Assert.That(a.Equals(b), Is.False);
            Assert.That(a.GetHashCode(), Is.Not.EqualTo(b.GetHashCode()));
        }

        [Test]
        public void GetHashCode_DiffersWhenOnlyModulusDiffers()
        {
            var a = new RsaKeyParameters(false, Modulus1, Exponent1);
            var b = new RsaKeyParameters(false, Modulus2, Exponent1);

            Assert.That(a.Equals(b), Is.False);
            Assert.That(a.GetHashCode(), Is.Not.EqualTo(b.GetHashCode()));
        }

        [Test]
        public void GetHashCode_MatchesWhenEqual()
        {
            var a = new RsaKeyParameters(false, Modulus1, Exponent1);
            var b = new RsaKeyParameters(false, Modulus1, Exponent1);

            Assert.That(a.Equals(b), Is.True);
            Assert.That(a.GetHashCode(), Is.EqualTo(b.GetHashCode()));
        }

        // The validated-moduli cache is static, so each test below builds its own moduli from Mersenne primes
        // (2^n - 1) to stay independent of what other tests have cached.

        [Test]
        public void ValidModulus_AcceptedRepeatedly()
        {
            BigInteger modulus = Mersenne(89).Multiply(Mersenne(107));

            var a = new RsaKeyParameters(false, modulus, Exponent1);
            Assert.IsTrue(RsaKeyParameters.IsValidated(modulus));

            // An equal modulus in a different object is also cached.
            BigInteger copy = new BigInteger(1, modulus.ToByteArrayUnsigned());
            Assert.AreNotSame(modulus, copy);
            Assert.IsTrue(RsaKeyParameters.IsValidated(copy));

            var b = new RsaKeyParameters(false, copy, Exponent1);
            Assert.AreEqual(a, b);
            Assert.AreSame(copy, RsaKeyParameters.ValidateModulus(copy));
        }

        [Test]
        public void ValidPrivateCrtKey_AcceptedRepeatedly()
        {
            var kpg = new RsaKeyPairGenerator();
            kpg.Init(new RsaKeyGenerationParameters(Exponent1, new SecureRandom(), 1024, 100));
            var priv = (RsaPrivateCrtKeyParameters)kpg.GenerateKeyPair().Private;

            // Keys built internally aren't validated, so they don't populate the cache.
            Assert.IsFalse(RsaKeyParameters.IsValidated(priv.Modulus));

            for (int i = 0; i < 3; ++i)
            {
                var copy = new RsaPrivateCrtKeyParameters(priv.Modulus, priv.PublicExponent, priv.Exponent, priv.P,
                    priv.Q, priv.DP, priv.DQ, priv.QInv);
                Assert.AreEqual(priv, copy);
                Assert.IsTrue(RsaKeyParameters.IsValidated(priv.Modulus));
            }
        }

        [Test]
        public void InvalidModulus_RejectedRepeatedly()
        {
            BigInteger valid = Mersenne(61).Multiply(Mersenne(89));
            BigInteger prime = Mersenne(521);
            BigInteger even = valid.ShiftLeft(1);
            BigInteger smallFactor = valid.Multiply(BigInteger.Three);

            for (int i = 0; i < 3; ++i)
            {
                CheckRejected(prime, "RSA modulus is not composite");
                CheckRejected(even, "RSA modulus is even");
                CheckRejected(smallFactor, "RSA modulus has a small prime factor");
            }

            // Still rejected after the modulus they're derived from is cached.
            _ = new RsaKeyParameters(false, valid, Exponent1);
            Assert.IsTrue(RsaKeyParameters.IsValidated(valid));

            CheckRejected(even, "RSA modulus is even");
            CheckRejected(smallFactor, "RSA modulus has a small prime factor");
        }

        [Test]
        public void PrimePowerModulus_Rejected()
        {
            BigInteger p = Mersenne(127);

            for (int k = 2; k <= 4; ++k)
            {
                CheckRejected(p.Pow(k), "RSA modulus is a power of a prime or was factored");
            }
        }

        [Test]
        public void FactorableModulus_Rejected()
        {
            // With p - 1 dividing q - 1, p - 1 also divides n - 1, so b^(n-1) = 1 (mod p) for every base b and the
            // test always finds p.
            BigInteger p = Mersenne(89);
            BigInteger pSub1 = p.Subtract(BigInteger.One);
            BigInteger q = pSub1.ShiftLeft(1).Add(BigInteger.One);
            while (!q.IsProbablePrime(100))
            {
                q = q.Add(pSub1);
            }

            CheckRejected(p.Multiply(q), "RSA modulus is a power of a prime or was factored");
        }

        [Test]
        public void AllowUnsafeModulus_DoesNotPopulateCache()
        {
            BigInteger prime = Mersenne(607);
            BigInteger valid = Mersenne(61).Multiply(Mersenne(107));

            Properties.WithThreadProperty(Properties.RsaAllowUnsafeModulus, bool.TrueString, () =>
            {
                _ = new RsaKeyParameters(false, prime, Exponent1);
                _ = new RsaKeyParameters(false, valid, Exponent1);
            });

            Assert.IsFalse(RsaKeyParameters.IsValidated(prime));
            Assert.IsFalse(RsaKeyParameters.IsValidated(valid));
            CheckRejected(prime, "RSA modulus is not composite");
        }

        [Test]
        public void MaxMRTests_SkippedTestDoesNotPopulateCache()
        {
            BigInteger prime = Mersenne(1279);
            BigInteger valid = Mersenne(61).Multiply(Mersenne(127));

            Properties.WithThreadProperty(Properties.RsaMaxMRTests, "0", () =>
            {
                _ = new RsaKeyParameters(false, prime, Exponent1);
                _ = new RsaKeyParameters(false, valid, Exponent1);
            });

            Assert.IsFalse(RsaKeyParameters.IsValidated(prime));
            Assert.IsFalse(RsaKeyParameters.IsValidated(valid));

            // Once the test is enabled again, moduli accepted without it are tested.
            CheckRejected(prime, "RSA modulus is not composite");
        }

        [Test]
        public void MaxMRTests_ReducedTestPopulatesCache()
        {
            BigInteger valid = Mersenne(89).Multiply(Mersenne(127));

            // One iteration that finds the modulus composite is a proof, so it's cached.
            Properties.WithThreadProperty(Properties.RsaMaxMRTests, "1", () =>
            {
                _ = new RsaKeyParameters(false, valid, Exponent1);
            });

            Assert.IsTrue(RsaKeyParameters.IsValidated(valid));
            _ = new RsaKeyParameters(false, valid, Exponent1);
        }

        [Test]
        public void MaxSize_EnforcedForCachedModulus()
        {
            BigInteger valid = Mersenne(521).Multiply(Mersenne(607));
            Assert.AreEqual(1128, valid.BitLength);

            _ = new RsaKeyParameters(false, valid, Exponent1);
            Assert.IsTrue(RsaKeyParameters.IsValidated(valid));

            Properties.WithThreadProperty(Properties.RsaMaxSize, "1024", () =>
            {
                CheckThrows(valid, "RSA modulus out of range");
            });

            // Rejecting the modulus for its size doesn't evict it.
            Assert.IsTrue(RsaKeyParameters.IsValidated(valid));
            _ = new RsaKeyParameters(false, valid, Exponent1);
        }

        [Test]
        public void MaxSize_OutOfRangeModulusNotCached()
        {
            BigInteger valid = Mersenne(127).Multiply(Mersenne(1279));

            Properties.WithThreadProperty(Properties.RsaMaxSize, "1024", () =>
            {
                CheckRejected(valid, "RSA modulus out of range");
            });

            Assert.IsFalse(RsaKeyParameters.IsValidated(valid));
        }

        [Test]
        public void Cache_IsBounded()
        {
            // Products of two primes are a cheap supply of moduli. A composite cofactor wouldn't do: the test can
            // factor a modulus when one of its prime factors p has p - 1 sharing much with n - 1.
            // A random 65-bit start: from 2^64 exactly, NextProbablePrime would test 2^64 + 1, and IsProbablePrime
            // doesn't currently return for 2^k + 1.
            BigInteger prime = Mersenne(127);
            BigInteger x = new BigInteger(64, new SecureRandom()).SetBit(64);
            BigInteger first = null, last = null;
            int count = 0;

            while (count <= RsaKeyParameters.MaxValidated)
            {
                x = x.NextProbablePrime();

                BigInteger modulus = prime.Multiply(x);
                _ = new RsaKeyParameters(false, modulus, Exponent1);
                Assert.IsTrue(RsaKeyParameters.IsValidated(modulus));

                first = first ?? modulus;
                last = modulus;
                ++count;
            }

            // MaxValidated moduli were added after the first, so it's been evicted.
            Assert.IsFalse(RsaKeyParameters.IsValidated(first));
            Assert.IsTrue(RsaKeyParameters.IsValidated(last));

            // An evicted modulus is just validated and cached again.
            _ = new RsaKeyParameters(false, first, Exponent1);
            Assert.IsTrue(RsaKeyParameters.IsValidated(first));
        }

        private static void CheckRejected(BigInteger modulus, string expectedMessage)
        {
            CheckThrows(modulus, expectedMessage);
            Assert.IsFalse(RsaKeyParameters.IsValidated(modulus));
        }

        private static void CheckThrows(BigInteger modulus, string expectedMessage)
        {
            var e = Assert.Throws<ArgumentException>(() => new RsaKeyParameters(false, modulus, Exponent1));
            StringAssert.StartsWith(expectedMessage, e.Message);
        }

        private static BigInteger Mersenne(int n) => BigInteger.One.ShiftLeft(n).Subtract(BigInteger.One);
    }
}
