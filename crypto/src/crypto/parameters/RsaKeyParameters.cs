using System;
using System.Collections.Generic;

using Org.BouncyCastle.Math;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Parameters
{
    /// <summary>Base class for RSA key parameters.</summary>
    public class RsaKeyParameters
        : AsymmetricKeyParameter
    {
        // Moduli already proven composite and not a power of a prime, so the MR test isn't repeated for them. Moduli
        // can come from untrusted sources, so this is bounded (oldest evicted first). Both collections are guarded by
        // a lock on Validated. A sorted set bounds the comparisons per lookup; the pre-net6 BigInteger hash only uses the end words.
        // A hit is observably faster, revealing that a modulus was validated recently. Moduli are public; accepted.
        internal const int MaxValidated = 1024;
        private static readonly SortedSet<BigInteger> Validated = new SortedSet<BigInteger>();
        private static readonly Queue<BigInteger> ValidatedOrder = new Queue<BigInteger>(MaxValidated);

        /// <summary>
        /// Check that an RSA modulus is acceptable: odd, within the configured size limits, and without small factors.
        /// </summary>
        /// <param name="modulus">The modulus to check.</param>
        /// <returns>The modulus, if acceptable.</returns>
        /// <exception cref="ArgumentException">The modulus is not acceptable.</exception>
        public static BigInteger ValidateModulus(BigInteger modulus) => Validate(modulus, isInternal: false);

        private readonly BigInteger m_modulus;
        private readonly BigInteger m_exponent;

        /// <summary>Initializes a new instance of <see cref="RsaKeyParameters"/>.</summary>
        /// <param name="isPrivate">Whether the key is private or not.</param>
        /// <param name="modulus">The RSA modulus.</param>
        /// <param name="exponent">
        /// The RSA exponent (public exponent for public keys, private exponent for private keys).
        /// </param>
        public RsaKeyParameters(bool isPrivate, BigInteger modulus, BigInteger exponent)
            : this(isPrivate, modulus, exponent, isInternal: false)
        {
        }

        internal RsaKeyParameters(bool isPrivate, BigInteger modulus, BigInteger exponent, bool isInternal)
            : base(isPrivate)
        {
            if (modulus == null)
                throw new ArgumentNullException(nameof(modulus));
            if (exponent == null)
                throw new ArgumentNullException(nameof(exponent));
            if (modulus.SignValue <= 0)
                throw new ArgumentException("Not a valid RSA modulus", nameof(modulus));
            if (exponent.SignValue <= 0)
                throw new ArgumentException("Not a valid RSA exponent", nameof(exponent));
            if (!isPrivate && (exponent.IntValue & 1) == 0)
                throw new ArgumentException("RSA publicExponent is even", nameof(exponent));

            m_modulus = Validate(modulus, isInternal);
            m_exponent = exponent;
        }

        /// <summary>Gets the RSA modulus.</summary>
        public BigInteger Modulus => m_modulus;

        /// <summary>Gets the RSA exponent.</summary>
        public BigInteger Exponent => m_exponent;

        /// <inheritdoc/>
        public override bool Equals(object obj)
        {
            return obj is RsaKeyParameters that
                && this.IsPrivate == that.IsPrivate
                && this.Modulus.Equals(that.Modulus)
                && this.Exponent.Equals(that.Exponent);
        }

        /// <inheritdoc/>
        public override int GetHashCode() => IsPrivate.GetHashCode() ^ Modulus.GetHashCode() ^ Exponent.GetHashCode();

        private static int GetMRIterations(int bits)
        {
            int iterations = bits >= 1536 ? 3
                : bits >= 1024 ? 4
                : bits >= 512 ? 7
                : 50;
            return iterations;
        }

        private static BigInteger Validate(BigInteger modulus, bool isInternal)
        {
            if (!isInternal)
            {
                if (!modulus.TestBit(0))
                    throw new ArgumentException("RSA modulus is even", nameof(modulus));

                // If you need to set this you need to have a serious word to whoever is generating your keys.
                if (Properties.GetBoolean(Properties.RsaAllowUnsafeModulus, false))
                    return modulus;

                int maxBitLength = Properties.GetInt32(Properties.RsaMaxSize, 16384);
                if (modulus.BitLength > maxBitLength)
                    throw new ArgumentException("RSA modulus out of range", nameof(modulus));

                // The cache holds only facts about the modulus itself, never anything that depends on a property.
                // Any check that depends on a property must stay above this lookup. That's also why a failure above
                // doesn't evict.
                if (IsValidated(modulus))
                    return modulus;

                if (BigIntegers.HasAnySmallFactors(modulus))
                    throw new ArgumentException("RSA modulus has a small prime factor", nameof(modulus));

                int defaultIterations = GetMRIterations(modulus.BitLength / 2);
                int iterations = Properties.GetInt32(Properties.RsaMaxMRTests, defaultIterations);
                if (iterations > 0)
                {
                    Primes.MROutput mr = Primes.EnhancedMRProbablePrimeTest(modulus,
                        CryptoServicesRegistrar.GetSecureRandom(), iterations);
                    if (!mr.IsProvablyComposite)
                        throw new ArgumentException("RSA modulus is not composite", nameof(modulus));

                    // SP 800-89 requires that the modulus not be a power of a prime. A factor is only found for a
                    // power of a prime, or for a modulus weak enough that a random base split it.
                    if (!mr.IsProvablyCompositeNotPrimePower)
                    {
                        throw new ArgumentException("RSA modulus is a power of a prime or was factored",
                            nameof(modulus));
                    }

                    // The result holds for any RsaMaxMRTests setting. If the test is skipped, don't cache.
                    AddValidated(modulus);
                }
            }

            return modulus;
        }

        internal static bool IsValidated(BigInteger modulus)
        {
            lock (Validated)
            {
                return Validated.Contains(modulus);
            }
        }

        private static void AddValidated(BigInteger modulus)
        {
            lock (Validated)
            {
                if (Validated.Add(modulus))
                {
                    if (ValidatedOrder.Count >= MaxValidated)
                    {
                        Validated.Remove(ValidatedOrder.Dequeue());
                    }

                    ValidatedOrder.Enqueue(modulus);
                }
            }
        }
    }
}
