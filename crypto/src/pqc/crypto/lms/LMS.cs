using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Pqc.Crypto.Lms
{
    /// <summary>Leighton-Micali signature (LMS) operations, as defined in RFC 8554.</summary>
    // TODO[api] Make internal
    public static class Lms
    {
        /// <summary>Generate an LMS private key.</summary>
        /// <param name="parameterSet">The LMS parameter set.</param>
        /// <param name="lmOtsParameters">The LM-OTS parameter set.</param>
        /// <param name="q">The index of the next signature to produce.</param>
        /// <param name="I">The key identifier.</param>
        /// <param name="masterSecret">The master secret.</param>
        /// <returns>The private key.</returns>
        /// <exception cref="System.ArgumentException">
        /// <paramref name="I"/> is null or not 16 bytes, <paramref name="masterSecret"/> is null or shorter than the
        /// parameter set's M, or <paramref name="q"/> is negative or greater than 2^H.
        /// </exception>
        // TODO[api] Remove, it only forwards to LmsEngine.GenerateKey
        public static LmsPrivateKeyParameters GenerateKeys(LMSigParameters parameterSet,
            LMOtsParameters lmOtsParameters, int q, byte[] I, byte[] masterSecret)
        {
            return new LmsPrivateKeyParameters(parameterSet, lmOtsParameters, q, I, 1 << parameterSet.H, masterSecret);
        }

        /// <summary>Generate an LMS signature of a message.</summary>
        /// <param name="privateKey">The private key.</param>
        /// <param name="message">The message.</param>
        /// <returns>The signature.</returns>
        // TODO[api] Remove. Nothing in the library signs this way, and bc-java has no such method since its
        // promotion; LmsEngine carries a copy for the tests.
        public static LmsSignature GenerateSign(LmsPrivateKeyParameters privateKey, byte[] message) =>
            LmsEngine.GenerateSign(privateKey, message);

        /// <summary>Generate an LMS signature from a context into which the message has been written.</summary>
        /// <param name="context">The context.</param>
        /// <returns>The signature.</returns>
        // TODO[api] Remove, it only forwards to LmsEngine
        public static LmsSignature GenerateSign(LmsContext context) => LmsEngine.GenerateSign(context);

        /// <summary>Verify an LMS signature of a message.</summary>
        /// <param name="publicKey">The public key.</param>
        /// <param name="S">The signature.</param>
        /// <param name="message">The message.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        // TODO[api] Remove, it only forwards to LmsEngine; bc-java kept this form package-private at promotion
        public static bool VerifySignature(LmsPublicKeyParameters publicKey, LmsSignature S, byte[] message) =>
            LmsEngine.VerifySignature(publicKey, S, message);

        /// <summary>Verify an encoded LMS signature of a message.</summary>
        /// <param name="publicKey">The public key.</param>
        /// <param name="S">The encoded signature.</param>
        /// <param name="message">The message.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        // TODO[api] Remove, nothing calls it and ILmsContextBasedVerifier already exposes the context route
        public static bool VerifySignature(LmsPublicKeyParameters publicKey, byte[] S, byte[] message)
        {
            LmsContext context = publicKey.GenerateLmsContext(S);

            LmsUtilities.ByteArray(message, context);

            return VerifySignature(publicKey, context);
        }

        /// <summary>Verify an LMS signature using a context into which the message has been written.</summary>
        /// <param name="publicKey">The public key.</param>
        /// <param name="context">The context.</param>
        /// <returns>true if the signature is valid, false otherwise.</returns>
        // TODO[api] Remove, it only forwards to LmsEngine
        public static bool VerifySignature(LmsPublicKeyParameters publicKey, LmsContext context) =>
            LmsEngine.VerifySignature(publicKey, context);
    }
}