using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Pqc.Crypto.Hqc
{
    /**
     * The XOF of HQC specification version 5.1 (Section 3.1): XOF.Init() starts SHAKE256, XOF.Absorb absorbs a seed
     * and XOF.GetBytes squeezes; each constructor and <see cref="Init"/> performs Init followed by Absorb. Earlier
     * specifications appended a fixed domain byte (0x01) to every seed; the current one does not, and the only domain
     * separation left on the XOF is the parameter set's k/8 appended to seedKEM when the KEM key is expanded, see
     * <see cref="HqcEngine.ExpandSecretKey(byte[])"/>.
     */
    internal sealed class Shake256RandomGenerator
    {
        private readonly ShakeDigest m_digest = new ShakeDigest(256);

        /** XOF.Absorb(XOF.Init(), seed). */
        internal Shake256RandomGenerator(byte[] seed, int off, int len)
        {
            Init(seed, off, len);
        }

        /** XOF.Absorb(XOF.Init(), seed || domain), the KEM seed expansion's parameter-set binding (domain = k/8). */
        internal Shake256RandomGenerator(byte[] seed, int off, int len, byte domain)
        {
            Init(seed, off, len);
            m_digest.Update(domain);
        }

        /** Re-initialise as XOF.Absorb(XOF.Init(), seed), discarding any state. */
        internal void Init(byte[] seed, int off, int len)
        {
            Arrays.ValidateSegment(seed, off, len);

            m_digest.Reset();
            m_digest.BlockUpdate(seed, off, len);
        }

        /** Re-initialise as XOF.Absorb(XOF.Init(), seed), discarding any state. */
        internal void Init(ArenaSlice<byte> seed) => Init(seed.Array, seed.Offset, seed.Length);

        /**
         * Discard the sponge state, which is a function of the secret seed absorbed last: resetting the digest zeroes
         * its state and input queue. Call this once the generator is no longer needed.
         */
        internal void Clear() => m_digest.Reset();

        internal void NextBytes(byte[] bytes) => NextBytes(bytes, 0, bytes.Length);

        internal void NextBytes(byte[] bytes, int start, int len) => m_digest.Output(bytes, start, len);

        internal void NextBytes(ArenaSlice<byte> bytes) => m_digest.Output(bytes.Array, bytes.Offset, bytes.Length);

        /**
         * XOF.GetBytes: a plain squeeze of exactly <c>output.Length</c> bytes. The earlier reference code squeezed in
         * 8-byte units and discarded the tail of the last unit; the 2026-10-12 reference code squeezes exactly what
         * it uses, so a short read no longer skips bytes of the stream.
         */
        internal void XofGetBytes(ArenaSlice<byte> output) =>
            m_digest.Output(output.Array, output.Offset, output.Length);
    }
}
