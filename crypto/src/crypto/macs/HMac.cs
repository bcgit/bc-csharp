using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Macs
{
    /// <summary>HMAC implementation based on RFC 2104.</summary>
    /// <remarks>H(K XOR opad, H(K XOR ipad, text)).</remarks>
    // TODO[api] Make sealed
    public class HMac
        : IMac
    {
        private const byte IPAD = 0x36;
        private const byte OPAD = 0x5C;

        private readonly IDigest m_digest;
        private readonly int m_digestSize;
        private readonly int m_blockLength;
        private IMemoable m_ipadState;
        private IMemoable m_opadState;

        private readonly byte[] m_inputPad;
        private readonly byte[] m_outputBuf;

        /// <summary>
        /// Base constructor for one of the standard digest algorithms.
        /// </summary>
        /// <remarks>
        /// HMAC's block length B is taken to be <see cref="IDigest.GetByteLength"/>, the size of the input block the
        /// digest itself processes. That size is not defined as an HMAC parameter; it agrees with the B specified for
        /// the Merkle-Damgard hashes and SHA-3, but other instantiations may specify a different B, and for a
        /// small-rate sponge (e.g. Ascon-Hash256) it is shorter than the digest output, which is rejected here. Use
        /// <see cref="HMac(IDigest, int)"/> with the B the instantiation specifies.
        /// </remarks>
        /// <param name="digest">The digest.</param>
        /// <exception cref="ArgumentException">
        /// If <paramref name="digest"/>'s input block size is less than its output size.
        /// </exception>
        public HMac(IDigest digest)
            : this(digest, digest.GetByteLength())
        {
        }

        /// <summary>
        /// Constructor with an explicit block length B (in bytes), as specified by the HMAC instantiation in use. B is
        /// an HMAC parameter, chosen by that specification; it need not equal any block size the digest reports.
        /// </summary>
        /// <remarks>
        /// RFC 2104 assumes B is at least the digest's output size L: a key longer than B is replaced by its L-byte hash,
        /// which must fit in the B-byte key block. A block length less than L is therefore rejected.
        /// <para>
        /// This is only a structural check: passing it does not make the pairing of digest and block length a secure or
        /// standardised HMAC. That depends on the analysis of the digest in that role, which the specification defining
        /// the instantiation is relied on to provide.
        /// </para>
        /// </remarks>
        /// <param name="digest">The digest.</param>
        /// <param name="blockLength">The block length B in bytes.</param>
        /// <exception cref="ArgumentException">
        /// If <paramref name="blockLength"/> is less than <paramref name="digest"/>'s output size.
        /// </exception>
        public HMac(IDigest digest, int blockLength)
        {
            int digestSize = digest.GetDigestSize();
            if (blockLength < digestSize)
            {
                throw new ArgumentException("block length " + blockLength + " is less than the digest size of "
                    + digest.AlgorithmName, nameof(blockLength));
            }

            m_digest = digest;
            m_digestSize = digestSize;
            m_blockLength = blockLength;
            m_inputPad = new byte[blockLength];
            m_outputBuf = new byte[blockLength + digestSize];
        }

        /// <inheritdoc/>
        public virtual string AlgorithmName => m_digest.AlgorithmName + "/HMAC";

        /// <summary>Return the underlying digest.</summary>
        public virtual IDigest GetUnderlyingDigest() => m_digest;

        /// <inheritdoc/>
        public virtual void Init(ICipherParameters parameters)
        {
            m_digest.Reset();

            KeyParameter keyParameter = (KeyParameter)parameters;

            int keyLength = keyParameter.KeyLength;
            if (keyLength > m_blockLength)
            {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
                m_digest.BlockUpdate(keyParameter.InternalKey);
#else
                byte[] key = keyParameter.GetKey();
                m_digest.BlockUpdate(key, 0, keyLength);
#endif

                m_digest.DoFinal(m_inputPad, 0);

                keyLength = m_digestSize;
            }
            else
            {
                keyParameter.CopyKeyTo(m_inputPad, 0, keyLength);
            }

            Array.Clear(m_inputPad, keyLength, m_blockLength - keyLength);
            Array.Copy(m_inputPad, 0, m_outputBuf, 0, m_blockLength);

            XorPad(m_inputPad, m_blockLength, IPAD);
            XorPad(m_outputBuf, m_blockLength, OPAD);

            if (m_digest is IMemoable memoable)
            {
                m_opadState = memoable.Copy();

                ((IDigest)m_opadState).BlockUpdate(m_outputBuf, 0, m_blockLength);

                m_digest.BlockUpdate(m_inputPad, 0, m_inputPad.Length);

                m_ipadState = memoable.Copy();
            }
            else
            {
                m_digest.BlockUpdate(m_inputPad, 0, m_inputPad.Length);
            }
        }

        /// <inheritdoc/>
        public virtual int GetMacSize() => m_digestSize;

        /// <inheritdoc/>
        public virtual void Update(byte input) => m_digest.Update(input);

        /// <inheritdoc/>
        public virtual void BlockUpdate(byte[] input, int inOff, int len) => m_digest.BlockUpdate(input, inOff, len);

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <inheritdoc/>
        public virtual void BlockUpdate(ReadOnlySpan<byte> input) => m_digest.BlockUpdate(input);
#endif

        /// <inheritdoc/>
        public virtual int DoFinal(byte[] output, int outOff)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            return DoFinal(output.AsSpan(outOff));
#else
            m_digest.DoFinal(m_outputBuf, m_blockLength);

            if (m_opadState != null)
            {
                ((IMemoable)m_digest).Reset(m_opadState);
                m_digest.BlockUpdate(m_outputBuf, m_blockLength, m_digestSize);
            }
            else
            {
                m_digest.BlockUpdate(m_outputBuf, 0, m_outputBuf.Length);
            }

            int len = m_digest.DoFinal(output, outOff);

            Array.Clear(m_outputBuf, m_blockLength, m_digestSize);

            if (m_ipadState != null)
            {
                ((IMemoable)m_digest).Reset(m_ipadState);
            }
            else
            {
                m_digest.BlockUpdate(m_inputPad, 0, m_inputPad.Length);
            }

            return len;
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <inheritdoc/>
        public virtual int DoFinal(Span<byte> output)
        {
            m_digest.DoFinal(m_outputBuf.AsSpan(m_blockLength));

            if (m_opadState != null)
            {
                ((IMemoable)m_digest).Reset(m_opadState);
                m_digest.BlockUpdate(m_outputBuf.AsSpan(m_blockLength, m_digestSize));
            }
            else
            {
                m_digest.BlockUpdate(m_outputBuf);
            }

            int len = m_digest.DoFinal(output);

            Array.Clear(m_outputBuf, m_blockLength, m_digestSize);

            if (m_ipadState != null)
            {
                ((IMemoable)m_digest).Reset(m_ipadState);
            }
            else
            {
                m_digest.BlockUpdate(m_inputPad);
            }

            return len;
        }
#endif

        public virtual void Reset()
        {
            if (m_ipadState != null)
            {
                ((IMemoable)m_digest).Reset(m_ipadState);
            }
            else
            {
                m_digest.Reset();
                m_digest.BlockUpdate(m_inputPad, 0, m_inputPad.Length);
            }
        }

        private static void XorPad(byte[] pad, int len, byte n)
        {
            for (int i = 0; i < len; ++i)
            {
                pad[i] ^= n;
            }
        }
    }
}
