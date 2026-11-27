using System;

using Org.BouncyCastle.Math.EC.Rfc8032;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Math.EC.Rfc9380
{
    /// <summary>
    /// A low-level implementation of the suites for edwards25519 specified in
    /// <a href="https://www.rfc-editor.org/rfc/rfc9380">RFC 9380</a> (Hashing to Elliptic Curves).
    /// </summary>
    /// <remarks>
    /// Points are output in the 32-byte encoding of <a href="https://www.rfc-editor.org/rfc/rfc8032">RFC 8032</a>, as
    /// used for <see cref="Ed25519"/> public keys. A domain separation tag longer than 255 bytes is replaced by a hash
    /// of it, as the RFC specifies.
    /// </remarks>
    public static class Edwards25519
    {
        /// <summary>The size in bytes of an encoded point.</summary>
        public static readonly int PointSize = Ed25519.PublicKeySize;

        /// <summary>
        /// Encode a message to a point in the prime-order subgroup, using the <c>encode_to_curve</c> suite
        /// <c>edwards25519_XMD:SHA-512_ELL2_NU_</c>.
        /// </summary>
        /// <remarks>
        /// The distribution of the result is not uniform; use
        /// <see cref="HashToCurve(byte[], byte[], int, int, byte[], int)"/> where a random oracle is required.
        /// </remarks>
        /// <param name="dst">The domain separation tag, which cannot be empty.</param>
        /// <param name="m">The message.</param>
        /// <param name="mOff">The offset into <paramref name="m"/> at which the message starts.</param>
        /// <param name="mLen">The length of the message.</param>
        /// <param name="p">The buffer to receive the encoded point (<see cref="PointSize"/> bytes).</param>
        /// <param name="pOff">The offset into <paramref name="p"/> at which to start writing.</param>
        public static void EncodeToCurve(byte[] dst, byte[] m, int mOff, int mLen, byte[] p, int pOff)
        {
            if (dst == null)
                throw new ArgumentNullException(nameof(dst));
            Arrays.ValidateSegment(m, mOff, mLen);
            Arrays.ValidateSegment(p, pOff, PointSize);

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            EncodeToCurve(dst.AsSpan(), m.AsSpan(mOff, mLen), p.AsSpan(pOff, PointSize));
#else
            byte[] fe = HashToField.ForCurve25519(dst, m, mOff, mLen, 1);
            try
            {
                Ed25519.Elligator2.MapToSubgroup(fe, 0, p, pOff);
            }
            finally
            {
                Arrays.ZeroMemory(fe);
            }
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>
        /// Encode a message to a point in the prime-order subgroup, using the <c>encode_to_curve</c> suite
        /// <c>edwards25519_XMD:SHA-512_ELL2_NU_</c>.
        /// </summary>
        /// <remarks>
        /// The distribution of the result is not uniform; use
        /// <see cref="HashToCurve(ReadOnlySpan{byte}, ReadOnlySpan{byte}, Span{byte})"/> where a random oracle is
        /// required.
        /// </remarks>
        /// <param name="dst">The domain separation tag, which cannot be empty.</param>
        /// <param name="m">The message.</param>
        /// <param name="p">The buffer to receive the encoded point (exactly <see cref="PointSize"/> bytes).</param>
        public static void EncodeToCurve(ReadOnlySpan<byte> dst, ReadOnlySpan<byte> m, Span<byte> p)
        {
            if (p.Length != PointSize)
                throw new ArgumentException("invalid length", nameof(p));

            byte[] fe = HashToField.ForCurve25519(dst, m, 1);
            try
            {
                Ed25519.Elligator2.MapToSubgroup(fe, p);
            }
            finally
            {
                Arrays.ZeroMemory(fe);
            }
        }
#endif

        /// <summary>
        /// Hash a message to a point in the prime-order subgroup, using the <c>hash_to_curve</c> suite
        /// <c>edwards25519_XMD:SHA-512_ELL2_RO_</c>.
        /// </summary>
        /// <param name="dst">The domain separation tag, which cannot be empty.</param>
        /// <param name="m">The message.</param>
        /// <param name="mOff">The offset into <paramref name="m"/> at which the message starts.</param>
        /// <param name="mLen">The length of the message.</param>
        /// <param name="p">The buffer to receive the encoded point (<see cref="PointSize"/> bytes).</param>
        /// <param name="pOff">The offset into <paramref name="p"/> at which to start writing.</param>
        public static void HashToCurve(byte[] dst, byte[] m, int mOff, int mLen, byte[] p, int pOff)
        {
            if (dst == null)
                throw new ArgumentNullException(nameof(dst));
            Arrays.ValidateSegment(m, mOff, mLen);
            Arrays.ValidateSegment(p, pOff, PointSize);

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            HashToCurve(dst.AsSpan(), m.AsSpan(mOff, mLen), p.AsSpan(pOff, PointSize));
#else
            byte[] fes = HashToField.ForCurve25519(dst, m, mOff, mLen, 2);
            try
            {
                Ed25519.Elligator2.MapSumToSubgroup(fes, 0, p, pOff);
            }
            finally
            {
                Arrays.ZeroMemory(fes);
            }
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>
        /// Hash a message to a point in the prime-order subgroup, using the <c>hash_to_curve</c> suite
        /// <c>edwards25519_XMD:SHA-512_ELL2_RO_</c>.
        /// </summary>
        /// <param name="dst">The domain separation tag, which cannot be empty.</param>
        /// <param name="m">The message.</param>
        /// <param name="p">The buffer to receive the encoded point (exactly <see cref="PointSize"/> bytes).</param>
        public static void HashToCurve(ReadOnlySpan<byte> dst, ReadOnlySpan<byte> m, Span<byte> p)
        {
            if (p.Length != PointSize)
                throw new ArgumentException("invalid length", nameof(p));

            byte[] fes = HashToField.ForCurve25519(dst, m, 2);
            try
            {
                Ed25519.Elligator2.MapSumToSubgroup(fes, p);
            }
            finally
            {
                Arrays.ZeroMemory(fes);
            }
        }
#endif
    }
}
