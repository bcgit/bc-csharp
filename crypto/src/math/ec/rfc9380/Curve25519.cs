using System;

using Org.BouncyCastle.Math.EC.Rfc7748;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Math.EC.Rfc9380
{
    /// <summary>
    /// A low-level implementation of the suites for curve25519 specified in
    /// <a href="https://www.rfc-editor.org/rfc/rfc9380">RFC 9380</a> (Hashing to Elliptic Curves).
    /// </summary>
    /// <remarks>
    /// The methods here give the result in the form used by <see cref="X25519"/>, i.e. the 32-byte encoding of the
    /// u-coordinate only. The v-coordinate of the point is not output, and the neutral element (which no known message
    /// hashes to) is output as zero. A domain separation tag longer than 255 bytes is replaced by a hash of it, as the
    /// RFC specifies.
    /// </remarks>
    public static class Curve25519
    {
        /// <summary>
        /// Encode a message to a point in the prime-order subgroup, using the <c>encode_to_curve</c> suite
        /// <c>curve25519_XMD:SHA-512_ELL2_NU_</c>, and output its u-coordinate.
        /// </summary>
        /// <remarks>
        /// The distribution of the result is not uniform; use
        /// <see cref="HashToCurveX25519(byte[], byte[], int, int, byte[], int)"/> where a random oracle is required.
        /// </remarks>
        /// <param name="dst">The domain separation tag, which cannot be empty.</param>
        /// <param name="m">The message.</param>
        /// <param name="mOff">The offset into <paramref name="m"/> at which the message starts.</param>
        /// <param name="mLen">The length of the message.</param>
        /// <param name="u">
        /// The buffer to receive the u-coordinate (<see cref="X25519.PointSize"/> bytes).
        /// </param>
        /// <param name="uOff">The offset into <paramref name="u"/> at which to start writing.</param>
        public static void EncodeToCurveX25519(byte[] dst, byte[] m, int mOff, int mLen, byte[] u, int uOff)
        {
            if (dst == null)
                throw new ArgumentNullException(nameof(dst));
            Arrays.ValidateSegment(m, mOff, mLen);
            Arrays.ValidateSegment(u, uOff, X25519.PointSize);

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            EncodeToCurveX25519(dst.AsSpan(), m.AsSpan(mOff, mLen), u.AsSpan(uOff, X25519.PointSize));
#else
            byte[] fe = HashToField.ForCurve25519(dst, m, mOff, mLen, 1);
            try
            {
                X25519.Elligator2.MapToSubgroup(fe, 0, u, uOff);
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
        /// <c>curve25519_XMD:SHA-512_ELL2_NU_</c>, and output its u-coordinate.
        /// </summary>
        /// <remarks>
        /// The distribution of the result is not uniform; use
        /// <see cref="HashToCurveX25519(ReadOnlySpan{byte}, ReadOnlySpan{byte}, Span{byte})"/> where a random oracle is
        /// required.
        /// </remarks>
        /// <param name="dst">The domain separation tag, which cannot be empty.</param>
        /// <param name="m">The message.</param>
        /// <param name="u">
        /// The buffer to receive the u-coordinate (exactly <see cref="X25519.PointSize"/> bytes).
        /// </param>
        public static void EncodeToCurveX25519(ReadOnlySpan<byte> dst, ReadOnlySpan<byte> m, Span<byte> u)
        {
            if (u.Length != X25519.PointSize)
                throw new ArgumentException("invalid length", nameof(u));

            byte[] fe = HashToField.ForCurve25519(dst, m, 1);
            try
            {
                X25519.Elligator2.MapToSubgroup(fe, u);
            }
            finally
            {
                Arrays.ZeroMemory(fe);
            }
        }
#endif

        /// <summary>
        /// Hash a message to a point in the prime-order subgroup, using the <c>hash_to_curve</c> suite
        /// <c>curve25519_XMD:SHA-512_ELL2_RO_</c>, and output its u-coordinate.
        /// </summary>
        /// <param name="dst">The domain separation tag, which cannot be empty.</param>
        /// <param name="m">The message.</param>
        /// <param name="mOff">The offset into <paramref name="m"/> at which the message starts.</param>
        /// <param name="mLen">The length of the message.</param>
        /// <param name="u">
        /// The buffer to receive the u-coordinate (<see cref="X25519.PointSize"/> bytes).
        /// </param>
        /// <param name="uOff">The offset into <paramref name="u"/> at which to start writing.</param>
        public static void HashToCurveX25519(byte[] dst, byte[] m, int mOff, int mLen, byte[] u, int uOff)
        {
            if (dst == null)
                throw new ArgumentNullException(nameof(dst));
            Arrays.ValidateSegment(m, mOff, mLen);
            Arrays.ValidateSegment(u, uOff, X25519.PointSize);

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            HashToCurveX25519(dst.AsSpan(), m.AsSpan(mOff, mLen), u.AsSpan(uOff, X25519.PointSize));
#else
            byte[] fes = HashToField.ForCurve25519(dst, m, mOff, mLen, 2);
            try
            {
                X25519.Elligator2.MapSumToSubgroup(fes, 0, u, uOff);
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
        /// <c>curve25519_XMD:SHA-512_ELL2_RO_</c>, and output its u-coordinate.
        /// </summary>
        /// <param name="dst">The domain separation tag, which cannot be empty.</param>
        /// <param name="m">The message.</param>
        /// <param name="u">
        /// The buffer to receive the u-coordinate (exactly <see cref="X25519.PointSize"/> bytes).
        /// </param>
        public static void HashToCurveX25519(ReadOnlySpan<byte> dst, ReadOnlySpan<byte> m, Span<byte> u)
        {
            if (u.Length != X25519.PointSize)
                throw new ArgumentException("invalid length", nameof(u));

            byte[] fes = HashToField.ForCurve25519(dst, m, 2);
            try
            {
                X25519.Elligator2.MapSumToSubgroup(fes, u);
            }
            finally
            {
                Arrays.ZeroMemory(fes);
            }
        }
#endif
    }
}
