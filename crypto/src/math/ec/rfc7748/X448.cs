using System;
using System.Diagnostics;

using Org.BouncyCastle.Math.EC.Rfc8032;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Math.EC.Rfc7748
{
    using F = X448Field;

    /// <summary>Implementation of the X448 function (RFC 7748).</summary>
    public static class X448
    {
        /// <summary>The <c>PointSize</c> constant, with the value <c>56</c>.</summary>
        public const int PointSize = 56;
        /// <summary>The <c>ScalarSize</c> constant, with the value <c>56</c>.</summary>
        public const int ScalarSize = 56;

        private const uint C_A = 156326;
        private const uint C_A24 = (C_A + 2)/4;

        //private static readonly uint[] Sqrt156324 = { 0x0551B193U, 0x07A21E17U, 0x0E635AD3U, 0x00812ABBU, 0x025B3F99U, 0x01605224U,
        //    0x0AF8CB32U, 0x0D2E7D68U, 0x06BA50FDU, 0x08E55693U, 0x0CB08EB4U, 0x02ABEBC1U, 0x051BA0BBU, 0x02F8812EU, 0x0829B611U,
        //    0x0BA4D3A0U };

        /// <summary>Calculate the shared secret from a private key and the public value of the other party.</summary>
        /// <param name="k">The private key (scalar).</param>
        /// <param name="kOff">The offset into <paramref name="k"/> at which the key starts.</param>
        /// <param name="u">The u-coordinate of the input point.</param>
        /// <param name="uOff">The offset into <paramref name="u"/> at which the coordinate starts.</param>
        /// <param name="r">The buffer to receive the result.</param>
        /// <param name="rOff">The offset into <paramref name="r"/> at which to start writing.</param>
        /// <returns>true if the result is not the all-zero value, false otherwise.</returns>
        public static bool CalculateAgreement(byte[] k, int kOff, byte[] u, int uOff, byte[] r, int rOff)
        {
            ScalarMult(k, kOff, u, uOff, r, rOff);
            return !Arrays.AreAllZeroes(r, rOff, PointSize);
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Calculate the shared secret from a private key and the public value of the other party.</summary>
        /// <param name="k">The private key (scalar).</param>
        /// <param name="u">The u-coordinate of the input point.</param>
        /// <param name="r">The buffer to receive the result.</param>
        /// <returns>true if the result is not the all-zero value, false otherwise.</returns>
        public static bool CalculateAgreement(ReadOnlySpan<byte> k, ReadOnlySpan<byte> u, Span<byte> r)
        {
            r = r[..PointSize];
            ScalarMult(k, u, r);
            return !Arrays.AreAllZeroes(r);
        }
#endif

        /// <summary>Clamp a private key in place, as required by the algorithm.</summary>
        /// <param name="k">The private key to clamp.</param>
        public static void ClampPrivateKey(byte[] k)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            ClampPrivateKey(k.AsSpan(0, ScalarSize));
#else
            if (k == null)
                throw new ArgumentNullException(nameof(k));
            if (k.Length != ScalarSize)
                throw new ArgumentException(nameof(k));

            k[0             ] &= 0xFC;
            k[ScalarSize - 1] |= 0x80;
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Clamp a private key in place, as required by the algorithm.</summary>
        /// <param name="k">The private key to clamp.</param>
        public static void ClampPrivateKey(Span<byte> k)
        {
            if (k.Length != ScalarSize)
                throw new ArgumentException(nameof(k));

            k[0             ] &= 0xFC;
            k[ScalarSize - 1] |= 0x80;
        }
#endif

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        private static void DecodeScalar(ReadOnlySpan<byte> k, uint[] n)
        {
            for (int i = 0; i < 14; ++i)
            {
                n[i] = F.Decode32(k[(i * 4)..]);
            }

            n[ 0] &= 0xFFFFFFFCU;
            n[13] |= 0x80000000U;
        }
#else
        private static void DecodeScalar(byte[] k, int kOff, uint[] n)
        {
            for (int i = 0; i < 14; ++i)
            {
                n[i] = F.Decode32(k, kOff + i * 4);
            }

            n[ 0] &= 0xFFFFFFFCU;
            n[13] |= 0x80000000U;
        }
#endif

        /// <summary>Generate a random private key.</summary>
        /// <param name="random">The source of randomness.</param>
        /// <param name="k">The buffer to receive the private key.</param>
        public static void GeneratePrivateKey(SecureRandom random, byte[] k)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            GeneratePrivateKey(random, k.AsSpan(0, ScalarSize));
#else
            if (random == null)
                throw new ArgumentNullException(nameof(random));
            if (k == null)
                throw new ArgumentNullException(nameof(k));
            if (k.Length != ScalarSize)
                throw new ArgumentException(nameof(k));

            random.NextBytes(k);

            ClampPrivateKey(k);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Generate a random private key.</summary>
        /// <param name="random">The source of randomness.</param>
        /// <param name="k">The buffer to receive the private key.</param>
        public static void GeneratePrivateKey(SecureRandom random, Span<byte> k)
        {
            if (random == null)
                throw new ArgumentNullException(nameof(random));
            if (k.Length != ScalarSize)
                throw new ArgumentException(nameof(k));

            random.NextBytes(k);

            ClampPrivateKey(k);
        }
#endif

        /// <summary>Generate the public key for a private key.</summary>
        /// <param name="k">The private key (scalar).</param>
        /// <param name="kOff">The offset into <paramref name="k"/> at which the key starts.</param>
        /// <param name="r">The buffer to receive the public key.</param>
        /// <param name="rOff">The offset into <paramref name="r"/> at which to start writing.</param>
        public static void GeneratePublicKey(byte[] k, int kOff, byte[] r, int rOff) =>
            ScalarMultBase(k, kOff, r, rOff);

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Generate the public key for a private key.</summary>
        /// <param name="k">The private key (scalar).</param>
        /// <param name="r">The buffer to receive the public key.</param>
        public static void GeneratePublicKey(ReadOnlySpan<byte> k, Span<byte> r) => ScalarMultBase(k, r);
#endif

        private static void PointDouble(uint[] x, uint[] z)
        {
            uint[] a = F.Create();
            uint[] b = F.Create();

            //F.Apm(x, z, a, b);
            F.Add(x, z, a);
            F.Sub(x, z, b);
            F.Sqr(a, a);
            F.Sqr(b, b);
            F.Mul(a, b, x);
            F.Sub(a, b, a);
            F.Mul(a, C_A24, z);
            F.Add(z, b, z);
            F.Mul(z, a, z);
        }

        /// <summary>
        /// Perform the precomputation needed for fast scalar multiplication of the base point, which is otherwise done
        /// on first use.
        /// </summary>
        public static void Precompute() => Ed448.Precompute();

        /// <summary>Multiply a point by a scalar.</summary>
        /// <param name="k">The scalar.</param>
        /// <param name="kOff">The offset into <paramref name="k"/> at which the key starts.</param>
        /// <param name="u">The u-coordinate of the point.</param>
        /// <param name="uOff">The offset into <paramref name="u"/> at which the coordinate starts.</param>
        /// <param name="r">The buffer to receive the result.</param>
        /// <param name="rOff">The offset into <paramref name="r"/> at which to start writing.</param>
        public static void ScalarMult(byte[] k, int kOff, byte[] u, int uOff, byte[] r, int rOff)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            ScalarMult(k.AsSpan(kOff, ScalarSize), u.AsSpan(uOff, PointSize), r.AsSpan(rOff, PointSize));
#else
            Arrays.ValidateSegment(k, kOff, ScalarSize);
            Arrays.ValidateSegment(u, uOff, PointSize);
            Arrays.ValidateSegment(r, rOff, PointSize);

            uint[] n = new uint[14];    DecodeScalar(k, kOff, n);

            uint[] x1 = F.Create();     F.Decode448(u, uOff, x1, 0);
            uint[] x2 = F.Create();     F.Copy(x1, 0, x2, 0);
            uint[] z2 = F.Create();     z2[0] = 1;
            uint[] x3 = F.Create();     x3[0] = 1;
            uint[] z3 = F.Create();

            uint[] t1 = F.Create();
            uint[] t2 = F.Create();

            Debug.Assert(n[13] >> 31 == 1U);

            int bit = 447, swap = 1;
            do
            {
                //F.Apm(x3, z3, t1, x3);
                F.Add(x3, z3, t1);
                F.Sub(x3, z3, x3);
                //F.Apm(x2, z2, z3, x2);
                F.Add(x2, z2, z3);
                F.Sub(x2, z2, x2);

                F.Mul(t1, x2, t1);
                F.Mul(x3, z3, x3);
                F.Sqr(z3, z3);
                F.Sqr(x2, x2);

                F.Sub(z3, x2, t2);
                F.Mul(t2, C_A24, z2);
                F.Add(z2, x2, z2);
                F.Mul(z2, t2, z2);
                F.Mul(x2, z3, x2);

                //F.Apm(t1, x3, x3, z3);
                F.Sub(t1, x3, z3);
                F.Add(t1, x3, x3);
                F.Sqr(x3, x3);
                F.Sqr(z3, z3);
                F.Mul(z3, x1, z3);

                --bit;

                int word = bit >> 5, shift = bit & 0x1F;
                int kt = (int)(n[word] >> shift) & 1;
                swap ^= kt;
                F.CSwap(swap, x2, x3);
                F.CSwap(swap, z2, z3);
                swap = kt;
            }
            while (bit >= 2);

            Debug.Assert(swap == 0);

            for (int i = 0; i < 2; ++i)
            {
                PointDouble(x2, z2);
            }

            F.Inv(z2, z2);
            F.Mul(x2, z2, x2);

            F.Normalize(x2);
            F.Encode(x2, r, rOff);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Multiply a point by a scalar.</summary>
        /// <param name="k">The scalar.</param>
        /// <param name="u">The u-coordinate of the point.</param>
        /// <param name="r">The buffer to receive the result.</param>
        public static void ScalarMult(ReadOnlySpan<byte> k, ReadOnlySpan<byte> u, Span<byte> r)
        {
            // TODO[api] Exact length check
            if (k.Length < ScalarSize)
                throw new ArgumentException(nameof(k));
            // TODO[api] Exact length check
            if (u.Length < PointSize)
                throw new ArgumentException(nameof(u));
            // TODO[api] Exact length check
            if (r.Length < PointSize)
                throw new ArgumentException(nameof(r));

            uint[] n = new uint[14];    DecodeScalar(k, n);

            uint[] x1 = F.Create();     F.Decode448(u, x1);
            uint[] x2 = F.Create();     F.Copy(x1, 0, x2, 0);
            uint[] z2 = F.Create();     z2[0] = 1;
            uint[] x3 = F.Create();     x3[0] = 1;
            uint[] z3 = F.Create();

            uint[] t1 = F.Create();
            uint[] t2 = F.Create();

            Debug.Assert(n[13] >> 31 == 1U);

            int bit = 447, swap = 1;
            do
            {
                //F.Apm(x3, z3, t1, x3);
                F.Add(x3, z3, t1);
                F.Sub(x3, z3, x3);
                //F.Apm(x2, z2, z3, x2);
                F.Add(x2, z2, z3);
                F.Sub(x2, z2, x2);

                F.Mul(t1, x2, t1);
                F.Mul(x3, z3, x3);
                F.Sqr(z3, z3);
                F.Sqr(x2, x2);

                F.Sub(z3, x2, t2);
                F.Mul(t2, C_A24, z2);
                F.Add(z2, x2, z2);
                F.Mul(z2, t2, z2);
                F.Mul(x2, z3, x2);

                //F.Apm(t1, x3, x3, z3);
                F.Sub(t1, x3, z3);
                F.Add(t1, x3, x3);
                F.Sqr(x3, x3);
                F.Sqr(z3, z3);
                F.Mul(z3, x1, z3);

                --bit;

                int word = bit >> 5, shift = bit & 0x1F;
                int kt = (int)(n[word] >> shift) & 1;
                swap ^= kt;
                F.CSwap(swap, x2, x3);
                F.CSwap(swap, z2, z3);
                swap = kt;
            }
            while (bit >= 2);

            Debug.Assert(swap == 0);

            for (int i = 0; i < 2; ++i)
            {
                PointDouble(x2, z2);
            }

            F.Inv(z2, z2);
            F.Mul(x2, z2, x2);

            F.Normalize(x2);
            F.Encode(x2, r);
        }
#endif

        /// <summary>Multiply the base point by a scalar.</summary>
        /// <param name="k">The scalar.</param>
        /// <param name="kOff">The offset into <paramref name="k"/> at which the key starts.</param>
        /// <param name="r">The buffer to receive the result.</param>
        /// <param name="rOff">The offset into <paramref name="r"/> at which to start writing.</param>
        public static void ScalarMultBase(byte[] k, int kOff, byte[] r, int rOff)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            ScalarMultBase(k.AsSpan(kOff, ScalarSize), r.AsSpan(rOff, PointSize));
#else
            // Equivalent (but much slower)
            //byte[] u = new byte[PointSize];
            //u[0] = 5;

            //ScalarMult(k, kOff, u, 0, r, rOff);

            Arrays.ValidateSegment(k, kOff, ScalarSize);
            Arrays.ValidateSegment(r, rOff, PointSize);

            uint[] x = F.Create();
            uint[] y = F.Create();

            Ed448.ScalarMultBaseXY(k, kOff, x, y);

            F.Inv(x, x);
            F.Mul(x, y, x);
            F.Sqr(x, x);

            F.Normalize(x);
            F.Encode(x, r, rOff);
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Multiply the base point by a scalar.</summary>
        /// <param name="k">The scalar.</param>
        /// <param name="r">The buffer to receive the result.</param>
        public static void ScalarMultBase(ReadOnlySpan<byte> k, Span<byte> r)
        {
            // Equivalent (but much slower)
            //Span<byte> u = stackalloc byte[PointSize];
            //u[0] = 5;

            //ScalarMult(k, u, r);

            // TODO[api] Exact length check
            if (k.Length < ScalarSize)
                throw new ArgumentException(nameof(k));
            // TODO[api] Exact length check
            if (r.Length < PointSize)
                throw new ArgumentException(nameof(r));

            uint[] x = F.Create();
            uint[] y = F.Create();

            Ed448.ScalarMultBaseXY(k, x.AsSpan(), y.AsSpan());

            F.Inv(x, x);
            F.Mul(x, y, x);
            F.Sqr(x, x);

            F.Normalize(x);
            F.Encode(x, r);
        }
#endif

        /// <summary>
        /// The Elligator 2 map to this curve, as specified in
        /// <a href="https://www.rfc-editor.org/rfc/rfc9380">RFC 9380</a> (section 6.7.1, with Z == -1).
        /// </summary>
        /// <remarks>
        /// A field element is given as <see cref="PointSize"/> bytes and decoded as a u-coordinate is: little-endian,
        /// accepting values that are not fully reduced, so that every input is valid. Points are output as the
        /// u-coordinate only, with zero for the neutral element. The calculations are constant time.
        /// </remarks>
        public static class Elligator2
        {
            /// <summary>
            /// Map two field elements to a point in the prime-order subgroup: the sum of their Elligator 2 maps,
            /// followed by multiplication by the cofactor.
            /// </summary>
            /// <param name="fes">
            /// The two field elements, one after the other (2 * <see cref="PointSize"/> bytes).
            /// </param>
            /// <param name="fesOff">The offset into <paramref name="fes"/> at which the first one starts.</param>
            /// <param name="r">The buffer to receive the result (<see cref="PointSize"/> bytes).</param>
            /// <param name="rOff">The offset into <paramref name="r"/> at which to start writing.</param>
            public static void MapSumToSubgroup(byte[] fes, int fesOff, byte[] r, int rOff)
            {
                Arrays.ValidateSegment(fes, fesOff, PointSize * 2);
                Arrays.ValidateSegment(r, rOff, PointSize);

                uint[] fe0 = F.Create();
                uint[] fe1 = F.Create();
                F.Decode448(fes, fesOff, fe0, 0);
                F.Decode448(fes, fesOff + PointSize, fe1, 0);

                uint[] u = F.Create();
                uint[] y = F.Create();
                Ed448.Elligator2.MapSumToCurveXY(fe0, fe1, u, y);
                ConvertToU(u, y);

                F.Encode(u, r, rOff);
            }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            /// <summary>
            /// Map two field elements to a point in the prime-order subgroup: the sum of their Elligator 2 maps,
            /// followed by multiplication by the cofactor.
            /// </summary>
            /// <param name="fes">
            /// The two field elements, one after the other (exactly 2 * <see cref="PointSize"/> bytes).
            /// </param>
            /// <param name="r">The buffer to receive the result (exactly <see cref="PointSize"/> bytes).</param>
            public static void MapSumToSubgroup(ReadOnlySpan<byte> fes, Span<byte> r)
            {
                if (fes.Length != PointSize * 2)
                    throw new ArgumentException("invalid length", nameof(fes));
                if (r.Length != PointSize)
                    throw new ArgumentException("invalid length", nameof(r));

                uint[] fe0 = F.Create();
                uint[] fe1 = F.Create();
                F.Decode448(fes, fe0);
                F.Decode448(fes[PointSize..], fe1);

                uint[] u = F.Create();
                uint[] y = F.Create();
                Ed448.Elligator2.MapSumToCurveXY(fe0, fe1, u, y);
                ConvertToU(u, y);

                F.Encode(u, r);
            }
#endif

            /// <summary>
            /// Map a field element to a point in the prime-order subgroup: the Elligator 2 map followed by
            /// multiplication by the cofactor.
            /// </summary>
            /// <param name="fe">The field element (<see cref="PointSize"/> bytes).</param>
            /// <param name="feOff">The offset into <paramref name="fe"/> at which it starts.</param>
            /// <param name="r">The buffer to receive the result (<see cref="PointSize"/> bytes).</param>
            /// <param name="rOff">The offset into <paramref name="r"/> at which to start writing.</param>
            public static void MapToSubgroup(byte[] fe, int feOff, byte[] r, int rOff)
            {
                Arrays.ValidateSegment(fe, feOff, PointSize);
                Arrays.ValidateSegment(r, rOff, PointSize);

                uint[] fe0 = F.Create();
                F.Decode448(fe, feOff, fe0, 0);

                uint[] u = F.Create();
                uint[] y = F.Create();
                Ed448.Elligator2.MapToCurveXY(fe0, u, y);
                ConvertToU(u, y);

                F.Encode(u, r, rOff);
            }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            /// <summary>
            /// Map a field element to a point in the prime-order subgroup: the Elligator 2 map followed by
            /// multiplication by the cofactor.
            /// </summary>
            /// <param name="fe">The field element (exactly <see cref="PointSize"/> bytes).</param>
            /// <param name="r">The buffer to receive the result (exactly <see cref="PointSize"/> bytes).</param>
            public static void MapToSubgroup(ReadOnlySpan<byte> fe, Span<byte> r)
            {
                if (fe.Length != PointSize)
                    throw new ArgumentException("invalid length", nameof(fe));
                if (r.Length != PointSize)
                    throw new ArgumentException("invalid length", nameof(r));

                uint[] fe0 = F.Create();
                F.Decode448(fe, fe0);

                uint[] u = F.Create();
                uint[] y = F.Create();
                Ed448.Elligator2.MapToCurveXY(fe0, u, y);
                ConvertToU(u, y);

                F.Encode(u, r);
            }
#endif

            private static void ConvertToU(uint[] u, uint[] y)
            {
                /*
                 * RFC 9380 defines the Elligator 2 map to edwards448 as the map to this curve followed by a
                 * 4-isogeny (RFC 7748 4.2). The 4-isogeny in the other direction, (x, y) -> u = (y / x)^2 as for
                 * ScalarMultBase, is its dual: applying one after the other multiplies by 4, i.e. by the cofactor.
                 * So we take the edwards448 map (or sum of maps) BEFORE its multiplication by the cofactor (as
                 * projective x and y, with x held in u on entry), and the dual isogeny then gives the result in
                 * the prime-order subgroup of this curve. For the neutral element x is zero, as is its "inverse",
                 * giving u = 0.
                 */
                F.Inv(u, u);
                F.Mul(u, y, u);
                F.Sqr(u, u);

                F.Normalize(u);
            }
        }
    }
}
