#if NETCOREAPP3_0_OR_GREATER
using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

namespace Org.BouncyCastle.Crypto.Macs
{
    /// <summary>Bulk block processing for <see cref="Poly1305"/> using SSE2.</summary>
    /// <remarks>
    /// The blocks are split across two lanes (the odd blocks in one, the even blocks in the other), each evaluated
    /// by Horner's rule in r^2 and then combined, as in the public domain SIMD implementations by Andrew M
    /// (@floodyberry). All state is in the radix 2^26 representation of <see cref="Poly1305"/>: the accumulator is
    /// taken from, and returned to, the scalar code on every call, and nothing is kept between calls.
    /// </remarks>
    internal static class Poly1305_X86
    {
        internal static bool IsSupported =>
            Org.BouncyCastle.Runtime.Intrinsics.X86.Sse2.IsEnabled &&
            Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPackedLittleEndian;

        /// <summary>The shortest input worth passing to <see cref="ProcessBlocks"/>; each call has a fixed cost
        /// (the powers of r, and combining the lanes), so shorter runs are better left to the scalar code. The
        /// two were measured as about equal at this length.</summary>
        internal const int MinLength = 128;

        private const uint M26 = 0x03FFFFFFU;

        /// <summary>Process pairs of whole blocks from the start of the input (at least 32 bytes), updating the
        /// accumulator exactly as processing them one at a time would.</summary>
        /// <remarks>
        /// Limb bounds: r0..r4 &lt; 2^26 (as clamped); h0..h4 &lt; 2^26 + 2^6 on entry; on exit h1 &lt;= 2^26 and the
        /// other limbs of h are below 2^26.
        /// </remarks>
        /// <returns>The number of bytes processed: the largest multiple of 32 not exceeding the input length.
        /// </returns>
        internal static int ProcessBlocks(ReadOnlySpan<byte> input, uint r0, uint r1, uint r2, uint r3, uint r4,
            ref uint h0, ref uint h1, ref uint h2, ref uint h3, ref uint h4)
        {
            Debug.Assert(input.Length >= 32);

            int length = input.Length & -32;
            input = input[..length];

            // r^2 and r^4; limbs <= 2^26, so 5 times a limb fits easily in 32 bits.
            Square(r0, r1, r2, r3, r4, out uint u0, out uint u1, out uint u2, out uint u3, out uint u4);
            Square(u0, u1, u2, u3, u4, out uint w0, out uint w1, out uint w2, out uint w3, out uint w4);

            var mask = Vector128.Create((ulong)M26);
            var hiBit = Vector128.Create(1UL << 24);

            // Lane 0 takes the odd blocks (starting from the accumulator plus the first block), lane 1 the even ones.
            // Limbs of x are below 2^27 + 2^6 here, and below 2^26 + 2^10 after each Reduce.
            LoadBlocks(input, mask, hiBit, out var x0, out var x1, out var x2, out var x3, out var x4);
            x0 = Sse2.Add(x0, Vector128.CreateScalar(h0).AsUInt64());
            x1 = Sse2.Add(x1, Vector128.CreateScalar(h1).AsUInt64());
            x2 = Sse2.Add(x2, Vector128.CreateScalar(h2).AsUInt64());
            x3 = Sse2.Add(x3, Vector128.CreateScalar(h3).AsUInt64());
            x4 = Sse2.Add(x4, Vector128.CreateScalar(h4).AsUInt64());
            input = input[32..];

            // Multipliers are 9 values: the limbs y0..y4, then 5 * y1..y4 (for the terms that wrap around 2^130).
            var p0 = Broadcast(u0);
            var p1 = Broadcast(u1);
            var p2 = Broadcast(u2);
            var p3 = Broadcast(u3);
            var p4 = Broadcast(u4);
            var p5 = Broadcast(u1 * 5);
            var p6 = Broadcast(u2 * 5);
            var p7 = Broadcast(u3 * 5);
            var p8 = Broadcast(u4 * 5);

            Vector128<ulong> t0, t1, t2, t3, t4;

            if (input.Length >= 64)
            {
                var q0 = Broadcast(w0);
                var q1 = Broadcast(w1);
                var q2 = Broadcast(w2);
                var q3 = Broadcast(w3);
                var q4 = Broadcast(w4);
                var q5 = Broadcast(w1 * 5);
                var q6 = Broadcast(w2 * 5);
                var q7 = Broadcast(w3 * 5);
                var q8 = Broadcast(w4 * 5);

                // x = x * r^4 + m * r^2 + m', for the next two pairs of blocks m, m'. Two Horner steps in r^2, with
                // only the multiplication by r^4 on the critical path, and a single reduction.
                do
                {
                    // Each sum of products is below 21 * (2^27 + 2^6) * 2^26 < 2^57.5 (for x), or 21 * 2^52 (for m).
                    LoadBlocks(input[32..], mask, hiBit, out t0, out t1, out t2, out t3, out t4);
                    MultiplyAdd(ref t0, ref t1, ref t2, ref t3, ref t4, x0, x1, x2, x3, x4,
                        q0, q1, q2, q3, q4, q5, q6, q7, q8);

                    LoadBlocks(input, mask, hiBit, out var m0, out var m1, out var m2, out var m3, out var m4);
                    MultiplyAdd(ref t0, ref t1, ref t2, ref t3, ref t4, m0, m1, m2, m3, m4,
                        p0, p1, p2, p3, p4, p5, p6, p7, p8);

                    Reduce(ref t0, ref t1, ref t2, ref t3, ref t4, mask);

                    x0 = t0;
                    x1 = t1;
                    x2 = t2;
                    x3 = t3;
                    x4 = t4;

                    input = input[64..];
                }
                while (input.Length >= 64);
            }

            if (input.Length >= 32)
            {
                // x = x * r^2 + m, for the last pair of blocks m.
                LoadBlocks(input, mask, hiBit, out t0, out t1, out t2, out t3, out t4);
                MultiplyAdd(ref t0, ref t1, ref t2, ref t3, ref t4, x0, x1, x2, x3, x4,
                    p0, p1, p2, p3, p4, p5, p6, p7, p8);
                Reduce(ref t0, ref t1, ref t2, ref t3, ref t4, mask);

                x0 = t0;
                x1 = t1;
                x2 = t2;
                x3 = t3;
                x4 = t4;
            }

            // x *= [r^2, r], which brings both lanes to the same power of r.
            p0 = Vector128.Create(u0, 0U, r0, 0U);
            p1 = Vector128.Create(u1, 0U, r1, 0U);
            p2 = Vector128.Create(u2, 0U, r2, 0U);
            p3 = Vector128.Create(u3, 0U, r3, 0U);
            p4 = Vector128.Create(u4, 0U, r4, 0U);
            p5 = Vector128.Create(u1 * 5, 0U, r1 * 5, 0U);
            p6 = Vector128.Create(u2 * 5, 0U, r2 * 5, 0U);
            p7 = Vector128.Create(u3 * 5, 0U, r3 * 5, 0U);
            p8 = Vector128.Create(u4 * 5, 0U, r4 * 5, 0U);

            t0 = Vector128<ulong>.Zero;
            t1 = Vector128<ulong>.Zero;
            t2 = Vector128<ulong>.Zero;
            t3 = Vector128<ulong>.Zero;
            t4 = Vector128<ulong>.Zero;

            MultiplyAdd(ref t0, ref t1, ref t2, ref t3, ref t4, x0, x1, x2, x3, x4,
                p0, p1, p2, p3, p4, p5, p6, p7, p8);
            Reduce(ref t0, ref t1, ref t2, ref t3, ref t4, mask);

            // Add the lanes; each sum is below 2^27 + 2^11.
            uint z0 = AddLanes(t0);
            uint z1 = AddLanes(t1);
            uint z2 = AddLanes(t2);
            uint z3 = AddLanes(t3);
            uint z4 = AddLanes(t4);

            // Carry back to the scalar code's bounds. These are all additions, so a limb that ends up at (or above)
            // 2^26 is still counted correctly.
            z1 += z0 >> 26; z0 &= M26;
            z2 += z1 >> 26; z1 &= M26;
            z3 += z2 >> 26; z2 &= M26;
            z4 += z3 >> 26; z3 &= M26;
            z0 += (z4 >> 26) * 5; z4 &= M26;
            z1 += z0 >> 26; z0 &= M26;

            h0 = z0;
            h1 = z1;
            h2 = z2;
            h3 = z3;
            h4 = z4;

            return length;
        }

        /// <summary>Square a value with limbs &lt;= 2^26; all limbs of the result are &lt;= 2^26.</summary>
        private static void Square(uint x0, uint x1, uint x2, uint x3, uint x4, out uint z0, out uint z1, out uint z2,
            out uint z3, out uint z4)
        {
            uint d0 = x0 << 1, d1 = x1 << 1, d2 = x2 << 1, d3 = x3 << 1;
            uint v3 = x3 * 5, v4 = x4 * 5;

            // Each product is below 2^27 * 5 * 2^26 < 2^55.4, each sum below 2^57.
            ulong t0 = (ulong)x0 * x0 + (ulong)d1 * v4 + (ulong)d2 * v3;
            ulong t1 = (ulong)d0 * x1 + (ulong)d2 * v4 + (ulong)x3 * v3;
            ulong t2 = (ulong)d0 * x2 + (ulong)x1 * x1 + (ulong)d3 * v4;
            ulong t3 = (ulong)d0 * x3 + (ulong)d1 * x2 + (ulong)x4 * v4;
            ulong t4 = (ulong)d0 * x4 + (ulong)d1 * x3 + (ulong)x2 * x2;

            t1 += t0 >> 26; z0 = (uint)t0 & M26;
            t2 += t1 >> 26; z1 = (uint)t1 & M26;
            t3 += t2 >> 26; z2 = (uint)t2 & M26;
            t4 += t3 >> 26; z3 = (uint)t3 & M26;
            z4 = (uint)t4 & M26;

            // The carry out of the top limb is below 2^31, so t0 < 2^34 and the carries from here on are small.
            t0 = z0 + (t4 >> 26) * 5;
            z0 = (uint)t0 & M26;
            z1 += (uint)(t0 >> 26);
            z2 += z1 >> 26; z1 &= M26;
            z3 += z2 >> 26; z2 &= M26;
            z4 += z3 >> 26; z3 &= M26;
        }

        /// <summary>Load 2 blocks, one per lane, as limbs below 2^26 (including the 2^128 bit of each block).
        /// </summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void LoadBlocks(ReadOnlySpan<byte> input, Vector128<ulong> mask, Vector128<ulong> hiBit,
            out Vector128<ulong> m0, out Vector128<ulong> m1, out Vector128<ulong> m2, out Vector128<ulong> m3,
            out Vector128<ulong> m4)
        {
            var b0 = MemoryMarshal.Read<Vector128<ulong>>(input);
            var b1 = MemoryMarshal.Read<Vector128<ulong>>(input[16..]);

            var lo = Sse2.UnpackLow(b0, b1);
            var hi = Sse2.UnpackHigh(b0, b1);
            var mid = Sse2.Or(Sse2.ShiftRightLogical(lo, 52), Sse2.ShiftLeftLogical(hi, 12));

            m0 = Sse2.And(lo, mask);
            m1 = Sse2.And(Sse2.ShiftRightLogical(lo, 26), mask);
            m2 = Sse2.And(mid, mask);
            m3 = Sse2.And(Sse2.ShiftRightLogical(mid, 26), mask);
            m4 = Sse2.Or(Sse2.ShiftRightLogical(hi, 40), hiBit);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector128<uint> Broadcast(uint y) => Vector128.Create((ulong)y).AsUInt32();

        /// <summary>t += x * y (mod 2^130 - 5) in each lane, where y0..y4 are the limbs of y and y5..y8 are 5 times
        /// y1..y4. Limbs of x and y must be below 2^32.</summary>
        /// <remarks>
        /// One product is added per statement, which the JIT handles with a single temporary. The callers have more
        /// live vectors than there are XMM registers, and larger expressions make the JIT spill intermediate values.
        /// </remarks>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void MultiplyAdd(ref Vector128<ulong> t0, ref Vector128<ulong> t1, ref Vector128<ulong> t2,
            ref Vector128<ulong> t3, ref Vector128<ulong> t4, Vector128<ulong> x0, Vector128<ulong> x1,
            Vector128<ulong> x2, Vector128<ulong> x3, Vector128<ulong> x4, Vector128<uint> y0, Vector128<uint> y1,
            Vector128<uint> y2, Vector128<uint> y3, Vector128<uint> y4, Vector128<uint> y5, Vector128<uint> y6,
            Vector128<uint> y7, Vector128<uint> y8)
        {
            t0 = Sse2.Add(t0, Sse2.Multiply(x0.AsUInt32(), y0));
            t1 = Sse2.Add(t1, Sse2.Multiply(x0.AsUInt32(), y1));
            t0 = Sse2.Add(t0, Sse2.Multiply(x1.AsUInt32(), y8));
            t1 = Sse2.Add(t1, Sse2.Multiply(x1.AsUInt32(), y0));
            t0 = Sse2.Add(t0, Sse2.Multiply(x2.AsUInt32(), y7));
            t1 = Sse2.Add(t1, Sse2.Multiply(x2.AsUInt32(), y8));
            t0 = Sse2.Add(t0, Sse2.Multiply(x3.AsUInt32(), y6));
            t1 = Sse2.Add(t1, Sse2.Multiply(x3.AsUInt32(), y7));
            t0 = Sse2.Add(t0, Sse2.Multiply(x4.AsUInt32(), y5));
            t1 = Sse2.Add(t1, Sse2.Multiply(x4.AsUInt32(), y6));

            t2 = Sse2.Add(t2, Sse2.Multiply(x0.AsUInt32(), y2));
            t3 = Sse2.Add(t3, Sse2.Multiply(x0.AsUInt32(), y3));
            t2 = Sse2.Add(t2, Sse2.Multiply(x1.AsUInt32(), y1));
            t3 = Sse2.Add(t3, Sse2.Multiply(x1.AsUInt32(), y2));
            t2 = Sse2.Add(t2, Sse2.Multiply(x2.AsUInt32(), y0));
            t3 = Sse2.Add(t3, Sse2.Multiply(x2.AsUInt32(), y1));
            t2 = Sse2.Add(t2, Sse2.Multiply(x3.AsUInt32(), y8));
            t3 = Sse2.Add(t3, Sse2.Multiply(x3.AsUInt32(), y0));
            t2 = Sse2.Add(t2, Sse2.Multiply(x4.AsUInt32(), y7));
            t3 = Sse2.Add(t3, Sse2.Multiply(x4.AsUInt32(), y8));

            t4 = Sse2.Add(t4, Sse2.Multiply(x0.AsUInt32(), y4));
            t4 = Sse2.Add(t4, Sse2.Multiply(x1.AsUInt32(), y3));
            t4 = Sse2.Add(t4, Sse2.Multiply(x2.AsUInt32(), y2));
            t4 = Sse2.Add(t4, Sse2.Multiply(x3.AsUInt32(), y1));
            t4 = Sse2.Add(t4, Sse2.Multiply(x4.AsUInt32(), y0));
        }

        /// <summary>Partially reduce limbs that are below 2^59: on return t0, t2, t3 are below 2^26, t1 is below
        /// 2^26 + 2^10 and t4 is below 2^26 + 2^8.</summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Reduce(ref Vector128<ulong> t0, ref Vector128<ulong> t1, ref Vector128<ulong> t2,
            ref Vector128<ulong> t3, ref Vector128<ulong> t4, Vector128<ulong> mask)
        {
            // Two interleaved carry chains: 0 -> 1 -> 2 -> 3 -> 4 and 3 -> 4 -> 0 -> 1.
            var c0 = Sse2.ShiftRightLogical(t0, 26);
            var c3 = Sse2.ShiftRightLogical(t3, 26);
            t0 = Sse2.And(t0, mask);
            t3 = Sse2.And(t3, mask);
            t1 = Sse2.Add(t1, c0);
            t4 = Sse2.Add(t4, c3);

            // c4 < 2^33 + 2^7; multiplied by 5 as c4 + 4 * c4.
            var c1 = Sse2.ShiftRightLogical(t1, 26);
            var c4 = Sse2.ShiftRightLogical(t4, 26);
            t1 = Sse2.And(t1, mask);
            t4 = Sse2.And(t4, mask);
            t2 = Sse2.Add(t2, c1);
            t0 = Sse2.Add(t0, Sse2.Add(c4, Sse2.ShiftLeftLogical(c4, 2)));

            // c0 < 2^10
            var c2 = Sse2.ShiftRightLogical(t2, 26);
            c0 = Sse2.ShiftRightLogical(t0, 26);
            t2 = Sse2.And(t2, mask);
            t0 = Sse2.And(t0, mask);
            t3 = Sse2.Add(t3, c2);
            t1 = Sse2.Add(t1, c0);

            // c3 < 2^8
            c3 = Sse2.ShiftRightLogical(t3, 26);
            t3 = Sse2.And(t3, mask);
            t4 = Sse2.Add(t4, c3);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static uint AddLanes(Vector128<ulong> x) =>
            Sse2.ConvertToUInt32(Sse2.Add(x, Sse2.ShiftRightLogical128BitLane(x, 8)).AsUInt32());
    }
}
#endif
