using System;
#if NETCOREAPP3_0_OR_GREATER
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
#endif

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Math.Raw
{
    /// <summary>
    /// Constant-time carryless multiplication (multiplication in <c>GF(2)[x]</c>) of machine words.
    /// </summary>
    /// <remarks>
    /// <para>May use a hardware carryless-multiply instruction where one is available (and useful), otherwise the
    /// software method below.</para>
    /// <para>Each operand is split by bit position mod 4 into four classes, and pairs of classes are multiplied as
    /// integers ("multiplication with holes"). In the product of two classes the useful bits form a single class, and
    /// each one holds the parity of the number of bit pairs summing to its position. As long as that number is below
    /// 16 it fits in the 3 unused bits above its position, so it cannot carry into the next useful bit. In a 32-bit
    /// process a 64x64-bit multiply is a runtime helper call, so 32x32 -> 64-bit multiplies are used there
    /// instead.</para>
    /// <para>There are no secret-dependent branches or memory accesses; constant-time behaviour relies on the
    /// underlying instruction (integer multiplication in the software method) being constant-time.</para>
    /// </remarks>
    internal static class CLMul
    {
        /// <summary>The full 128-bit carryless product of <paramref name="x"/> and <paramref name="y"/>.</summary>
        internal static void Mul64(ulong x, ulong y, out ulong zLo, out ulong zHi)
        {
#if NETCOREAPP3_0_OR_GREATER
            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Pclmulqdq.IsEnabled)
            {
                var Z = System.Runtime.Intrinsics.X86.Pclmulqdq.CarrylessMultiply(
                    Vector128.CreateScalar(x), Vector128.CreateScalar(y), 0x00);
                zLo = Z.GetElement(0);
                zHi = Z.GetElement(1);
                return;
            }
#endif
#if NET5_0_OR_GREATER
            if (Org.BouncyCastle.Runtime.Intrinsics.Arm.Aes.IsEnabled)
            {
                var Z = System.Runtime.Intrinsics.Arm.Aes.PolynomialMultiplyWideningLower(
                    Vector64.Create(x), Vector64.Create(y));
                zLo = Z.GetElement(0);
                zHi = Z.GetElement(1);
                return;
            }
#endif

            if (IntPtr.Size >= 8)
            {
                zLo = Mul64Low(x, y);
                // Bit-reversal trick: the low 64 bits of rev(x) * rev(y) are bits 63..126 of x * y, reversed.
                zHi = Longs.Reverse(Mul64Low(Longs.Reverse(x), Longs.Reverse(y))) >> 1;
            }
            else
            {
                // Karatsuba over 32-bit halves.
                uint x0 = (uint)x, x1 = (uint)(x >> 32);
                uint y0 = (uint)y, y1 = (uint)(y >> 32);

                ulong z0 = Mul32(x0, y0);
                ulong z2 = Mul32(x1, y1);
                ulong z1 = Mul32(x0 ^ x1, y0 ^ y1) ^ z0 ^ z2;

                zLo = z0 ^ (z1 << 32);
                zHi = z2 ^ (z1 >> 32);
            }
        }

        /// <summary>
        /// The full 256-bit carryless product of the two-word operands <c>x = x1:x0</c> and <c>y = y1:y0</c>, as
        /// <c>z3:z2:z1:z0</c> (low word first).
        /// </summary>
        internal static void Mul128(ulong x0, ulong x1, ulong y0, ulong y1,
            out ulong z0, out ulong z1, out ulong z2, out ulong z3)
        {
#if NETCOREAPP3_0_OR_GREATER
            if (Org.BouncyCastle.Runtime.Intrinsics.X86.Pclmulqdq.IsEnabled)
            {
                var X = Vector128.Create(x0, x1);
                var Y = Vector128.Create(y0, y1);
                var L = System.Runtime.Intrinsics.X86.Pclmulqdq.CarrylessMultiply(X, Y, 0x00);
                var H = System.Runtime.Intrinsics.X86.Pclmulqdq.CarrylessMultiply(X, Y, 0x11);
                var M = System.Runtime.Intrinsics.X86.Pclmulqdq.CarrylessMultiply(
                    Vector128.CreateScalar(x0 ^ x1), Vector128.CreateScalar(y0 ^ y1), 0x00);

                KaratsubaCombine(L, H, M, out z0, out z1, out z2, out z3);
                return;
            }
#endif
#if NET5_0_OR_GREATER
            if (Org.BouncyCastle.Runtime.Intrinsics.Arm.Aes.IsEnabled)
            {
                var X = Vector128.Create(x0, x1);
                var Y = Vector128.Create(y0, y1);
                var L = System.Runtime.Intrinsics.Arm.Aes.PolynomialMultiplyWideningLower(X.GetLower(), Y.GetLower());
                var H = System.Runtime.Intrinsics.Arm.Aes.PolynomialMultiplyWideningUpper(X, Y);
                var M = System.Runtime.Intrinsics.Arm.Aes.PolynomialMultiplyWideningLower(
                    Vector64.Create(x0 ^ x1), Vector64.Create(y0 ^ y1));

                KaratsubaCombine(L, H, M, out z0, out z1, out z2, out z3);
                return;
            }
#endif

            if (IntPtr.Size < 8)
            {
                // Out of line: the .NET Framework JIT keeps locals passed as out arguments in memory, and here that
                // would include the 64-bit path's locals.
                ImplMul128Narrow(x0, x1, y0, y1, out z0, out z1, out z2, out z3);
                return;
            }

            // Karatsuba over 64-bit words; as Mul64's software path, but the three products share the operand
            // reversals.
            ulong x0r = Longs.Reverse(x0), x1r = Longs.Reverse(x1);
            ulong y0r = Longs.Reverse(y0), y1r = Longs.Reverse(y1);

            ulong l0 = Mul64Low(x0, y0);
            ulong h0 = Longs.Reverse(Mul64Low(x0r, y0r)) >> 1;
            ulong l1 = Mul64Low(x1, y1);
            ulong h1 = Longs.Reverse(Mul64Low(x1r, y1r)) >> 1;
            ulong lm = Mul64Low(x0 ^ x1, y0 ^ y1) ^ l0 ^ l1;
            ulong hm = (Longs.Reverse(Mul64Low(x0r ^ x1r, y0r ^ y1r)) >> 1) ^ h0 ^ h1;

            z0 = l0;
            z1 = h0 ^ lm;
            z2 = l1 ^ hm;
            z3 = h1;
        }

#if NETCOREAPP3_0_OR_GREATER
        /// <summary>
        /// Combine the Karatsuba products <c>L = x0 * y0</c>, <c>H = x1 * y1</c> and <c>M = (x0 ^ x1) * (y0 ^ y1)</c>
        /// into <c>z3:z2:z1:z0</c>.
        /// </summary>
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void KaratsubaCombine(Vector128<ulong> L, Vector128<ulong> H, Vector128<ulong> M,
            out ulong z0, out ulong z1, out ulong z2, out ulong z3)
        {
            ulong l0 = L.GetElement(0), h0 = L.GetElement(1);
            ulong l1 = H.GetElement(0), h1 = H.GetElement(1);
            ulong lm = M.GetElement(0) ^ l0 ^ l1;
            ulong hm = M.GetElement(1) ^ h0 ^ h1;

            z0 = l0;
            z1 = h0 ^ lm;
            z2 = l1 ^ hm;
            z3 = h1;
        }
#endif

        private static void ImplMul128Narrow(ulong x0, ulong x1, ulong y0, ulong y1,
            out ulong z0, out ulong z1, out ulong z2, out ulong z3)
        {
            // Karatsuba over 64-bit words.
            Mul64(x0, y0, out ulong l0, out ulong h0);
            Mul64(x1, y1, out ulong l1, out ulong h1);
            Mul64(x0 ^ x1, y0 ^ y1, out ulong lm, out ulong hm);

            lm ^= l0 ^ l1;
            hm ^= h0 ^ h1;

            z0 = l0;
            z1 = h0 ^ lm;
            z2 = l1 ^ hm;
            z3 = h1;
        }

        /// <summary>The 64-bit carryless product of <paramref name="x"/> and <paramref name="y"/>.</summary>
        /// <remarks>Each class has 8 bits, so no position sums more than 8 bit pairs.</remarks>
        private static ulong Mul32(uint x, uint y)
        {
            uint x0 = x & 0x11111111U;
            uint x1 = x & 0x22222222U;
            uint x2 = x & 0x44444444U;
            uint x3 = x & 0x88888888U;

            uint y0 = y & 0x11111111U;
            uint y1 = y & 0x22222222U;
            uint y2 = y & 0x44444444U;
            uint y3 = y & 0x88888888U;

            ulong z0 = ((ulong)x0 * y0) ^ ((ulong)x1 * y3) ^ ((ulong)x2 * y2) ^ ((ulong)x3 * y1);
            ulong z1 = ((ulong)x0 * y1) ^ ((ulong)x1 * y0) ^ ((ulong)x2 * y3) ^ ((ulong)x3 * y2);
            ulong z2 = ((ulong)x0 * y2) ^ ((ulong)x1 * y1) ^ ((ulong)x2 * y0) ^ ((ulong)x3 * y3);
            ulong z3 = ((ulong)x0 * y3) ^ ((ulong)x1 * y2) ^ ((ulong)x2 * y1) ^ ((ulong)x3 * y0);

            z0 &= 0x1111111111111111UL;
            z1 &= 0x2222222222222222UL;
            z2 &= 0x4444444444444444UL;
            z3 &= 0x8888888888888888UL;

            return z0 | z1 | z2 | z3;
        }

        /// <summary>The low 64 bits of the carryless product of <paramref name="x"/> and <paramref name="y"/>.</summary>
        /// <remarks>
        /// Each class has 16 bits, but a position can sum 16 bit pairs only in bits 60..63, whose carries leave the
        /// word. Uses 64x64-bit multiplies, so only for 64-bit processes.
        /// </remarks>
        private static ulong Mul64Low(ulong x, ulong y)
        {
            ulong x0 = x & 0x1111111111111111UL;
            ulong x1 = x & 0x2222222222222222UL;
            ulong x2 = x & 0x4444444444444444UL;
            ulong x3 = x & 0x8888888888888888UL;

            ulong y0 = y & 0x1111111111111111UL;
            ulong y1 = y & 0x2222222222222222UL;
            ulong y2 = y & 0x4444444444444444UL;
            ulong y3 = y & 0x8888888888888888UL;

            ulong z0 = (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1);
            ulong z1 = (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2);
            ulong z2 = (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3);
            ulong z3 = (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0);

            z0 &= 0x1111111111111111UL;
            z1 &= 0x2222222222222222UL;
            z2 &= 0x4444444444444444UL;
            z3 &= 0x8888888888888888UL;

            return z0 | z1 | z2 | z3;
        }
    }
}
