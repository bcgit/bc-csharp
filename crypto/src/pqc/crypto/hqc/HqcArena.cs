using System;
using System.Diagnostics;
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
using System.Runtime.CompilerServices;
#endif

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Pqc.Crypto.Hqc
{
    /**
     * A window of <see cref="Length"/> elements of <see cref="Array"/> starting at <see cref="Offset"/>, indexed from
     * zero, so that code working on an <see cref="HqcArena"/> slot reads exactly as the same code working on an array
     * of its own. Unlike Span, it is available on every target framework.
     * <p>
     * NOTE: the CLR checks indices against the whole underlying array only, so an index past the end of a slice
     * silently reaches the next slot of the arena. The indexer asserts the slice's own bounds in Debug builds; the
     * indices it is given are the same public or masked indices the code used on separate arrays, so the assertion
     * adds no branch on secret data, and it is compiled out of Release builds.
     * </p>
     */
    internal readonly struct ArenaSlice<T>
    {
        internal readonly T[] Array;
        internal readonly int Offset;
        internal readonly int Length;

        internal ArenaSlice(T[] array, int offset, int length)
        {
            // array is null for the slices of a measuring arena, which are never indexed
            Debug.Assert(offset >= 0 && length >= 0 && (array == null || offset <= array.Length - length));

            Array = array;
            Offset = offset;
            Length = length;
        }

        /** The whole of a separate array, for callers that pass one where a slot is expected. */
        public static implicit operator ArenaSlice<T>(T[] array) => new ArenaSlice<T>(array, 0, array.Length);

        internal ref T this[int index]
        {
            get
            {
                Debug.Assert((uint)index < (uint)Length);
                return ref Array[Offset + index];
            }
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /** The slice as a Span, for hot loops: indexing a Span needs no offset and lets the JIT drop bounds checks. */
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal Span<T> AsSpan() => new Span<T>(Array, Offset, Length);
#endif

        internal ArenaSlice<T> Sub(int offset, int length)
        {
            Debug.Assert(offset >= 0 && length >= 0 && offset <= Length - length);
            return new ArenaSlice<T>(Array, Offset + offset, length);
        }

        internal static void Copy(ArenaSlice<T> src, int srcIndex, ArenaSlice<T> dst, int dstIndex, int length)
        {
            Debug.Assert(srcIndex >= 0 && length >= 0 && srcIndex <= src.Length - length);
            Debug.Assert(dstIndex >= 0 && dstIndex <= dst.Length - length);

            System.Array.Copy(src.Array, src.Offset + srcIndex, dst.Array, dst.Offset + dstIndex, length);
        }
    }

    /** The element counts of the four arrays of an <see cref="HqcArena"/>. */
    internal readonly struct ArenaSizes
    {
        internal readonly int Bytes, Ints, UInts, ULongs;

        internal ArenaSizes(int bytes, int ints, int uints, int ulongs)
        {
            Bytes = bytes;
            Ints = ints;
            UInts = uints;
            ULongs = ulongs;
        }
    }

    /**
     * The scratch memory of one HQC operation: four arrays, one per element type, carved into consecutive, disjoint
     * slots by the workspace that uses it, and wiped with exactly four <see cref="Arrays.ZeroMemory(byte[])"/> calls.
     * <p>
     * A workspace's constructor is the single description of its layout: run once against a measuring arena (see
     * <see cref="HqcArena()"/>), it yields the <see cref="Sizes"/> to allocate, and run against a real arena of
     * those sizes it carves the same slots, which <see cref="AssertFullyCarved"/> checks used every element. The
     * slot sizes depend only on the parameter set, so the engine measures once and each call allocates its own
     * arena, the engine being shared between threads. A new arena is zeroed, which some slots rely on.
     * </p>
     */
    internal sealed class HqcArena
    {
        private readonly byte[] m_bytes;
        private readonly int[] m_ints;
        private readonly uint[] m_uints;
        private readonly ulong[] m_ulongs;

        private int m_byteCount, m_intCount, m_uintCount, m_ulongCount;

        /** A measuring arena: it allocates nothing, and its slices only record the space they would take. */
        internal HqcArena()
        {
        }

        internal HqcArena(ArenaSizes sizes)
        {
            m_bytes = new byte[sizes.Bytes];
            m_ints = new int[sizes.Ints];
            m_uints = new uint[sizes.UInts];
            m_ulongs = new ulong[sizes.ULongs];
        }

        internal ArenaSizes Sizes => new ArenaSizes(m_byteCount, m_intCount, m_uintCount, m_ulongCount);

        internal ArenaSlice<byte> Bytes(int length) =>
            new ArenaSlice<byte>(m_bytes, Take(ref m_byteCount, length), length);

        internal ArenaSlice<int> Ints(int length) => new ArenaSlice<int>(m_ints, Take(ref m_intCount, length), length);

        internal ArenaSlice<uint> UInts(int length) =>
            new ArenaSlice<uint>(m_uints, Take(ref m_uintCount, length), length);

        internal ArenaSlice<ulong> ULongs(int length) =>
            new ArenaSlice<ulong>(m_ulongs, Take(ref m_ulongCount, length), length);

        [Conditional("DEBUG")]
        internal void AssertFullyCarved()
        {
            Debug.Assert(m_byteCount == m_bytes.Length);
            Debug.Assert(m_intCount == m_ints.Length);
            Debug.Assert(m_uintCount == m_uints.Length);
            Debug.Assert(m_ulongCount == m_ulongs.Length);
        }

        /** Wipe every slot of the arena. */
        internal void Clear()
        {
            Arrays.ZeroMemory(m_bytes);
            Arrays.ZeroMemory(m_ints);
            Arrays.ZeroMemory(m_uints);
            Arrays.ZeroMemory(m_ulongs);
        }

        private static int Take(ref int count, int length)
        {
            Debug.Assert(length >= 0);

            int offset = count;
            count += length;
            return offset;
        }
    }
}
