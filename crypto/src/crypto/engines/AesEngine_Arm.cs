#if NET5_0_OR_GREATER
using System;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    using AdvSimd = System.Runtime.Intrinsics.Arm.AdvSimd;
    using Aes = System.Runtime.Intrinsics.Arm.Aes;

    /// <summary>Implementation of the AES block cipher using the Arm AES instructions.</summary>
    internal sealed class AesEngine_Arm
        : IBlockCipher
    {
        /// <summary>Gets a value indicating whether this is supported.</summary>
        internal static bool IsSupported =>
            Org.BouncyCastle.Runtime.Intrinsics.Arm.Aes.IsEnabled &&
            Org.BouncyCastle.Runtime.Intrinsics.Arm.AdvSimd.IsEnabled;

        private static Vector128<byte>[] CreateRoundKeys(ReadOnlySpan<byte> key, bool forEncryption)
        {
            int nk;
            switch (key.Length)
            {
            case 16: nk = 4; break;
            case 24: nk = 6; break;
            case 32: nk = 8; break;
            default:
                throw new ArgumentException("Key length not 128/192/256 bits.");
            }

            int rounds = nk + 6;
            Span<uint> w = stackalloc uint[(rounds + 1) * 4];

            for (int i = 0; i < nk; ++i)
            {
                w[i] = BinaryPrimitives.ReadUInt32LittleEndian(key[(i * 4)..]);
            }

            // Words are little-endian, so RotWord is a right rotation by 8 bits, and the round constant goes in the
            // low byte.
            uint rcon = 0x01;
            for (int i = nk; i < w.Length; ++i)
            {
                uint t = w[i - 1];
                if (i % nk == 0)
                {
                    t = Integers.RotateRight(SubWord(t), 8) ^ rcon;
                    rcon = ((rcon << 1) ^ (0x1BU & (uint)-(int)(rcon >> 7))) & 0xFFU;
                }
                else if (nk > 6 && i % nk == 4)
                {
                    t = SubWord(t);
                }
                w[i] = w[i - nk] ^ t;
            }

            var K = new Vector128<byte>[rounds + 1];
            for (int i = 0; i <= rounds; ++i)
            {
                K[i] = Vector128.Create(w[i * 4], w[i * 4 + 1], w[i * 4 + 2], w[i * 4 + 3]).AsByte();
            }

            Arrays.ZeroMemory(MemoryMarshal.AsBytes(w));

            if (!forEncryption)
            {
                for (int i = 1, last = K.Length - 1; i < last; ++i)
                {
                    K[i] = Aes.InverseMixColumns(K[i]);
                }

                Array.Reverse(K);
            }

            return K;
        }

        /// <summary>The AES S-box applied to each byte of <paramref name="w"/>.</summary>
        /// <remarks>
        /// With the word in every column, ShiftRows has no effect, so AESE with a zero round key is SubBytes alone.
        /// </remarks>
        private static uint SubWord(uint w) =>
            Aes.Encrypt(Vector128.Create(w).AsByte(), Vector128<byte>.Zero).AsUInt32().ToScalar();

        private enum Mode { DEC_128, DEC_192, DEC_256, ENC_128, ENC_192, ENC_256, UNINITIALIZED };

        private Vector128<byte>[] m_roundKeys = null;
        private Mode m_mode = Mode.UNINITIALIZED;

        /// <summary>Create a new <see cref="AesEngine_Arm"/>.</summary>
        internal AesEngine_Arm()
        {
            if (!IsSupported)
                throw new PlatformNotSupportedException(nameof(AesEngine_Arm));
        }

        /// <inheritdoc/>
        public string AlgorithmName => "AES";

        /// <inheritdoc/>
        public int GetBlockSize() => 16;

        /// <inheritdoc/>
        public void Init(bool forEncryption, ICipherParameters parameters)
        {
            if (!(parameters is KeyParameter keyParameter))
            {
                ArgumentNullException.ThrowIfNull(parameters, nameof(parameters));
                throw new ArgumentException("invalid type: " + Platform.GetTypeName(parameters), nameof(parameters));
            }

            m_roundKeys = CreateRoundKeys(keyParameter.InternalKey, forEncryption);

            if (m_roundKeys.Length == 11)
            {
                m_mode = forEncryption ? Mode.ENC_128 : Mode.DEC_128;
            }
            else if (m_roundKeys.Length == 13)
            {
                m_mode = forEncryption ? Mode.ENC_192 : Mode.DEC_192;
            }
            else
            {
                m_mode = forEncryption ? Mode.ENC_256 : Mode.DEC_256;
            }
        }

        /// <inheritdoc/>
        public int ProcessBlock(byte[] inBuf, int inOff, byte[] outBuf, int outOff)
        {
            Check.DataLength(inBuf, inOff, 16, "input buffer too short");
            Check.OutputLength(outBuf, outOff, 16, "output buffer too short");

            var state = Load128(inBuf.AsSpan(inOff, 16));
            ImplRounds(ref state);
            Store128(state, outBuf.AsSpan(outOff, 16));
            return 16;
        }

        /// <inheritdoc/>
        public int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            Check.DataLength(input, 16, "input buffer too short");
            Check.OutputLength(output, 16, "output buffer too short");

            var state = Load128(input[..16]);
            ImplRounds(ref state);
            Store128(state, output[..16]);
            return 16;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private void ImplRounds(ref Vector128<byte> state)
        {
            switch (m_mode)
            {
            case Mode.DEC_128: Decrypt128(m_roundKeys, ref state); break;
            case Mode.DEC_192: Decrypt192(m_roundKeys, ref state); break;
            case Mode.DEC_256: Decrypt256(m_roundKeys, ref state); break;
            case Mode.ENC_128: Encrypt128(m_roundKeys, ref state); break;
            case Mode.ENC_192: Encrypt192(m_roundKeys, ref state); break;
            case Mode.ENC_256: Encrypt256(m_roundKeys, ref state); break;
            default: throw new InvalidOperationException(nameof(AesEngine_Arm) + " not initialised");
            }
        }

        // AESE and AESD add the round key before SubBytes/ShiftRows (or their inverses), and MixColumns is separate,
        // so each full round is AESMC(AESE(s, k)) and the last round key is added after the final AESE. The round keys
        // are the same as for the x86 instructions (equivalent inverse cipher for decryption).

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector128<byte> DecryptRound(Vector128<byte> s, Vector128<byte> k) =>
            Aes.InverseMixColumns(Aes.Decrypt(s, k));

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector128<byte> EncryptRound(Vector128<byte> s, Vector128<byte> k) =>
            Aes.MixColumns(Aes.Encrypt(s, k));

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Decrypt128(Vector128<byte>[] roundKeys, ref Vector128<byte> state)
        {
            var bounds = roundKeys[10];
            var value = DecryptRound(state, roundKeys[0]);
            value = DecryptRound(value, roundKeys[1]);
            value = DecryptRound(value, roundKeys[2]);
            value = DecryptRound(value, roundKeys[3]);
            value = DecryptRound(value, roundKeys[4]);
            value = DecryptRound(value, roundKeys[5]);
            value = DecryptRound(value, roundKeys[6]);
            value = DecryptRound(value, roundKeys[7]);
            value = DecryptRound(value, roundKeys[8]);
            state = AdvSimd.Xor(Aes.Decrypt(value, roundKeys[9]), roundKeys[10]);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Decrypt192(Vector128<byte>[] roundKeys, ref Vector128<byte> state)
        {
            var bounds = roundKeys[12];
            var value = DecryptRound(state, roundKeys[0]);
            value = DecryptRound(value, roundKeys[1]);
            value = DecryptRound(value, roundKeys[2]);
            value = DecryptRound(value, roundKeys[3]);
            value = DecryptRound(value, roundKeys[4]);
            value = DecryptRound(value, roundKeys[5]);
            value = DecryptRound(value, roundKeys[6]);
            value = DecryptRound(value, roundKeys[7]);
            value = DecryptRound(value, roundKeys[8]);
            value = DecryptRound(value, roundKeys[9]);
            value = DecryptRound(value, roundKeys[10]);
            state = AdvSimd.Xor(Aes.Decrypt(value, roundKeys[11]), roundKeys[12]);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Decrypt256(Vector128<byte>[] roundKeys, ref Vector128<byte> state)
        {
            var bounds = roundKeys[14];
            var value = DecryptRound(state, roundKeys[0]);
            value = DecryptRound(value, roundKeys[1]);
            value = DecryptRound(value, roundKeys[2]);
            value = DecryptRound(value, roundKeys[3]);
            value = DecryptRound(value, roundKeys[4]);
            value = DecryptRound(value, roundKeys[5]);
            value = DecryptRound(value, roundKeys[6]);
            value = DecryptRound(value, roundKeys[7]);
            value = DecryptRound(value, roundKeys[8]);
            value = DecryptRound(value, roundKeys[9]);
            value = DecryptRound(value, roundKeys[10]);
            value = DecryptRound(value, roundKeys[11]);
            value = DecryptRound(value, roundKeys[12]);
            state = AdvSimd.Xor(Aes.Decrypt(value, roundKeys[13]), roundKeys[14]);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Encrypt128(Vector128<byte>[] roundKeys, ref Vector128<byte> state)
        {
            var bounds = roundKeys[10];
            var value = EncryptRound(state, roundKeys[0]);
            value = EncryptRound(value, roundKeys[1]);
            value = EncryptRound(value, roundKeys[2]);
            value = EncryptRound(value, roundKeys[3]);
            value = EncryptRound(value, roundKeys[4]);
            value = EncryptRound(value, roundKeys[5]);
            value = EncryptRound(value, roundKeys[6]);
            value = EncryptRound(value, roundKeys[7]);
            value = EncryptRound(value, roundKeys[8]);
            state = AdvSimd.Xor(Aes.Encrypt(value, roundKeys[9]), roundKeys[10]);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Encrypt192(Vector128<byte>[] roundKeys, ref Vector128<byte> state)
        {
            var bounds = roundKeys[12];
            var value = EncryptRound(state, roundKeys[0]);
            value = EncryptRound(value, roundKeys[1]);
            value = EncryptRound(value, roundKeys[2]);
            value = EncryptRound(value, roundKeys[3]);
            value = EncryptRound(value, roundKeys[4]);
            value = EncryptRound(value, roundKeys[5]);
            value = EncryptRound(value, roundKeys[6]);
            value = EncryptRound(value, roundKeys[7]);
            value = EncryptRound(value, roundKeys[8]);
            value = EncryptRound(value, roundKeys[9]);
            value = EncryptRound(value, roundKeys[10]);
            state = AdvSimd.Xor(Aes.Encrypt(value, roundKeys[11]), roundKeys[12]);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Encrypt256(Vector128<byte>[] roundKeys, ref Vector128<byte> state)
        {
            var bounds = roundKeys[14];
            var value = EncryptRound(state, roundKeys[0]);
            value = EncryptRound(value, roundKeys[1]);
            value = EncryptRound(value, roundKeys[2]);
            value = EncryptRound(value, roundKeys[3]);
            value = EncryptRound(value, roundKeys[4]);
            value = EncryptRound(value, roundKeys[5]);
            value = EncryptRound(value, roundKeys[6]);
            value = EncryptRound(value, roundKeys[7]);
            value = EncryptRound(value, roundKeys[8]);
            value = EncryptRound(value, roundKeys[9]);
            value = EncryptRound(value, roundKeys[10]);
            value = EncryptRound(value, roundKeys[11]);
            value = EncryptRound(value, roundKeys[12]);
            state = AdvSimd.Xor(Aes.Encrypt(value, roundKeys[13]), roundKeys[14]);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector128<byte> Load128(ReadOnlySpan<byte> t)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPackedLittleEndian)
                return MemoryMarshal.Read<Vector128<byte>>(t);

            return Vector128.Create(
                BinaryPrimitives.ReadUInt64LittleEndian(t[..8]),
                BinaryPrimitives.ReadUInt64LittleEndian(t[8..])
            ).AsByte();
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void Store128(Vector128<byte> s, Span<byte> t)
        {
            if (Org.BouncyCastle.Runtime.Intrinsics.Vector.IsPackedLittleEndian)
            {
#if NET8_0_OR_GREATER
                MemoryMarshal.Write(t, in s);
#else
                MemoryMarshal.Write(t, ref s);
#endif
                return;
            }

            var u = s.AsUInt64();
            BinaryPrimitives.WriteUInt64LittleEndian(t[..8], u.GetElement(0));
            BinaryPrimitives.WriteUInt64LittleEndian(t[8..], u.GetElement(1));
        }
    }
}
#endif
