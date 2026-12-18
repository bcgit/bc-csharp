using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Crypto.Engines
{
    /// <summary>The ARIA block cipher specified in RFC 5794.</summary>
    /// <remarks>
    /// ARIA is a 128-bit block cipher with 128-, 192-, and 256-bit keys.
    /// </remarks>
    // TODO[api] Make sealed and remove protected modifiers
    public class AriaEngine
        : IBlockCipher
    {
        private static readonly byte[][] C = {
            Hex.DecodeStrict("517cc1b727220a94fe13abe8fa9a6ee0"),
            Hex.DecodeStrict("6db14acc9e21c820ff28b1d5ef5de2b0"),
            Hex.DecodeStrict("db92371d2126e9700324977504e8c90e"),
        };

        private static readonly byte[] SB1_sbox = {
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
            0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
            0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
            0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
            0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
            0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
            0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
            0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
            0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
            0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
            0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
            0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
            0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
            0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
            0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
            0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
        };

        private static readonly byte[] SB2_sbox = {
            0xe2, 0x4e, 0x54, 0xfc, 0x94, 0xc2, 0x4a, 0xcc, 0x62, 0x0d, 0x6a, 0x46, 0x3c, 0x4d, 0x8b, 0xd1,
            0x5e, 0xfa, 0x64, 0xcb, 0xb4, 0x97, 0xbe, 0x2b, 0xbc, 0x77, 0x2e, 0x03, 0xd3, 0x19, 0x59, 0xc1,
            0x1d, 0x06, 0x41, 0x6b, 0x55, 0xf0, 0x99, 0x69, 0xea, 0x9c, 0x18, 0xae, 0x63, 0xdf, 0xe7, 0xbb,
            0x00, 0x73, 0x66, 0xfb, 0x96, 0x4c, 0x85, 0xe4, 0x3a, 0x09, 0x45, 0xaa, 0x0f, 0xee, 0x10, 0xeb,
            0x2d, 0x7f, 0xf4, 0x29, 0xac, 0xcf, 0xad, 0x91, 0x8d, 0x78, 0xc8, 0x95, 0xf9, 0x2f, 0xce, 0xcd,
            0x08, 0x7a, 0x88, 0x38, 0x5c, 0x83, 0x2a, 0x28, 0x47, 0xdb, 0xb8, 0xc7, 0x93, 0xa4, 0x12, 0x53,
            0xff, 0x87, 0x0e, 0x31, 0x36, 0x21, 0x58, 0x48, 0x01, 0x8e, 0x37, 0x74, 0x32, 0xca, 0xe9, 0xb1,
            0xb7, 0xab, 0x0c, 0xd7, 0xc4, 0x56, 0x42, 0x26, 0x07, 0x98, 0x60, 0xd9, 0xb6, 0xb9, 0x11, 0x40,
            0xec, 0x20, 0x8c, 0xbd, 0xa0, 0xc9, 0x84, 0x04, 0x49, 0x23, 0xf1, 0x4f, 0x50, 0x1f, 0x13, 0xdc,
            0xd8, 0xc0, 0x9e, 0x57, 0xe3, 0xc3, 0x7b, 0x65, 0x3b, 0x02, 0x8f, 0x3e, 0xe8, 0x25, 0x92, 0xe5,
            0x15, 0xdd, 0xfd, 0x17, 0xa9, 0xbf, 0xd4, 0x9a, 0x7e, 0xc5, 0x39, 0x67, 0xfe, 0x76, 0x9d, 0x43,
            0xa7, 0xe1, 0xd0, 0xf5, 0x68, 0xf2, 0x1b, 0x34, 0x70, 0x05, 0xa3, 0x8a, 0xd5, 0x79, 0x86, 0xa8,
            0x30, 0xc6, 0x51, 0x4b, 0x1e, 0xa6, 0x27, 0xf6, 0x35, 0xd2, 0x6e, 0x24, 0x16, 0x82, 0x5f, 0xda,
            0xe6, 0x75, 0xa2, 0xef, 0x2c, 0xb2, 0x1c, 0x9f, 0x5d, 0x6f, 0x80, 0x0a, 0x72, 0x44, 0x9b, 0x6c,
            0x90, 0x0b, 0x5b, 0x33, 0x7d, 0x5a, 0x52, 0xf3, 0x61, 0xa1, 0xf7, 0xb0, 0xd6, 0x3f, 0x7c, 0x6d,
            0xed, 0x14, 0xe0, 0xa5, 0x3d, 0x22, 0xb3, 0xf8, 0x89, 0xde, 0x71, 0x1a, 0xaf, 0xba, 0xb5, 0x81,
        };

        private static readonly byte[] SB3_sbox = {
            0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
            0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
            0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
            0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
            0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
            0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
            0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
            0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
            0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
            0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
            0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
            0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
            0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
            0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
            0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
            0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
        };

        private static readonly byte[] SB4_sbox = {
            0x30, 0x68, 0x99, 0x1b, 0x87, 0xb9, 0x21, 0x78, 0x50, 0x39, 0xdb, 0xe1, 0x72, 0x09, 0x62, 0x3c,
            0x3e, 0x7e, 0x5e, 0x8e, 0xf1, 0xa0, 0xcc, 0xa3, 0x2a, 0x1d, 0xfb, 0xb6, 0xd6, 0x20, 0xc4, 0x8d,
            0x81, 0x65, 0xf5, 0x89, 0xcb, 0x9d, 0x77, 0xc6, 0x57, 0x43, 0x56, 0x17, 0xd4, 0x40, 0x1a, 0x4d,
            0xc0, 0x63, 0x6c, 0xe3, 0xb7, 0xc8, 0x64, 0x6a, 0x53, 0xaa, 0x38, 0x98, 0x0c, 0xf4, 0x9b, 0xed,
            0x7f, 0x22, 0x76, 0xaf, 0xdd, 0x3a, 0x0b, 0x58, 0x67, 0x88, 0x06, 0xc3, 0x35, 0x0d, 0x01, 0x8b,
            0x8c, 0xc2, 0xe6, 0x5f, 0x02, 0x24, 0x75, 0x93, 0x66, 0x1e, 0xe5, 0xe2, 0x54, 0xd8, 0x10, 0xce,
            0x7a, 0xe8, 0x08, 0x2c, 0x12, 0x97, 0x32, 0xab, 0xb4, 0x27, 0x0a, 0x23, 0xdf, 0xef, 0xca, 0xd9,
            0xb8, 0xfa, 0xdc, 0x31, 0x6b, 0xd1, 0xad, 0x19, 0x49, 0xbd, 0x51, 0x96, 0xee, 0xe4, 0xa8, 0x41,
            0xda, 0xff, 0xcd, 0x55, 0x86, 0x36, 0xbe, 0x61, 0x52, 0xf8, 0xbb, 0x0e, 0x82, 0x48, 0x69, 0x9a,
            0xe0, 0x47, 0x9e, 0x5c, 0x04, 0x4b, 0x34, 0x15, 0x79, 0x26, 0xa7, 0xde, 0x29, 0xae, 0x92, 0xd7,
            0x84, 0xe9, 0xd2, 0xba, 0x5d, 0xf3, 0xc5, 0xb0, 0xbf, 0xa4, 0x3b, 0x71, 0x44, 0x46, 0x2b, 0xfc,
            0xeb, 0x6f, 0xd5, 0xf6, 0x14, 0xfe, 0x7c, 0x70, 0x5a, 0x7d, 0xfd, 0x2f, 0x18, 0x83, 0x16, 0xa5,
            0x91, 0x1f, 0x05, 0x95, 0x74, 0xa9, 0xc1, 0x5b, 0x4a, 0x85, 0x6d, 0x13, 0x07, 0x4f, 0x4e, 0x45,
            0xb2, 0x0f, 0xc9, 0x1c, 0xa6, 0xbc, 0xec, 0x73, 0x90, 0x7b, 0xcf, 0x59, 0x8f, 0xa1, 0xf9, 0x2d,
            0xf2, 0xb1, 0x00, 0x94, 0x37, 0x9f, 0xd0, 0x2e, 0x9c, 0x6e, 0x28, 0x3f, 0x80, 0xf0, 0x3d, 0xd3,
            0x25, 0x8a, 0xb5, 0xe7, 0x42, 0xb3, 0xc7, 0xea, 0xf7, 0x4c, 0x11, 0x33, 0x03, 0xa2, 0xac, 0x60,
        };

        /// <summary>The <c>BlockSize</c> constant, with the value <c>16</c>.</summary>
        protected const int BlockSize = 16;

        private byte[][] m_roundKeys;

        /// <inheritdoc/>
        public virtual void Init(bool forEncryption, ICipherParameters parameters)
        {
            if (!(parameters is KeyParameter keyParameter))
            {
                var message = "invalid parameter passed to ARIA init - " + Platform.GetTypeName(parameters);
                throw new ArgumentException(message, nameof(parameters));
            }

            byte[] K = keyParameter.GetKey();
            try
            {
                m_roundKeys = KeySchedule(forEncryption, K);
            }
            finally
            {
                Arrays.ZeroMemory(K);
            }
        }

        /// <inheritdoc/>
        public virtual string AlgorithmName => "ARIA";

        /// <inheritdoc/>
        public virtual int GetBlockSize() => BlockSize;

        /// <inheritdoc/>
        public virtual int ProcessBlock(byte[] input, int inOff, byte[] output, int outOff)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            return ProcessBlock(input.AsSpan(inOff), output.AsSpan(outOff));
#else
            if (m_roundKeys == null)
                throw new InvalidOperationException("ARIA engine not initialised");

            Check.DataLength(input, inOff, BlockSize, "input buffer too short");
            Check.OutputLength(output, outOff, BlockSize, "output buffer too short");

            byte[] z = new byte[BlockSize];
            Array.Copy(input, inOff, z, 0, BlockSize);

            int i = 0, rounds = m_roundKeys.Length - 3;
            while (i < rounds)
            {
                FO(z, m_roundKeys[i++]);
                FE(z, m_roundKeys[i++]);
            }

            FO(z, m_roundKeys[i++]);
            Xor(z, m_roundKeys[i++]);
            SL2(z);
            Xor(z, m_roundKeys[i]);

            Array.Copy(z, 0, output, outOff, BlockSize);

            return BlockSize;
#endif
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <inheritdoc/>
        public virtual int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            if (m_roundKeys == null)
                throw new InvalidOperationException("ARIA engine not initialised");

            Check.DataLength(input, BlockSize, "input buffer too short");
            Check.OutputLength(output, BlockSize, "output buffer too short");

            byte[] z = new byte[BlockSize];
            input[..BlockSize].CopyTo(z);

            int i = 0, rounds = m_roundKeys.Length - 3;
            while (i < rounds)
            {
                FO(z, m_roundKeys[i++]);
                FE(z, m_roundKeys[i++]);
            }

            FO(z, m_roundKeys[i++]);
            Xor(z, m_roundKeys[i++]);
            SL2(z);
            Xor(z, m_roundKeys[i]);

            z.CopyTo(output);

            return BlockSize;
        }
#endif

        /// <summary>Apply the diffusion layer A to a 16-byte block, in place.</summary>
        /// <param name="z">The block.</param>
        protected static void A(byte[] z)
        {
            // 48 XORs, depth 4: bit-plane 0 of the ARIA diffusion SLP from
            // https://github.com/verifyhash/cipher-linear-xor-circuits (doi:10.5281/zenodo.25088654).
            // Ordered to limit register pressure on x64, which cannot hold all 16 inputs at once: each input is
            // loaded at its first use, and z[j] is written once its output is ready and input j has been loaded.
            _ = z[15]; // a single bounds check covers every access
            int x0 = z[0];
            int x11 = z[11];
            int t0 = x0 ^ x11;
            int x5 = z[5];
            int t7 = x5 ^ t0;
            int x4 = z[4];
            int x9 = z[9];
            int t2 = x4 ^ x9;
            int x14 = z[14];
            int t8 = x14 ^ t2;
            int x3 = z[3];
            int t17 = x3 ^ t8;
            int t19 = t7 ^ t17;
            z[14] = (byte)t19;
            int t15 = x14 ^ t7;
            int x2 = z[2];
            int x12 = z[12];
            int t3 = x2 ^ x12;
            int x7 = z[7];
            int t6 = x7 ^ t3;
            int t11 = x9 ^ t6;
            int t18 = t6 ^ t17;
            z[11] = (byte)t18;
            int x1 = z[1];
            int x6 = z[6];
            int t5 = x1 ^ x6;
            int t10 = x11 ^ t5;
            int t40 = x12 ^ t5;
            int t41 = t15 ^ t40;
            z[9] = (byte)t41;
            int t20 = x12 ^ t10;
            int t12 = t10 ^ t11;
            z[12] = (byte)t12;
            int x10 = z[10];
            int x15 = z[15];
            int t9 = x10 ^ x15;
            int t34 = x1 ^ t9;
            int t35 = t17 ^ t34;
            z[5] = (byte)t35;
            int t16 = x4 ^ t9;
            int x8 = z[8];
            int t25 = x5 ^ x8;
            int t23 = x2 ^ x15;
            int t42 = x5 ^ t23;
            int t32 = x8 ^ t23;
            int t33 = t15 ^ t32;
            z[4] = (byte)t33;
            int t46 = x2 ^ t25;
            int t28 = x15 ^ t25;
            int t29 = t11 ^ t28;
            z[1] = (byte)t29;
            int t27 = x1 ^ t16;
            int t21 = t16 ^ t20;
            z[2] = (byte)t21;
            int t47 = t27 ^ t46;
            z[15] = (byte)t47;
            int x13 = z[13];
            int t1 = x3 ^ x13;
            int t4 = x8 ^ t1;
            int t24 = x7 ^ x10;
            int t30 = x13 ^ t24;
            int t31 = t15 ^ t30;
            z[3] = (byte)t31;
            int t22 = t4 ^ t20;
            z[7] = (byte)t22;
            int t26 = x0 ^ x13;
            int t38 = x7 ^ t26;
            int t39 = t27 ^ t38;
            z[8] = (byte)t39;
            int t36 = x10 ^ t26;
            int t37 = t11 ^ t36;
            z[6] = (byte)t37;
            int t13 = x6 ^ t4;
            int t43 = t13 ^ t42;
            z[10] = (byte)t43;
            int t44 = x0 ^ t24;
            int t45 = t13 ^ t44;
            z[13] = (byte)t45;
            int t14 = t8 ^ t13;
            z[0] = (byte)t14;
        }

        /// <summary>Apply the even round function FE to a block.</summary>
        /// <param name="D">The block, which is updated in place.</param>
        /// <param name="RK">The round key.</param>
        protected static void FE(byte[] D, byte[] RK)
        {
            // Xor(D, RK), SL2(D), A(D), with the key and S-box applied to each input as A loads it
            _ = D[15]; // a single bounds check covers every access
            _ = RK[15];
            int x0 = SB3_sbox[D[0] ^ RK[0]];
            int x11 = SB2_sbox[D[11] ^ RK[11]];
            int t0 = x0 ^ x11;
            int x5 = SB4_sbox[D[5] ^ RK[5]];
            int t7 = x5 ^ t0;
            int x4 = SB3_sbox[D[4] ^ RK[4]];
            int x9 = SB4_sbox[D[9] ^ RK[9]];
            int t2 = x4 ^ x9;
            int x14 = SB1_sbox[D[14] ^ RK[14]];
            int t8 = x14 ^ t2;
            int x3 = SB2_sbox[D[3] ^ RK[3]];
            int t17 = x3 ^ t8;
            int t19 = t7 ^ t17;
            D[14] = (byte)t19;
            int t15 = x14 ^ t7;
            int x2 = SB1_sbox[D[2] ^ RK[2]];
            int x12 = SB3_sbox[D[12] ^ RK[12]];
            int t3 = x2 ^ x12;
            int x7 = SB2_sbox[D[7] ^ RK[7]];
            int t6 = x7 ^ t3;
            int t11 = x9 ^ t6;
            int t18 = t6 ^ t17;
            D[11] = (byte)t18;
            int x1 = SB4_sbox[D[1] ^ RK[1]];
            int x6 = SB1_sbox[D[6] ^ RK[6]];
            int t5 = x1 ^ x6;
            int t10 = x11 ^ t5;
            int t40 = x12 ^ t5;
            int t41 = t15 ^ t40;
            D[9] = (byte)t41;
            int t20 = x12 ^ t10;
            int t12 = t10 ^ t11;
            D[12] = (byte)t12;
            int x10 = SB1_sbox[D[10] ^ RK[10]];
            int x15 = SB2_sbox[D[15] ^ RK[15]];
            int t9 = x10 ^ x15;
            int t34 = x1 ^ t9;
            int t35 = t17 ^ t34;
            D[5] = (byte)t35;
            int t16 = x4 ^ t9;
            int x8 = SB3_sbox[D[8] ^ RK[8]];
            int t25 = x5 ^ x8;
            int t23 = x2 ^ x15;
            int t42 = x5 ^ t23;
            int t32 = x8 ^ t23;
            int t33 = t15 ^ t32;
            D[4] = (byte)t33;
            int t46 = x2 ^ t25;
            int t28 = x15 ^ t25;
            int t29 = t11 ^ t28;
            D[1] = (byte)t29;
            int t27 = x1 ^ t16;
            int t21 = t16 ^ t20;
            D[2] = (byte)t21;
            int t47 = t27 ^ t46;
            D[15] = (byte)t47;
            int x13 = SB4_sbox[D[13] ^ RK[13]];
            int t1 = x3 ^ x13;
            int t4 = x8 ^ t1;
            int t24 = x7 ^ x10;
            int t30 = x13 ^ t24;
            int t31 = t15 ^ t30;
            D[3] = (byte)t31;
            int t22 = t4 ^ t20;
            D[7] = (byte)t22;
            int t26 = x0 ^ x13;
            int t38 = x7 ^ t26;
            int t39 = t27 ^ t38;
            D[8] = (byte)t39;
            int t36 = x10 ^ t26;
            int t37 = t11 ^ t36;
            D[6] = (byte)t37;
            int t13 = x6 ^ t4;
            int t43 = t13 ^ t42;
            D[10] = (byte)t43;
            int t44 = x0 ^ t24;
            int t45 = t13 ^ t44;
            D[13] = (byte)t45;
            int t14 = t8 ^ t13;
            D[0] = (byte)t14;
        }

        /// <summary>Apply the odd round function FO to a block.</summary>
        /// <param name="D">The block, which is updated in place.</param>
        /// <param name="RK">The round key.</param>
        protected static void FO(byte[] D, byte[] RK)
        {
            // Xor(D, RK), SL1(D), A(D), with the key and S-box applied to each input as A loads it
            _ = D[15]; // a single bounds check covers every access
            _ = RK[15];
            int x0 = SB1_sbox[D[0] ^ RK[0]];
            int x11 = SB4_sbox[D[11] ^ RK[11]];
            int t0 = x0 ^ x11;
            int x5 = SB2_sbox[D[5] ^ RK[5]];
            int t7 = x5 ^ t0;
            int x4 = SB1_sbox[D[4] ^ RK[4]];
            int x9 = SB2_sbox[D[9] ^ RK[9]];
            int t2 = x4 ^ x9;
            int x14 = SB3_sbox[D[14] ^ RK[14]];
            int t8 = x14 ^ t2;
            int x3 = SB4_sbox[D[3] ^ RK[3]];
            int t17 = x3 ^ t8;
            int t19 = t7 ^ t17;
            D[14] = (byte)t19;
            int t15 = x14 ^ t7;
            int x2 = SB3_sbox[D[2] ^ RK[2]];
            int x12 = SB1_sbox[D[12] ^ RK[12]];
            int t3 = x2 ^ x12;
            int x7 = SB4_sbox[D[7] ^ RK[7]];
            int t6 = x7 ^ t3;
            int t11 = x9 ^ t6;
            int t18 = t6 ^ t17;
            D[11] = (byte)t18;
            int x1 = SB2_sbox[D[1] ^ RK[1]];
            int x6 = SB3_sbox[D[6] ^ RK[6]];
            int t5 = x1 ^ x6;
            int t10 = x11 ^ t5;
            int t40 = x12 ^ t5;
            int t41 = t15 ^ t40;
            D[9] = (byte)t41;
            int t20 = x12 ^ t10;
            int t12 = t10 ^ t11;
            D[12] = (byte)t12;
            int x10 = SB3_sbox[D[10] ^ RK[10]];
            int x15 = SB4_sbox[D[15] ^ RK[15]];
            int t9 = x10 ^ x15;
            int t34 = x1 ^ t9;
            int t35 = t17 ^ t34;
            D[5] = (byte)t35;
            int t16 = x4 ^ t9;
            int x8 = SB1_sbox[D[8] ^ RK[8]];
            int t25 = x5 ^ x8;
            int t23 = x2 ^ x15;
            int t42 = x5 ^ t23;
            int t32 = x8 ^ t23;
            int t33 = t15 ^ t32;
            D[4] = (byte)t33;
            int t46 = x2 ^ t25;
            int t28 = x15 ^ t25;
            int t29 = t11 ^ t28;
            D[1] = (byte)t29;
            int t27 = x1 ^ t16;
            int t21 = t16 ^ t20;
            D[2] = (byte)t21;
            int t47 = t27 ^ t46;
            D[15] = (byte)t47;
            int x13 = SB2_sbox[D[13] ^ RK[13]];
            int t1 = x3 ^ x13;
            int t4 = x8 ^ t1;
            int t24 = x7 ^ x10;
            int t30 = x13 ^ t24;
            int t31 = t15 ^ t30;
            D[3] = (byte)t31;
            int t22 = t4 ^ t20;
            D[7] = (byte)t22;
            int t26 = x0 ^ x13;
            int t38 = x7 ^ t26;
            int t39 = t27 ^ t38;
            D[8] = (byte)t39;
            int t36 = x10 ^ t26;
            int t37 = t11 ^ t36;
            D[6] = (byte)t37;
            int t13 = x6 ^ t4;
            int t43 = t13 ^ t42;
            D[10] = (byte)t43;
            int t44 = x0 ^ t24;
            int t45 = t13 ^ t44;
            D[13] = (byte)t45;
            int t14 = t8 ^ t13;
            D[0] = (byte)t14;
        }

        /// <summary>Compute the round keys.</summary>
        /// <param name="forEncryption">
        /// true to compute the encryption round keys, false for the decryption round keys.
        /// </param>
        /// <param name="K">The master key.</param>
        /// <returns>The round keys.</returns>
        // TODO[api] Make private and take a KeyParameter instead
        protected static byte[][] KeySchedule(bool forEncryption, byte[] K)
        {
            int keyLen = K.Length;
            if (keyLen < 16 || keyLen > 32 || (keyLen & 7) != 0)
                throw new ArgumentException("Key length not 128/192/256 bits.");

            int keyLenIdx = (keyLen >> 3) - 2;

            byte[] CK1 = C[keyLenIdx];
            byte[] CK2 = C[(keyLenIdx + 1) % 3];
            byte[] CK3 = C[(keyLenIdx + 2) % 3];

            byte[] W0 = new byte[16];
            byte[] W1 = new byte[16];
            byte[] W2 = new byte[16];
            byte[] W3 = new byte[16];

            // KL
            Array.Copy(K, 0, W0, 0, 16);

            Array.Copy(W0, 0, W1, 0, 16);
            FO(W1, CK1);
            // KR
            Bytes.XorTo(keyLen - 16, K, 16, W1, 0);

            Array.Copy(W1, 0, W2, 0, 16);
            FE(W2, CK2);
            Xor(W2, W0);

            Array.Copy(W2, 0, W3, 0, 16);
            FO(W3, CK3);
            Xor(W3, W1);

            int numRounds = 12 + (keyLenIdx * 2);
            byte[][] rks = new byte[numRounds + 1][];

            rks[0] = KeyScheduleRound(W0, W1, 19);
            rks[1] = KeyScheduleRound(W1, W2, 19);
            rks[2] = KeyScheduleRound(W2, W3, 19);
            rks[3] = KeyScheduleRound(W3, W0, 19);

            rks[4] = KeyScheduleRound(W0, W1, 31);
            rks[5] = KeyScheduleRound(W1, W2, 31);
            rks[6] = KeyScheduleRound(W2, W3, 31);
            rks[7] = KeyScheduleRound(W3, W0, 31);

            rks[8] = KeyScheduleRound(W0, W1, 67);
            rks[9] = KeyScheduleRound(W1, W2, 67);
            rks[10] = KeyScheduleRound(W2, W3, 67);
            rks[11] = KeyScheduleRound(W3, W0, 67);

            rks[12] = KeyScheduleRound(W0, W1, 97);
            if (numRounds > 12)
            {
                rks[13] = KeyScheduleRound(W1, W2, 97);
                rks[14] = KeyScheduleRound(W2, W3, 97);
                if (numRounds > 14)
                {
                    rks[15] = KeyScheduleRound(W3, W0, 97);

                    rks[16] = KeyScheduleRound(W0, W1, 109);
                }
            }

            if (!forEncryption)
            {
                ReverseKeys(rks);

                for (int i = 1; i < numRounds; ++i)
                {
                    A(rks[i]);
                }
            }

            return rks;
        }

        /// <summary>Compute one round of the key schedule.</summary>
        /// <param name="w">The working value for this round.</param>
        /// <param name="wr">The working value to rotate and mix in.</param>
        /// <param name="n">The rotation, in bits.</param>
        /// <returns>The result of the round.</returns>
        protected static byte[] KeyScheduleRound(byte[] w, byte[] wr, int n)
        {
            byte[] rk = new byte[16];

            int off = n >> 3, right = n & 7, left = 8 - right;

            int hi = wr[15 - off];
            for (int to = 0; to < 16; ++to)
            {
                int lo = wr[(to - off) & 0xF];
                int b = (hi << left | lo >> right) ^ w[to];
                rk[to] = (byte)b;
                hi = lo;
            }

            return rk;
        }

        /// <summary>
        /// Reverse the order of the round keys, in place. (The caller applies the diffusion layer A to the middle
        /// keys.)
        /// </summary>
        /// <param name="keys">The round keys, which are updated in place.</param>
        protected static void ReverseKeys(byte[][] keys) => Array.Reverse(keys);

        /// <summary>Substitute a byte using one of the ARIA S-boxes.</summary>
        /// <param name="x">The byte to substitute.</param>
        /// <returns>The substituted byte.</returns>
        protected static byte SB1(byte x) => SB1_sbox[x & 0xFF];

        /// <summary>Substitute a byte using one of the ARIA S-boxes.</summary>
        /// <param name="x">The byte to substitute.</param>
        /// <returns>The substituted byte.</returns>
        protected static byte SB2(byte x) => SB2_sbox[x & 0xFF];

        /// <summary>Substitute a byte using one of the ARIA S-boxes.</summary>
        /// <param name="x">The byte to substitute.</param>
        /// <returns>The substituted byte.</returns>
        protected static byte SB3(byte x) => SB3_sbox[x & 0xFF];

        /// <summary>Substitute a byte using one of the ARIA S-boxes.</summary>
        /// <param name="x">The byte to substitute.</param>
        /// <returns>The substituted byte.</returns>
        protected static byte SB4(byte x) => SB4_sbox[x & 0xFF];

        /// <summary>Apply a substitution layer to a block, in place.</summary>
        /// <param name="z">The block.</param>
        protected static void SL1(byte[] z)
        {
            z[0] = SB1(z[0]);
            z[1] = SB2(z[1]);
            z[2] = SB3(z[2]);
            z[3] = SB4(z[3]);
            z[4] = SB1(z[4]);
            z[5] = SB2(z[5]);
            z[6] = SB3(z[6]);
            z[7] = SB4(z[7]);
            z[8] = SB1(z[8]);
            z[9] = SB2(z[9]);
            z[10] = SB3(z[10]);
            z[11] = SB4(z[11]);
            z[12] = SB1(z[12]);
            z[13] = SB2(z[13]);
            z[14] = SB3(z[14]);
            z[15] = SB4(z[15]);
        }

        /// <summary>Apply a substitution layer to a block, in place.</summary>
        /// <param name="z">The block.</param>
        protected static void SL2(byte[] z)
        {
            z[0] = SB3(z[0]);
            z[1] = SB4(z[1]);
            z[2] = SB1(z[2]);
            z[3] = SB2(z[3]);
            z[4] = SB3(z[4]);
            z[5] = SB4(z[5]);
            z[6] = SB1(z[6]);
            z[7] = SB2(z[7]);
            z[8] = SB3(z[8]);
            z[9] = SB4(z[9]);
            z[10] = SB1(z[10]);
            z[11] = SB2(z[11]);
            z[12] = SB3(z[12]);
            z[13] = SB4(z[13]);
            z[14] = SB1(z[14]);
            z[15] = SB2(z[15]);
        }

        /// <summary>Exclusive-or one block into another.</summary>
        /// <param name="z">The block that is updated.</param>
        /// <param name="x">The block to exclusive-or in.</param>
        protected static void Xor(byte[] z, byte[] x) => Bytes.XorTo(16, x, z);
    }
}
