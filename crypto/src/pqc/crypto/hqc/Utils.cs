using System.Diagnostics;

using Org.BouncyCastle.Crypto.Utilities;

namespace Org.BouncyCastle.Pqc.Crypto.Hqc
{
    internal static class Utils
    {
        internal static void FromUInt64ArrayToByteArray(byte[] output, int outOff, int outLen, ArenaSlice<ulong> input)
        {
            Debug.Assert(outLen <= input.Length << 3);

            int nsLen = outLen >> 3;
            Pack.UInt64_To_LE(input.Array, input.Offset, nsLen, output, outOff);

            int partial = outLen & 7;
            if (partial != 0)
            {
                Pack.UInt64_To_LE_Low(input[nsLen], output, outOff + outLen - partial, partial);
            }
        }

        internal static void FromByteArrayToUInt64Array(ArenaSlice<ulong> output, byte[] input, int inOff, int inLen)
        {
            Debug.Assert(inLen <= output.Length << 3);

            int nsLen = inLen >> 3;
            Pack.LE_To_UInt64(input, inOff, output.Array, output.Offset, nsLen);

            int partial = inLen & 7;
            if (partial != 0)
            {
                output[nsLen] = Pack.LE_To_UInt64_Low(input, inOff + inLen - partial, partial);
            }
        }

        internal static void FromUInt64ArrayToByte32Array(ArenaSlice<int> output, ArenaSlice<ulong> input)
        {
            Debug.Assert(output.Length >= input.Length * 2);

            for (int i = 0; i != input.Length; i++)
            {
                output[2 * i] = (int)input[i];
                output[2 * i + 1] = (int)(input[i] >> 32);
            }
        }

        internal static int GetByteSizeFromBitSize(int size) => (size + 7) / 8;

        internal static int GetByte64SizeFromBitSize(int size) => (size + 63) / 64;

        internal static int ToUnsigned16Bits(int a) => a & 0xFFFF;
    }
}
