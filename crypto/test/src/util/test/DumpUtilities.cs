using System;
using System.Text;

namespace Org.BouncyCastle.Utilities.Test
{
    public static class DumpUtilities
    {
        /**
         * Return a formatted hex dump of the given byte array.
         * @param array byte array
         */
        public static string HexDump(byte[] array) => HexDump(0, array);

        /**
         * Return a formatted hex dump of the given byte array.
         * If startIndent is non-zero, the dump is shifted right by startIndent octets.
         * @param startIndent shift the octet stream between by a number of bytes
         * @param array byte array
         */
        public static string HexDump(int startIndent, byte[] array)
        {
            if (startIndent < 0)
                throw new ArgumentException("Must be a positive number", nameof(startIndent));

            if (array == null)
                return "<null>";

            // The first startIndent positions are blank, shifting the bytes right
            int count = startIndent + array.Length;

            StringBuilder output = new StringBuilder();
            for (int row = 0; row < count; row += 16)
            {
                output.Append(row.ToString("x8")).Append(' ');

                int rowEnd = System.Math.Min(row + 16, count);
                for (int i = row; i < rowEnd; ++i)
                {
                    if (i == row + 8)
                    {
                        output.Append(' ');
                    }

                    output.Append(' ').Append(i < startIndent ? "  " : HexPairs[array[i - startIndent]]);
                }
                output.AppendLine();
            }
            return output.ToString();
        }

        private static readonly string[] HexPairs = CreateHexPairs();

        private static string[] CreateHexPairs()
        {
            string[] hexPairs = new string[256];
            for (int i = 0; i < 256; ++i)
            {
                hexPairs[i] = i.ToString("x2");
            }
            return hexPairs;
        }
    }
}
