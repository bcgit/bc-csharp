using System;
using System.Text;

using NUnit.Framework;

using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Test;

namespace Org.BouncyCastle.Bcpg.Tests
{
    public abstract class AbstractPacketTest
    {
        public static void IsEncodingEqual(byte[] first, byte[] second) =>
            IsEncodingEqual(message: null, first, second);

        public static void IsEncodingEqual(string message, byte[] first, byte[] second)
        {
            if (Arrays.AreEqual(first, second))
                return;

            StringBuilder sb = new StringBuilder();
            if (message != null)
            {
                sb.AppendLine(message);
            }
            sb.AppendLine("Expected: ").AppendLine(DumpUtilities.HexDump(first));
            sb.AppendLine("Got: ").Append(DumpUtilities.HexDump(second));
            Assert.Fail(sb.ToString());
        }

        public static void IsEncodingEqual(ContainedPacket first, ContainedPacket second) =>
            IsEncodingEqual(message: null, first, second);

        public static void IsEncodingEqual(string message, ContainedPacket first, ContainedPacket second)
        {
            if (first != second)
            {
                IsEncodingEqual(message, first.GetEncoded(), second.GetEncoded());
            }
        }

        public static void IsFalse(bool value) => IsFalse("Value is not false.", value);

        public static void IsFalse(string message, bool value) => Assert.False(value, message);

        public static void IsNotNull(object value) => IsNotNull("Value is null.", value);

        public static void IsNotNull(string message, object value) => Assert.NotNull(value, message);

        public static void IsNull(object value) => IsNull("Value is not null.", value);

        public static void IsNull(string message, object value) => Assert.Null(value, message);

        public static void IsTrue(bool value) => IsTrue("Value is not true.", value);

        public static void IsTrue(string message, bool value) => Assert.True(value, message);
    }
}
