using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Parameters
{
    /// <summary>Parameters for DES, holding the key.</summary>
    public class DesParameters
        : KeyParameter
    {
        /// <summary>Create a new <see cref="DesParameters"/>.</summary>
        /// <param name="key">The key.</param>
        public DesParameters(
            byte[] key)
            : base(key)
        {
            if (IsWeakKey(key))
                throw new ArgumentException("attempt to create weak DES key");
        }

        /// <summary>Create a new <see cref="DesParameters"/>.</summary>
        /// <param name="key">The key.</param>
        /// <param name="keyOff">The key off.</param>
        /// <param name="keyLen">The key len.</param>
        public DesParameters(
            byte[] key,
            int keyOff,
            int keyLen)
            : base(key, keyOff, keyLen)
        {
            if (IsWeakKey(key, keyOff))
                throw new ArgumentException("attempt to create weak DES key");
        }

        /*
        * DES Key Length in bytes.
        */
        public const int DesKeyLength = 8;

        /*
        * Table of weak and semi-weak keys taken from Schneier pp281
        */
        private const int N_DES_WEAK_KEYS = 16;

        private static readonly byte[] DES_weak_keys =
        {
            /* weak keys */
            (byte)0x01,(byte)0x01,(byte)0x01,(byte)0x01, (byte)0x01,(byte)0x01,(byte)0x01,(byte)0x01,
            (byte)0x1f,(byte)0x1f,(byte)0x1f,(byte)0x1f, (byte)0x0e,(byte)0x0e,(byte)0x0e,(byte)0x0e,
            (byte)0xe0,(byte)0xe0,(byte)0xe0,(byte)0xe0, (byte)0xf1,(byte)0xf1,(byte)0xf1,(byte)0xf1,
            (byte)0xfe,(byte)0xfe,(byte)0xfe,(byte)0xfe, (byte)0xfe,(byte)0xfe,(byte)0xfe,(byte)0xfe,

            /* semi-weak keys */
            (byte)0x01,(byte)0xfe,(byte)0x01,(byte)0xfe, (byte)0x01,(byte)0xfe,(byte)0x01,(byte)0xfe,
            (byte)0x1f,(byte)0xe0,(byte)0x1f,(byte)0xe0, (byte)0x0e,(byte)0xf1,(byte)0x0e,(byte)0xf1,
            (byte)0x01,(byte)0xe0,(byte)0x01,(byte)0xe0, (byte)0x01,(byte)0xf1,(byte)0x01,(byte)0xf1,
            (byte)0x1f,(byte)0xfe,(byte)0x1f,(byte)0xfe, (byte)0x0e,(byte)0xfe,(byte)0x0e,(byte)0xfe,
            (byte)0x01,(byte)0x1f,(byte)0x01,(byte)0x1f, (byte)0x01,(byte)0x0e,(byte)0x01,(byte)0x0e,
            (byte)0xe0,(byte)0xfe,(byte)0xe0,(byte)0xfe, (byte)0xf1,(byte)0xfe,(byte)0xf1,(byte)0xfe,
            (byte)0xfe,(byte)0x01,(byte)0xfe,(byte)0x01, (byte)0xfe,(byte)0x01,(byte)0xfe,(byte)0x01,
            (byte)0xe0,(byte)0x1f,(byte)0xe0,(byte)0x1f, (byte)0xf1,(byte)0x0e,(byte)0xf1,(byte)0x0e,
            (byte)0xe0,(byte)0x01,(byte)0xe0,(byte)0x01, (byte)0xf1,(byte)0x01,(byte)0xf1,(byte)0x01,
            (byte)0xfe,(byte)0x1f,(byte)0xfe,(byte)0x1f, (byte)0xfe,(byte)0x0e,(byte)0xfe,(byte)0x0e,
            (byte)0x1f,(byte)0x01,(byte)0x1f,(byte)0x01, (byte)0x0e,(byte)0x01,(byte)0x0e,(byte)0x01,
            (byte)0xfe,(byte)0xe0,(byte)0xfe,(byte)0xe0, (byte)0xfe,(byte)0xf1,(byte)0xfe,(byte)0xf1
        };

        /**
        * DES has 16 weak keys.  This method will check
        * if the given DES key material is weak or semi-weak.
        * Key material that is too short is regarded as weak.
        * <p>
        * See <a href="http://www.counterpane.com/applied.html">"Applied
        * Cryptography"</a> by Bruce Schneier for more information.
        * </p>
        * @return true if the given DES key material is weak or semi-weak,
        *     false otherwise.
        */
        public static bool IsWeakKey(byte[] key, int offset)
        {
#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
            return IsWeakKey(key.AsSpan(offset));
#else
            if (key.Length - offset < DesKeyLength)
                throw new ArgumentException("key material too short.");

            for (int i = 0; i < N_DES_WEAK_KEYS; i++)
            {
                if (Arrays.FixedTimeEquals(DesKeyLength, key, offset, DES_weak_keys, i * DesKeyLength))
                    return true;
            }

            return false;
#endif
        }

        /// <summary>Determine whether a key is one of the known weak or semi-weak DES keys.</summary>
        /// <param name="key">The key material.</param>
        /// <returns>true if the key is weak, false otherwise.</returns>
        /// <exception cref="ArgumentException">The key material is too short.</exception>
        public static bool IsWeakKey(byte[] key) => IsWeakKey(key, 0);

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Determine whether a key is one of the known weak or semi-weak DES keys.</summary>
        /// <param name="key">The key material.</param>
        /// <returns>true if the key is weak, false otherwise.</returns>
        /// <exception cref="ArgumentException">The key material is too short.</exception>
        public static bool IsWeakKey(ReadOnlySpan<byte> key)
        {
            if (key.Length < DesKeyLength)
                throw new ArgumentException("key material too short.");

            for (int i = 0; i < N_DES_WEAK_KEYS; i++)
            {
                if (Arrays.FixedTimeEquals(key[..DesKeyLength], DES_weak_keys.AsSpan(i * DesKeyLength, DesKeyLength)))
                    return true;
            }

            return false;
        }
#endif

        /// <summary>Adjust a byte so that it has odd parity, by flipping its lowest bit if necessary.</summary>
        /// <param name="b">The byte to adjust.</param>
        /// <returns>The byte with odd parity.</returns>
        public static byte SetOddParity(byte b)
        {
            uint parity = b ^ 1U;
            parity ^= (parity >> 4);
            parity ^= (parity >> 2);
            parity ^= (parity >> 1);
            parity &= 1U;

            return (byte)(b ^ parity);
        }

        /**
        * DES Keys use the LSB as the odd parity bit.  This can
        * be used to check for corrupt keys.
        *
        * @param bytes the byte array to set the parity on.
        */
        public static void SetOddParity(byte[] bytes)
        {
            for (int i = 0; i < bytes.Length; i++)
            {
                bytes[i] = SetOddParity(bytes[i]);
            }
        }

        /// <summary>Set odd parity on each byte in the given range.</summary>
        /// <param name="bytes">The bytes.</param>
        /// <param name="off">The offset into the array.</param>
        /// <param name="len">The number of bytes.</param>
        public static void SetOddParity(byte[] bytes, int off, int len)
        {
            for (int i = 0; i < len; i++)
            {
                bytes[off + i] = SetOddParity(bytes[off + i]);
            }
        }

#if NETCOREAPP2_1_OR_GREATER || NETSTANDARD2_1_OR_GREATER
        /// <summary>Set the odd parity.</summary>
        /// <param name="bytes">The bytes.</param>
        public static void SetOddParity(Span<byte> bytes)
        {
            for (int i = 0; i < bytes.Length; i++)
            {
                bytes[i] = SetOddParity(bytes[i]);
            }
        }
#endif
    }
}
