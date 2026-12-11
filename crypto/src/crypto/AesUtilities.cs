using Org.BouncyCastle.Crypto.Engines;

namespace Org.BouncyCastle.Crypto
{
    /// <summary>Utility methods for creating AES engines, using hardware acceleration where it is available.</summary>
    public static class AesUtilities
    {
        /// <summary>
        /// Create an AES engine, choosing a hardware-accelerated implementation when one is available.
        /// </summary>
        /// <returns>A new AES block cipher engine.</returns>
        public static IBlockCipher CreateEngine()
        {
#if NETCOREAPP3_0_OR_GREATER
            if (AesEngine_X86.IsSupported)
                return new AesEngine_X86();
#endif
#if NET5_0_OR_GREATER
            if (AesEngine_Arm.IsSupported)
                return new AesEngine_Arm();
#endif

            return new AesEngine();
        }

#if NET5_0_OR_GREATER
        /// <summary>Gets a value indicating whether this is hardware accelerated.</summary>
        public static bool IsHardwareAccelerated => AesEngine_X86.IsSupported || AesEngine_Arm.IsSupported;
#elif NETCOREAPP3_0_OR_GREATER
        /// <summary>Gets a value indicating whether this is hardware accelerated.</summary>
        public static bool IsHardwareAccelerated => AesEngine_X86.IsSupported;
#else
        /// <summary>Gets a value indicating whether this is hardware accelerated.</summary>
        public static bool IsHardwareAccelerated => false;
#endif
    }
}
