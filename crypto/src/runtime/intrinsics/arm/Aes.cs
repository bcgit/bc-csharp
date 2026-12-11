namespace Org.BouncyCastle.Runtime.Intrinsics.Arm
{
    /// <remarks>
    /// The Armv8 Cryptographic Extension's AES instructions, which in .NET also carry the 64x64-bit polynomial
    /// multiply (PMULL, PMULL2).
    /// </remarks>
    internal static class Aes
    {
#if NET5_0_OR_GREATER
        internal static bool IsEnabled => System.Runtime.Intrinsics.Arm.Aes.IsSupported;
#else
        internal static bool IsEnabled => false;
#endif
    }
}
