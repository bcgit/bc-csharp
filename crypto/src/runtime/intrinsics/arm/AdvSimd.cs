namespace Org.BouncyCastle.Runtime.Intrinsics.Arm
{
    internal static class AdvSimd
    {
#if NET5_0_OR_GREATER
        internal static bool IsEnabled => System.Runtime.Intrinsics.Arm.AdvSimd.IsSupported;
#else
        internal static bool IsEnabled => false;
#endif

        internal static class Arm64
        {
#if NET5_0_OR_GREATER
            internal static bool IsEnabled => System.Runtime.Intrinsics.Arm.AdvSimd.Arm64.IsSupported;
#else
            internal static bool IsEnabled => false;
#endif
        }
    }
}
