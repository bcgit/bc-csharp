namespace Org.BouncyCastle.Runtime.Intrinsics.Arm
{
    internal static class ArmBase
    {
#if NET5_0_OR_GREATER
        internal static bool IsEnabled => System.Runtime.Intrinsics.Arm.ArmBase.IsSupported;
#else
        internal static bool IsEnabled => false;
#endif

        internal static class Arm64
        {
#if NET5_0_OR_GREATER
            internal static bool IsEnabled => System.Runtime.Intrinsics.Arm.ArmBase.Arm64.IsSupported;
#else
            internal static bool IsEnabled => false;
#endif
        }
    }
}
