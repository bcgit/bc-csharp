using System;
#if NETCOREAPP3_0_OR_GREATER
using System.Runtime.Intrinsics.X86;
#endif

namespace Org.BouncyCastle.Crypto.Modes.Gcm
{
    /// <summary>
    /// A GCM multiplier that computes the carry-less product directly (using a hardware carry-less multiply where
    /// available), without precomputed tables or secret-dependent table lookups.
    /// </summary>
    [Obsolete("Will be removed")]
    public class BasicGcmMultiplier
        : IGcmMultiplier
    {
        internal static bool IsHardwareAccelerated =>
            Org.BouncyCastle.Runtime.Intrinsics.X86.Pclmulqdq.IsEnabled ||
            Org.BouncyCastle.Runtime.Intrinsics.Arm.Aes.IsEnabled;

        private GcmUtilities.FieldElement H;

        /// <inheritdoc/>
        public void Init(byte[] H)
        {
            GcmUtilities.AsFieldElement(H, out this.H);
        }

        /// <inheritdoc/>
        public void MultiplyH(byte[] x)
        {
            GcmUtilities.AsFieldElement(x, out var T);
            GcmUtilities.Multiply(ref T, ref H);
            GcmUtilities.AsBytes(ref T, x);
        }
    }
}
