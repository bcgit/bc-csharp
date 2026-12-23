namespace Org.BouncyCastle.Asn1.X509
{
    /// <summary>Utility methods for interpreting the values of X.509 extensions.</summary>
    /// <remarks>
    /// The rules for decoding an extension belong to the extension's own class; the methods here work purely on ASN.1
    /// types.
    /// </remarks>
    internal static class ExtensionUtilities
    {
        /// <summary>Return the effective path length constraint of a certificate.</summary>
        /// <remarks>
        /// A pathLenConstraint is ignored unless cA is TRUE (RFC 5280 4.2.1.9), and is capped at
        /// <see cref="int.MaxValue"/>, which no certification path could reach.
        /// </remarks>
        /// <param name="basicConstraints">
        /// The certificate's <see cref="BasicConstraints"/> extension, or null if it has none.
        /// </param>
        /// <returns>
        /// -1 if the certificate is not a CA, otherwise the maximum number of non-self-issued intermediate certificates
        /// that may follow it in a path, which is <see cref="int.MaxValue"/> if there is no pathLenConstraint.
        /// </returns>
        internal static int GetPathLenConstraint(BasicConstraints basicConstraints)
        {
            if (basicConstraints == null || !basicConstraints.IsCA())
                return -1;

            // Never negative, BasicConstraints rejects that
            var pathLenConstraint = basicConstraints.PathLenConstraintInteger;
            if (pathLenConstraint == null || !pathLenConstraint.TryGetIntValueExact(out int value))
                return int.MaxValue;

            return value;
        }
    }
}
