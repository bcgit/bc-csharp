using System;
using System.Collections.Generic;

using Org.BouncyCastle.Security.Certificates;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.X509;

namespace Org.BouncyCastle.Pkix
{
    /// <summary>Implements the PKIX CertPathBuilding algorithm for BouncyCastle.</summary>
    /// <remarks>
    /// The builder searches the certificate stores in the supplied <see cref="PkixBuilderParameters"/> for a chain
    /// from the target certificate to one of the trust anchors, and validates each candidate chain with
    /// <see cref="PkixCertPathValidator"/>. The search is bounded by the number of candidate certificates examined,
    /// which is controlled by the property named by <see cref="Properties.X509MaxCertPathBuildNodes"/>.
    /// </remarks>
    public class PkixCertPathBuilder
    {
        private readonly bool m_isForCrlCheck;

        private Exception m_certPathException;
        private int m_maxNodes;
        private int m_nodesVisited;

        /// <summary>Create a builder.</summary>
        public PkixCertPathBuilder()
            : this(isForCrlCheck: false)
        {
        }

        internal PkixCertPathBuilder(bool isForCrlCheck)
        {
            m_isForCrlCheck = isForCrlCheck;
        }

        /// <summary>Build and validate a CertPath using the given parameter.</summary>
        /// <param name="pkixParams">Object containing all information to build the CertPath.</param>
        /// <returns>The result for the first valid path found, including the path and its trust anchor.</returns>
        /// <exception cref="PkixCertPathBuilderException">
        /// No valid path could be found, or the search exceeded its node limit.
        /// </exception>
        public virtual PkixCertPathBuilderResult Build(PkixBuilderParameters pkixParams)
        {
            m_certPathException = null;
            m_maxNodes = Properties.GetInt32(Properties.X509MaxCertPathBuildNodes, 262144);
            m_nodesVisited = 0;

            try
            {
                var certPathList = new List<X509Certificate>();

                // check all potential target certificates
                foreach (X509Certificate tbvCert in PkixCertPathValidatorUtilities.FindTargets(pkixParams))
                {
                    PkixCertPathBuilderResult result = Build(tbvCert, pkixParams, certPathList);

                    if (result != null)
                        return result;
                }
            }
            catch (NodeBudgetExceededException e)
            {
                throw new PkixCertPathBuilderException(e.Message);
            }

            if (m_certPathException == null)
                throw new PkixCertPathBuilderException("Unable to find certificate chain.");

            throw new PkixCertPathBuilderException(m_certPathException.Message, m_certPathException.InnerException);
        }

        /// <summary>Build and validate a CertPath using the given parameter.</summary>
        /// <remarks>
        /// This is called from the public <see cref="Build(PkixBuilderParameters)"/>, which sets up the node budget:
        /// the search is bounded by the limit in the property named by
        /// <see cref="Properties.X509MaxCertPathBuildNodes"/>. Exceeding the limit aborts the whole build, which the
        /// public <see cref="Build(PkixBuilderParameters)"/> reports as <see cref="PkixCertPathBuilderException"/>.
        /// </remarks>
        /// <param name="tbvCert">
        /// The certificate to be verified: the target certificate, or the next candidate issuer to append to
        /// <paramref name="tbvPath"/>.
        /// </param>
        /// <param name="pkixParams">Object containing all information to build the CertPath.</param>
        /// <param name="tbvPath">The partial path built so far, target certificate first.</param>
        /// <returns>
        /// The result for the first valid path found from <paramref name="tbvCert"/>, including the path and its
        /// trust anchor, or null if none is found.
        /// </returns>
        // TODO[api] Make private
        protected virtual PkixCertPathBuilderResult Build(X509Certificate tbvCert, PkixBuilderParameters pkixParams,
            IList<X509Certificate> tbvPath)
        {
            /*
             * Keep the depth-first search bounded: candidate issuers are matched by subject name only, so a store full
             * of like-named certificates that never chain to a trust anchor could otherwise be explored as a very large
             * number of partial paths (see Properties.X509MaxCertPathBuildNodes).
             */
            if (++m_nodesVisited > m_maxNodes)
            {
                throw new NodeBudgetExceededException("certification path build exceeded node limit set by "
                    + Properties.X509MaxCertPathBuildNodes);
            }

            // If tbvCert is already present in tbvPath, it indicates having run into a cycle in the PKI graph.
            if (tbvPath.Contains(tbvCert))
                return null;

            // step out, the certificate is not allowed to appear in a certification chain.
            if (pkixParams.IsExcludedCert(tbvCert))
                return null;

            // test if certificate path exceeds maximum length
            if (pkixParams.MaxPathLength != -1)
            {
                if (PkixCertPathValidatorUtilities.CountIntermediates(tbvPath, tbvCert) > pkixParams.MaxPathLength)
                    return null;
            }

            tbvPath.Add(tbvCert);

            try
            {
                // check whether the issuer of <tbvCert> is a TrustAnchor
                if (PkixCertPathValidatorUtilities.IsIssuerTrustAnchor(tbvCert, pkixParams.GetTrustAnchors()))
                {
                    PkixCertPathValidator validator = new PkixCertPathValidator(m_isForCrlCheck);
                    PkixCertPath certPath = new PkixCertPath(tbvPath);

                    PkixCertPathValidatorResult result;
                    try
                    {
                        result = validator.Validate(certPath, pkixParams);
                    }
                    catch (Exception e)
                    {
                        throw new Exception("Certification path could not be validated.", e);
                    }

                    return new PkixCertPathBuilderResult(certPath, result.TrustAnchor, result.PolicyTree,
                        result.SubjectPublicKey);
                }
                else
                {
                    // add additional X.509 stores from locations in certificate
                    try
                    {
                        PkixCertPathValidatorUtilities.AddAdditionalStoresFromAltNames(tbvCert, pkixParams);
                    }
                    catch (CertificateParsingException e)
                    {
                        throw new Exception("No additional X.509 stores can be added from certificate locations.", e);
                    }

                    // try to get the issuer certificate from one of the stores
                    HashSet<X509Certificate> issuers;
                    try
                    {
                        issuers = PkixCertPathValidatorUtilities.FindIssuerCerts(tbvCert, pkixParams);
                    }
                    catch (Exception e)
                    {
                        throw new Exception("Cannot find issuer certificate for certificate in certification path.", e);
                    }

                    if (issuers.Count < 1)
                        throw new Exception("No issuer certificate for certificate in certification path found.");

                    foreach (X509Certificate issuer in issuers)
                    {
                        PkixCertPathBuilderResult builderResult = Build(issuer, pkixParams, tbvPath);
                        if (builderResult != null)
                            return builderResult;
                    }
                }
            }
            catch (Exception e) when (!(e is NodeBudgetExceededException))
            {
                m_certPathException = e;
            }
            finally
            {
                // Undo the add above on every exit from this frame - including the success path (the PkixCertPath was
                // built from a copy of tbvPath) and an unwinding NodeBudgetExceededException.
                tbvPath.Remove(tbvCert);
            }
            return null;
        }

        private class NodeBudgetExceededException
            : Exception
        {
            internal NodeBudgetExceededException(string message)
                : base(message)
            {
            }
        }
    }
}
