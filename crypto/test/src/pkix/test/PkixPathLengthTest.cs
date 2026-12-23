using System;
using System.Collections.Generic;

using NUnit.Framework;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Security.Certificates;
using Org.BouncyCastle.X509;

namespace Org.BouncyCastle.Pkix.Tests
{
    /// <summary>
    /// Checks that <see cref="X509Certificate"/> and <see cref="PkixCertPathValidator"/> interpret a pathLenConstraint
    /// the same way: one too large for an int, which RFC 5280 permits, sets no effective limit, and a negative one
    /// makes the certificate invalid.
    /// </summary>
    [TestFixture]
    public class PkixPathLengthTest
    {
        private static readonly SecureRandom Random = new SecureRandom();

        private static readonly AsymmetricCipherKeyPair RootKP = GenerateKeyPair();
        private static readonly AsymmetricCipherKeyPair CA1KP = GenerateKeyPair();
        private static readonly AsymmetricCipherKeyPair CA2KP = GenerateKeyPair();
        private static readonly AsymmetricCipherKeyPair EndEntityKP = GenerateKeyPair();

        private static IEnumerable<TestCaseData> PathLenConstraints()
        {
            yield return PathLen("none", null, int.MaxValue, true);
            yield return PathLen("0", BigInteger.Zero, 0, false);
            yield return PathLen("1", BigInteger.One, 1, true);
            yield return PathLen("2^31 - 1", BigInteger.ValueOf(int.MaxValue), int.MaxValue, true);

            // Too large for an int
            yield return PathLen("2^31", BigInteger.One.ShiftLeft(31), int.MaxValue, true);
            yield return PathLen("2^32", BigInteger.One.ShiftLeft(32), int.MaxValue, true);
            yield return PathLen("2^100", BigInteger.One.ShiftLeft(100), int.MaxValue, true);
        }

        [TestCaseSource(nameof(PathLenConstraints))]
        public void PathLenConstraint(BigInteger pathLenConstraint, int expectedBasicConstraints,
            bool expectedDeeperValid)
        {
            var root = CreateCertificate("Root", RootKP, "Root", RootKP, true, null);
            var ca1 = CreateCertificate("Root", RootKP, "CA 1", CA1KP, true, pathLenConstraint);

            Assert.AreEqual(expectedBasicConstraints, ca1.GetBasicConstraints());

            // Root -> CA 1 -> end entity
            Validate(root, CreateCertificate("CA 1", CA1KP, "EE", EndEntityKP, false, null), ca1);

            // Root -> CA 1 -> CA 2 -> end entity
            var ca2 = CreateCertificate("CA 1", CA1KP, "CA 2", CA2KP, true, null);
            var endEntity = CreateCertificate("CA 2", CA2KP, "EE", EndEntityKP, false, null);

            if (expectedDeeperValid)
            {
                Validate(root, endEntity, ca2, ca1);
            }
            else
            {
                var e = Assert.Throws<PkixCertPathValidatorException>(() => Validate(root, endEntity, ca2, ca1));

                // A path too long is failed at CA 2, the certificate that exceeds the limit
                Assert.AreEqual(1, e.Index);
                Assert.AreEqual(PkixCertPathValidatorReason.PathTooLong, e.Reason);
            }
        }

        // The certificate can't be loaded, so there is no way to bring one to the validator
        [TestCase("-1")]
        [TestCase("-300")]
        [TestCase("-2147483648")]
        [TestCase("-2147483649")]
        public void NegativePathLenConstraint(string pathLenConstraint)
        {
            Assert.Throws<CertificateParsingException>(
                () => CreateCertificate("Root", RootKP, "CA 1", CA1KP, true, new BigInteger(pathLenConstraint)));
        }

        private static TestCaseData PathLen(string label, BigInteger pathLenConstraint, int expectedBasicConstraints,
            bool expectedDeeperValid)
        {
            return new TestCaseData(pathLenConstraint, expectedBasicConstraints, expectedDeeperValid)
                .SetArgDisplayNames(label);
        }

        private static void Validate(X509Certificate root, params X509Certificate[] certs)
        {
            var pkixParams = new PkixParameters(new HashSet<TrustAnchor>{ new TrustAnchor(root, null) });
            pkixParams.IsRevocationEnabled = false;

            new PkixCertPathValidator().Validate(new PkixCertPath(certs), pkixParams);
        }

        private static X509Certificate CreateCertificate(string issuer, AsymmetricCipherKeyPair issuerKP,
            string subject, AsymmetricCipherKeyPair subjectKP, bool isCA, BigInteger pathLenConstraint)
        {
            // Built directly because BasicConstraints can't hold a negative pathLenConstraint
            var v = new Asn1EncodableVector(2);
            if (isCA)
            {
                v.Add(DerBoolean.True);
            }
            if (pathLenConstraint != null)
            {
                v.Add(new DerInteger(pathLenConstraint));
            }

            var utcNow = DateTime.UtcNow;

            var certGen = new X509V3CertificateGenerator();
            certGen.SetSerialNumber(new BigInteger(63, Random).Add(BigInteger.One));
            certGen.SetIssuerDN(new X509Name("CN=Path Length " + issuer));
            certGen.SetSubjectDN(new X509Name("CN=Path Length " + subject));
            certGen.SetNotBefore(utcNow.AddHours(-1));
            certGen.SetNotAfter(utcNow.AddHours(1));
            certGen.SetPublicKey(subjectKP.Public);
            certGen.AddExtension(X509Extensions.BasicConstraints, critical: true, new DerSequence(v));
            return certGen.Generate(new Asn1SignatureFactory("SHA256withECDSA", issuerKP.Private));
        }

        private static AsymmetricCipherKeyPair GenerateKeyPair()
        {
            var kpg = GeneratorUtilities.GetKeyPairGenerator("EC");
            kpg.Init(new KeyGenerationParameters(Random, 256));
            return kpg.GenerateKeyPair();
        }
    }
}
