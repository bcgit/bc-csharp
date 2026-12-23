using System;
using System.Collections.Generic;

using NUnit.Framework;

using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Asn1.Tests
{
    [TestFixture]
    public class BasicConstraintsTest
    {
        private static IEnumerable<TestCaseData> Fields()
        {
            yield return Field(DerBoolean.True, "0", "30060101ff020100");
            yield return Field(DerBoolean.True, "2147483647", "30090101ff02047fffffff");
            yield return Field(DerBoolean.True, "2147483648", "300a0101ff02050080000000");
            yield return Field(DerBoolean.True, "18446744073709551616", "300e0101ff0209010000000000000000");
            yield return Field(DerBoolean.True, null, "30030101ff");
            yield return Field(DerBoolean.False, null, "3000");
            yield return Field(DerBoolean.False, "5", "3003020105");
            // A null cA stands for its DEFAULT value
            yield return Field(null, null, "3000");
            yield return Field(null, "5", "3003020105");
        }

        // RFC 5280 4.2.1.9: pathLenConstraint is INTEGER (0..MAX), so a negative value must be rejected
        [TestCase("-1")]
        [TestCase("-128")]
        [TestCase("-256")]
        [TestCase("-2147483648")]
        [TestCase("-4294967296")]
        public void NegativePathLenConstraint(string pathLen)
        {
            var pathLenConstraint = new DerInteger(new BigInteger(pathLen));

            Assert.Throws<ArgumentException>(
                () => BasicConstraints.GetInstance(new DerSequence(DerBoolean.True, pathLenConstraint)));
            Assert.Throws<ArgumentException>(() => BasicConstraints.GetInstance(new DerSequence(pathLenConstraint)));

            Assert.Throws<ArgumentOutOfRangeException>(() => new BasicConstraints(DerBoolean.True, pathLenConstraint));
            Assert.Throws<ArgumentOutOfRangeException>(() => new BasicConstraints(null, pathLenConstraint));
            if (pathLenConstraint.TryGetIntValueExact(out int intValue))
            {
                Assert.Throws<ArgumentOutOfRangeException>(() => new BasicConstraints(intValue));
            }
        }

        [TestCase(0)]
        [TestCase(2)]
        public void PathLenConstraint(int pathLen)
        {
            var decoded = BasicConstraints.GetInstance(new DerSequence(DerBoolean.True, DerInteger.ValueOf(pathLen)));
            Assert.IsTrue(decoded.IsCA());
            Assert.AreEqual(BigInteger.ValueOf(pathLen), decoded.PathLenConstraint);

            Assert.AreEqual(decoded, new BasicConstraints(pathLen));
        }

        [TestCaseSource(nameof(Fields))]
        public void FieldsConstructor(DerBoolean cA, string pathLen, string expected)
        {
            var pathLenConstraint = pathLen == null ? null : new DerInteger(new BigInteger(pathLen));

            var basicConstraints = new BasicConstraints(cA, pathLenConstraint);
            Assert.AreEqual(cA != null && cA.IsTrue, basicConstraints.IsCA());
            Assert.AreEqual(pathLenConstraint, basicConstraints.PathLenConstraintInteger);

            byte[] encoding = basicConstraints.GetEncoded(Asn1Encodable.Der);
            Assert.AreEqual(expected, Hex.ToHexString(encoding));
            Assert.AreEqual(basicConstraints, BasicConstraints.GetInstance(encoding));
        }

        [TestCase(false, "3000")]
        [TestCase(true, "30030101ff")]
        public void CAConstructor(bool cA, string expected)
        {
            var basicConstraints = new BasicConstraints(cA);
            Assert.AreEqual(cA, basicConstraints.IsCA());
            Assert.IsNull(basicConstraints.PathLenConstraint);
            Assert.AreEqual(expected, Hex.ToHexString(basicConstraints.GetEncoded(Asn1Encodable.Der)));
        }

        // cA is DEFAULT FALSE, so an explicitly encoded FALSE is not written back
        [TestCase("3003010100", "3000")]
        [TestCase("3006010100020105", "3003020105")]
        [TestCase("3000", "3000")]
        [TestCase("3003020105", "3003020105")]
        [TestCase("30060101ff020105", "30060101ff020105")]
        // Nor is one that arrived in BER, which is where a non-DER value is most likely to come from
        [TestCase("30800101000000", "3000")]
        [TestCase("30800101000201050000", "3003020105")]
        [TestCase("30800101ff0201050000", "30060101ff020105")]
        public void Reencoded(string encoding, string expected)
        {
            var basicConstraints = BasicConstraints.GetInstance(Hex.Decode(encoding));

            Assert.AreEqual(expected, Hex.ToHexString(basicConstraints.GetEncoded(Asn1Encodable.Der)));
            Assert.AreEqual(expected, Hex.ToHexString(basicConstraints.GetEncoded()));
            Assert.AreEqual(basicConstraints, BasicConstraints.GetInstance(Hex.Decode(expected)));
        }

        // A pathLenConstraint must be the last element
        [TestCase("3006020105020105")]
        [TestCase("30060201050101ff")]
        public void UnexpectedElements(string encoding)
        {
            var e = Assert.Throws<ArgumentException>(() => BasicConstraints.GetInstance(Hex.Decode(encoding)));
            StringAssert.StartsWith("Unexpected elements in sequence", e.Message);
        }

        private static TestCaseData Field(DerBoolean cA, string pathLen, string expected)
        {
            return new TestCaseData(cA, pathLen, expected)
                .SetArgDisplayNames(cA == null ? "null" : cA.ToString(), pathLen ?? "null");
        }
    }
}
