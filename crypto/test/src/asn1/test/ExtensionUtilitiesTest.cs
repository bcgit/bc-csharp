using System.Collections.Generic;

using NUnit.Framework;

using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Asn1.Tests
{
    [TestFixture]
    public class ExtensionUtilitiesTest
    {
        private static IEnumerable<TestCaseData> PathLenConstraints()
        {
            BigInteger maxInt = BigInteger.ValueOf(int.MaxValue);

            // Not a CA, so any pathLenConstraint is ignored
            yield return PathLen("not a CA", -1, false, null);
            yield return PathLen("not a CA, constraint 3", -1, false, BigInteger.Three);

            yield return PathLen("no constraint", int.MaxValue, true, null);
            yield return PathLen("constraint 0", 0, true, BigInteger.Zero);
            yield return PathLen("constraint 255", 255, true, BigInteger.ValueOf(255));
            yield return PathLen("constraint 2^31 - 2", int.MaxValue - 1, true, maxInt.Subtract(BigInteger.One));

            // Capped at int.MaxValue
            yield return PathLen("constraint 2^31 - 1", int.MaxValue, true, maxInt);
            yield return PathLen("constraint 2^31", int.MaxValue, true, BigInteger.One.ShiftLeft(31));
            yield return PathLen("constraint 2^32", int.MaxValue, true, BigInteger.One.ShiftLeft(32));
            yield return PathLen("constraint 2^100", int.MaxValue, true, BigInteger.One.ShiftLeft(100));
        }

        [Test]
        public void GetPathLenConstraintNoExtension()
        {
            Assert.AreEqual(-1, ExtensionUtilities.GetPathLenConstraint(null));
        }

        [TestCaseSource(nameof(PathLenConstraints))]
        public void GetPathLenConstraint(int expected, bool isCA, BigInteger pathLenConstraint)
        {
            var v = new Asn1EncodableVector(2);
            if (isCA)
            {
                v.Add(DerBoolean.True);
            }
            if (pathLenConstraint != null)
            {
                v.Add(new DerInteger(pathLenConstraint));
            }

            var basicConstraints = BasicConstraints.GetInstance(new DerSequence(v));

            Assert.AreEqual(expected, ExtensionUtilities.GetPathLenConstraint(basicConstraints));
        }

        private static TestCaseData PathLen(string label, int expected, bool isCA, BigInteger pathLenConstraint) =>
            new TestCaseData(expected, isCA, pathLenConstraint).SetArgDisplayNames(label);
    }
}
