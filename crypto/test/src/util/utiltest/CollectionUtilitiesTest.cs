using System.Collections.Generic;

using NUnit.Framework;

using Org.BouncyCastle.Utilities.Collections;

namespace Org.BouncyCastle.Utilities.UtilTests
{
    [TestFixture]
    public class CollectionUtilitiesTest
    {
        [Test]
        public void ToStringElements()
        {
            Assert.AreEqual("[]", CollectionUtilities.ToString(new List<int>()));
            Assert.AreEqual("[1]", CollectionUtilities.ToString(new List<int> { 1 }));
            Assert.AreEqual("[1, 2, 3]", CollectionUtilities.ToString(new int[] { 1, 2, 3 }));
        }

        [Test]
        public void ToStringSelfReference()
        {
            var list = new List<object>();
            list.Add("a");
            list.Add(list);
            list.Add("b");

            Assert.AreEqual("[a, (this Collection), b]", CollectionUtilities.ToString(list));
        }
    }
}
