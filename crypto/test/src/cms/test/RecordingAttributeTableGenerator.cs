using System.Collections.Generic;

using Org.BouncyCastle.Asn1;

using Attribute = Org.BouncyCastle.Asn1.Cms.Attribute;
using AttributeTable = Org.BouncyCastle.Asn1.Cms.AttributeTable;

namespace Org.BouncyCastle.Cms.Tests
{
    /// <summary>
    /// An attribute table generator that keeps a copy of the parameters it was last given and returns one fixed
    /// attribute, so a test can check what a CMS generator hands its attribute generators.
    /// </summary>
    internal sealed class RecordingAttributeTableGenerator
        : CmsAttributeTableGenerator
    {
        internal static readonly DerObjectIdentifier AttrType = new DerObjectIdentifier("1.2.3.4.5");

        private IDictionary<CmsAttributeTableParameter, object> m_parameters = null;
        private int m_calls = 0;

        public AttributeTable GetAttributes(IDictionary<CmsAttributeTableParameter, object> parameters)
        {
            m_parameters = new Dictionary<CmsAttributeTableParameter, object>(parameters);
            m_calls++;

            return new AttributeTable(new Attribute(AttrType, new DerSet(new DerUtf8String("recorded"))));
        }

        internal IDictionary<CmsAttributeTableParameter, object> Parameters => m_parameters;

        internal int Calls => m_calls;
    }
}
