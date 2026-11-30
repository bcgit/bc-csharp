using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Parameters;

namespace Org.BouncyCastle.Cms
{
    internal interface CmsSecureReadable
    {
        AlgorithmIdentifier Algorithm { get; }
        Asn1Set AuthAttrSet { get; set; }
        DerObjectIdentifier ContentType { get; }
        object CryptoObject { get; }
        CmsReadable GetReadable(KeyParameter key);
    }
}
