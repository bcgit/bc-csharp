using System;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.UA;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;

namespace Org.BouncyCastle.Crypto.Utilities
{
    internal static class Dstu4145Utilities
    {
        /// <summary>
        /// Create the domain parameters of a DSTU 4145 key from the <see cref="Dstu4145Params"/> of its key
        /// <see cref="Asn1.X509.AlgorithmIdentifier"/> (e.g. in a SubjectPublicKeyInfo or PrivateKeyInfo).
        /// </summary>
        /// <param name="dstuParams">The DSTU 4145 parameters.</param>
        /// <param name="bigEndian">Whether octet strings in explicit curve parameters are big-endian, as indicated
        /// by the key algorithm OID.</param>
        internal static ECDomainParameters CreateDomainParameters(Dstu4145Params dstuParams, bool bigEndian)
        {
            if (dstuParams.IsNamedCurve)
            {
                DerObjectIdentifier namedCurve = dstuParams.NamedCurve;

                return Dstu4145NamedCurves.GetByOid(namedCurve)
                    ?? throw new ArgumentException("unknown DSTU 4145 named curve: " + namedCurve.GetID());
            }

            Dstu4145ECBinary ecBinary = dstuParams.ECBinary;
            BigInteger b = new BigInteger(1, ecBinary.B.GetOctets(), bigEndian);

            Dstu4145BinaryField field = ecBinary.Field;
            ECCurve curve = new F2mCurve(field.M, field.K, field.J, field.L, ecBinary.A.Value, b, null, null);

            ECPoint g = Dstu4145PointEncoder.DecodePoint(curve, ecBinary.BP.GetOctets(), bigEndian);
            return new ECDomainParameters(curve, g, ecBinary.N.Value);
        }
    }
}
