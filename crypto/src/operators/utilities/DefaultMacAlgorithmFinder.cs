using System;
using System.Collections.Generic;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Operators.Utilities
{
    /// <summary>The default finder of MAC algorithm identifiers.</summary>
    public class DefaultMacAlgorithmFinder
        : IMacAlgorithmFinder
    {
        public static readonly DefaultMacAlgorithmFinder Instance = new DefaultMacAlgorithmFinder();

        private static readonly Dictionary<string, AlgorithmIdentifier> MacAlgsByName =
            new Dictionary<string, AlgorithmIdentifier>(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<DerObjectIdentifier, AlgorithmIdentifier> MacAlgsByOid =
            new Dictionary<DerObjectIdentifier, AlgorithmIdentifier>();

        static DefaultMacAlgorithmFinder()
        {
            AddMacAlgorithm("HMACSHA1", PkcsObjectIdentifiers.IdHmacWithSha1, true);
            AddMacAlgorithm("HMACSHA224", PkcsObjectIdentifiers.IdHmacWithSha224, true);
            AddMacAlgorithm("HMACSHA256", PkcsObjectIdentifiers.IdHmacWithSha256, true);
            AddMacAlgorithm("HMACSHA384", PkcsObjectIdentifiers.IdHmacWithSha384, true);
            AddMacAlgorithm("HMACSHA512", PkcsObjectIdentifiers.IdHmacWithSha512, true);
            AddMacAlgorithm("HMACSHA512-224", PkcsObjectIdentifiers.IdHmacWithSha512_224, true);
            AddMacAlgorithm("HMACSHA512-256", PkcsObjectIdentifiers.IdHmacWithSha512_256, true);
            AddMacAlgorithm("HMACSHA3-224", NistObjectIdentifiers.IdHMacWithSha3_224, false);
            AddMacAlgorithm("HMACSHA3-256", NistObjectIdentifiers.IdHMacWithSha3_256, false);
            AddMacAlgorithm("HMACSHA3-384", NistObjectIdentifiers.IdHMacWithSha3_384, false);
            AddMacAlgorithm("HMACSHA3-512", NistObjectIdentifiers.IdHMacWithSha3_512, false);
        }

        private static void AddMacAlgorithm(string name, DerObjectIdentifier oid, bool withNullParams)
        {
            var algID = new AlgorithmIdentifier(oid, withNullParams ? DerNull.Instance : null);
            MacAlgsByName.Add(name, algID);
            MacAlgsByOid.Add(oid, algID);
        }

        protected DefaultMacAlgorithmFinder()
        {
        }

        public virtual AlgorithmIdentifier Find(DerObjectIdentifier macOid)
        {
            if (macOid == null)
                throw new ArgumentNullException(nameof(macOid));

            if (MacAlgsByOid.TryGetValue(macOid, out var macAlgID))
                return macAlgID;

            return new AlgorithmIdentifier(macOid);
        }

        public virtual AlgorithmIdentifier Find(string macName)
        {
            if (macName == null)
                throw new ArgumentNullException(nameof(macName));

            if (MacAlgsByName.TryGetValue(macName, out var macAlgID))
                return macAlgID;

            return null;
        }
    }
}
