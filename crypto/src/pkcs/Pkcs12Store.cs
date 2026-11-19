using System;
using System.Collections.Generic;
using System.IO;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Misc;
using Org.BouncyCastle.Asn1.Oiw;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Operators.Utilities;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Collections;
using Org.BouncyCastle.Utilities.Encoders;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;

namespace Org.BouncyCastle.Pkcs
{
    /// <summary>
    /// In-memory PKCS#12 keystore (PFX) as defined in RFC 7292. Loads and saves password-protected bags of
    /// private keys and X.509 certificates. Create instances via <see cref="Pkcs12StoreBuilder"/>.
    /// </summary>
    public class Pkcs12Store
    {
        /// <summary>
        /// Environment variable that, when set to <c>true</c>, suppresses the error raised when
        /// <see cref="Load"/> is called with a password but the file does not require one.
        /// </summary>
        [Obsolete("Use 'Properties.Pkcs12IgnoreUselessPassword' instead")]
        public const string IgnoreUselessPasswordProperty = "Org.BouncyCastle.Pkcs12.IgnoreUselessPassword";

        private static readonly AlgorithmIdentifier DefaultMacDigestAlgorithm =
            DefaultDigestAlgorithmFinder.Instance.Find(OiwObjectIdentifiers.IdSha1);

        private const int DefaultMacSaltLength = 20;

        private readonly Dictionary<string, AsymmetricKeyEntry> m_keys =
            new Dictionary<string, AsymmetricKeyEntry>(StringComparer.OrdinalIgnoreCase);
        private readonly List<string> m_keysOrder = new List<string>();

        private readonly Dictionary<string, string> m_localIDs = new Dictionary<string, string>();

        private readonly Dictionary<string, X509CertificateEntry> m_certs =
            new Dictionary<string, X509CertificateEntry>(StringComparer.OrdinalIgnoreCase);
        private readonly List<string> m_certsOrder = new List<string>();

        private readonly Dictionary<CertID, X509CertificateEntry> m_chainCerts =
            new Dictionary<CertID, X509CertificateEntry>();
        private readonly List<CertID> m_chainCertsOrder = new List<CertID>();

        private readonly Dictionary<string, X509CertificateEntry> m_keyCerts =
            new Dictionary<string, X509CertificateEntry>(StringComparer.OrdinalIgnoreCase);

        private readonly DerObjectIdentifier certAlgorithm;
        private readonly DerObjectIdentifier certPrfAlgorithm;
        private readonly DerObjectIdentifier keyAlgorithm;
        private readonly DerObjectIdentifier keyPrfAlgorithm;
        private readonly bool useDerEncoding;
        private readonly bool reverseCertificates;
        private readonly bool overwriteFriendlyName;
        private readonly bool enableOracleTrustedKeyUsage;

        private const int SaltSize = 20;

        private AlgorithmIdentifier m_macDigestAlgorithm = DefaultMacDigestAlgorithm;
        private int m_macIterations = -1; // -1 means use the store-time default
        private int m_macSaltLength = DefaultMacSaltLength;

        private struct CertID
            : IEquatable<CertID>
        {
            private readonly byte[] m_id;

            internal CertID(X509CertificateEntry certEntry)
                : this(certEntry.Certificate)
            {
            }

            internal CertID(X509Certificate cert)
                : this(CreateLocalKeyID(cert))
            {
            }

            internal CertID(Asn1OctetString id)
            {
                m_id = id.GetOctets();
            }

            internal byte[] ID => m_id;

            public bool Equals(CertID other) => Arrays.AreEqual(m_id, other.m_id);

            public override bool Equals(object obj) => obj is CertID other && Equals(other);

            public override int GetHashCode() => Arrays.GetHashCode(m_id);
        }

        internal Pkcs12Store(DerObjectIdentifier certAlgorithm, DerObjectIdentifier certPrfAlgorithm,
            DerObjectIdentifier keyAlgorithm, DerObjectIdentifier keyPrfAlgorithm, bool useDerEncoding,
            bool reverseCertificates, bool overwriteFriendlyName, bool enableOracleTrustedKeyUsage)
        {
            this.certAlgorithm = certAlgorithm;
            this.certPrfAlgorithm = certPrfAlgorithm;
            this.keyAlgorithm = keyAlgorithm;
            this.keyPrfAlgorithm = keyPrfAlgorithm;
            this.useDerEncoding = useDerEncoding;
            this.reverseCertificates = reverseCertificates;
            this.overwriteFriendlyName = overwriteFriendlyName;
            this.enableOracleTrustedKeyUsage = enableOracleTrustedKeyUsage;
        }

        /// <summary>Load a key bag into the store.</summary>
        /// <param name="privKeyInfo">The private key.</param>
        /// <param name="bagAttributes">The attributes of the bag.</param>
        /// <param name="unmarkedKeyEntry">
        /// Receives this bag's key entry if the bag has no local key ID attribute; otherwise left unchanged.
        /// </param>
        protected virtual void LoadKeyBag(PrivateKeyInfo privKeyInfo, Asn1Set bagAttributes,
            ref AsymmetricKeyEntry unmarkedKeyEntry)
        {
            AsymmetricKeyParameter privKey = PrivateKeyFactory.CreateKey(privKeyInfo);

            var attributes = new Dictionary<DerObjectIdentifier, Asn1Encodable>();
            AsymmetricKeyEntry keyEntry = new AsymmetricKeyEntry(privKey, attributes);

            string alias = null;
            Asn1OctetString localID = null;

            if (bagAttributes != null)
            {
                foreach (var bagAttribute in bagAttributes)
                {
                    Asn1Sequence sq = Asn1Sequence.GetInstance(bagAttribute);
                    DerObjectIdentifier aOid = DerObjectIdentifier.GetInstance(sq[0]);
                    Asn1Set attrSet = Asn1Set.GetInstance(sq[1]);

                    if (attrSet.Count < 1)
                        continue;

                    // TODO We should be adding all attributes in the set
                    Asn1Encodable attr = attrSet[0];

                    // TODO We might want to "merge" attribute sets with
                    // the same OID - currently, differing values give an error
                    if (attributes.TryGetValue(aOid, out var attributeValue))
                    {
                        // OK, but the value has to be the same
                        if (!attributeValue.Equals(attr))
                            throw new IOException("attempt to add existing attribute with different value");
                    }
                    else
                    {
                        attributes[aOid] = attr;
                    }

                    if (PkcsObjectIdentifiers.Pkcs9AtFriendlyName.Equals(aOid))
                    {
                        alias = DerBmpString.GetInstance(attr).GetString();
                        // TODO Do these in a separate loop, just collect aliases here
                        Map(m_keys, m_keysOrder, alias, keyEntry);
                    }
                    else if (PkcsObjectIdentifiers.Pkcs9AtLocalKeyID.Equals(aOid))
                    {
                        localID = Asn1OctetString.GetInstance(attr);
                    }
                }
            }

            if (localID != null)
            {
                string name = Hex.ToHexString(localID.GetOctets());

                if (alias == null)
                {
                    Map(m_keys, m_keysOrder, name, keyEntry);
                }
                else
                {
                    // TODO There may have been more than one alias
                    m_localIDs[alias] = name;
                }
            }
            else
            {
                unmarkedKeyEntry = keyEntry;
            }
        }

        /// <summary>Load a shrouded (encrypted) key bag into the store.</summary>
        /// <param name="encPrivKeyInfo">The encrypted private key.</param>
        /// <param name="bagAttributes">The attributes of the bag.</param>
        /// <param name="password">The password.</param>
        /// <param name="wrongPkcs12Zero">
        /// true to use the historically incorrect PKCS#12 password encoding for empty passwords.
        /// </param>
        /// <param name="unmarkedKeyEntry">
        /// Receives this bag's key entry if the bag has no local key ID attribute; otherwise left unchanged.
        /// </param>
        protected virtual void LoadPkcs8ShroudedKeyBag(EncryptedPrivateKeyInfo encPrivKeyInfo, Asn1Set bagAttributes,
            char[] password, bool wrongPkcs12Zero, ref AsymmetricKeyEntry unmarkedKeyEntry)
        {
            var privateKeyInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(password, wrongPkcs12Zero, encPrivKeyInfo);

            LoadKeyBag(privateKeyInfo, bagAttributes, ref unmarkedKeyEntry);
        }

        /// <summary>
        /// Loads a PKCS#12 file from a stream, populating this store with keys and certificates.
        /// </summary>
        /// <param name="input">The stream containing the PKCS#12 PFX structure.</param>
        /// <param name="password">
        /// The password used to verify the MAC and decrypt shrouded key bags, or <c>null</c> if none is required.
        /// </param>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="input"/> is <c>null</c>, or a password is required but <paramref name="password"/> is
        /// <c>null</c>.
        /// </exception>
        /// <exception cref="IOException">
        /// The MAC verification failed, a password was supplied when none is required (unless
        /// <see cref="IgnoreUselessPasswordProperty"/> is set), or bag attributes conflict.
        /// </exception>
        public void Load(Stream input, char[] password)
        {
            if (input == null)
                throw new ArgumentNullException(nameof(input));

            Pfx pfx = Pfx.GetInstance(Asn1Object.FromStream(input))
                ?? throw new IOException("malformed PKCS#12 data: no PFX structure found");

            ContentInfo info = pfx.AuthSafe;
            bool wrongPkcs12Zero = false;

            bool passwordNeeded = false;

            var macData = pfx.MacData;
            if (macData != null) // check the mac code
            {
                passwordNeeded = true;

                if (password == null)
                    throw new ArgumentNullException(nameof(password), "no password supplied when one expected");

                int macIterations = Pkcs12Utilities.ValidateIterations(macData.Iterations);

                byte[] data = Pkcs12Utilities.GetContentOctets(info);

                if (!VerifyPbeMac(macData, macIterations, password, wrongPkcs12Zero: false, data))
                {
                    // Try with incorrect zero length password conversion
                    if (password.Length == 0 &&
                        VerifyPbeMac(macData, macIterations, password, wrongPkcs12Zero: true, data))
                    {
                        wrongPkcs12Zero = true;
                    }
                    else
                    {
                        throw new IOException("PKCS12 key store MAC invalid - wrong password or corrupted file.");
                    }
                }

                // the file has verified: a write may now keep the MAC algorithm, count and salt
                // length it arrived with. The salt bytes are not inherited - they are generated per
                // write - and nothing is latched from a file that failed the check above.
                m_macDigestAlgorithm = macData.Mac.DigestAlgorithm;
                m_macIterations = macIterations;
                m_macSaltLength = Pkcs12Utilities.GetMacSaltLength(macData.MacSalt.GetOctetsLength());
            }
            else
            {
                // a file with no MAC has no shape for a write to inherit, so put the defaults back
                // rather than let one loaded earlier into this store carry over to it
                m_macDigestAlgorithm = DefaultMacDigestAlgorithm;
                m_macIterations = -1;
                m_macSaltLength = DefaultMacSaltLength;
            }

            Clear(m_keys, m_keysOrder);
            m_localIDs.Clear();
            AsymmetricKeyEntry unmarkedKeyEntry = null;

            var certBags = new List<SafeBag>();

            if (PkcsObjectIdentifiers.Data.Equals(info.ContentType))
            {
                AuthenticatedSafe authSafe = AuthenticatedSafe.GetInstance(Pkcs12Utilities.GetContentOctets(info));
                ContentInfo[] cis = authSafe.GetContentInfo();

                foreach (ContentInfo ci in cis)
                {
                    DerObjectIdentifier oid = ci.ContentType;

                    byte[] octets = null;
                    if (PkcsObjectIdentifiers.Data.Equals(oid))
                    {
                        octets = Pkcs12Utilities.GetContentOctets(ci);
                    }
                    else if (PkcsObjectIdentifiers.EncryptedData.Equals(oid))
                    {
                        passwordNeeded = true;

                        EncryptedData d = EncryptedData.GetInstance(Pkcs12Utilities.GetContent(ci));
                        octets = CryptPbeData(forEncryption: false, d.EncryptionAlgorithm, password, wrongPkcs12Zero,
                            data: Pkcs12Utilities.GetEncryptedContent(d).GetOctets());
                    }
                    else
                    {
                        // TODO Other data types
                    }

                    if (octets == null)
                        continue;

                    Asn1Sequence seq = Asn1Sequence.GetInstance(octets);

                    foreach (var element in seq)
                    {
                        var safeBag = SafeBag.GetInstance(element);
                        var safeBagID = safeBag.BagID;

                        if (PkcsObjectIdentifiers.CertBag.Equals(safeBagID))
                        {
                            certBags.Add(safeBag);
                        }
                        else if (PkcsObjectIdentifiers.KeyBag.Equals(safeBagID))
                        {
                            LoadKeyBag(PrivateKeyInfo.GetInstance(safeBag.BagValueEncodable), safeBag.BagAttributes,
                                ref unmarkedKeyEntry);
                        }
                        else if (PkcsObjectIdentifiers.Pkcs8ShroudedKeyBag.Equals(safeBagID))
                        {
                            passwordNeeded = true;

                            LoadPkcs8ShroudedKeyBag(EncryptedPrivateKeyInfo.GetInstance(safeBag.BagValueEncodable),
                                safeBag.BagAttributes, password, wrongPkcs12Zero, ref unmarkedKeyEntry);
                        }
                        else
                        {
                            // TODO Other bag types
                        }
                    }
                }
            }

            Clear(m_certs, m_certsOrder);
            Clear(m_chainCerts, m_chainCertsOrder);
            m_keyCerts.Clear();

            foreach (SafeBag b in certBags)
            {
                CertBag certBag = CertBag.GetInstance(b.BagValueEncodable);

                if (!PkcsObjectIdentifiers.X509Certificate.Equals(certBag.CertID))
                    throw new Exception("Unsupported certificate type: " + certBag.CertID);

                var certValue = Asn1OctetString.GetInstance(certBag.CertValueEncodable);
                X509Certificate cert = new X509Certificate(certValue.GetOctets());

                //
                // set the attributes
                //
                var attributes = new Dictionary<DerObjectIdentifier, Asn1Encodable>();
                Asn1OctetString localID = null;
                string alias = null;

                if (b.BagAttributes != null)
                {
                    foreach (var bagAttribute in b.BagAttributes)
                    {
                        Asn1Sequence sq = Asn1Sequence.GetInstance(bagAttribute);
                        DerObjectIdentifier aOid = DerObjectIdentifier.GetInstance(sq[0]);
                        Asn1Set attrSet = Asn1Set.GetInstance(sq[1]);

                        if (attrSet.Count < 1)
                            continue;

                        // TODO We should be adding all attributes in the set
                        Asn1Encodable attr = attrSet[0];

                        // TODO We might want to "merge" attribute sets with
                        // the same OID - currently, differing values give an error
                        if (attributes.TryGetValue(aOid, out var attributeValue))
                        {
                            // we've found more than one - one might be incorrect
                            if (PkcsObjectIdentifiers.Pkcs9AtLocalKeyID.Equals(aOid))
                            {
                                string id = Hex.ToHexString(Asn1OctetString.GetInstance(attr).GetOctets());
                                if (!m_keys.ContainsKey(id) && !m_localIDs.ContainsKey(id))
                                    continue; // ignore this one - it's not valid
                            }

                            // OK, but the value has to be the same
                            if (!attributeValue.Equals(attr))
                                throw new IOException("attempt to add existing attribute with different value");
                        }
                        else
                        {
                            attributes[aOid] = attr;
                        }

                        if (PkcsObjectIdentifiers.Pkcs9AtFriendlyName.Equals(aOid))
                        {
                            alias = DerBmpString.GetInstance(attr).GetString();
                        }
                        else if (PkcsObjectIdentifiers.Pkcs9AtLocalKeyID.Equals(aOid))
                        {
                            localID = Asn1OctetString.GetInstance(attr);
                        }
                    }
                }

                CertID certID = new CertID(cert);
                X509CertificateEntry certEntry = new X509CertificateEntry(cert, attributes);
                Map(m_chainCerts, m_chainCertsOrder, certID, certEntry);

                if (unmarkedKeyEntry != null)
                {
                    if (m_keyCerts.Count == 0)
                    {
                        string name = Hex.ToHexString(certID.ID);

                        m_keyCerts[name] = certEntry;
                        Map(m_keys, m_keysOrder, name, unmarkedKeyEntry);
                        unmarkedKeyEntry = null;
                    }
                }
                else
                {
                    if (localID != null)
                    {
                        string name = Hex.ToHexString(localID.GetOctets());

                        m_keyCerts[name] = certEntry;
                    }

                    if (alias != null)
                    {
                        // TODO There may have been more than one alias
                        Map(m_certs, m_certsOrder, alias, certEntry);
                    }
                }
            }

            if (unmarkedKeyEntry != null)
            {
                Map(m_keys, m_keysOrder, "unmarked", unmarkedKeyEntry);
            }

            if (!passwordNeeded && password != null)
            {
                if (!Properties.GetBoolean(Properties.Pkcs12IgnoreUselessPassword, false))
                    throw new IOException("password supplied for keystore that does not require one");
            }
        }

        /// <summary>
        /// Returns the private-key entry for the given alias, or <c>null</c> if not present.
        /// </summary>
        /// <param name="alias">The entry alias (friendly name or local key id hex string).</param>
        /// <exception cref="ArgumentNullException"><paramref name="alias"/> is <c>null</c>.</exception>
        public AsymmetricKeyEntry GetKey(string alias)
        {
            if (alias == null)
                throw new ArgumentNullException(nameof(alias));

            return CollectionUtilities.GetValueOrNull(m_keys, alias);
        }

        /// <summary>
        /// Returns <c>true</c> if the alias refers to a certificate-only entry (no private key).
        /// </summary>
        /// <param name="alias">The entry alias.</param>
        /// <exception cref="ArgumentNullException"><paramref name="alias"/> is <c>null</c>.</exception>
        public bool IsCertificateEntry(string alias)
        {
            if (alias == null)
                throw new ArgumentNullException(nameof(alias));

            return m_certs.ContainsKey(alias) && !m_keys.ContainsKey(alias);
        }

        /// <summary>
        /// Returns <c>true</c> if the alias refers to a private-key entry.
        /// </summary>
        /// <param name="alias">The entry alias.</param>
        /// <exception cref="ArgumentNullException"><paramref name="alias"/> is <c>null</c>.</exception>
        public bool IsKeyEntry(string alias)
        {
            if (alias == null)
                throw new ArgumentNullException(nameof(alias));

            return m_keys.ContainsKey(alias);
        }

        /// <summary>Gets all aliases in this store (union of certificate and key aliases).</summary>
        public IEnumerable<string> Aliases
        {
            get
            {
                var aliases = new HashSet<string>(m_certs.Keys);
                aliases.UnionWith(m_keys.Keys);
                return CollectionUtilities.Proxy(aliases);
            }
        }

        /// <summary>
        /// Returns <c>true</c> if an entry exists under the given alias.
        /// </summary>
        /// <param name="alias">The entry alias.</param>
        /// <exception cref="ArgumentNullException"><paramref name="alias"/> is <c>null</c>.</exception>
        public bool ContainsAlias(string alias)
        {
            if (alias == null)
                throw new ArgumentNullException(nameof(alias));

            return m_certs.ContainsKey(alias) || m_keys.ContainsKey(alias);
        }

        /// <summary>
        /// Returns the certificate entry for the alias — either a certificate-only entry or the end-entity
        /// certificate associated with a private-key alias.
        /// </summary>
        /// <param name="alias">The entry alias.</param>
        /// <returns>The certificate entry, or <c>null</c> if not found.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="alias"/> is <c>null</c>.</exception>
        public X509CertificateEntry GetCertificate(string alias)
        {
            if (alias == null)
                throw new ArgumentNullException(nameof(alias));

            if (m_certs.TryGetValue(alias, out var cert))
                return cert;

            var keyCertsKey = alias;
            if (m_localIDs.TryGetValue(alias, out var localID))
            {
                keyCertsKey = localID;
            }

            return CollectionUtilities.GetValueOrNull(m_keyCerts, keyCertsKey);
        }

        /// <summary>
        /// Finds the alias of the first entry whose certificate equals <paramref name="cert"/>.
        /// </summary>
        /// <param name="cert">The certificate to search for.</param>
        /// <returns>The alias, or <c>null</c> if not found.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="cert"/> is <c>null</c>.</exception>
        public string GetCertificateAlias(X509Certificate cert)
        {
            if (cert == null)
                throw new ArgumentNullException(nameof(cert));

            foreach (var entry in m_certs)
            {
                if (entry.Value.Certificate.Equals(cert))
                    return entry.Key;
            }

            foreach (var entry in m_keyCerts)
            {
                // TODO Needs to account for m_localIDs mappings
                if (entry.Value.Certificate.Equals(cert))
                    return entry.Key;
            }

            return null;
        }

        /// <summary>
        /// Builds the certificate chain for a private-key alias by following Authority Key Identifier
        /// or issuer/subject matching.
        /// </summary>
        /// <param name="alias">The private-key alias.</param>
        /// <returns>The chain from end entity to root, or <c>null</c> if the alias is not a key entry.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="alias"/> is <c>null</c>.</exception>
        public X509CertificateEntry[] GetCertificateChain(string alias)
        {
            if (alias == null)
                throw new ArgumentNullException(nameof(alias));

            if (!IsKeyEntry(alias))
                return null;

            X509CertificateEntry c = GetCertificate(alias);
            if (c == null)
                return null;

            // TODO Ideally an insertion-order Set instead
            var cs = new List<X509CertificateEntry>();

            while (c != null)
            {
                X509Certificate x509c = c.Certificate;
                X509CertificateEntry nextC = null;

                AuthorityKeyIdentifier aki = X509ExtensionUtilities.GetAuthorityKeyIdentifier(x509c);
                if (aki != null)
                {
                    var keyID = aki.KeyIdentifier;
                    if (keyID != null)
                    {
                        nextC = CollectionUtilities.GetValueOrNull(m_chainCerts, new CertID(keyID));
                    }
                }

                if (nextC == null)
                {
                    //
                    // no authority key id, try the Issuer DN
                    //
                    X509Name i = x509c.IssuerDN;
                    X509Name s = x509c.SubjectDN;

                    if (!i.Equivalent(s))
                    {
                        foreach (var entry in m_chainCerts)
                        {
                            X509Certificate cert = entry.Value.Certificate;

                            if (cert.SubjectDN.Equivalent(i))
                            {
                                try
                                {
                                    x509c.Verify(cert.GetPublicKey());

                                    nextC = entry.Value;
                                    break;
                                }
                                catch (InvalidKeyException)
                                {
                                    // TODO What if it doesn't verify?
                                }
                            }
                        }
                    }
                }

                if (cs.Contains(c))
                {
                    c = null;          // we've got a certificate chain loop time to stop
                }
                else
                {
                    cs.Add(c);
                    if (nextC != c) // self signed - end of the chain
                    {
                        c = nextC;
                    }
                    else
                    {
                        c = null;
                    }
                }
            }

            return cs.ToArray();
        }

        /// <summary>
        /// Adds or replaces a certificate-only entry under the given alias.
        /// </summary>
        /// <param name="alias">The entry alias.</param>
        /// <param name="certEntry">The certificate entry to store.</param>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="alias"/> or <paramref name="certEntry"/> is <c>null</c>.
        /// </exception>
        /// <exception cref="ArgumentException">
        /// A private-key entry already exists under <paramref name="alias"/>.
        /// </exception>
        public void SetCertificateEntry(string alias, X509CertificateEntry certEntry)
        {
            if (alias == null)
                throw new ArgumentNullException(nameof(alias));
            if (certEntry == null)
                throw new ArgumentNullException(nameof(certEntry));
            if (m_keys.ContainsKey(alias))
                throw new ArgumentException($"There is a key entry with the name {alias}.", nameof(alias));

            // Added to match bc-java, though it should be impossible for our X509Certificate
            if (certEntry.Certificate.GetPublicKey() == null)
                throw new ArgumentException("Unable to resolve public key for certificate", nameof(certEntry));

            Map(m_certs, m_certsOrder, alias, certEntry);
            Map(m_chainCerts, m_chainCertsOrder, new CertID(certEntry), certEntry);
        }

        /// <summary>
        /// Renames an entry by updating its PKCS#9 friendly name and re-keying internal maps.
        /// </summary>
        /// <param name="alias">The current alias.</param>
        /// <param name="newFriendlyName">The new friendly name.</param>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="alias"/> or <paramref name="newFriendlyName"/> is <c>null</c>.
        /// </exception>
        public void SetFriendlyName(string alias, string newFriendlyName)
        {
            if (alias == null)
                throw new ArgumentNullException(nameof(alias));
            if (newFriendlyName == null)
                throw new ArgumentNullException(nameof(newFriendlyName));

            if (alias.Equals(newFriendlyName) || overwriteFriendlyName)
                return;

            if (CollectionUtilities.Remove(m_certs, alias, out var certEntry))
            {
                DeleteCertsEntry(newFriendlyName);

                certEntry.SetFriendlyName(newFriendlyName);
                m_certs.Add(newFriendlyName, certEntry);

                ReplaceOrdering(m_certs.Comparer, m_certsOrder, alias, newFriendlyName);
            }

            if (CollectionUtilities.Remove(m_keys, alias, out var keyEntry))
            {
                DeleteKeysEntry(newFriendlyName);

                keyEntry.SetFriendlyName(newFriendlyName);
                m_keys.Add(newFriendlyName, keyEntry);

                ReplaceOrdering(m_keys.Comparer, m_keysOrder, alias, newFriendlyName);

                // TODO Do we need to check these if m_certs had the alias already?

                if (CollectionUtilities.Remove(m_localIDs, alias, out var localID))
                {
                    m_localIDs.Add(newFriendlyName, localID);
                }
                else if (CollectionUtilities.Remove(m_keyCerts, alias, out var keyCertEntry))
                {
                    keyCertEntry.SetFriendlyName(newFriendlyName);
                    m_keyCerts.Add(newFriendlyName, keyCertEntry);
                }
            }
        }

        /// <summary>
        /// Adds or replaces a private-key entry and optional certificate chain under the given alias.
        /// </summary>
        /// <param name="alias">The entry alias.</param>
        /// <param name="keyEntry">The private-key entry.</param>
        /// <param name="chain">
        /// The certificate chain for the key (required when <paramref name="keyEntry"/> holds a private key).
        /// </param>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="alias"/> or <paramref name="keyEntry"/> is <c>null</c>.
        /// </exception>
        /// <exception cref="ArgumentException">
        /// A private key was supplied without a certificate chain.
        /// </exception>
        public void SetKeyEntry(string alias, AsymmetricKeyEntry keyEntry, X509CertificateEntry[] chain)
        {
            if (alias == null)
                throw new ArgumentNullException(nameof(alias));
            if (keyEntry == null)
                throw new ArgumentNullException(nameof(keyEntry));

            bool chainProvided = !Arrays.IsNullOrEmpty(chain);
            if (keyEntry.Key.IsPrivate && !chainProvided)
                throw new ArgumentException("No certificate chain for private key", nameof(chain));

            // Added to match bc-java, though it should be impossible for our X509Certificate
            if (chainProvided)
            {
                for (int i = 0; i < chain.Length; ++i)
                {
                    if (chain[i].Certificate.GetPublicKey() == null)
                        throw new ArgumentException($"Unable to resolve public key for certificate {i}", nameof(chain));
                }
            }

            if (m_keys.ContainsKey(alias))
            {
                DeleteEntry(alias);
            }

            Map(m_keys, m_keysOrder, alias, keyEntry);

            if (chainProvided)
            {
                Map(m_certs, m_certsOrder, alias, chain[0]);

                foreach (var certificateEntry in chain)
                {
                    Map(m_chainCerts, m_chainCertsOrder, new CertID(certificateEntry), certificateEntry);
                }
            }
        }

        /// <summary>Removes the entry (certificate and/or key) for the given alias.</summary>
        /// <param name="alias">The entry alias.</param>
        /// <exception cref="ArgumentNullException"><paramref name="alias"/> is <c>null</c>.</exception>
        public void DeleteEntry(string alias)
        {
            if (alias == null)
                throw new ArgumentNullException(nameof(alias));

            DeleteCertsEntry(alias);
            DeleteKeysEntry(alias);
        }

        private void DeleteCertsEntry(string alias)
        {
            if (Remove(m_certs, m_certsOrder, alias, out var certEntry))
            {
                Remove(m_chainCerts, m_chainCertsOrder, new CertID(certEntry));
            }
        }

        private void DeleteKeysEntry(string alias)
        {
            if (Remove(m_keys, m_keysOrder, alias))
            {
                var keyCertsKey = alias;
                if (CollectionUtilities.Remove(m_localIDs, alias, out var localID))
                {
                    keyCertsKey = localID;
                }

                if (CollectionUtilities.Remove(m_keyCerts, keyCertsKey, out var keyCertEntry))
                {
                    Remove(m_chainCerts, m_chainCertsOrder, new CertID(keyCertEntry));
                }
            }
        }

        /// <summary>
        /// Returns <c>true</c> if the alias refers to an entry assignable to <paramref name="entryType"/>.
        /// </summary>
        /// <param name="alias">The entry alias.</param>
        /// <param name="entryType"><see cref="X509CertificateEntry"/> or <see cref="AsymmetricKeyEntry"/>.</param>
        public bool IsEntryOfType(string alias, Type entryType)
        {
            if (entryType == typeof(X509CertificateEntry))
                return IsCertificateEntry(alias);

            if (entryType == typeof(AsymmetricKeyEntry))
                return IsKeyEntry(alias) && GetCertificate(alias) != null;

            return false;
        }

        /// <summary>Gets the number of distinct aliases in this store.</summary>
        public int Count
        {
            get
            {
                int count = m_certs.Count;

                foreach (var key in m_keys.Keys)
                {
                    if (!m_certs.ContainsKey(key))
                    {
                        ++count;
                    }
                }

                return count;
            }
        }

        /// <summary>
        /// Writes this store as a PKCS#12 PFX structure to a stream.
        /// </summary>
        /// <param name="stream">The output stream.</param>
        /// <param name="password">
        /// The password used to encrypt shrouded key bags and the integrity MAC, or <c>null</c> for unencrypted keys.
        /// </param>
        /// <param name="random">Randomness source for salts and IVs.</param>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="stream"/> or <paramref name="random"/> is <c>null</c>.
        /// </exception>
        public void Save(Stream stream, char[] password, SecureRandom random)
        {
            if (stream == null)
                throw new ArgumentNullException(nameof(stream));
            if (random == null)
                throw new ArgumentNullException(nameof(random));

            // TODO[pkcs12] Support more conventional config setting for this?
            int storeIterations = Pkcs12Utilities.GetDefaultStoreIterationCount();

            // a file loaded from disk keeps its own MAC count, otherwise twice the PBE count
            int macIterations = m_macIterations;
            if (macIterations <= 0)
            {
                macIterations = 2 * storeIterations;
            }

            //
            // handle the keys
            //
            Asn1EncodableVector keyBags = new Asn1EncodableVector(m_keys.Count);
            for (uint i = reverseCertificates ? (uint)m_keysOrder.Count-1 : 0;
                 i < m_keysOrder.Count;
                 i = reverseCertificates ? i-1 : i+1)
            {
                var name = m_keysOrder[(int)i];
                var privKey = m_keys[name];

                // TODO Configurable salt length?
                byte[] kSalt = SecureRandom.GetNextBytes(random, SaltSize);

                DerObjectIdentifier bagOid;
                Asn1Encodable bagData;

                if (password == null || keyAlgorithm == null)
                {
                    bagOid = PkcsObjectIdentifiers.KeyBag;
                    bagData = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privKey.Key);
                }
                else
                {
                    bagOid = PkcsObjectIdentifiers.Pkcs8ShroudedKeyBag;
                    if (keyPrfAlgorithm != null)
                    {
                        bagData = EncryptedPrivateKeyInfoFactory.CreateEncryptedPrivateKeyInfo(keyAlgorithm,
                            keyPrfAlgorithm, password, kSalt, storeIterations, random, privKey.Key);
                    }
                    else
                    {
                        bagData = EncryptedPrivateKeyInfoFactory.CreateEncryptedPrivateKeyInfo(keyAlgorithm, password,
                            kSalt, storeIterations, privKey.Key);
                    }
                }

                Asn1EncodableVector kName = new Asn1EncodableVector();

                foreach (var oid in privKey.BagAttributeKeys)
                {
                    // NB: Ignore any existing FriendlyName
                    if (PkcsObjectIdentifiers.Pkcs9AtFriendlyName.Equals(oid))
                        continue;

                    kName.Add(new DerSequence(oid, new DerSet(privKey[oid])));
                }

                //
                // make sure we are using the local alias on store
                //
                // NB: We always set the FriendlyName based on 'name'
                kName.Add(CreateEntryFriendlyName(name, privKey));

                //
                // make sure we have a local key-id
                //
                if (privKey[PkcsObjectIdentifiers.Pkcs9AtLocalKeyID] == null)
                {
                    AddLocalKeyID(kName, GetCertificate(name));
                }

                keyBags.Add(new SafeBag(bagOid, bagData, DerSet.FromVector(kName)));
            }

            byte[] keyBagsEncoding = new DerSequence(keyBags).GetDerEncoded();
            ContentInfo keysInfo = new ContentInfo(PkcsObjectIdentifiers.Data, new BerOctetString(keyBagsEncoding));

            //
            // certificate processing
            //

            Asn1EncodableVector certBags = new Asn1EncodableVector(m_keys.Count);
            var doneCerts = new HashSet<X509Certificate>();

            for (uint i = reverseCertificates ? (uint)m_keysOrder.Count-1 : 0;
                 i < m_keysOrder.Count;
                 i = reverseCertificates ? i-1 : i+1)
            {
                string name = m_keysOrder[(int)i];
                X509CertificateEntry certEntry = GetCertificate(name);
                CertBag certBag = CreateCertBag(certEntry.Certificate);

                Asn1EncodableVector bagAttributes = new Asn1EncodableVector();

                foreach (var oid in certEntry.BagAttributeKeys)
                {
                    // NB: Ignore any existing FriendlyName
                    if (PkcsObjectIdentifiers.Pkcs9AtFriendlyName.Equals(oid))
                        continue;

                    bagAttributes.Add(new DerSequence(oid, new DerSet(certEntry[oid])));
                }

                //
                // make sure we are using the local alias on store
                //
                // NB: We always set the FriendlyName based on 'name'
                bagAttributes.Add(CreateEntryFriendlyName(name, certEntry));

                //
                // make sure we have a local key-id
                //
                if (certEntry[PkcsObjectIdentifiers.Pkcs9AtLocalKeyID] == null)
                {
                    AddLocalKeyID(bagAttributes, certEntry);
                }

                certBags.Add(new SafeBag(PkcsObjectIdentifiers.CertBag, certBag, DerSet.FromVector(bagAttributes)));

                doneCerts.Add(certEntry.Certificate);
            }

            for (uint j = reverseCertificates ? (uint)m_certsOrder.Count-1 : 0;
                 j < m_certsOrder.Count;
                 j = reverseCertificates ? j-1 : j+1)
            {
                var alias = m_certsOrder[(int)j];
                var certEntry = m_certs[alias];

                if (m_keys.ContainsKey(alias))
                    continue;

                CertBag certBag = CreateCertBag(certEntry.Certificate);

                Asn1EncodableVector bagAttributes = new Asn1EncodableVector();

                foreach (var oid in certEntry.BagAttributeKeys)
                {
                    // a certificate not immediately linked to a key doesn't require
                    // a localKeyID and will confuse some PKCS12 implementations.
                    //
                    // If we find one, we'll prune it out.
                    if (PkcsObjectIdentifiers.Pkcs9AtLocalKeyID.Equals(oid))
                        continue;

                    // NB: Ignore any existing FriendlyName
                    if (PkcsObjectIdentifiers.Pkcs9AtFriendlyName.Equals(oid))
                        continue;

                    if (MiscObjectIdentifiers.id_oracle_pkcs12_trusted_key_usage.Equals(oid))
                        continue;

                    bagAttributes.Add(new DerSequence(oid, new DerSet(certEntry[oid])));
                }

                //
                // make sure we are using the local alias on store
                //
                // NB: We always set the FriendlyName based on 'certId'
                bagAttributes.Add(CreateEntryFriendlyName(alias, certEntry));

                // the Oracle PKCS12 parser looks for a trusted key usage for named certificates as well
                if (enableOracleTrustedKeyUsage)
                {
                    Asn1Object eku = certEntry.Certificate.GetExtensionParsedValue(X509Extensions.ExtendedKeyUsage);

                    DerSet attrValue;
                    if (eku != null)
                    {
                        attrValue = new DerSet(ExtendedKeyUsage.GetInstance(eku).GetAllUsagesArray());
                    }
                    else
                    {
                        attrValue = new DerSet(KeyPurposeID.AnyExtendedKeyUsage);
                    }

                    bagAttributes.Add(
                        new DerSequence(MiscObjectIdentifiers.id_oracle_pkcs12_trusted_key_usage, attrValue));
                }

                certBags.Add(new SafeBag(PkcsObjectIdentifiers.CertBag, certBag, DerSet.FromVector(bagAttributes)));

                doneCerts.Add(certEntry.Certificate);
            }

            for (uint i = reverseCertificates ? (uint)m_chainCertsOrder.Count-1 : 0;
                 i < m_chainCertsOrder.Count;
                 i = reverseCertificates ? i-1 : i+1)
            {
                CertID certID = m_chainCertsOrder[(int)i];
                X509CertificateEntry certEntry = m_chainCerts[certID];
                X509Certificate cert = certEntry.Certificate;

                if (doneCerts.Contains(cert))
                    continue;

                CertBag certBag = CreateCertBag(cert);

                Asn1EncodableVector fName = new Asn1EncodableVector();

                foreach (var oid in certEntry.BagAttributeKeys)
                {
                    // a certificate not immediately linked to a key doesn't require
                    // a localKeyID and will confuse some PKCS12 implementations.
                    //
                    // If we find one, we'll prune it out.
                    if (PkcsObjectIdentifiers.Pkcs9AtLocalKeyID.Equals(oid))
                        continue;

                    fName.Add(new DerSequence(oid, new DerSet(certEntry[oid])));
                }

                certBags.Add(new SafeBag(PkcsObjectIdentifiers.CertBag, certBag, DerSet.FromVector(fName)));
            }

            byte[] certBagsEncoding = new DerSequence(certBags).GetDerEncoded();

            ContentInfo certsInfo;
            if (password == null || certAlgorithm == null)
            {
                certsInfo = new ContentInfo(PkcsObjectIdentifiers.Data, new BerOctetString(certBagsEncoding));
            }
            else
            {
                // TODO Configurable salt length?
                byte[] cSalt = SecureRandom.GetNextBytes(random, SaltSize);
                int cIterations = storeIterations;

                AlgorithmIdentifier encAlgID;

                if (certPrfAlgorithm != null)
                {
                    var encParams = PbeUtilities.GenerateAlgorithmParameters(certAlgorithm, certPrfAlgorithm, cSalt,
                        cIterations, random);

                    encAlgID = new AlgorithmIdentifier(PkcsObjectIdentifiers.IdPbeS2, encParams);
                }
                else
                {
                    var encParams = new Pkcs12PbeParams(cSalt, cIterations);

                    encAlgID = new AlgorithmIdentifier(certAlgorithm, encParams);
                }

                byte[] certBytes = CryptPbeData(true, encAlgID, password, false, certBagsEncoding);

                certsInfo = new ContentInfo(PkcsObjectIdentifiers.EncryptedData,
                    new EncryptedData(PkcsObjectIdentifiers.Data, encAlgID, new BerOctetString(certBytes)));
            }

            ContentInfo[] info = new ContentInfo[]{ keysInfo, certsInfo };

            byte[] data = new AuthenticatedSafe(info).GetEncoded(
                useDerEncoding ? Asn1Encodable.Der : Asn1Encodable.Ber);

            ContentInfo mainInfo = new ContentInfo(PkcsObjectIdentifiers.Data, new BerOctetString(data));

            //
            // create the mac
            //
            MacData macData = null;
            if (password != null)
            {
                /*
                 * TODO MAC configuration is currently at least inherited from a Load call (if any).
                 * We'd still like explicit control for new files and to override for existing ones:
                 * - other HMAC digest algorithms (SHA-224, SHA-256, SHA384, etc.)
                 * - PBMAC1 (RFC 9579)
                 * - salt length
                 * - iterations (already possible via Properties)
                 */
                var macDigestAlgorithm = m_macDigestAlgorithm;
                int saltLength = m_macSaltLength;

                byte[] salt = SecureRandom.GetNextBytes(random, saltLength);

                byte[] macResult = CalculatePbeMac(macDigestAlgorithm, salt, macIterations, password,
                    wrongPkcs12Zero: false, data);

                var digInfo = new DigestInfo(macDigestAlgorithm, DerOctetString.WithContents(macResult));

                macData = new MacData(digInfo, DerOctetString.WithContents(salt), DerInteger.ValueOf(macIterations));
            }

            //
            // output the Pfx
            //
            Pfx pfx = new Pfx(mainInfo, macData);

            pfx.EncodeTo(stream, useDerEncoding ? Asn1Encodable.Der : Asn1Encodable.Ber);
        }

        private DerSequence CreateEntryFriendlyName(string alias, Pkcs12Entry entry)
        {
            DerSet friendlyName = DerSet.Empty;

            if (overwriteFriendlyName)
            {
                friendlyName = new DerSet(new DerBmpString(alias));
            }
            else if (entry.TryGetAttribute(PkcsObjectIdentifiers.Pkcs9AtFriendlyName, out var attribute))
            {
                friendlyName = new DerSet(attribute);
            }

            return new DerSequence(PkcsObjectIdentifiers.Pkcs9AtFriendlyName, friendlyName);
        }

        internal static byte[] CalculatePbeMac(AlgorithmIdentifier macAlgID, byte[] salt, int iterations,
            char[] password, bool wrongPkcs12Zero, byte[] data)
        {
            var macAlgOid = macAlgID.Algorithm;

            // TODO Convert to HMAC algorithm here (restrict valid digest OIDs) instead of PbeUtilities doing it
            // TODO Support PBMAC1
            var pbeParameters = PbeUtilities.GenerateAlgorithmParameters(macAlgOid, salt, iterations);
            var cipherParameters = PbeUtilities.GenerateCipherParameters(macAlgOid, password, wrongPkcs12Zero,
                pbeParameters);

            IMac mac = (IMac)PbeUtilities.CreateEngine(macAlgOid);
            mac.Init(cipherParameters);
            return MacUtilities.DoFinal(mac, data);
        }

        internal static bool VerifyPbeMac(MacData macData, int iterations, char[] password, bool wrongPkcs12Zero,
            byte[] data)
        {
            DigestInfo mac = macData.Mac;
            byte[] macResult = CalculatePbeMac(mac.DigestAlgorithm, macData.MacSalt.GetOctets(), iterations, password,
                wrongPkcs12Zero, data);
            return Arrays.FixedTimeEquals(macResult, mac.Digest.GetOctets());
        }

        private static void AddLocalKeyID(Asn1EncodableVector v, X509CertificateEntry certEntry) =>
            AddLocalKeyID(v, certEntry.Certificate);

        private static void AddLocalKeyID(Asn1EncodableVector v, X509Certificate c) =>
            v.Add(new DerSequence(PkcsObjectIdentifiers.Pkcs9AtLocalKeyID, new DerSet(CreateLocalKeyID(c))));

        private static CertBag CreateCertBag(X509Certificate c) =>
            new CertBag(PkcsObjectIdentifiers.X509Certificate, new DerOctetString(c.GetEncoded()));

        private static Asn1OctetString CreateLocalKeyID(X509Certificate certificate) =>
            X509ExtensionUtilities.CalculateKeyIdentifier(certificate);

        private static byte[] CryptPbeData(bool forEncryption, AlgorithmIdentifier algID, char[] password,
            bool wrongPkcs12Zero, byte[] data)
        {
            if (!(PbeUtilities.CreateEngine(algID) is IBufferedCipher cipher))
                throw new Exception("Unknown encryption algorithm: " + algID.Algorithm);

            Asn1Encodable pbeParameters;
            if (PkcsObjectIdentifiers.IdPbeS2.Equals(algID.Algorithm))
            {
                wrongPkcs12Zero = false;
                pbeParameters = PbeS2Parameters.GetInstance(algID.Parameters);
            }
            else
            {
                pbeParameters = Pkcs12PbeParams.GetInstance(algID.Parameters);
            }

            ICipherParameters cipherParameters = PbeUtilities.GenerateCipherParameters(algID.Algorithm, password,
                wrongPkcs12Zero, pbeParameters);
            cipher.Init(forEncryption, cipherParameters);
            return cipher.DoFinal(data);
        }

        private static void Clear<K, V>(Dictionary<K, V> d, List<K> o)
        {
            d.Clear();
            o.Clear();
        }

        private static void Map<K, V>(Dictionary<K, V> d, List<K> o, K k, V v)
        {
            if (d.ContainsKey(k))
            {
                RemoveOrdering(d.Comparer, o, k);
            }

            o.Add(k);
            d[k] = v;
        }

        private static bool Remove<K, V>(Dictionary<K, V> d, List<K> o, K k)
        {
            bool result = d.Remove(k);
            if (result)
            {
                RemoveOrdering(d.Comparer, o, k);
            }
            return result;
        }

        private static bool Remove<K, V>(Dictionary<K, V> d, List<K> o, K k, out V v)
        {
            bool result = CollectionUtilities.Remove(d, k, out v);
            if (result)
            {
                RemoveOrdering(d.Comparer, o, k);
            }
            return result;
        }

        private static void RemoveOrdering<K>(IEqualityComparer<K> c, List<K> o, K k)
        {
            int index = o.FindIndex(e => c.Equals(k, e));
            if (index >= 0)
            {
                o.RemoveAt(index);
            }
        }

        private static void ReplaceOrdering<K>(IEqualityComparer<K> c, List<K> o, K oldKey, K newKey)
        {
            int index = o.FindIndex(e => c.Equals(oldKey, e));
            if (index >= 0)
            {
                o[index] = newKey;
            }
        }
    }
}
