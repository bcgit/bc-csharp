using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Collections;
using Org.BouncyCastle.Utilities.Encoders;
using Org.BouncyCastle.Utilities.IO.Pem;
using Org.BouncyCastle.X509;

namespace Org.BouncyCastle.OpenSsl
{
    /// <summary>Class for reading OpenSSL PEM encoded streams.</summary>
    /// <remarks>
    /// The streams may contain X509 certificates, CRLs, certification requests, PKCS#8 and traditional OpenSSL
    /// encoded keys and PKCS#7 objects. In the case of PKCS#7 objects the reader returns a CMS ContentInfo object;
    /// keys and certificates are returned using the appropriate Bouncy Castle type.
    /// </remarks>
    public class PemReader
        : Utilities.IO.Pem.PemReader
    {
        //private static readonly Dictionary<string, PemObjectParser> Parsers = new Dictionary<string, PemObjectParser>();

        static PemReader()
        {
            //Parsers.Add("CERTIFICATE REQUEST", new PKCS10CertificationRequestParser());
            //Parsers.Add("NEW CERTIFICATE REQUEST", new PKCS10CertificationRequestParser());
            //Parsers.Add("CERTIFICATE", new X509CertificateParser(provider));
            //Parsers.Add"TRUSTED CERTIFICATE", new X509TrustedCertificateParser());
            //Parsers.Add("X509 CERTIFICATE", new X509CertificateParser(provider));
            //Parsers.Add("X509 CRL", new X509CRLParser(provider));
            //Parsers.Add("PKCS7", new PKCS7Parser());
            //Parsers.Add("ATTRIBUTE CERTIFICATE", new X509AttributeCertificateParser());
            //Parsers.Add("EC PARAMETERS", new ECNamedCurveSpecParser());
            //Parsers.Add("PUBLIC KEY", new PublicKeyParser(provider));
            //Parsers.Add("RSA PUBLIC KEY", new RSAPublicKeyParser(provider));
            //Parsers.Add("RSA PRIVATE KEY", new RSAKeyPairParser(provider));
            //Parsers.Add("DSA PRIVATE KEY", new DSAKeyPairParser(provider));
            //Parsers.Add("EC PRIVATE KEY", new ECDSAKeyPairParser(provider));
            //Parsers.Add("ENCRYPTED PRIVATE KEY", new EncryptedPrivateKeyParser(provider));
            //Parsers.Add("PRIVATE KEY", new PrivateKeyParser(provider));
        }

        private readonly IPasswordFinder pFinder;

        /// <summary>Create a new PemReader.</summary>
        /// <param name="reader">The reader to read the PEM data from.</param>
        public PemReader(TextReader reader)
            : this(reader, null)
        {
        }

        /// <summary>Create a new PemReader with a password finder.</summary>
        /// <param name="reader">The reader to read the PEM data from.</param>
        /// <param name="pFinder">The password finder used to obtain passwords for encrypted objects.</param>
        public PemReader(TextReader reader, IPasswordFinder pFinder)
            : base(reader)
        {
            this.pFinder = pFinder;
        }

        /// <summary>Read the next object from the stream.</summary>
        /// <returns>The object read, or null if the end of the stream has been reached.</returns>
        /// <exception cref="IOException">The object type is not recognised or the object cannot be parsed.
        /// </exception>
        /// <exception cref="PemException">The object is malformed.</exception>
        /// <exception cref="PasswordException">
        /// A password is needed to decrypt the object but no usable password is available.
        /// </exception>
        public object ReadObject()
        {
            PemObject obj = ReadPemObject();

            if (obj == null)
                return null;

            // TODO Follow Java build and map to parser objects?
            //if (parsers.Contains(obj.Type))
            //    return ((PemObjectParser)parsers[obj.Type]).ParseObject(obj);

            if (Platform.EndsWith(obj.Type, "PRIVATE KEY"))
                return ReadPrivateKey(obj);

            switch (obj.Type)
            {
            case "PUBLIC KEY":
                return ReadPublicKey(obj);
            case "RSA PUBLIC KEY":
                return ReadRsaPublicKey(obj);
            case "CERTIFICATE REQUEST":
            case "NEW CERTIFICATE REQUEST":
                return ReadCertificateRequest(obj);
            case "CERTIFICATE":
            case "X509 CERTIFICATE":
                return ReadCertificate(obj);
            case "TRUSTED CERTIFICATE":
                return ReadTrustedCertificate(obj);
            case "PKCS7":
            case "CMS":
                return ReadPkcs7(obj);
            case "X509 CRL":
                return ReadCrl(obj);
            case "ATTRIBUTE CERTIFICATE":
                return ReadAttributeCertificate(obj);
            case "EC PARAMETERS":
                return ReadECParameters(obj);
            default:
                throw new IOException("unrecognised object: " + obj.Type);
            }
        }

        private static AsymmetricKeyParameter ReadRsaPublicKey(PemObject pemObject)
        {
            RsaPublicKeyStructure rsaPublicKey = RsaPublicKeyStructure.GetInstance(pemObject.Content);

            return new RsaKeyParameters(isPrivate: false, rsaPublicKey.Modulus, rsaPublicKey.PublicExponent);
        }

        private static AsymmetricKeyParameter ReadPublicKey(PemObject pemObject) =>
            PublicKeyFactory.CreateKey(pemObject.Content);

        /**
        * Reads in a X509Certificate.
        *
        * @return the X509Certificate
        * @throws IOException if an I/O error occured
        */
        private static X509Certificate ReadCertificate(PemObject pemObject)
        {
            try
            {
                return new X509Certificate(pemObject.Content);
            }
            catch (Exception e)
            {
                throw new PemException("problem parsing certificate: " + e.ToString());
            }
        }

        private static X509TrustedCertificateBlock ReadTrustedCertificate(PemObject pemObject)
        {
            try
            {
                return new X509TrustedCertificateBlock(pemObject.Content);
            }
            catch (Exception e)
            {
                throw new PemException("problem parsing trusted certificate: " + e.ToString());
            }
        }

        /**
        * Reads in a X509CRL.
        *
        * @return the X509Certificate
        * @throws IOException if an I/O error occured
        */
        private static X509Crl ReadCrl(PemObject pemObject)
        {
            try
            {
                return new X509Crl(pemObject.Content);
            }
            catch (Exception e)
            {
                throw new PemException("problem parsing CRL: " + e.ToString());
            }
        }

        /**
        * Reads in a PKCS10 certification request.
        *
        * @return the certificate request.
        * @throws IOException if an I/O error occured
        */
        private static Pkcs10CertificationRequest ReadCertificateRequest(PemObject pemObject)
        {
            try
            {
                return new Pkcs10CertificationRequest(pemObject.Content);
            }
            catch (Exception e)
            {
                throw new PemException("problem parsing certificatiopn request: " + e.ToString());
            }
        }

        /**
        * Reads in a X509 Attribute Certificate.
        *
        * @return the X509 Attribute Certificate
        * @throws IOException if an I/O error occured
        */
        private static X509V2AttributeCertificate ReadAttributeCertificate(PemObject pemObject) =>
            new X509V2AttributeCertificate(pemObject.Content);

        private static X962Parameters ReadECParameters(PemObject pemObject) =>
            X962Parameters.GetInstance(pemObject.Content);

        /**
        * Reads in a PKCS7 object. This returns a ContentInfo object suitable for use with the CMS
        * API.
        *
        * @return the X509Certificate
        * @throws IOException if an I/O error occured
        */
        // TODO[api] Consider returning Asn1.Pkcs.ContentInfo
        private static Asn1.Cms.ContentInfo ReadPkcs7(PemObject pemObject)
        {
            try
            {
                return Asn1.Cms.ContentInfo.GetInstance(pemObject.Content);
            }
            catch (Exception e)
            {
                throw new PemException("problem parsing PKCS7 object: " + e.ToString());
            }
        }

        /**
        * Read a Key Pair
        */
        private object ReadPrivateKey(PemObject pemObject)
        {
            //
            // extract the key
            //
            Debug.Assert(Platform.EndsWith(pemObject.Type, "PRIVATE KEY"));

            string type = pemObject.Type.Substring(0, pemObject.Type.Length - "PRIVATE KEY".Length).Trim();
            byte[] keyBytes = pemObject.Content;

            var fields = new Dictionary<string, string>();
            foreach (PemHeader header in pemObject.Headers)
            {
                fields[header.Name] = header.Value;
            }

            string procType = CollectionUtilities.GetValueOrNull(fields, "Proc-Type");

            if (procType == "4,ENCRYPTED")
            {
                if (pFinder == null)
                    throw new PasswordException("No password finder specified, but a password is required");

                char[] password = pFinder.GetPassword();
                if (password == null)
                    throw new PasswordException("Password is null, but a password is required");

                if (!fields.TryGetValue("DEK-Info", out var dekInfo))
                    throw new PemException("missing DEK-info");

                string[] tknz = dekInfo.Split(',');

                string dekAlgName = tknz[0].Trim();
                byte[] iv = Hex.Decode(tknz[1].Trim());

                keyBytes = PemUtilities.Crypt(false, keyBytes, password, dekAlgName, iv);
            }

            try
            {
                AsymmetricKeyParameter pubSpec, privSpec;
                Asn1Sequence seq = Asn1Sequence.GetInstance(keyBytes);

                switch (type)
                {
                case "RSA":
                {
                    if (seq.Count != 9)
                        throw new PemException("malformed sequence in RSA private key");

                    RsaPrivateKeyStructure rsa = RsaPrivateKeyStructure.GetInstance(seq);

                    pubSpec = new RsaKeyParameters(false, rsa.Modulus, rsa.PublicExponent);
                    privSpec = new RsaPrivateCrtKeyParameters(
                        rsa.Modulus, rsa.PublicExponent, rsa.PrivateExponent,
                        rsa.Prime1, rsa.Prime2, rsa.Exponent1, rsa.Exponent2,
                        rsa.Coefficient);

                    break;
                }

                case "DSA":
                {
                    if (seq.Count != 6)
                        throw new PemException("malformed sequence in DSA private key");

                    DerInteger v = DerInteger.GetInstance(seq[0]);
                    if (!v.HasValue(0))
                        throw new PemException("wrong version for DSA private key");

                    DerInteger p = (DerInteger)seq[1];
                    DerInteger q = (DerInteger)seq[2];
                    DerInteger g = (DerInteger)seq[3];
                    DerInteger y = (DerInteger)seq[4];
                    DerInteger x = (DerInteger)seq[5];

                    DsaParameters parameters = new DsaParameters(p.Value, q.Value, g.Value);

                    privSpec = new DsaPrivateKeyParameters(x.Value, parameters);
                    pubSpec = new DsaPublicKeyParameters(y.Value, parameters);

                    break;
                }

                case "EC":
                {
                    ECPrivateKeyStructure pKey = ECPrivateKeyStructure.GetInstance(seq);
                    AlgorithmIdentifier algId = new AlgorithmIdentifier(
                        X9ObjectIdentifiers.IdECPublicKey, pKey.Parameters);

                    PrivateKeyInfo privInfo = new PrivateKeyInfo(algId, pKey.ToAsn1Object());

                    // TODO Are the keys returned here ECDSA, as Java version forces?
                    privSpec = PrivateKeyFactory.CreateKey(privInfo);

                    DerBitString pubKey = pKey.PublicKey;
                    if (pubKey != null)
                    {
                        SubjectPublicKeyInfo pubInfo = new SubjectPublicKeyInfo(algId, pubKey);

                        // TODO Are the keys returned here ECDSA, as Java version forces?
                        pubSpec = PublicKeyFactory.CreateKey(pubInfo);
                    }
                    else
                    {
                        pubSpec = ECKeyPairGenerator.GetCorrespondingPublicKey(
                            (ECPrivateKeyParameters)privSpec);
                    }

                    break;
                }

                case "ENCRYPTED":
                {
                    if (pFinder == null)
                        throw new PasswordException("No password finder specified, but a password is required");

                    char[] password = pFinder.GetPassword();

                    if (password == null)
                        throw new PasswordException("Password is null, but a password is required");

                    return PrivateKeyFactory.DecryptKey(password, EncryptedPrivateKeyInfo.GetInstance(seq));
                }

                case "":
                {
                    return PrivateKeyFactory.CreateKey(PrivateKeyInfo.GetInstance(seq));
                }

                default:
                    throw new ArgumentException("Unknown key type: " + type, "type");
                }

                return new AsymmetricCipherKeyPair(pubSpec, privSpec);
            }
            catch (IOException)
            {
                throw;
            }
            catch (Exception e)
            {
                throw new PemException("problem creating " + type + " private key", e);
            }
        }
    }
}
