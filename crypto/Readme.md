## The Bouncy Castle C# Cryptographic API

### Contents:

1. [The Bouncy Castle Cryptographic C#® API](#the-bouncy-castle-c-cryptographic-api)
   1. [Contents:](#contents)
   2. [License & Contributors:](#license--contributors)
   3. [Features:](#features)
   4. [How To Build.](#how-to-build)
   5. [The Source:](#the-source)
   6. [Documentation:](#documentation)
   7. [For first time users.](#for-first-time-users)
   8. [Notes:](#notes)
      1. [Release 2.8.0](#release-280-tbd)
      2. [Release 2.7.0](#release-270-thursday-july-30-2026)
      3. [Release 2.6.2](#release-262-thursday-july-31-2025)
      4. [Release 2.6.1](#release-261-thursday-may-22-2025)
      5. [Release 2.6.0](#release-260-thursday-may-15-2025)
      6. [Release 2.5.1](#release-251-friday-feb-7-2025)
      7. [Release 2.5.0](#release-250-sunday-december-1-2024)
      8. [Release 2.4.0](#release-240-monday-may-27-2024)
      9. [Release 2.3.1](#release-231-tuesday-may-7-2024)
      10. [Release 2.3.0](#release-230-monday-february-5-2024)
      11. [Release 2.2.1](#release-221-friday-april-21-2023)
      12. [Release 2.2.0](#release-220-monday-april-17-2023)
      13. [Release 2.1.1](#release-211-saturday-february-18-2023)
      14. [Release 2.1.0](#release-210-saturday-february-18-2023)
      15. [Release 2.0.0](#release-200-tuesday-november-15-2022)
      16. [Release 1.9.0](#release-190-sunday-october-17-2021)
      17. [Release 1.8.10](#release-1810-tuesday-february-16-2021)
      18. [Release 1.8.9](#release-189-tuesday-december-8-2020)
      19. [Release 1.8.8](#release-188-monday-september-21-2020)
      20. [Release 1.8.7](#release-187-thursday-july-30-2020)
      21. [Release 1.8.6](#release-186-friday-february-21-2020)
      22. [Release 1.8.5](#release-185-thursday-january-31-2019)
      23. [Release 1.8.4](#release-184-saturday-october-27-2018)
      24. [Release 1.8.3](#release-183-saturday-august-11-2018)
      25. [Release 1.8.2](#release-182-monday-april-9-2018)
      26. [Release 1.8.1](#release-181-monday-december-28-2015)
      27. [Release 1.8.0](#release-180-sunday-november-22-2015)
      28. [Release 1.7](#release-17-thursday-april-7-2011)
      29. [Release 1.6.1](#release-161-monday-february-8-2010)
      30. [Release 1.6](#release-16-thursday-february-4-2010)
      31. [Release 1.5](#release-15-tuesday-august-18-2009)
      32. [Release 1.4](#release-14-thursday-august-8-2008)
      33. [Release 1.3](#release-13-saturday-december-8-2007)
      34. [Release 1.2](#release-12-thursday-july-5-2007)
      35. [Release 1.1](#release-11-friday-may-4-2007)
      36. [Release 1.0](#release-10-thursday-january-18-2007)
      37. [Tuesday Febuary 1, 2005](#tuesday-febuary-1-2005)
      38. [Sunday December 12, 2004](#sunday-december-12-2004)
   9. [Trademarks.](#trademarks)

---

### License & Contributors:

See [License](License.html) & [Contributors](Contributors.html) files.

---

### Patents:

Some of the algorithms in the Bouncy Castle APIs are patented in some places. It is up to the user of the library to be aware of their own legal situation, however we have been asked to specifically mention the patents below, in the following terms, at the request of the patent holder.

The BC distribution contains implementations of EC MQV as described in RFC 5753, "Use of ECC Algorithms in CMS". In line with the conditions in:

[http://www.ietf.org/ietf-ftp/IPR/certicom-ipr-rfc-5753.pdf](http://www.ietf.org/ietf-ftp/IPR/certicom-ipr-rfc-5753.pdf)

We state, where EC MQV has not otherwise been disabled or removed: "The use of this product or service is subject to the reasonable, non-discriminatory terms in the Intellectual Property Rights (IPR) Disclosures of Certicom Corp. at the IETF for Use of Elliptic Curve Cryptography (ECC) Algorithms in Cryptographic Message Syntax (CMS) implemented in the product or service."

---

### Features:

- Generation and parsing of PKCS-12 files.
- X.509: Generators and parsers for V1 and V3 certificates, V2 CRLs and attribute certificates.
- PBE algorithms supported by PbeUtilities: PBEwithMD2andDES-CBC, PBEwithMD2andRC2-CBC, PBEwithMD5andDES-CBC, PBEwithMD5andRC2-CBC, PBEwithSHA1andDES-CBC, PBEwithSHA1andRC2-CBC, PBEwithSHA-1and128bitRC4, PBEwithSHA-1and40bitRC4, PBEwithSHA-1and3-keyDESEDE-CBC, PBEwithSHA-1and2-keyDESEDE-CBC, PBEwithSHA-1and128bitRC2-CBC, PBEwithSHA-1and40bitRC2-CBC, PBEwithHmacSHA-1, PBEwithHmacSHA-224, PBEwithHmacSHA-256, PBEwithHmacRIPEMD128, PBEwithHmacRIPEMD160, and PBEwithHmacRIPEMD256.
- Signature algorithms supported by SignerUtilities: MD2withRSA, MD4withRSA, MD5withRSA, RIPEMD128withRSA, RIPEMD160withECDSA, RIPEMD160withRSA, RIPEMD256withRSA, SHA-1withRSA, SHA-224withRSA, SHA-256withRSAandMGF1, SHA-384withRSAandMGF1, SHA-512withRSAandMGF1, SHA-1withDSA, and SHA-1withECDSA.
- Symmetric key algorithms: AES, Blowfish, Camellia, CAST5, CAST6, ChaCha, DES, DESede, GOST28147, HC-128, HC-256, IDEA, ISAAC, Noekeon, RC2, RC4, RC5-32, RC5-64, RC6, Rijndael, Salsa20, SEED, Serpent, Skipjack, SM4, TEA/XTEA, Threefish, Tnepres, Twofish, VMPC and XSalsa20.
- Symmetric key modes: CBC, CFB, CTS, GOFB, OFB, OpenPGPCFB, and SIC (or CTR).
- Symmetric key paddings: ISO10126d2, ISO7816d4, PKCS-5/7, TBC, X.923, and Zero Byte.
- Asymmetric key algorithms: ElGamal, DSA, ECDSA, NaccacheStern and RSA (with blinding).
- Asymmetric key paddings/encodings: ISO9796d1, OAEP, and PKCS-1.
- AEAD block cipher modes: CCM, EAX, GCM and OCB.
- Digests: GOST3411, Keccak, MD2, MD4, MD5, RIPEMD128, RIPEMD160, RIPEMD256, RIPEMD320, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA3, SM3, Tiger, and Whirlpool.
- XOFs: SHAKE.
- Signer mechanisms: DSA, ECDSA, ECGOST3410, ECNR, Ed25519, Ed448, GOST3410, ISO9796d2, PSS, RSA, X9.31-1998.
- Key Agreement: Diffie-Hellman, EC-DH, EC-MQV, J-PAKE, SRP-6a, X25519, X448.
- Macs: CBCBlockCipher, CFBBlockCipher, CMAC, GMAC, GOST28147, HMac, ISO9797 Alg. 3, Poly1305, SipHash, SkeinMac, VMPCMAC.
- PBE generators: PKCS-12, and PKCS-5 - schemes 1 and 2.
- OpenPGP (RFC 4880)
- Cryptographic Message Syntax (CMS, RFC 3852), including streaming API.
- Online Certificate Status Protocol (OCSP, RFC 2560).
- Time Stamp Protocol (TSP, RFC 3161).
- TLS/DTLS client/server up to version 1.2, with support for the most common ciphersuites and extensions, and many less common ones. Non-blocking API available.
- Elliptic Curve Cryptography: support for generic F2m and Fp curves, high-performance custom implementations for many standardized curves.
- Reading/writing of PEM files, including RSA and DSA keys, with a variety of encryptions.
- PKIX certificate path validation

**Porting notes from the old ASN.1 library** For the most part code using the old subset of ASN.1 classes should be easy to transfer, providing the following changes are made:

- DERObject becomes Asn1Object
- DEREncodable becomes Asn1Encodable
- GetDERObject() becomes ToAsn1Object()
- BERConstructedOctetString becomes BerOctetString
- If you were using the older mutable DERConstructedSequence/Set and BERConstructedSequence, use an Asn1EncodableVector in conjunction with DerSequence/Set and BerSequence
- BERInputStream and DERInputStream are replaced with Asn1InputStream
- AsymmetricKeyParameter is now in the Org.Bouncycastle.Crypto namespace

---

### How To Build.

(NOTE: This build system is essentially obsolete and will be withdrawn after the 1.8 series. We have introduced MSBuild project files which will probably be a preferred option if you want to build yourself.)

The BC C# API uses NAnt ([http://nant.sourceforge.net](http://nant.sourceforge.net/)) to provide a platform independent build environment (suggested version NAnt 0.90). There is also a solution file for Visual Studio, and for MonoDevelop. The API works with .NET Framework 1.1 and above. It has been successfully built and tested with Mono versions from 1.1.13 onwards. The source code can be built for .NET Compact Framework 1.0 by setting the compilation flag NETCF_1_0, or .NET Compact Framework 2.0 by setting NETCF_2_0, or Silverlight 2 by setting SILVERLIGHT.

Using a command prompt (DOS window), cd into the 'crypto' folder of this distribution.

**Use,**

- '**nant**' without arguments to compile debug code, the tests and run the tests.
- '**nant compile-release**' to compile release code.
- '**nant compile-debug**' to compile debug code.
- '**nant test**' to run the included unit tests (using NUnit; you may need to edit the build file to set the location where NUnit is installed).

**Output:**

- The compiled API can be found in the 'api/bin/release' & 'api/bin/debug' directories.
- The compiled tests can be found in the 'test/bin' directory (by default a debug build is used for testing).

---

### **The Source:**

The main source code can be found in the 'src' directory.

---

### Documentation:

There is limited documentation available at the moment. Some of the source contains XML comments, but this is a work in progress. We welcome contributions of documentation, which often requires only formatting changes from the corresponding javadoc in the Java API.

---

### For first time users.

**Java® heritage,**

The Bouncy Castle C# API is a port of the Bouncy Castle Java APIs. Approximately %80 of the functionality in the Java build has now been ported. For the most part, the naming conventions of the .NET platform have been adopted. The C# API is constantly kept uptodate with bug fixes and new test cases from the Java build (and vice versa sometimes), thus benefitting from the large user base and real-world use the Java version has seen.

**Please consider.**

The Bouncy Castle C# API is a library of transformations that when combined properly will enable developers to create standard conforming cryptographic systems. In order to use this API you must have some knowledge of how to build cryptographic systems, namely what transformations to use and the when, where and why of their use. Developing good cryptographic systems takes practice and understanding.

There are many resources available online and in book shops; please use those to your advantage.

---

### Notes:

#### Release 2.8.0, TBD

##### Defects Fixed

- OpenPgp: Reject a second ASCII-armor checksum line to avoid possible unbounded recursion.
- Fix IPv6 prefix length parsing in GeneralName iPAddress. Affects prefix lengths that are not a multiple of 16.
- Fix EdiPartyName.ToAsn1Object to use tagging correctly (existing internal usage of this class is unaffected).
- DTLS: Bound the range tracking when reassembling handshake messages to avoid malicious fragmentation DoS.
- TLS: TlsUtilities.ReadFully now reads incrementally to avoid allocating the full declared length up front.
- Pkix: Bound the total number of nodes visited by PkixCertPathBuilder per build (configurable via Properties.X509MaxCertPathBuildNodes).
- HQC: HqcKemExtractor now rejects encapsulations of the wrong length. Decapsulation ignored any bytes beyond the expected ciphertext length, so a ciphertext with trailing bytes appended decapsulated to the same shared secret as the original.
- HQC: The GF(2^8) arithmetic used by Reed-Solomon encoding and decoding no longer uses log/exp/inverse/square lookup tables indexed by secret-derived values, which could leak them through cache timing; it is now table-free and branch-free.
- HQC: Remove secret-dependent branches from decapsulation. Reed-Muller decoding (FindPeaks) used conditional expressions, and the FFT error-position step used Math.Abs, on values derived from the secret error vector; both now use masks.
- OpenSsl: MiscPemGenerator (and so PemWriter.WriteObject) now throws ArgumentNullException when an encryption algorithm is given with a null password. Previously the .NET Framework and netstandard2.0 builds threw, while the net6.0 build silently encrypted with an empty password; code relying on that must now pass a password explicitly.

##### Additional Features and Functionality

- Empty issuer checks added in 2.7.0 can now be optionally disabled on the certificate parsing path, via Properties.X509AllowEmptyIssuerCert.
- HQC: Update to the HQC specification of 2026-10-12 and its reference implementation. The Reed-Solomon field polynomial, the RM(1,7) bit order, the XOF seeding, the secret-key sampler and the weights of all three parameter sets have changed, so keys, ciphertexts and shared secrets are incompatible with earlier releases (public key and ciphertext sizes are unchanged). Private keys are now the 32-byte seedKEM for every parameter set: HqcPrivateKeyParameters rejects other lengths, derives (and caches) the expanded key on first use, and adds GetPublicKeyParameters().

##### Additional Notes

- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 2.7.0, Thursday July 30, 2026

##### Defects Fixed

- ASN.1: Fixed tagging of LinkedCertificate.certIssuer field (CHOICE type).
- ASN.1: Grow definite-length contents incrementally; avoid allocating the full declared length up front, so a short crafted header over a raw stream cannot drive a heap-sized allocation before any data is read.
- ASN.1: Read BMPString through DefiniteLengthInputStream.ToArray for short-header/large-allocation protection.
- ASN.1: Rework sequence-parsing pattern to avoid throwing IndexOutOfRangeException.
- ASN.1: Apply sequence minimum size restriction in X.509 extension types.
- BigInteger: Fix IndexOutOfRangeException for some (negative) signed array inputs.
- BIKE: Make decapsulation Fujisaki-Okamoto-robust and constant-time; avoid a null return/NRE out of Decaps. and a conditional branch.
- CCM: Validate tag length on decryption as well as encryption (CcmBlockCipher).
- CCM: Don't release plaintext on failed decryption (CcmBlockCipher).
- CMS: Fix generation of certs-only signed-data (regression in 2.6.0).
- CMS: Make OriginatorIdentifierOrKey IssuerAndSerialNumber property correctly optional.
- CMS: Reject malformed/empty CMS content (or content-less ContentInfo) with CmsException instead of NullReferenceException.
- CMS: Validate RFC 5084 ICV length in CcmParameters/GcmParameters.
- CMS: Cap the PasswordRecipient PBKDF2 iteration count (CPU-DoS guard).
- CMS: constant-time RSA PKCS#1 v1.5 key-transport unwrap. Avoid a Bleichenbacher padding oracle when unwrapping content keys using RSA/PKCS1. A random-key fallback is used when the padding is invalid, instead of raising a bad padding error. Only possible for fixed size CEK; others are rejected by default (configurable; see CmsAllowLenientRsaPkcs1 in Properties).
- DH: Add proper validation of peer ephemeral values in DHAgreement (small subgroup checks).
- DTLS: Bound handshake reassembly buffer by peer max message size. Without this bound, the reassembly buffer was sized from the attacker-controlled uint24 handshake message length, a memory exhaustion DoS.
- EAX: Validate tag length on init (EaxBlockCipher).
- ElGamal: validate ciphertext components on decryption (small-subgroup confinement).
- Frodo: Fix error sampling to be constant-time.
- HQC: Fix implicit rejection to cover the full 32-byte secret. The conditional move in Decaps was incorrectly bounded by the message length k, instead of SharedSecretBytes. For HQC-128/192 this gave a plaintext-checking oracle on the underlying PKE (HQC-256 unaffected).
- IES: Derive MAC key from a fixed KDF prefix in stream mode to close static-key cross-message forgery (IesEngine).
- IES: When decrypting, verify MAC before DoFinal call to avoid padding oracle (IesEngine).
- JKS: Handle `keytool` ASN.1 format change for key entries as of `v20`.
- KCCM: Propagate carry in gamma counter to stop keystream repeating every 256 blocks (KCcmBlockCipher).
- KCCM: Process G1 nonce-binding block even when no AAD is present (KCcmBlockCipher).
- KCCM: Fix decryption to only output plaintext (i.e. without the MAC); clear plaintext output if MAC verification fails (KCcmBlockCipher).
- KCCM: Fix GetOutputSize, GetUpdateOutputSize methods (KCcmBlockCipher).
- KCCM: Fix nonce expansion (KCcmBlockCipher).
- LMS: public key parsing (including HSS) now enforces the RFC 8554 well-formedness rules.
- ML-KEM: Fix MLKemPrivateKeyParameters.WithPreferredFormat.
- OpenPGP: Fix the issue that bodyLen may exceed int.MaxValue.
- OpenPgp: Fix NPE when encoding signature without hashed area.
- OpenPgp: Fix expiry time calc when later packets increase or remove it.
- OpenPgp: Cap signature and user-attribute subpacket body lengths to avoid potential ~2GB allocation before any read; a pre-auth DoS.
- OpenPgp: Reject bare CR in ASCII-armor header values to stop armor injection.
- OpenPgp: Add Argon2 parameter limits; S2K Argon2 parameters used with only the RFC memory cap and no policy ceiling can force OOM/hang.
- OpenPgp: Obsolete PgpPublicKey.IsRevoked as a misleading name. Replace with HasRevocation and fix NPE for encryption algorithm primary keys.
- OpenPgp: Fix ArmoredInputStream handling of dash-escaping in cleartext-signed (CSF) messages.
- PKCS12: Validate iteration counts.
- PKCS12: Reject empty Pkcs12Store.Load input with IOException instead of NullReferenceException.
- PKCS12: Fix out of memory on looping certificate chain during Pkcs12Store.Load.
- Pkix: Fix potential unbounded recursion in PkixCertPathBuilder when CRL revocation enabled and a CRL had multiple candidate signers, e.g. several trust-anchor roots sharing the issuer DN.
- Pkix: Handle emailAddress values in multi-valued RDNs.
- Pkix: PkixAttrCertPathValidator validates the AC path but never verifies the attribute certificate's own signature, so a forged AC is accepted. Fixed.
- Pkix: Bound the valid-policy-tree size during path validation. RFC 5280 policy-mapping x anyPolicy expansion (6.1.3/6.1.4) grows the valid-policy-tree multiplicatively per certificate with no node cap. Call CheckPolicyTreeSize() during ProcessCertD to guard against excessive growth.
- Pkix: Fix various name-constraint bypasses: matching a directoryName subtree as a substring instead of a prefix; mis-parsing '@' in URI SANs, thus extracting the wrong host; deriving the mailbox host of an rfc822Name by splitting at the first '@'; failure to normalize trailing dots for URI/rfc822Name; failure to match an IPv4-mapped IPv6 address.
- Pkix: Reject ambiguous multi-'@' rfc822Name tested names.
- Pkix: Enforce CIDR masks for iPAddress name constraints.
- Pkix: Fix ReasonsMask implementation/usage and simplify IDP/DP intersection. HasNewReasons now correctly checks whether a CRL could contribute any new reasons.
- Pkix: Fix the SortCerts convenience CertPath reorder, which was failing for some inputs due to mutating a collection while iterating.
- Pkix: Enforce minimum size of 1 for NameConstraints permittedSubtrees, excludedSubtrees, and create GeneralSubtrees class for working with them.
- TLS: Server now selects a key_share group before checking for an early key_share.
- TLS: Throw fatal decrypt_error for invalid TLS 1.3 PSK binder (instead of just skipping).
- TLS: Reject non-SEQUENCE TLS Features with a fatal bad_certificate alert.
- TSP: reject empty/truncated input in the request/response parsers.
- X509Name: Allow unescaped '=' in RDN attribute value.
- X509Name: Validate generation of 2 character country codes (still permits parsing non-conforming names).
- X509Name: Fix handling of hex-escaped UTF8 (avoid quadratic buffer inserts).
- X509Name: Reject commonName (CN) attribute values longer than 64 characters when constructing (still permits parsing non-conforming names).
- Restore old raw RSA behaviour (RSA, NONEwithRSA, etc.) in SignerUtilities (regression in 2.6.0).
- Fix CmcePrivateKeyParameters.ReconstructPublicKey method.
- Fix ECGOST3410 keys format.
- SM2 user ID length checks.
- Fix hash size in HashMLDsaSigner.FinishPreHash (in span branch).
- Check that AuthorityKeyIdentifier issuer, serial number are both present, or both absent.
- Bound the DH/DSA modulus size at import to cap a validation ModPow DoS through CPU exhaustion (configurable; see DHMaxSize, DsaMaxSize in Properties).
- Bound PBES2 PBKDF2 iteration count when decrypting PKCS#8 private keys, to avoid CPU-exhaustion DoS decrypting an attacker-supplied container.
- Bound PKCS#5 v1.5 PBE iteration count when decrypting PKCS#8 private keys, to avoid CPU-exhaustion DoS decrypting an attacker-supplied container.
- Bound the PKMAC/CMP password-based-MAC iteration count, to avoid CPU-exhaustion DoS.
- Rfc3394WrapEngine and Rfc5649WrapEngine Init methods now throw on unrecognized parameters.

##### Additional Features and Functionality

- ASN.1: Add Org.BouncyCastle.Asn1.MaxLimit property (Properties.Asn1MaxLimit) to use when specific Stream limit cannot be determined.
- ASN.1: Add Org.BouncyCastle.Asn1.MaxDepth property (Properties.Asn1MaxDepth) to limit recursion depth of constructed tags (default 64).
- ASN.1: Reduce tmp buffers used by Asn1InputStream.
- ASN.1: High-tag support in streaming generators.
- CCM: Add nonce reuse guard on encryption (CcmBlockCipher).
- EAX: Add nonce reuse guard on encryption (EaxBlockCipher).
- CMS: OriginatorInfo support in parsers.
- CMS: Algorithm Protection attribute support in signed-data classes.
- DotNetUtilities: Add X509Certificate2 interop.
- DTLS: Now throws TlsFatalAlertReceived when fatal alert received, as for TLS.
- DTLS: Set server record layer version(s) earlier, allowing for earlier handshake alerts.
- Ed25519: Add low-level expanded private key support (Org.BouncyCastle.Math.EC.Rfc8032.Ed25519.ExpandedKey).
- HQC: Update to v5.
- ML-KEM: Move public key validation into MLKemPublicKeyParameters.
- ML-KEM: Add private key validation.
- OCB: Add nonce reuse guard on encryption (OcbBlockCipher).
- OpenPgp: Add capped decompression method to PgpCompressedData.
- OpenPgp: Add GetValidSeconds variant that checks subkey bindings. The existing GetValidSeconds() computes a subkey's expiry from SubkeyBinding signature packets without verifying them against the primary key; this is subject to tampering, which could make an expired subkey appear valid.
- OpenSsl: Add support for "EC PARAMETERS" via Asn1.X9.X962Parameters.
- PKCS12: Improve handling of unmarked keys in Pkcs12Store.
- Pkix: Auto-detect SGP.22 certificates and apply special rules during name-constraint validation.
- RSA: Improved modulus validation (configurable; see RsaAllowUnsafeModulus, RsaMaxMRTests, RsaMaxSize in Properties).
- TLS: Expand SrtpProtectionProfile constants.
- TLS: Hybrid ECDHE-MLKEM key shares in TLS 1.3 per draft-ietf-tls-ecdhe-mlkem-00.
- TLS: Server may send supported_groups in TLS 1.3.
- TLS: Server optionally prefers its supported_groups order in TLS 1.3.
- TLS: Support for integrity-only cipher suites in TLS 1.3 per RFC 9150.
- TLS: ML-DSA support in TLS 1.3 per draft-ietf-tls-mldsa-00.
- TLS: SLH-DSA support in TLS 1.3 per draft-reddy-tls-slhdsa-01.
- TLS: Add NegotiatedGroup property to SecurityParameters (TLS 1.3+).
- TLS: Add curveSM2MLKEM768 hybrid group per draft-yang-tls-hybrid-sm2-mlkem-03.
- TLS: (Experimental) ShangMi suites for TLS 1.3 (RFC 8998).
- X509Name: Eager validation of RDN values.
- X509Name: Support "DN", "DNQ" and "dnQualifier" as parsing aliases for the dnQualifier attribute.
- X509Name: Support "S" as a parsing alias for "ST".
- Add ECGOST3410 (ECVKO) key agreement.
- Add ZeroMemory methods to Arrays utility, for unelidable clearing.
- Arrays.Clone now uses explicit allocation, copy; GC.AllocateUninitializedArray when available.
- Add XChaCha20 and XChaCha20-Poly1305 implementations.
- Speed up safe prime generation for DH/ElGamal parameters.
- Unify binary polynomial code, replacing that in F2mCurve, BIKE and HQC. Significant performance improvements and constant-time behaviour.
- Add Lib25519 utility class (in Org.BouncyCastle.Crypto.Utilities), for interop with [lib25519](https://lib25519.cr.yp.to).
- Add Properties utility (Org.BouncyCastle.Utilities) to allow thread-local settings influencing library behaviour (will also read through to environment variables).

##### Additional Notes

- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 2.6.2, Thursday July 31, 2025

##### Defects Fixed

- ASN.1: Fixed tagging of LinkedCertificate.certIssuer field (CHOICE type).
- JKS: Handle `keytool` ASN.1 format change for key entries as of `v20`.
- OpenPGP: Fix the issue that bodyLen may exceed int.MaxValue.
- Restore old raw RSA behaviour (RSA, NONEwithRSA, etc.) in SignerUtilities (regression in 2.6.0).

#### Release 2.6.1, Thursday May 22, 2025

##### Defects Fixed

- CMS: Fix generation of certs-only signed-data (regression in 2.6.0).

#### Release 2.6.0, Thursday May 15, 2025

##### Defects Fixed

- Ascon XOFs: Fix failure when output 'split' on 8-byte boundary.
- AsconCXof128: Fix initialization from context.
- CMS: Fixed CmsSignedData.AddDigestAlgorithm (was failing to retain existing algorithms).
- HQC: Fixed a bug in the ReedSolomon implementation.
- X.509: Fix exception when comparing two empty X509Name instances.

##### Additional Features and Functionality

- Blake2: X86 intrinsics implementation.
- CMS: Preserve digest alg. IDs when modifying existing signed-data.
- CMS: Support for Plain-ECDSA in signed-data.
- CMS: Draft support for Ed25519 in signed-data per RFC 8419 (except streaming classes).
- CMS: Draft support for ML-DSA in signed-data per draft-ietf-lamps-cms-ml-dsa-03 (except streaming classes).
- CMS: Draft support for SLH-DSA in signed-data per draft-ietf-lamps-cms-sphincs-plus-19 (except streaming classes).
- HQC: Updated to 2024-10-30 reference implementation.
- Pkcs12Store: Support for no certificate encryption.
- Pkcs12Store: Support PBES2 + PBKDF2 for certificate encryption.
- Pkcs12Store: Add builder option to disable use of Oracle's TrustedKeyUsage attribute.
- PQC: Updated private key format(s) for ML-DSA, ML-KEM.
- X.509: Support SubjectAlternativeNames filter in X509CertStoreSelector.

##### Additional Notes

- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 2.5.1, Friday Feb 7, 2025

##### Defects Fixed

- OpenPGP: Fixed RemoveCert loops in PgpPublicKey so that removals don't affect remaining iteration.
- Fix infinite recursion in SubjectAltPublicKeyInfo.Algorithm.
- ML-DSA: fix PrivateKeyInfoFactory NPE when no seed present.

##### Additional Notes

- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 2.5.0, Sunday December 1, 2024

##### Defects Fixed

- Fixed tag for unprotectedAttrs field of Asn1.Cms.EncryptedData (regression in 2.4.0).
- X509Name: Fixed whitespace escaping on output, and NameAtBirth lookup.

##### Additional Features and Functionality

- Added support for modified UTF-8 in JKS.
- (D)TLS: Removed redundant verification of self-generated RSA signatures.
- Added support for the PQC algorithms ML-DSA (including pre-hash), ML-KEM, and SLH-DSA (including pre-hash).
- Added ParametersWithContext class to support signature contexts for ML-DSA and SLH-DSA.
- Added support for Argon2.
- TLS: Added draft ML-KEM support (draft-connolly-tls-mlkem-key-agreement-03).
- Ascon: Implemented latest algorithms: AsconHash256, AsconXof128, AsconCXof128, AsconAead128; deprecated prototypes: AsconDigest, AsconXof, AsconEngine.

##### Additional Notes

- To avoid potential intellectual property issues, Kyber (precursor of ML-KEM) was completely removed. Since that already created a backward compatibility break, we took the opportunity to also remove SIKE.
- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 2.4.0, Monday May 27, 2024

##### Defects Fixed

- Fixed the input length check for the CCM cipher mode.
- CMS: Fix recipient selection based on certificate SubjectKeyIdentifier.

##### Additional Features and Functionality

- Embed Picnic and Sike data in source to make it trim-friendly.
- Auto-adjust DateTime precision for GeneralizedTime in X.509 (and OCSP).

##### Additional Notes

- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 2.3.1, Tuesday May 7, 2024

##### Defects Fixed

- TLS: Fixed timing side-channel for RSA key exchange (CVE-2024-30171 - "The Marvin Attack").
- PSS: Fixed regression in 2.3.0 when updating signer from a span.
- EdDSA: Fixed verification infinite loop (regression in 2.1.0) - see [corresponding bc-java issue](https://github.com/bcgit/bc-java/issues/1599) (CVE-2024-30172).
- EC: Restricted m value in F2m curves (CVE-2024-29857).

##### Additional Features and Functionality

- ASN.1: Limited OID contents to 4096 bytes.

##### Additional Notes

- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 2.3.0, Monday February 5, 2024

##### Defects Fixed

- AsconEngine: Fixed a buffering bug when decrypting across multiple ProcessBytes calls (ascon128a unaffected).
- DTLS: Fixed an exception during server handshake when 1.2 is negotiated and the ClientHello contained no extensions.
- HC128Engine now strictly requires 128 bits of IV.
- DTLS: Fixed server support for client_certificate_type extension.
- DTLS: Fixed retransmission in response to re-receipt of an aggregated ChangeCipherSpec.
- SM2Signer: Fixed to support reuse (i.e. auto-reset after GenerateSignature or VerifySignature).

##### Additional Features and Functionality

- DTLS: Significantly improved performance of DtlsVerifier.
- Added Rfc5649WrapEngine.
- ASN.1: Added support for "DL" encoding (Asn1Encodable.DL), which is like BER except that encodings always use the definite-length form.
- Added support for PBE SHA-384 and SHA-512 HMAC algorithms, e.g. in Pkcs12Store.

##### Additional Notes

- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 2.2.1, Friday April 21, 2023

##### Defects Fixed

- Due to a defect in the build process, the 2.2.0 release assembly was not optimized. This has been rectified.
- Fixed a regression in GcmBlockCipher that reduced the output limit to ~2^31 blocks instead of ~2^32 (net60 unaffected).
- Fixed incomplete DTLS 1.2 Connection ID support for the case of a block cipher being negotiated with the encrypt_then_mac extension (net60 unaffected).

##### Additional Notes

- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 2.2.0, Monday April 17, 2023

##### Defects Fixed

- Fixed non-8-aligned IPv4 netmask parsing.
- Fixed the ParallelHash copy constructor.

##### Additional Features and Functionality

- Fixed rethrow syntax across the project, which should give more informative stack traces where relevant.
- Added support for generating/validating alternative signatures for certificates and CRLs.
- RFC 9146: Added support for connection ID to DTLS.
- Initial DTLS handshake resend time is now configurable.
- Added utilities to support generation and parsing of OpenSSH public and private key formats.
- The assemblies within the NuGet package are now also codesigned.

##### Additional Notes

- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 2.1.1, Saturday February 18, 2023

This is a hotfix release to fix the missing symbols for the 2.1.0 release. We have now added an snupkg with symbols, enabled SourceLink, and made the build deterministic. There was no change to functionality.

#### Release 2.1.0, Saturday February 18, 2023

##### Defects Fixed

- Fixed a rounding issue with FF1 Format Preserving Encryption algorithm for certain radices.
- Fixed RFC3394WrapEngine handling of 64 bit keys.
- PkixCertPathValidator: fixed fetching of DateOfCertGen extension.
- PkixCertPathValidator: correctly remove ExtendedKeyUsage from critical extensions (https://github.com/bcgit/bc-csharp/issues/395).
- PkixNameConstraintValidator: fixed special handling of 'serialNumber' in RDNs.

##### Additional Features and Functionality

- The BIKE implementation has been updated according to the NIST PQC Round 4 modifications.
- The HQC implementation has been updated according to the NIST PQC Round 4 modifications.
- EdDSA verification now conforms to the recommendations of [Taming the many EdDSAs](https://ia.cr/2020/1244), in particular cofactored verification. As a side benefit, [Pornin's basis reduction](https://ia.cr/2020/454) is now used for EdDSA verification, giving a significant performance boost.
- Major performance improvements for Anomalous Binary (Koblitz) Curves.
- Added implementations of [Ascon](https://ascon.iaik.tugraz.at/) AEAD, Hash and XOF algorithms.
- Added AriaWrapEngine, an implementation of RFC 3394 wrapping for the ARIA cipher.
- User customization of the GCM multiplier has been obsoleted. We recommend no longer supplying a custom multiplier to GcmBlockCipher.
- Several large properties files used by the PQC algorithms have been compressed in order to reduce the size of the assembly.
- Debug symbols have been extracted to a separate snupkg package.
- Major performance improvements for GCM bulk processing when Pclmulqdq, Ssse3 intrinsics available.

##### Additional Notes

- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 2.0.0, Tuesday November 15, 2022

With this release we have finally moved to building for modern .NET versions (directly targeted frameworks: net461, netstandard2.0, net6.0), and distributing using NuGet (package name BouncyCastle.Cryptography). We have also adopted [Semantic Versioning 2.0.0](https://semver.org/) for package versioning.

There are backward compatibility breaks with this release, but they are minor and the overall process of migrating from either Release 1.9.0 (or [Portable.BouncyCastle](https://www.nuget.org/packages/Portable.BouncyCastle)) should be smooth for most users. The legacy TLS implementation (Org.BouncyCastle.Crypto.Tls) has been removed and users should migrate to the new implementation (Org.BouncyCastle.Tls).

##### Dedication

This release is dedicated to [Claire Novotny](https://github.com/clairernovotny), who has been keeping the project alive for the past several years in the form of the [Portable.BouncyCastle](https://www.nuget.org/packages/Portable.BouncyCastle) NuGet package.

##### IMPORTANT

- This release uses a new strong name from earlier versions (and other NuGet packages derived from them).
- This release is now signed by "Legion of the Bouncy Castle Inc.".

##### Defects Fixed

- Fixed TLS 1.3 Export Keying Material (https://github.com/bcgit/bc-java/issues/1133).
- BasicOcspResponseGenerator now allows nullable 'nextUpdate' (https://github.com/bcgit/bc-csharp/issues/371).

##### Additional Features and Functionality

- When using the net6.0 version, several algorithms have been accelerated using intrinsics, most notably AES, Chacha, Haraka, and GCM. So far this is limited to X86; Arm code will follow in future versions. The current usages are opportunistic i.e. constrained by the existing public API in what they can achieve. Use Org.BouncyCastle.Crypto.AesUtilities.CreateEngine() (instead of new AesEngine) to get an accelerated AES engine if available.
- Added implementations of the following NIST Post-Quantum Cryptography Standardization algorithms: CRYSTALS-Dilithium, CRYSTALS-Kyber, Falcon, SPHINCS+, Classic McEliece, FrodoKEM, NTRU, NTRU Prime, Picnic, Saber, BIKE, and SIKE. These should all be considered EXPERIMENTAL and subject to change or removal. SIKE in particular is already slated for removal and should be used for research purposes only.
- Many APIs have now added variants of existing methods to enable use of [Span](https://learn.microsoft.com/en-us/dotnet/api/system.span-1) (only available in the net6.0 version).
- The library has been converted to use generic collections throughout.
- (D)TLS: By default, only (D)TLS 1.2 and TLS 1.3 are offered now. Earlier versions are still supported if explicitly enabled. Users may need to check they are offering suitable cipher suites for TLS 1.3.
- (D)TLS: RFC 9266 'tls-exporter' channel binding.
- (D)TLS: RFC 7250 Raw Public Keys.
- Added ASN.1 support for the Relative Object Identifier type.
- Support additional input in deterministic (EC)DSA.
- BigInteger can now export directly to uint[] in either big- or little-endian formats.
- Added basic support for JKS keystores.
- Added support for the Blake2xs and Blake3 digests.
- OpenPGP: added support for XDH, EdDSA (https://github.com/bcgit/bc-csharp/issues/345).

##### Additional Notes

- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 1.9.0, Sunday October 17, 2021

##### Defects Fixed

- Key sizes are now checked strictly in TwofishEngine.
- Fixed bzip2 compression of empty contents.
- Handle CRL with no NextUpdate properly during CertPath validation.
- Skip marker packets when reading various PGP data.
- Ignore PGP signatures with invalid version.

##### Additional Features and Functionality

- A new TLS API (Org.BouncyCastle.Tls) now replaces the old one (Org.BouncyCastle.Crypto.Tls), which should be considered obsolete. The new API includes support for TLS 1.3.
- Added support for Format Preserving Encryption.
- Added support for ParallelHash and TupleHash.
- Added support for the ARIA cipher.

##### Additional Notes

- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 1.8.10, Tuesday February 16, 2021

##### Defects Fixed

- Fixed CMS signature verification for RSASSA-PSS when signed attributes are not present.
- The output size for SHAKE128 (SHAKE256) when used as a fixed-length digest is now 256 (512) bits (also applies to cSHAKE).

##### Additional Notes

- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 1.8.9, Tuesday December 8, 2020

##### Defects Fixed

- The TimeStampToken generator is now using PkcsObjectIdentifiers.IdAASigningCertificateV2 for the generating SigningCertificateV2.

##### Additional Features and Functionality

- Added cSHAKE digest and KMAC.
- Added support for PKCS#5 Scheme 2 to Pkcs12Store.
- Improved performance for GCM.

##### Additional Notes

- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 1.8.8, Monday September 21, 2020

##### Additional Features and Functionality

- Updated TimeStampTokenGenerator from bc-java.
- Improved performance for constant-time modular inversion ("safegcd").
- Improved performance for binary EC fields.

##### Additional Notes

- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 1.8.7, Thursday July 30, 2020

##### Defects Fixed

- ChaCha20Poly1305 could fail for large (>~2GB) files. This has been fixed.
- EdDSA verifiers now reset correctly after rejecting overly long signatures.
- DTLS: Fixed infinite loop on IO exceptions.

##### Additional Features and Functionality

- DTLS: Retransmission timers now properly apply to flights monolithically.
- DTLS: Added support for an overall handshake timeout.

##### Additional Notes

- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 1.8.6, Friday February 21, 2020

##### Defects Fixed

- EdDSA verifiers now reject overly long signatures.
- Fixed field reduction for custom secp128r1 curve.
- ASN.1: Enforce no leading zeroes in OID branches (longer than 1 character).

##### Additional Features and Functionality

- TLS: BasicTlsPskIdentity now reusable (returns cloned array from GetPsk).
- Improved performance for multiple ECDSA verifications using same public key.
- Support has been added for ChaCha20-Poly1305 AEAD mode from RFC 7539.
- PKCS12: Improved support for certificate-only key stores without password.

##### Additional Notes

- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 1.8.5, Thursday January 31, 2019

##### Additional Features and Functionality

- Support added for encoding and decoding of GOST3410-2012 keys
- Basic support added for CMP (RFC 4210) and CRMF (RFC 4211), including the PKI archive control.

##### Additional Notes

- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 1.8.4, Saturday October 27, 2018

##### IMPORTANT

- This is the final feature release with support for legacy .NET platforms. From 1.9.0 we will be targeting more modern .NET frameworks (see https://github.com/bcgit/bc-csharp/pull/68) and updating our build and packaging systems. The 1.8.x series will continue to receive bug fixes, but limited new functionality.

##### Defects Fixed

- Rfc3211WrapEngine would not properly handle messages longer than 127 bytes. This has been fixed.

##### Additional Features and Functionality

- Restrictions on the output sizes of the Blake2b/s digests have been removed.
- RFC 7748: Higher-level support for X25519 and X448 has been added.
- RFC 8032: Higher-level support for Ed25519 and Ed448 has been added.
- Implementation of the SM4 block cipher has been added.
- Added support for Plain ECDSA (a.k.a CVC-ECDSA).

##### Additional Notes

- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 1.8.3, Saturday August 11, 2018

##### IMPORTANT

- In this release, the TLS library has moved to a whitelisting approach for client-side validation of server-presented Diffie-Hellman (DH) parameters. In the default configuration, if a ciphersuite using ephemeral DH is selected by the server, the client will abort the handshake if the proposed DH group is not one of those specified in RFC 3526 or RFC 7919, or if the DH prime is < 2048 bits. The client therefore no longer offers DH ciphersuites by default. See also the paper ["Prime and Prejudice: Primality Testing Under Adversarial Conditions"](https://eprint.iacr.org/2018/749).

##### Additional Features and Functionality

- Further work has been done on improving SHA-3 performance.
- EC key generation and signing now use cache-timing resistant table lookups.
- RFC 7748: Added low-level implementations of X25519 and X448.
- RFC 8032: Added low-level implementations of Ed25519 and Ed448.

##### Additional Notes

- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 1.8.2, Monday April 9, 2018

##### Security Advisory

- Carry propagation bugs in the implementation of squaring for several raw math classes have been fixed (`Org.BouncyCastle.Math.Raw.Nat???`). These classes are used by our custom elliptic curve implementations (`Org.BouncyCastle.Math.Ec.Custom.**`), so there was the possibility of rare (in general usage) spurious calculations for elliptic curve scalar multiplications. Such errors would have been detected with high probability by the output validation for our scalar multipliers. We consider these bugs to be exploitable for static ECDH with long-term keys, per ["Practical realisation and elimination of an ECC-related software bug attack", Brumley et.al.](https://eprint.iacr.org/2011/633)

##### IMPORTANT

- This release brings our Poly1305 implementation into line wih RFC 7539, which breaks backward compatibility. The essential difference from 1.8.1 is that the two halves of the 32-byte Poly1305 key have swapped places. If you have persisted Poly1305 keys, or are interoperating with other Poly1305 implementations, you may need to account for this change when migrating to 1.8.2.

##### Defects Fixed

- DTLS now supports records containing multiple handshake messages.

##### Additional Features and Functionality

- TLS: support for ClientHello Padding Extension (RFC 7685).
- TLS: support for ECDH_anon key exchange.
- BCrypt implementation added.
- BLAKE2b and BLAKE2s implementations added.
- GOST R 34.11-2012 implementation added.
- DSTU-7564 message digest implementation added.
- SM2 signatures, key exchange, and public key encryption implementations added.

##### Additional Notes

- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 1.8.1, Monday December 28, 2015

##### Security Advisory

- (D)TLS 1.2: Motivated by [CVE-2015-7575](https://www.google.com/search?q=CVE-2015-7575), we have added validation that the signature algorithm received in DigitallySigned structures is actually one of those offered (in signature_algorithms extension or CertificateRequest). With our default TLS configuration, we do not believe there is an exploitable vulnerability in any earlier releases. Users that are customizing the signature_algorithms extension, or running a server supporting client authentication, are advised to double-check that they are not offering any signature algorithms involving MD5.

##### Additional Features and Functionality

- Added support for ASN.1 GraphicString and VideotexString types.
- Problems with DTLS record-layer version handling were resolved via [BJA-584](http://www.bouncycastle.org/jira/browse/BJA-584), making version negotiation work properly.

##### Additional Notes

- See list of resolved issues at [Bouncy Castle JIRA C# 1.8.1](http://www.bouncycastle.org/jira/secure/ReleaseNote.jspa?projectId=10001&version=10510).
- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 1.8.0, Sunday November 22, 2015

##### IMPORTANT

- The Serpent cipher as of 1.8.0 is incompatible with the behaviour of Serpent in earlier releases; it has been modified to conform to the standard byte-order interpretation for blocks (and keys). The previous behaviour is available from 1.8.0 as the "Tnepres" cipher. See [BMA-52](http://www.bouncycastle.org/jira/browse/BMA-52) for more information if this may affect you.

##### Additional Features and Functionality

- IV only re-initialisation is supported by using null as the key parameter when creating a ParametersWithIV object.
- CMS Enveloped and AuthenticatedData now support OriginatorInfo.
- Support for ECDSA_fixed_ECDH authentication has been added to the TLS client.
- Support for the Features signature sub-packet has been added to the PGP API.
- Classes involved in CRL manipulation have been rewritten to reduce memory requirements for handling and parsing extremely large CRLs.
- An implementation of Password Authenticated Key Exchange by Juggling (J-PAKE) has been added.
- Support has been added for SHA-512/224, SHA-512/256, as well as a general SHA-512/t in the lightweight API.
- The TSP API now supports generation of certIDs based on digests other than SHA-1.
- OCSP responses can now be included in CMS SignedData objects.
- The SipHash MAC algorithm has been added.
- DRBGs from NIST SP 800-90A (DualEC excluded) have been added to the Crypto.Prng namespace together with SecureRandom builders.
- Support has been added for OCB mode.
- DSA version 2 parameter and key generation is now supported.
- A new interface IMemoable has been added for objects that can copy in and out their state. The digest classes now support this. A special class NonMemoableDigest has been added which hides the IMemoable interface where it should not be available.
- TDEA is now recognised as an alias for DESede.
- Support has been added for NIST SP 800-38D - GMAC to AES and other 128 bit block size algorithms.
- The TLS API now supports TLS/DTLS 1.2 for both client and server
- Full support is now provided for client-side auth in the D/TLS server code.
- TLS: server-side support for DHE key exchange.
- TLS: server-side support for PSK and SRP ciphersuites.
- TLS: (EC)DSA now supports signatures with non-SHA1 digests.
- TLS: support for ECDHE_ECDSA/AES/CCM ciphersuites from RFC 7251.
- The TLS/DTLS code now includes a non-blocking API.
- RFC 6637 ECDSA and ECDH support has been added to the OpenPGP API.
- Implementations of Threefish and Skein have been added.
- Implementation of the SM3 digest has been added.
- Implementations of XSalsa20 and ChaCha have been added. Support for reduced round Salsa20 has been added.
- Support has been added for RFC 6979 Deterministic DSA/ECDSA.
- Support for the Poly1305 MAC has been added.
- GCM and GMAC now support tag lengths down to 32 bits.
- Custom implementations for many of the NIST and SEC elliptic curves have been added, resulting in drastically improved performance. They can be accessed via the Crypto.EC.CustomNamedCurves class and are generally selected by other internal APIs in place of the generic implementations.
- Automatic EC point validation added, both for decoded inputs and multiplier outputs.
- Support has been added for X9.31-1998 DRBG.
- Support has been added for the SHA3 family of digests, including SHAKE128 and SHAKE256. An implementation of the draft standard has been added as 'Keccak'.
- The ASN.1 parser for ECGOST private keys will now parse keys encoded with a private value represented as an ASN.1 INTEGER.
- SubjectPublicKeyInfoFactory now supports DSA parameters.
- Improved performance of BigInteger.ModPow and random prime generation.
- SecureRandom instances now seeded by RNGCryptoServiceProvider (where available).
- An initial port of the Java "operators" mechanism has been introduced to support overriding of cryptographic primitives in high-level APIs e.g. for signing using an external provider.

##### Additional Notes

- See list of resolved issues at [Bouncy Castle JIRA C# 1.8.0](http://www.bouncycastle.org/jira/secure/ReleaseNote.jspa?projectId=10001&version=10170).
- See the (cumulative) list of GitHub pull requests that we have accepted at [bcgit/bc-csharp](https://github.com/bcgit/bc-csharp/pulls?q=is%3Apr+is%3Aclosed).

#### Release 1.7, Thursday April 7, 2011

##### Additional Features and Functionality

- TLS now supports client authentication.
- TLS now supports compression.
- TLS now supports ECC cipher suites (RFC 4492).
- Library can now be built for Silverlight (2.0 and above).
- ASN.1 classes for CRMF (RFC 4211) and CMP (RFC 4210) have been added.
- Further performance improvements to GCM mode.
- BufferedBlockCipher will now always reset after a DoFinal().
- An IV can now be passed to an Iso9797Alg3Mac

##### Additional Notes

- See list of resolved issues at [Bouncy Castle JIRA C# 1.7](http://www.bouncycastle.org/jira/secure/IssueNavigator.jspa?reset=true&&pid=10001&fixfor=10110&sorter/field=issuekey&sorter/order=DESC)

#### Release 1.6.1, Monday February 8, 2010

- A point release to rectify some problems with the released assembly of 1.6 version.

#### Release 1.6, Thursday February 4, 2010

##### Defects Fixed

- X509DefaultEntryConverter was not recognising telephone number as a PrintableString field. This has been fixed.
- OpenPGP now supports UTF-8 in file names for literal data.

##### Security Advisory

- This version has been specifically reviewed to eliminate possible timing attacks on algorithms such as GCM and CCM mode.

##### Additional Features and Functionality

- Support for PSS signatures has been added to CMS.
- SubjectKeyIdentifier now supports both methods specified in RFC 3280, section 4.2.1.2 for generating the identifier.
- Performance of GCM mode has been greatly improved (on average 10x).
- Support for mac lengths of 96, 104, 112, and 120 bits has been added to existing support for 128 bits in GCMBlockCipher.
- Support for raw signatures has been extended to RSA, RSA-PSS and ECDSA. RSA support can be used in CmsSignedDataStreamGenerator to support signatures without signed attributes.
- Support for EC MQV has been added to the light weight API and the CMS library.

##### Additional Notes

- See list of resolved issues at [Bouncy Castle JIRA C# 1.6](http://www.bouncycastle.org/jira/secure/IssueNavigator.jspa?reset=true&&pid=10001&fixfor=10100&sorter/field=issuekey&sorter/order=DESC)

#### Release 1.5, Tuesday August 18, 2009

##### Defects Fixed

- Correct the ASN.1 class for AuthorityInformationAccess.
- In the Bcpg libs, armored output now inserts the correct version string.
- EssCertIDv2 encoding now complies with RFC 5035.
- ECDSA now computes correct signatures for oversized hashes when the order of the base point is not a multiple of 8 in compliance with X9.62-2005.
- Standard name "DiffieHellman" is now supported in factory classes.
- Better support for equality tests for '#' encoded entries has been added to X509Name.
- '=' inside a X509Name was not being properly escaped. This has been fixed.
- ApplicationSpecific ASN.1 tags are now recognised in BER data. The GetObject() method now handles processing of arbitrary tags.
- Multiplication by negative powers of two is fixed in BigInteger.
- Multiple countersignature attributes are now correctly collected.
- Two bugs in HC-128 and HC-256 related to sign extension and byte swapping have been fixed. The implementations now pass the latest ecrypt vector tests.

##### Security Advisory

- The effect of the sign extension bug was to decrease the key space the HC-128 and HC-256 ciphers were operating in and the byte swapping inverted every 32 bits of the generated stream. If you are using either HC-128 or HC-256 you must upgrade to this release.

##### Additional Features and Functionality

- PKIX certificate path validation
- Accept duplicate PKCS#9 FriendlyName attributes in PKCS#12 keystore.
- Add support for PKCS#5 Scheme 2 keys.
- Camellia performance improved.
- A smaller version of Camellia, CamelliaLightEngine has also been added.
- CmsSignedData generation now supports SubjectKeyIdentifier as well as use of issuer/serial.
- A CMS PBE key holder for UTF8 keys has been added to the CMS API.
- Salt and iteration count can now be recovered from PasswordRecipientInformation.
- Support for reading and extracting personalised certificates in PGP Secret Key rings has been added.
- Support for EAC algorithms has been added to CMS.
- Asn1Dump now supports a verbose mode for displaying the contents of octet and bit strings.
- Support for the SRP-6a protocol has been added.

##### Additional Notes

- See also the list of resolved issues at [Bouncy Castle JIRA C# 1.5](http://www.bouncycastle.org/jira/secure/IssueNavigator.jspa?reset=true&&pid=10001&fixfor=10080&sorter/field=issuekey&sorter/order=DESC)

#### Release 1.4, Thursday August 8, 2008

##### Defects Fixed

- The GeneralName string constructor now supports IPv4 and IPv6 address parsing.
- EAX mode was not handling non-zero offsetted data correctly and failing. This has been fixed.
- EAX mode ciphers were not resetting correctly after a DoFinal/Reset. This has been fixed.
- Some boolean parameters to IssuingDistributionPoint were being reversed. This has been fixed.
- A zero length RDN would cause an exception in an X509Name. This has been fixed.
- Specifying a greater than 32bit length for a stream and relying on the default BcpgOutputStream resulted in corrupted data. This has been fixed.
- Pkcs7Padding validation would not fail if pad length was 0. This has been fixed.
- Signature creation time was not being properly initialised in new V4 PGP signature objects although the encoding was correct. This has been fixed.
- The '+' character can now be escaped or quoted in the constructor for X509Name.
- IV handling in CMS for SEED and Camellia was incorrect. This has been fixed.
- ASN.1 stream parser now throws exceptions for unterminated sequences.
- X509CertificateParser/X509CrlParser now handle multiple certificates/CRLs in streams that don't support seeking.
- The CertID class used by the TSP library was incomplete. This has been fixed
- \# is now properly recognised in the X509Name class.
- BigInteger.ModInverse was failing for negative values. This has been fixed.
- CMS API now supports RSASSA-PSS signatures with explicit salt length.

##### Additional Features and Functionality

- ASN.1 libs now support high tag numbers.
- Galois/Counter Mode (GCM) has been added.
- The TSP API now supports parsing and validation of responses with V2 signing certificate entries.
- Unnecessary local ID attributes on certificates in PKCS12 files are now automatically removed.
- New Pkcs12StoreBuilder class supports generation of PKCS12 files with both certificates and keys protected by 3DES.
- Certifications associated with user attributes can now be created, verified and removed in OpenPGP.
- API support now exists for CMS countersignature reading and production.
- A new class LazyAsn1InputStream supports lazy evaluation of DER sequences and sets, considerably reducing memory requirements in some scenarios.
- KeyPurposeId class has been updated for RFC 4945.
- Initial support has been added for HP_CERTIFICATE_REQUEST in the TLS API.
- PGP example programs now handle blank names in literal data objects.
- The ProofOfPossession class now better supports the underlying ASN.1 structure.

##### Additional Notes

- Due to problems for some users caused by the presence of the IDEA algorithm, an implementation is no longer included in the default assembly. Only the assembly named BouncyCastle.CryptoExt now includes IDEA.
- See also the list of resolved issues at [Bouncy Castle JIRA C# 1.4](http://www.bouncycastle.org/jira/secure/IssueNavigator.jspa?reset=true&&pid=10001&fixfor=10050&sorter/field=issuekey&sorter/order=DESC)

#### Release 1.3, Saturday December 8, 2007

- ASN.1 stream parsing now handles definite length encodings efficiently.
- Buffering in the streaming CMS has been reworked. Throughput is now usually higher and the behaviour is more predictable.
- BcpgInputStream now handles data blocks in the 2\*\*31->2\*\*32-1 range.
- Some confusion over the parameters J and L in connection with Diffie-Hellman has been resolved.
- Added CryptoApiRandomGenerator, a wrapper for RNGCryptoServiceProvider.
- Added VMPC stream cipher, VMPCMAC and a VMPC-based implementation of IRandomGenerator.
- Added support in OpenPGP for fetching keyrings by case-insensitive user ID [#BMA-8].
- Fixed a vulnerability of CMS signatures that do not use signed attributes (Bleichenbacher RSA forgery).
- Fixed a bug causing second and later encrypted objects to be ignored in KeyBasedFileProcessor example.
- Fixed case-sensitivity issue with deletion from a PKCS#12 file.
- Fixed problem overwriting entities in a PKCS#12 file.
- Fixed PgpUtilities.MakeKeyFromPassPhrase for 8-bit characters [#BMA-13].
- Fixed duplicate certificate problem in Pkcs12Store.Save [#BMA-12].
- Fixed NAnt build under Mono [#BMA-10].
- Fixed BigInteger.ModPow for negative exponents [#BMA-7].

#### Release 1.2, Thursday July 5, 2007

- Source now builds on .NET Compact Framework 1.0 (compilation flag NETCF_1_0).
- Release assembly now signed with a strong name.
- Added CCM and EAX block cipher modes.
- Added Noekeon block cipher.
- Added HC-128, HC-256, and ISAAC stream ciphers.
- Added RIPEMD160withECDSA signature algorithm.
- Added support for notation data signature subpackets to OpenPGP.
- Added support for parsing of experimental signatures to OpenPGP.
- Added the complete set of SEC-2 EC curves.
- Added support for implicit tagging to DerApplicationSpecific.
- Added remaining ASN.1 structures from RFC 3126 to Asn1.Esf namespace.
- Performance of ECDSA improved.
- Performance of ASN.1 stream parsing improved.
- Fixed default private key length for Diffie-Hellman parameters.
- Fixed DerT61String to correctly support 8-bit characters.
- Fixed duplicate attribute problem in Pkcs12Store.Save.
- Fixed a problem writing public keys in OpenPGP [#BMA-5].

#### Release 1.1, Friday May 4, 2007

- Added support for writing DSA private keys, and more encodings, in OpenSsl (PemReader/PemWriter).
- Removed SharpZipLib dependency.
- Added RSA blinded signature classes.
- Added Asn1.IsisMtt namespace (ISIS-MTT ASN.1 classes).
- Added SEED block cipher engine.
- Added Salsa20 stream cipher engine.
- Performance optimisations for F2m elliptic curves.
- Fixed OpenPGP bug decrypting files with multiple types of encryption on the session key.

#### Release 1.0, Thursday January 18, 2007

- Implementations of CMS, OCSP, OpenPGP, and TSP.
- Elliptic Curves (F2m and Fp).
- A basic TLS client.
- PEM file reading and writing.
- Symmetric key algorithms: Camellia, GOST28147, NaccacheStern, and TEA/XTEA.
- Symmetric key modes: GOFB and OpenPGPCFB.
- Symmetric key paddings: ISO7816d4.
- Asymmetric key algorithms: RSA blinding.
- Digests: GOST3411 and Whirlpool.
- Macs: GOST28147 and ISO9797 Alg 3.
- Signer mechanisms: ECDSA, ECGOST3410, and GOST3410.
- ...and many more features, bug fixes, and performance improvements.

#### Tuesday Febuary 1, 2005

This is the second beta release of the Bouncy Castle API C# implementation.
Reliability improvement to ASN1InputStream.
The OID entries in SignerUtilities for RSA signature algorithms for SHA-256,
SHA-384, and SHA-512 were pointing creating the wrong signature objects.

#### Sunday December 12, 2004

This is the first beta release of the Bouncy Castle Cryptographic API C# implementation.
The Legion of the Bouncy Castle would like to extend their thanks to all those who contributed to this API during the alpha stages of its development.
Keep up the good work folks.
Please send any questions or bug reports to [dev-crypto-csharp@bouncycastle.org](mailto:dev-crypto-csharp@bouncycastle.org)

---

### Trademarks.

C#, .NET, and MSDN are Registered Trademarks of Microsoft. [Microsoft.com](http://www.microsoft.com)
Java is a Registered Trademark of Sun Microsystems. [Sun Microsystems](http://www.sun.com)

© 2007 Legion of the Bouncy Castle
