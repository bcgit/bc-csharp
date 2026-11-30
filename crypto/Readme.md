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

### Trademarks.

C#, .NET, and MSDN are Registered Trademarks of Microsoft. [Microsoft.com](http://www.microsoft.com)
Java is a Registered Trademark of Sun Microsystems. [Sun Microsystems](http://www.sun.com)

© 2007 Legion of the Bouncy Castle
