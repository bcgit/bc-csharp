# Contributors

The following organisations and people have contributed to the C# Bouncy Castle Cryptography Package.

Thanks, may your castles never deflate!

## Donors

The following people and organisations donated financially to help with the release of Bouncy Castle:

- Holders of [Crypto Workshop Support Contracts](https://www.keyfactor.com/platform/bouncy-castle-support/). Without the consulting time left over from support contracts being contributed back to working on the Bouncy Castle APIs, progress would be impossible. You know who you are!
- loligans and Encryptomatic LLC (release 1.8.9).
- jey4554, Manual Corona, and Encryptomatic LLC (release 1.8.8).
- Pharylon (release 1.8.5).
- Andrew Grosser, Antonio Royo, `dmitry.ribakov@gmail.com`, PhreePhly, and encryptomatic.com (release 1.8).

## Code Contributors

### Organisations

- **Monash University, Cyber Security Lab**, under the supervision of A. Prof. Ron Steinfeld, Dr. Amin Sakzad, and Dr. Raymond K. Zhao, for contributions to the NIST post-quantum algorithm set:
  - Initial NTRU Prime implementation: Yuki Kume.
  - Initial Falcon implementation: Zi Li Tan.
  - Initial NTRU implementation: Akbar Fadiansyah and Yuki Kume.
  - Initial CRYSTALS-Kyber implementation: Salang Kang.
  - Initial CRYSTALS-Dilithium implementation: Salang Kang.
- **University of Wollongong, Institute of Cybersecurity and Cryptology**, under the supervision of Dr Dung Duong `hduong@uow.edu.au`, for contributions to the NIST post-quantum algorithm set:
  - Initial BIKE implementation: Tuong Ngoc Nguyen `tuong.nguyenng@gmail.com`, Xuan Thanh Khuc `khucxuanthanh@gmail.com`, and Khanh Nguyen `tungkhanhmta@gmail.com`.
  - Initial HQC implementation: Tuong Ngoc Nguyen `tuong.nguyenng@gmail.com`, Xuan Thanh Khuc `khucxuanthanh@gmail.com`, and Khanh Nguyen `tungkhanhmta@gmail.com`.

### People

- **Kaiser Yang** `kaiseryang@yahoo.com` – Initial port of the lightweight API and ASN.1 library. Finding BigInteger loop problem.
- **Asier Murciego** `a.murciego@captiva-sys.es` – Further patching to BigInteger library.
- **Megan Woods** `megan.woods@widestreet.com.au` – X509 certificate generation, RSA/DSA digest signature classes.
- **David Del Vecchio** `ddelvecc@virginia.edu` – Patches to RSA Pkcs1 Signature generation OID issues, help with clarifications on DateTime and certificates.
- **Nelson Fernandez** `nelson-bc@kpanic.com.ar` – Patches to allow compilation under mono.
- **Paulo Soares** `psoares@consiste.pt` – Patches to X509CertificateParser, C# port of JZlib plus inflater/deflater streams, C# port of Apache BZip2 classes.
- **Pawel Niewiadomski** `11110000b@gmail.com` – Patches for X509 and CMS, unit test for time classes.
- **Jesper Johansen** `jesper@hc.jay.net` – Bug fix for DerT61String encodings.
- **Adam Sternberg** `agsternberg@gmail.com` – Identified problem with generation of PGP public keyrings.
- **Kirill Zhuklinets** `zhuklinets_k@gaz-is.ru` – Initial submission of bulk of Asn1.Esf classes (RFC 3126).
- **Dr Andrew Gray** `andrew.gray@rcrt.co.uk` – Identified problem with BigInteger.ModPow for negative exponents.
- **Mauricio Ulate** `mulate@gmail.com` – Identified problem with non-ASCII pass phrases in PGP.
- **John Allberg** `John.Allberg@teliasonera.com` – Initial implementation of CryptoApiRandomGenerator.
- **Mattias Öhrn** `mattias.ohrn@gmail.com` – Identified problem with Pkcs12Store.Save and provided fix.
- **Jen Andre** `jandre@gmail.com` – Initial implementation of case-insensitive searches for PGP keyrings.
- **\#Cyrille37\#** `cyrille37@gmail.com` – Identified problem with BigInteger.ModInverse for negative values.
- **David Reis Jr** `davidreis@yahoo.com` – Bug fix for X509CrlStoreSelector handling of NextUpdate, fix handling of null parameters for DSA in key factories, initial port of Pkix namespace and supporting tests.
- **Ivan Peev** `ivan.peev@cozyroc.com` – Bug fix for version string displayed in PGP armored output.
- **Hector Ornelas Aciga** `hector.ornelas@sat.gob.mx` – Patch to add support for PKCS#5 Scheme 2 keys.
- **Tom Van Holle** `tvh@dsoft.be` – Patch to add new class: Pkcs10CertificationRequestDelaySigned.
- **Kalev Lember** `kalev@smartlink.ee` – Patch to fix compilation problem under Mono 2.8+.
- **Kyle Hamilton** `kyanha.bouncycastle@kyanha.net` – Identified problem with BigInteger.Multiply, patch for MiscPemGenerator infinite recursion, proposed improvements in use of random numbers.
- **Atanas Krachev** `akrachev@gmail.com` – Added support for revocation signatures in OpenPGP.
- **Torsten Moschny** `t.moschny@web.de` – Identified problem where PrivateKeyFactory/PublicKeyFactory failed to preserve publicKeyParamSet for EC keys.
- **Thomas Heggelund** `the@dips.no` – Identified problem with RSAParameters fields requiring zero-byte padding to satisfy .NET.
- **Laszlo Magyar** `lmagyar1973@gmail.com` – Patch to fix problem with SubjectDirectoryAttributes constructor.
- **Tim Whittington** <https://github.com/timw> – Ports of ChaCha, GMAC, Memoable, Poly1305, Skein, SM3, Threefish, XSalsa20. Registerised Salsa20 core.
- **Oscar Jacobsson** <https://github.com/OscarAyoy> – Patch to fix DerEnumerated constructor (including test coverage).
- **Michael Krueger** `michael.krueger@secardeo.com` – Patch to fix Asn1.Cmp.RevDetails constructor.
- **Daniel Nauck** `daniel.nauck@gmail.com` – Patch for Portable Class Library support.
- **John Allberg** `john@ayoy.se` – Improvements to Portable Class Library patch.
- **Nicolas Dorier** <https://github.com/NicolasDorier> – Patch to fix culture-dependent lookups in MacUtilities.
- **Artem Storozhuk** `storojs72@gmail.com` – Initial implementation of DSTU7564 (digest) and DSTU7624 (cipher) and their associated modes.
- **bkalakrishnan** <https://github.com/bkalakrishnan> – Reported issue with SecureRandom.NextDouble and advised how to fix.
- **fabiogermann** <https://github.com/fabiogermann> – Mixed definition support for OAEPwithSHA256andMGF1withSHA1.
- **Alexander Irrgang** <https://github.com/alexander-irrgang> – ISignatureFactory usage improvements in X.509 Attribute Certificate generation.
- **Claire Novotny** <https://github.com/clairernovotny> – Developed and maintained a fork supporting Portable Class Library, worked closely with us to integrate the changes back into the main project.
- **doomkin** <https://github.com/doomkin> – Contribution to netcoreapp2.0 project files, PrivateKeyFactory cast fixes, contributions on GOST R 3410-2012.
- **Jim Schaad** <https://github.com/jimsch> – Initial work on raw Public Keys.
- **ROM-Knowledgeware** <https://github.com/ROM-Knowledgeware> – Initial CMSSignedDataGenerator DER improvements, .csproj file contributions.
- **ZZMarquis** <https://github.com/ZZMarquis> – SM2Engine offset fixes, contributions to porting SM4.
- **Devvox93** <https://github.com/Devvox93> – Initial work on plain ECDSA support.
- **alextolp** <https://github.com/alextolp> – Cleanup of Pkcs10CertificationRequest.
- **agpreynolds** <https://github.com/agpreynolds> – Constructor patch for PollRepContent.
- **setycz** <https://github.com/setycz> – Documentation updates.
- **abcsxl** <https://github.com/abcsxl> – Initial port of SM4Engine.
- **Timo Rothenpieler** <https://github.com/TimoRoth> – Offset fix for Ed25519.GetWnaf().
- **Filippo Biondi** <https://github.com/fedelippo> – RsaPrivateCrtKeyParameters additions, improvements to CmsSignedDataGenerator, documentation updates.
- **AlexPaskhin** <https://github.com/AlexPaskhin> – Netcore migration work - early 1.9.0 Netcore NuGet artifact.
- **Christoph Hannebauer** <https://github.com/bb-froggy> – Static refactoring of some Utilities classes, addition of Microsoft Kerberos KeyPurposeID, improved code comments, Pkcs12 improvements and tests, caught and fixed RsaKeyParameters.GetHashCode regression.
- **Kristian Rastrup** <https://github.com/rastrup> – PkixCertPath otherCert list fix, encryptionAlg table fix in CmsSignedHelper, excludedCerts fix in PkixBuilderParameters, PssSigner constructor fix, type check fix in DHValidationParms, Arrays.ToString() start fix, improvements to ECPointTest.
- **deniszykov** <https://github.com/deniszykov> – TlsProtocol class improvements.
- **fm-DmitryShyryayev** <https://github.com/fm-DmitryShyryayev> – Initial DTLS cancellation work.
- **Liam Power** <https://github.com/LiamPowerMatrikon> – Initial pass at ChaCha20Poly1305.
- **Skamaev** <https://github.com/Skamaev> – GOST 2012 algorithm lookups for CmsSignedHelper.
- **AntonPlotnikov** <https://github.com/AntonPlotnikov> – Additional support for GOST 2012 algorithm in CMS SignedData generation.
- **RafikBeng** <https://github.com/RafikBeng> – Algorithms table correction in DefaultSignatureAlgorithmIdentifier.
- **Aaron Clauson** <https://github.com/sipsorcery> – Initial work on preventing DTLS handshake silent exception swallowing.
- **John Steel** <https://github.com/BlackthornYugen> – Contributed unit tests for NIST ECC.
- **Nathan Douthit** <https://github.com/ndouthit> – Null policy fix for TimeStampTokenGenerator.
- **Kangyuan Niu** <https://github.com/niuk> – GCM reset in DTLS, initial work on ignoring corrupt records in DTLS.
- **glebka-kozlov** <https://github.com/glebka-kozlov> – Further algorithm handling for GOST 2012.
- **Jakub Jatczak** <https://github.com/JakubJatczak> – File name casing with class name unification fixes.
- **Yari Melzani** <https://github.com/iupsilon> – Added OtherRevocationInfoFormat into CmsSignedData classes.
- **ylabade** <https://github.com/ylabade> – DerOctetString null reference fix.
- **Matthew Sitton** <https://github.com/mdsitton> – Addition of missing ALPN Protocol names.
- **Jozef Gajdoš** <https://github.com/harrison314> – Time constructor optimization, RevokedStatus fix, improved thread-safe singleton code (e.g. X509Certificate/X509Crl cached encoding), SubjectPublicKeyInfo support in OpenSsl.PemWriter, fixed PSS raw signing over spans.
- **Ben Adams** <https://github.com/benaadams> – Performance optimization for AES-NI.
- **Daniel Bleichenbacher** – Fixed rounding issue in FF1. Reported incompatible RFC 3394 wrapping of 64 bit keys.
- **Patrick** <https://github.com/patagonaa> – Initial PR for DTLS Connection ID support (RFC 9146). Fixed NPE in connection ID code. PR to make DTLS initial resend timeout configurable.
- **Anh Vo** <https://github.com/anhvoms> – Ported OpenSSH utilities from bc-java.
- **Arman Gungor** <https://github.com/gungora> – Fixed SignerId.Equals.
- **Scott Xu** <https://github.com/scott-xu> – Fixed exception message.
- **Triton** <https://github.com/EnigmaTriton> – Improvements in PbeUtilities.
- **Rob Hague** <https://github.com/Rob-Hague> – Embed Picnic and Sike data in source to make it trim-friendly.
- **Fabrizio Tarizzo** <https://github.com/roughconsensusandrunningcode> – Ported Argon2 from bc-java.
- **zer0x64** <https://github.com/zer0x64> – Performance optimizations for Argon2.
- **Timothy Makkison** <https://github.com/TimothyMakkison> – X86 intrinsics implementation for Blake2.
- **Timothy Bruce** <https://github.com/uniblab> – .NET 8 code updates.
- **spbsoluble** <https://github.com/spbsoluble> – Update JksStore to keytool v2 changes.
- **Fasjeit** <https://github.com/Fasjeit> – Ported ECGOST3410 (ECVKO) key agreement from bc-java.
- **Jonathan Matthews** <https://github.com/JonathanMatthewsEnable> – Configurable S2K iterations in OpenPGP.
- **heggi** <https://github.com/heggi> – Fixed ECGOST3410 keys format.
- **Paulo Morgado** <https://github.com/paulomorgado> – Improve performance of Arrays.Clone methods.
- **KonradSop** <https://github.com/KonradSop> – Extensive XML documentation updates across the low-level crypto API (engines, digests, modes, signers and parameters), post-quantum algorithms (ML-KEM, ML-DSA, SLH-DSA, NTRU, HQC, Classic McEliece and others), math (BigInteger, EC, RFC 7748/8032), ASN.1, X.509 and security utilities, PKIX, PKCS and OpenSSL, CMS, CMP and CRMF, TSP, OCSP, OpenPGP and BCPG, TLS/DTLS, and util (I/O, encoders, zlib, bzip2); .NET X509Certificate2 interop.
- **danielbarsh** <https://github.com/danielbarsh> – Fixed GOST 2012 SubjectPublicKeyInfo algorithm OID for legacy CryptoPro parameter sets.
- **Alexandre Laroche** <https://github.com/AlexLaroche> – ChaCha7539Engine: allow block counter 0xFFFFFFFF and refuse every block after it. X25519, X448: leave the output buffer unchanged when the agreement fails. CCM, KCCM, EAX, OCB: refuse a second encryption without a new Init. GCM, ChaCha20-Poly1305, EAX, OCB, Sparkle, Grain-128AEAD: don't return the expected tag from GetMac() after a failed decryption.
- **Zach Sylvester** <https://github.com/zjs81> – Reported missing SecureRandom overrides for Random methods added in .NET 6. Bounded cache of validated RSA moduli.
- **verifyhash** <https://github.com/verifyhash> – Reduced the ARIA diffusion layer to 48 XORs.
- **Tom Deseyn** <https://github.com/tmds> – Initial implementation of SSE2 core for Poly1305.
- **hidingmyname** <https://github.com/hidingmyname> – Misc. method documentation fixes.
