using System;

namespace Org.BouncyCastle.Bcpg
{
    /// <remarks>Public Key Algorithm tag numbers.</remarks>
    public enum PublicKeyAlgorithmTag
    {
        /// <summary>RSA (Encrypt or Sign).</summary>
        RsaGeneral = 1, // RSA (Encrypt or Sign)
        /// <remarks>Use RsaGeneral instead</remarks>
        RsaEncrypt = 2, // RSA Encrypt-Only
        /// <remarks>Use RsaGeneral instead</remarks>
        RsaSign = 3, // RSA Sign-Only
        /// <summary>Elgamal (Encrypt-Only), see [ELGAMAL].</summary>
        ElGamalEncrypt = 16, // Elgamal (Encrypt-Only), see [ELGAMAL]
        /// <summary>DSA (Digital Signature Standard).</summary>
        Dsa = 17, // DSA (Digital Signature Standard)
        /// <summary>Elliptic Curve Diffie-Hellman.</summary>
        ECDH = 18,              // Elliptic Curve Diffie-Hellman
        /// <summary>Elliptic Curve Digital Signing Algorithm.</summary>
        ECDsa = 19, // Elliptic Curve Digital Signing Algorithm
        /// <remarks>Reserved for sign+encrypt ElGamal. MUST NOT be generated.
        /// Use ElGamalEncrypt instead.</remarks>
        ElGamalGeneral = 20, // Reserved Elgamal (Encrypt or Sign)
        /// <summary>Reserved for Diffie-Hellman (X9.42, as defined for IETF-S/MIME).</summary>
        DiffieHellman = 21, // Reserved for Diffie-Hellman (X9.42, as defined for IETF-S/MIME)

        /// <summary>EdDSA - (internet draft, but appearing in use).</summary>
        [Obsolete("Use 'EdDsa_Legacy' instead")]
        EdDsa = 22,             // EdDSA - (internet draft, but appearing in use)
        /// <summary>New name for old EdDSA tag.</summary>
        EdDsa_Legacy = 22,      // new name for old EdDSA tag.

        /// <summary>X25519 encryption algorithm.</summary>
        X25519 = 25,            // X25519 encryption algorithm
        /// <summary>X448 encryption algorithm.</summary>
        X448 = 26,              // X448 encryption algorithm

        /// <summary>New style Ed25519 signing algorithm.</summary>
        Ed25519 = 27,           // new style Ed25519 signing algorithm
        /// <summary>New style Ed448 signing algorithm.</summary>
        Ed448 = 28,             // new style Ed448 signing algorithm

        /// <summary>ML-DSA-65 + Ed25519 composite signature scheme (RFC 9980 sec. 5).</summary>
        /// <remarks>
        /// Conformant implementations MUST implement this scheme. MUST only be used with v6 keys and signatures.
        /// <see href="https://www.rfc-editor.org/rfc/rfc9980.html#section-5">
        /// RFC 9980 - Composite Signature Schemes
        /// </see>
        /// </remarks>
        MLDsa65_Ed25519 = 30,

        /// <summary>ML-DSA-87 + Ed448 composite signature scheme (RFC 9980 sec. 5).</summary>
        /// <remarks>
        /// MUST only be used with v6 keys and signatures.
        /// <see href="https://www.rfc-editor.org/rfc/rfc9980.html#section-5">
        /// RFC 9980 - Composite Signature Schemes
        /// </see>
        /// </remarks>
        MLDsa87_Ed448 = 31,

        /// <summary>SLH-DSA-SHAKE-128s signature algorithm (RFC 9980 sec. 6).</summary>
        /// <remarks>
        /// MUST only be used with v6 keys and signatures.
        /// <see href="https://www.rfc-editor.org/rfc/rfc9980.html#section-6">RFC 9980 - SLH-DSA</see>
        /// </remarks>
        SlhDsa_Shake128s = 32,

        /// <summary>SLH-DSA-SHAKE-128f signature algorithm (RFC 9980 sec. 6).</summary>
        /// <remarks>
        /// MUST only be used with v6 keys and signatures.
        /// <see href="https://www.rfc-editor.org/rfc/rfc9980.html#section-6">RFC 9980 - SLH-DSA</see>
        /// </remarks>
        SlhDsa_Shake128f = 33,

        /// <summary>SLH-DSA-SHAKE-256s signature algorithm (RFC 9980 sec. 6).</summary>
        /// <remarks>
        /// MUST only be used with v6 keys and signatures.
        /// <see href="https://www.rfc-editor.org/rfc/rfc9980.html#section-6">RFC 9980 - SLH-DSA</see>
        /// </remarks>
        SlhDsa_Shake256s = 34,

        /// <summary>ML-KEM-768 + X25519 composite encryption scheme (RFC 9980 sec. 4).</summary>
        /// <remarks>
        /// Conformant implementations MUST implement this scheme. It is the only PQ(/T) scheme that may also be
        /// used in a v4 (encryption-capable sub)key; all others MUST only be used with v6 keys.
        /// <see href="https://www.rfc-editor.org/rfc/rfc9980.html#section-4">RFC 9980 - Composite KEM Schemes</see>
        /// </remarks>
        MLKem768_X25519 = 35,

        /// <summary>ML-KEM-1024 + X448 composite encryption scheme (RFC 9980 sec. 4).</summary>
        /// <remarks>
        /// MUST only be used with v6 keys.
        /// <see href="https://www.rfc-editor.org/rfc/rfc9980.html#section-4">RFC 9980 - Composite KEM Schemes</see>
        /// </remarks>
        MLKem1024_X448 = 36,

        /// <summary>Experimental public key algorithm number 1.</summary>
        Experimental_1 = 100,
        /// <summary>Experimental public key algorithm number 2.</summary>
        Experimental_2 = 101,
        /// <summary>Experimental public key algorithm number 3.</summary>
        Experimental_3 = 102,
        /// <summary>Experimental public key algorithm number 4.</summary>
        Experimental_4 = 103,
        /// <summary>Experimental public key algorithm number 5.</summary>
        Experimental_5 = 104,
        /// <summary>Experimental public key algorithm number 6.</summary>
        Experimental_6 = 105,
        /// <summary>Experimental public key algorithm number 7.</summary>
        Experimental_7 = 106,
        /// <summary>Experimental public key algorithm number 8.</summary>
        Experimental_8 = 107,
        /// <summary>Experimental public key algorithm number 9.</summary>
        Experimental_9 = 108,
        /// <summary>Experimental public key algorithm number 10.</summary>
        Experimental_10 = 109,
        /// <summary>Experimental public key algorithm number 11.</summary>
        Experimental_11 = 110,
    }
}
