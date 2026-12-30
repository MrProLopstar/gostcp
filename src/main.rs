use clap::{Parser, Subcommand};
use gostcp::cades;
use gostcp::cms::{self, SignOptions};
use gostcp::cpcontainer::KeyKind;
use gostcp::cpstore;
use gostcp::crl;
use gostcp::der;
use gostcp::gost::hash::HashAlg;
use gostcp::ocsp;
use gostcp::tsp;
use gostcp::gost::curve::Curve;
use gostcp::gost::{streebog256, streebog512, PrivateKey};
use gostcp::pem;
use gostcp::pkcs11;
use gostcp::pkcs12;
use gostcp::pkcs8;
use gostcp::tls;
use gostcp::x509::{self, Certificate, Name};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const DEFAULT_PBKDF2_ITERATIONS: u32 = 100_000;

#[derive(Parser)]
#[command(
    name = "gostcp",
    version,
    about = "Open-source GOST cryptography toolkit (CryptoPro-compatible)",
    long_about = None
)]
struct Cli {
    /// Password for encrypted private keys and PFX files
    /// (can also be set via the GOSTCP_PASSWORD environment variable)
    #[arg(long, global = true, env = "GOSTCP_PASSWORD", hide_env_values = true)]
    password: Option<String>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Compute GOST R 34.11-2012 (Streebog) hash of a file
    Hash {
        /// Use Streebog-512 instead of Streebog-256
        #[arg(long = "512")]
        alg512: bool,
        file: PathBuf,
    },
    /// Generate a GOST R 34.10-2012 key pair (PKCS#8 PEM; password-protected if --password is set)
    Keygen {
        /// Use the 512-bit paramSetA curve (default: 256a)
        #[arg(long = "512")]
        alg512: bool,
        /// Curve: 256a (CryptoPro-A, default), 256ed (TC26 paramSetA),
        /// 512a, 512b, 512c, 256a2001 (legacy GOST R 34.10-2001 key)
        #[arg(long)]
        curve: Option<String>,
        #[arg(short, long, default_value = "key.pem")]
        out: PathBuf,
        /// PBKDF2 iteration count for password-protected keys
        #[arg(long, default_value_t = DEFAULT_PBKDF2_ITERATIONS)]
        iterations: u32,
        /// Overwrite existing file
        #[arg(short, long)]
        force: bool,
    },
    /// Print the public key of a PKCS#8 private key
    Pubkey { key: PathBuf },
    /// Protect or unprotect a PKCS#8 private key with a password
    #[command(subcommand)]
    Key(KeyCmd),
    /// Work with X.509 certificates
    #[command(subcommand)]
    Cert(CertCmd),
    /// Create and verify CMS (CAdES) signatures and EnvelopedData
    #[command(subcommand)]
    Cms(CmsCmd),
    /// Work with PKCS#12 (PFX) containers
    #[command(subcommand)]
    Pfx(PfxCmd),
    /// Work with X.509 certificate revocation lists (CRL)
    #[command(subcommand)]
    Crl(CrlCmd),
    /// Work with OCSP requests and responses (RFC 6960)
    #[command(subcommand)]
    Ocsp(OcspCmd),
    /// Work with RFC 3161 time-stamp requests and responses (TSP)
    #[command(subcommand)]
    Tsp(TspCmd),
    /// TLS 1.2 with GOST cipher suites (RFC 9189): client and echo server
    #[command(subcommand)]
    Tls(TlsCmd),
    /// Work with PKCS#11 tokens/HSMs (Rutoken, JaCarta, etc.)
    #[command(subcommand)]
    Pkcs11(Pkcs11Cmd),
    /// Work with CryptoPro CSP key containers (disk, registry, token)
    #[command(subcommand)]
    Cpstore(CpstoreCmd),
    /// Open the graphical interface for working with a PKCS#11 token
    Ui {
        /// Initial path to the PKCS#11 module (DLL/SO/dylib)
        #[arg(long)]
        module: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum TspCmd {
    /// Build a DER TimeStampReq for a file
    Request {
        /// File to hash (or use --digest)
        #[arg(long)]
        file: Option<PathBuf>,
        /// Message digest in hex (instead of --file)
        #[arg(long)]
        digest: Option<String>,
        /// Hash algorithm: streebog256 (default), streebog512, gost94
        #[arg(long, default_value = "streebog256")]
        alg: String,
        /// Requested TSA policy OID
        #[arg(long)]
        policy: Option<String>,
        /// Nonce as hex (default: random 8-byte nonce)
        #[arg(long)]
        nonce: Option<String>,
        /// Do not include a nonce
        #[arg(long)]
        no_nonce: bool,
        /// Ask the TSA to include its certificate (certReq)
        #[arg(long)]
        cert_req: bool,
        #[arg(short, long, default_value = "timestamp.tsq")]
        out: PathBuf,
        #[arg(short, long)]
        force: bool,
    },
    /// Show TimeStampReq or TimeStampResp fields
    Info { file: PathBuf },
    /// Verify a TimeStampResp and its token
    Verify {
        #[arg(long)]
        response: PathBuf,
        /// TSA certificate / trust anchor (repeatable; also used to find an unembedded TSA cert)
        #[arg(long = "ca")]
        ca: Vec<PathBuf>,
        /// Data file the timestamp must cover
        #[arg(long)]
        file: Option<PathBuf>,
        /// Expected message digest in hex (instead of --file)
        #[arg(long)]
        digest: Option<String>,
        /// Hash algorithm for --file: streebog256 (default), streebog512, gost94
        #[arg(long, default_value = "streebog256")]
        alg: String,
        /// Expected nonce (hex)
        #[arg(long)]
        nonce: Option<String>,
    },
    /// Issue a signed timestamp response (mini-TSA helper)
    Issue {
        /// Incoming TimeStampReq file (or use --digest)
        #[arg(long)]
        request: Option<PathBuf>,
        /// Message digest in hex (when no --request)
        #[arg(long)]
        digest: Option<String>,
        /// Hash algorithm for --digest: streebog256 (default), streebog512, gost94
        #[arg(long, default_value = "streebog256")]
        alg: String,
        /// Override TSA policy OID
        #[arg(long)]
        policy: Option<String>,
        /// Nonce (hex) when no --request
        #[arg(long)]
        nonce: Option<String>,
        /// TSA certificate
        #[arg(long)]
        tsa_cert: PathBuf,
        /// TSA private key
        #[arg(long)]
        tsa_key: PathBuf,
        /// Serial number of the timestamp token (hex; default random)
        #[arg(long)]
        serial: Option<String>,
        /// Do not embed the TSA certificate in the token
        #[arg(long)]
        no_certs: bool,
        #[arg(short, long, default_value = "timestamp.tsr")]
        out: PathBuf,
        #[arg(short, long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum TlsCmd {
    /// Connect to a TLS 1.2 GOST server, send data and read the response
    Client {
        /// Server address host:port
        #[arg(long)]
        connect: String,
        /// Trusted CA certificate(s); repeatable
        #[arg(long = "ca")]
        ca: Vec<PathBuf>,
        /// Do not verify the server certificate (testing only)
        #[arg(long)]
        insecure: bool,
        /// Client certificate (sent if the server requests client authentication)
        #[arg(long)]
        cert: Option<PathBuf>,
        /// Client private key
        #[arg(long)]
        key: Option<PathBuf>,
        /// Data file to send (default: stdin)
        #[arg(long)]
        data: Option<PathBuf>,
        /// Save received data to this file (default: stdout)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Offer only TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC (0xC101)
        #[arg(long)]
        magma: bool,
        /// Offer only TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC (0xC100)
        #[arg(long)]
        kuznyechik: bool,
        /// Offer only TLS_GOSTR341112_256_WITH_28147_CNT_IMIT (0xC102)
        #[arg(long)]
        cnt_imit: bool,
        /// Print connection details to stderr
        #[arg(long)]
        verbose: bool,
    },
    /// Listen for one TLS 1.2 GOST connection and echo application data
    Server {
        /// Address to listen on host:port
        #[arg(long, default_value = "127.0.0.1:4433")]
        bind: String,
        /// Server certificate (PEM or DER)
        #[arg(long)]
        cert: PathBuf,
        /// Server private key (PKCS#8 PEM)
        #[arg(long)]
        key: PathBuf,
        /// Additional certificate(s) to send in the Certificate message; repeatable
        #[arg(long = "chain")]
        chain: Vec<PathBuf>,
        /// Request and require a client certificate issued by this CA; repeatable
        #[arg(long = "client-ca")]
        client_ca: Vec<PathBuf>,
        /// Socket read timeout in seconds
        #[arg(long, default_value_t = 30)]
        timeout: u64,
    },
}

#[derive(Subcommand)]
enum Pkcs11Cmd {
    /// List slots, tokens and mechanisms of a PKCS#11 module
    Slots {
        /// Path to PKCS#11 module (DLL/SO/dylib)
        #[arg(long)]
        module: PathBuf,
        /// Only slots with a token present
        #[arg(long)]
        present_only: bool,
    },
    /// List certificates stored on a PKCS#11 token
    Certs {
        /// Path to PKCS#11 module (DLL/SO/dylib)
        #[arg(long)]
        module: PathBuf,
        /// Slot ID (see `gostcp pkcs11 slots`)
        #[arg(long)]
        slot: u64,
        /// User PIN (or GOSTCP_PKCS11_PIN)
        #[arg(long, env = "GOSTCP_PKCS11_PIN", hide_env_values = true)]
        pin: Option<String>,
        /// Export certificates into this directory
        #[arg(long)]
        out: Option<PathBuf>,
        /// Export as DER instead of PEM
        #[arg(long)]
        der: bool,
        #[arg(short, long)]
        force: bool,
    },
    /// Sign data or a digest with a private key on a PKCS#11 token
    Sign {
        /// Path to PKCS#11 module (DLL/SO/dylib)
        #[arg(long)]
        module: PathBuf,
        /// Slot ID (see `gostcp pkcs11 slots`)
        #[arg(long)]
        slot: u64,
        /// User PIN (or GOSTCP_PKCS11_PIN)
        #[arg(long, env = "GOSTCP_PKCS11_PIN", hide_env_values = true)]
        pin: Option<String>,
        /// Private key CKA_ID in hex
        #[arg(long)]
        id: Option<String>,
        /// Private key CKA_LABEL
        #[arg(long)]
        label: Option<String>,
        /// File with data to sign (for --mechanism gost256-hash/gost512-hash or raw digest)
        #[arg(long)]
        data: Option<PathBuf>,
        /// Digest in hex for raw mechanisms (gost256: 32 bytes, gost512: 64 bytes)
        #[arg(long)]
        digest: Option<String>,
        /// Mechanism: gost256, gost512, gost256-hash, gost512-hash
        #[arg(long, default_value = "gost256")]
        mechanism: String,
        #[arg(short, long, default_value = "signature.bin")]
        out: PathBuf,
        #[arg(short, long)]
        force: bool,
    },
    /// Change the user PIN on a PKCS#11 token
    SetPin {
        /// Path to PKCS#11 module (DLL/SO/dylib)
        #[arg(long)]
        module: PathBuf,
        /// Slot ID (see `gostcp pkcs11 slots`)
        #[arg(long)]
        slot: u64,
        /// Current user PIN
        #[arg(long)]
        old_pin: String,
        /// New user PIN
        #[arg(long)]
        new_pin: String,
    },
    /// Install an X.509 certificate onto a PKCS#11 token (C_CreateObject)
    InstallCert {
        /// Path to PKCS#11 module (DLL/SO/dylib)
        #[arg(long)]
        module: PathBuf,
        /// Slot ID (see `gostcp pkcs11 slots`)
        #[arg(long)]
        slot: u64,
        /// User PIN (or GOSTCP_PKCS11_PIN)
        #[arg(long, env = "GOSTCP_PKCS11_PIN", hide_env_values = true)]
        pin: Option<String>,
        /// Certificate file (PEM or DER)
        #[arg(long)]
        cert: PathBuf,
        /// CKA_ID in hex
        #[arg(long)]
        id: Option<String>,
        /// CKA_LABEL
        #[arg(long)]
        label: Option<String>,
    },
}

#[derive(Subcommand)]
enum OcspCmd {
    /// Build a DER OCSP request for a certificate serial
    Request {
        /// Issuer (CA) certificate
        #[arg(long)]
        issuer: PathBuf,
        /// Certificate serial number (hex)
        #[arg(long)]
        serial: String,
        #[arg(short, long, default_value = "ocsp-request.der")]
        out: PathBuf,
        #[arg(short, long)]
        force: bool,
    },
    /// Show OCSP request or response fields
    Info { file: PathBuf },
    /// Verify an OCSP response signature and status
    Verify {
        #[arg(long)]
        response: PathBuf,
        /// Issuer (CA) certificate
        #[arg(long)]
        issuer: PathBuf,
        /// Delegated responder certificate (optional; searched in response too)
        #[arg(long)]
        responder: Option<PathBuf>,
        /// Certificate serial to look up (hex)
        #[arg(long)]
        serial: Option<String>,
        /// Do not fail when the response validity period does not cover now
        #[arg(long)]
        ignore_expiry: bool,
    },
    /// Issue a signed OCSP response (mini-CA helper)
    Issue {
        #[arg(long)]
        issuer_cert: PathBuf,
        #[arg(long)]
        issuer_key: PathBuf,
        /// Certificate serial(s) to include (hex), repeatable
        #[arg(long = "serial")]
        serial: Vec<String>,
        /// Status: good, revoked or unknown
        #[arg(long, default_value = "good")]
        status: String,
        /// Revocation reason code (0..10) for revoked status
        #[arg(long)]
        revocation_reason: Option<u8>,
        /// Response validity in days (nextUpdate)
        #[arg(long, default_value_t = 1)]
        days: u64,
        /// Sign with a delegated responder certificate (requires OCSPSigning EKU)
        #[arg(long)]
        responder_cert: Option<PathBuf>,
        #[arg(long)]
        responder_key: Option<PathBuf>,
        /// Do not embed the signer certificate in the response
        #[arg(long)]
        no_certs: bool,
        #[arg(short, long, default_value = "ocsp-response.der")]
        out: PathBuf,
        #[arg(short, long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum CrlCmd {
    /// Show CRL fields (issuer, dates, number, entry count)
    Info {
        file: PathBuf,
        /// Also print the first N revoked entries
        #[arg(long)]
        entries: Option<usize>,
    },
    /// Verify CRL signature with the issuer certificate and check its validity period
    Verify {
        #[arg(long)]
        crl: PathBuf,
        #[arg(long)]
        issuer: PathBuf,
        /// Only check the signature, do not fail on expired CRLs
        #[arg(long)]
        ignore_expiry: bool,
    },
    /// Issue a CRL signed by a CA (mini-CA helper)
    Issue {
        #[arg(long)]
        ca_cert: PathBuf,
        #[arg(long)]
        ca_key: PathBuf,
        /// Serial number(s) to revoke (hex), can be repeated
        #[arg(long = "revoke")]
        revoke: Vec<String>,
        /// CRL validity in days
        #[arg(long, default_value_t = 7)]
        days: u64,
        /// CRL number (optional)
        #[arg(long)]
        crl_number: Option<u64>,
        #[arg(short, long, default_value = "crl.pem")]
        out: PathBuf,
        #[arg(long)]
        der: bool,
        #[arg(short, long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum CertCmd {
    /// Create a self-signed certificate
    SelfSigned {
        #[arg(long)]
        key: PathBuf,
        /// Distinguished name, e.g. "CN=Ivan Petrov, O=Example LLC, C=RU"
        #[arg(long)]
        dn: String,
        #[arg(long, default_value_t = 365)]
        days: u64,
        /// Mark certificate as CA (basicConstraints CA:TRUE)
        #[arg(long)]
        ca: bool,
        #[arg(short, long, default_value = "cert.pem")]
        out: PathBuf,
        /// Write raw DER instead of PEM
        #[arg(long)]
        der: bool,
        #[arg(short, long)]
        force: bool,
    },
    /// Issue a certificate signed by a CA
    Issue {
        /// CA certificate
        #[arg(long)]
        ca_cert: PathBuf,
        /// CA private key
        #[arg(long)]
        ca_key: PathBuf,
        /// Private key of the subject (its public key goes into the certificate)
        #[arg(long)]
        subject_key: PathBuf,
        /// Subject distinguished name
        #[arg(long)]
        dn: String,
        #[arg(long, default_value_t = 365)]
        days: u64,
        /// Mark the issued certificate as a CA
        #[arg(long)]
        ca: bool,
        /// Extended Key Usage values (ocspsigning, serverauth, clientauth, codesigning, emailprotection, timestamping or OID); repeatable
        #[arg(long = "eku")]
        eku: Vec<String>,
        #[arg(short, long, default_value = "cert.pem")]
        out: PathBuf,
        #[arg(long)]
        der: bool,
        #[arg(short, long)]
        force: bool,
    },
    /// Create a PKCS#10 certificate request (CSR)
    Csr {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        dn: String,
        #[arg(short, long, default_value = "request.pem")]
        out: PathBuf,
        /// Write raw DER instead of PEM
        #[arg(long)]
        der: bool,
        #[arg(short, long)]
        force: bool,
    },
    /// Print certificate fields
    Info { cert: PathBuf },
    /// Verify a certificate signature (and validity period)
    Verify {
        #[arg(long)]
        cert: PathBuf,
        /// Issuer certificate (omit for self-signed)
        #[arg(long)]
        issuer: Option<PathBuf>,
        /// Check revocation against this CRL (must be issued by the issuer)
        #[arg(long)]
        crl: Option<PathBuf>,
        /// Check revocation against this OCSP response
        #[arg(long)]
        ocsp: Option<PathBuf>,
        /// Delegated OCSP responder certificate (optional)
        #[arg(long)]
        responder: Option<PathBuf>,
        /// Only check the signature, do not fail on expired certificates/CRLs/OCSP responses
        #[arg(long)]
        ignore_expiry: bool,
    },
}

#[derive(Subcommand)]
enum CmsCmd {
    /// Sign a file, producing a CMS SignedData (CAdES-BES)
    Sign {
        file: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        cert: PathBuf,
        #[arg(short, long, default_value = "signature.p7s")]
        out: PathBuf,
        /// Detached signature (content is not embedded)
        #[arg(long)]
        detached: bool,
        /// Do not embed the signer certificate
        #[arg(long)]
        no_certs: bool,
        /// Do not add signedAttrs (plain PKCS#7, not CAdES)
        #[arg(long)]
        no_attrs: bool,
        /// Omit the signing-time attribute
        #[arg(long)]
        no_signing_time: bool,
        /// Omit the signingCertificateV2 attribute
        #[arg(long)]
        no_signing_cert: bool,
        /// Include issuerSerial in ESSCertIDv2 (strict CAdES)
        #[arg(long)]
        cades_strict: bool,
        /// TSA certificate for a CAdES-T signature timestamp (requires --tsa-key)
        #[arg(long)]
        tsa_cert: Option<PathBuf>,
        /// TSA private key for a CAdES-T signature timestamp (requires --tsa-cert)
        #[arg(long)]
        tsa_key: Option<PathBuf>,
        /// Write PEM ("CMS") instead of DER
        #[arg(long)]
        pem: bool,
        /// Explicit signing time, unix seconds (default: now)
        #[arg(long, allow_hyphen_values = true)]
        signing_time: Option<i64>,
        #[arg(short, long)]
        force: bool,
    },
    /// Encrypt a file for one or more recipient certificates (CMS EnvelopedData)
    Encrypt {
        file: PathBuf,
        /// Recipient certificate (PEM or DER); repeat for multiple recipients
        #[arg(long, required = true)]
        recipient: Vec<PathBuf>,
        /// Use the TC26 CMS profile (kexp15 + CTR-ACPKM-OMAC): kuznyechik or magma
        #[arg(long, value_parser = ["kuznyechik", "magma"])]
        tc26: Option<String>,
        /// With --tc26: use KeyAgreeRecipientInfo (ephemeral originator key) instead of KeyTransRecipientInfo
        #[arg(long)]
        tc26_kari: bool,
        #[arg(short, long, default_value = "encrypted.p7m")]
        out: PathBuf,
        /// Write PEM ("CMS") instead of DER
        #[arg(long)]
        pem: bool,
        #[arg(short, long)]
        force: bool,
    },
    /// Decrypt a CMS EnvelopedData file
    Decrypt {
        file: PathBuf,
        /// Private key of the recipient (PKCS#8 PEM; may be password-protected)
        #[arg(long)]
        key: PathBuf,
        /// Originator certificate for TC26 KeyAgreeRecipientInfo (issuerAndSerialNumber)
        #[arg(long)]
        originator: Option<PathBuf>,
        #[arg(short, long, default_value = "decrypted.bin")]
        out: PathBuf,
        #[arg(short, long)]
        force: bool,
    },
    /// Decrypt a CMS EncryptedData file with an explicit 32-byte content key
    DecryptData {
        file: PathBuf,
        /// Content encryption key (64 hex characters)
        #[arg(long)]
        content_key: String,
        #[arg(short, long, default_value = "decrypted.bin")]
        out: PathBuf,
        #[arg(short, long)]
        force: bool,
    },
    /// Create a CMS DigestedData (hashed) file
    Digest {
        file: PathBuf,
        /// Hash algorithm: streebog256 (default) or streebog512
        #[arg(long, default_value = "streebog256")]
        alg: String,
        /// Do not embed the content (detached)
        #[arg(long)]
        detached: bool,
        #[arg(short, long, default_value = "digested.p7d")]
        out: PathBuf,
        #[arg(short, long)]
        force: bool,
    },
    /// Verify a CMS DigestedData (hashed) file
    DigestVerify {
        file: PathBuf,
        /// Content file for detached DigestedData
        #[arg(long)]
        detached: Option<PathBuf>,
    },
    /// Add CAdES-X Long / LT validation values (certificate-values, revocation-values) to a CMS signature
    AddValidation {
        /// Existing CMS SignedData file (DER or PEM)
        signature: PathBuf,
        /// CA certificate(s) to embed in certificate-values; repeatable
        #[arg(long = "cert")]
        cert: Vec<PathBuf>,
        /// CRL file(s) to embed in revocation-values; repeatable
        #[arg(long = "crl")]
        crl: Vec<PathBuf>,
        /// OCSP response file(s) to embed in revocation-values; repeatable
        #[arg(long = "ocsp")]
        ocsp: Vec<PathBuf>,
        /// Add a CAdES-X Type 1 timestamp (id-aa-ets-escTimeStamp) over the signature,
        /// signature timestamp and references
        #[arg(long)]
        cades_x_type1: bool,
        /// Add a CAdES-X Type 2 timestamp (id-aa-ets-certCRLTimestamp) over the references
        #[arg(long)]
        cades_x_type2: bool,
        /// Add a CAdES-A archive timestamp (id-aa-ets-archiveTimestampV2)
        #[arg(long)]
        cades_a: bool,
        /// TSA certificate for CAdES-X / CAdES-A timestamps
        #[arg(long)]
        tsa_cert: Option<PathBuf>,
        /// TSA private key for CAdES-X / CAdES-A timestamps
        #[arg(long)]
        tsa_key: Option<PathBuf>,
        /// Detached content file (required for an archive timestamp on a detached signature)
        #[arg(long)]
        detached: Option<PathBuf>,
        #[arg(short, long, default_value = "signature-lt.p7s")]
        out: PathBuf,
        /// Write PEM ("CMS") instead of DER
        #[arg(long)]
        pem: bool,
        #[arg(short, long)]
        force: bool,
    },
    /// Verify a CMS SignedData signature
    Verify {
        /// Signature file (DER or PEM)
        signature: PathBuf,
        /// Content file for detached signatures
        #[arg(long)]
        detached: Option<PathBuf>,
        /// Trusted CA certificate(s) to check the signer certificate chain
        #[arg(long = "ca")]
        ca: Vec<PathBuf>,
        /// Additional certificate(s) to look up the signer certificate
        #[arg(long = "cert")]
        cert: Vec<PathBuf>,
        /// Check signer certificate revocation against CRL file(s)
        #[arg(long = "crl")]
        crl: Vec<PathBuf>,
        /// Check signer certificate revocation against OCSP response file(s)
        #[arg(long = "ocsp")]
        ocsp: Vec<PathBuf>,
        /// Delegated OCSP responder certificate(s) for --ocsp
        #[arg(long = "responder")]
        responder: Vec<PathBuf>,
        /// Do not fail if the certificate is outside its validity period
        #[arg(long)]
        ignore_expiry: bool,
        /// Save the signed content (embedded or detached) to this file
        #[arg(long)]
        content_out: Option<PathBuf>,
        /// Print only "OK" (for scripts)
        #[arg(short, long)]
        quiet: bool,
    },
}

#[derive(Subcommand)]
enum KeyCmd {
    /// Encrypt a PKCS#8 private key with a password (PBES2/Kuznyechik/PBKDF2)
    Protect {
        key: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
        /// PBKDF2 iteration count
        #[arg(long, default_value_t = DEFAULT_PBKDF2_ITERATIONS)]
        iterations: u32,
        #[arg(short, long)]
        force: bool,
    },
    /// Remove password protection from an encrypted PKCS#8 private key
    Unprotect {
        key: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
        #[arg(short, long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum PfxCmd {
    /// Show certificates and keys stored in a PFX container
    Info { file: PathBuf },
    /// Extract the private key and/or certificates from a PFX container
    Extract {
        file: PathBuf,
        /// Save the private key (PKCS#8 PEM, unencrypted)
        #[arg(long)]
        key_out: Option<PathBuf>,
        /// Save certificate(s): PEM bundle, or the first certificate if --der
        #[arg(long)]
        cert_out: Option<PathBuf>,
        /// Write the certificate as raw DER (only the first one)
        #[arg(long)]
        der: bool,
        #[arg(short, long)]
        force: bool,
    },
    /// Create a PFX container with a password-protected key (RFC 9548-style)
    Export {
        /// Private key to protect and store (optional: cert-only PFX)
        #[arg(long)]
        key: Option<PathBuf>,
        /// Certificate(s) to store (PEM or DER, can be repeated)
        #[arg(long = "cert")]
        cert: Vec<PathBuf>,
        #[arg(short, long, default_value = "bundle.pfx")]
        out: PathBuf,
        /// PBKDF2 iteration count
        #[arg(long, default_value_t = DEFAULT_PBKDF2_ITERATIONS)]
        iterations: u32,
        /// Encrypt the certificate bag(s) too (PBES2), as in RFC 9548 A.3
        #[arg(long)]
        encrypt_certs: bool,
        #[arg(short, long)]
        force: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {}", e);
            ExitCode::FAILURE
        }
    }
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("cannot read {}: {}", path.display(), e))
}

fn write(path: &Path, data: &[u8], force: bool) -> Result<(), String> {
    if path.exists() && !force {
        return Err(format!(
            "{} already exists (use --force to overwrite)",
            path.display()
        ));
    }
    std::fs::write(path, data).map_err(|e| format!("cannot write {}: {}", path.display(), e))
}

fn load_key(path: &Path, password: Option<&str>) -> Result<PrivateKey, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {}", path.display(), e))?;
    pkcs8::key_from_pem_any(&text, password).map_err(|e| format!("{}: {}", path.display(), e))
}

fn load_cert(path: &Path) -> Result<Certificate, String> {
    let data = read(path)?;
    x509::load_cert(&data).map_err(|e| format!("{}: {}", path.display(), e))
}

/// Read a certificate as raw DER from a PEM or DER file (any certificate type).
fn load_cert_der_any(path: &Path) -> Result<Vec<u8>, String> {
    let data = read(path)?;
    if data.starts_with(b"-----BEGIN") {
        let text = std::str::from_utf8(&data).map_err(|_| "PEM: not UTF-8".to_string())?;
        for (label, der) in pem::decode_all(text)? {
            if label == "CERTIFICATE" {
                return Ok(der);
            }
        }
        Err(format!("{}: no CERTIFICATE block", path.display()))
    } else {
        Ok(data)
    }
}

fn run(cli: Cli) -> Result<(), String> {
    let password = cli.password.clone();
    let pw = password.as_deref();
    match cli.command {
        Commands::Hash { alg512, file } => {
            let data = read(&file)?;
            let hash = if alg512 {
                hex::encode(streebog512(&data))
            } else {
                hex::encode(streebog256(&data))
            };
            println!("{}", hash);
            Ok(())
        }
        Commands::Keygen {
            alg512,
            curve,
            out,
            iterations,
            force,
        } => {
            let curve = resolve_curve(curve.as_deref(), alg512)?;
            let key = PrivateKey::generate(curve)?;
            let pem_text = pkcs8::key_to_pem_protected(&key, pw, iterations)?;
            write(&out, pem_text.as_bytes(), force)?;
            let pk = key.public_key();
            let alg_label = if curve == Curve::P256A2001 {
                "GOST R 34.10-2001"
            } else {
                "GOST R 34.10-2012"
            };
            println!(
                "Generated {} key ({}-bit, curve {})",
                alg_label,
                curve.size() * 8,
                curve.tc26_param_oid()
            );
            println!("Private key: {}", out.display());
            if pw.is_some() {
                println!(
                    "Protection : password (PBES2, Kuznyechik CTR-ACPKM-OMAC, PBKDF2-HMAC-Streebog-512, {} iterations)",
                    iterations
                );
            } else {
                println!("Protection : none (plain PKCS#8 PEM; use --password to encrypt)");
            }
            println!("Public key : {}", hex::encode(pk.to_bytes_le()));
            Ok(())
        }
        Commands::Pubkey { key } => {
            let key = load_key(&key, pw)?;
            let pk = key.public_key();
            println!("curve: {}", pk.curve.tc26_param_oid());
            println!("pubkey(hex): {}", hex::encode(pk.to_bytes_le()));
            print_pubkey_xy(&pk);
            Ok(())
        }
        Commands::Key(cmd) => run_key(cmd, pw),
        Commands::Cert(cmd) => run_cert(cmd, pw),
        Commands::Cms(cmd) => run_cms(cmd, pw),
        Commands::Pfx(cmd) => run_pfx(cmd, pw),
        Commands::Crl(cmd) => run_crl(cmd, pw),
        Commands::Ocsp(cmd) => run_ocsp(cmd, pw),
        Commands::Tsp(cmd) => run_tsp(cmd, pw),
        Commands::Tls(cmd) => run_tls(cmd, pw),
        Commands::Pkcs11(cmd) => run_pkcs11(cmd),
        Commands::Cpstore(cmd) => run_cpstore(cmd),
        Commands::Ui { module } => gostcp::gui::run(module.map(|p| p.display().to_string())),
    }
}

fn parse_hash_alg(s: &str) -> Result<HashAlg, String> {
    match s.to_ascii_lowercase().replace('-', "").as_str() {
        "streebog256" | "gost2012_256" | "256" | "gost34112012256" => Ok(HashAlg::Streebog256),
        "streebog512" | "gost2012_512" | "512" | "gost34112012512" => Ok(HashAlg::Streebog512),
        "gost94" | "gost341194" | "94" => Ok(HashAlg::Gost94),
        _ => Err(format!(
            "unknown hash algorithm '{}' (use streebog256, streebog512 or gost94)",
            s
        )),
    }
}

fn digest_from_args(
    file: &Option<PathBuf>,
    digest: &Option<String>,
    alg: &str,
) -> Result<(HashAlg, Vec<u8>), String> {
    let alg = parse_hash_alg(alg)?;
    match (file, digest) {
        (Some(_), Some(_)) => Err("specify either --file or --digest, not both".into()),
        (None, None) => Err("one of --file or --digest is required".into()),
        (Some(path), None) => {
            let data = read(path)?;
            Ok((alg, alg.digest(&data)))
        }
        (None, Some(hex_str)) => {
            let clean: String = hex_str
                .trim()
                .trim_start_matches("0x")
                .chars()
                .filter(|c| c.is_ascii_hexdigit())
                .collect();
            let bytes = hex::decode(&clean).map_err(|e| format!("bad hex digest: {}", e))?;
            if bytes.len() != alg.size() {
                return Err(format!(
                    "digest length {} does not match {}",
                    bytes.len(),
                    alg.name()
                ));
            }
            Ok((alg, bytes))
        }
    }
}

fn run_tsp(cmd: TspCmd, password: Option<&str>) -> Result<(), String> {
    match cmd {
        TspCmd::Request {
            file,
            digest,
            alg,
            policy,
            nonce,
            no_nonce,
            cert_req,
            out,
            force,
        } => {
            let (alg, digest) = digest_from_args(&file, &digest, &alg)?;
            let nonce_bytes = match (&nonce, no_nonce) {
                (Some(n), false) => {
                    let clean: String = n
                        .trim()
                        .trim_start_matches("0x")
                        .chars()
                        .filter(|c| c.is_ascii_hexdigit())
                        .collect();
                    Some(hex::decode(&clean).map_err(|e| format!("bad nonce hex: {}", e))?)
                }
                (Some(_), true) => return Err("--nonce and --no-nonce cannot be combined".into()),
                (None, true) => None,
                (None, false) => Some(tsp::random_nonce()?),
            };
            let der = tsp::build_request(
                alg,
                &digest,
                policy.as_deref(),
                nonce_bytes.as_deref(),
                cert_req,
            )?;
            write(&out, &der, force)?;
            let req = tsp::TspRequest::from_der(&der)?;
            println!("Time-stamp request created: {}", out.display());
            println!("Version    : {}", req.version);
            println!("Hash alg   : {} ({})", req.hash_oid, alg.name());
            println!("Digest     : {}", hex::encode_upper(&req.hashed_message));
            if let Some(p) = &req.policy {
                println!("Policy     : {}", p);
            }
            if let Some(n) = &req.nonce {
                println!("Nonce      : {}", hex::encode_upper(n));
            }
            println!("certReq    : {}", req.cert_req);
            Ok(())
        }
        TspCmd::Info { file } => {
            let data = pem::der_or_pem(&read(&file)?)?;
            if let Ok(resp) = tsp::TspResponse::from_der(&data) {
                println!("Time-stamp response: {}", file.display());
                println!(
                    "Status     : {} ({})",
                    resp.status,
                    resp.status_name()
                );
                if !resp.status_strings.is_empty() {
                    println!("Status text: {}", resp.status_strings.join("; "));
                }
                if let Some(fi) = &resp.fail_info {
                    println!("Fail info  : {}", hex::encode_upper(fi));
                }
                if let Some(info) = &resp.token_info {
                    println!("Policy     : {}", info.policy);
                    println!(
                        "Hash alg   : {} ({})",
                        info.hash_oid,
                        info.hash_alg().map(|a| a.name()).unwrap_or("unknown")
                    );
                    println!("Message imprint: {}", hex::encode_upper(&info.hashed_message));
                    println!("Serial     : {}", info.serial_hex());
                    println!("Gen time   : {}", tsp::format_time(info.gen_time));
                    if let Some(n) = &info.nonce {
                        println!("Nonce      : {}", hex::encode_upper(n));
                    }
                    println!("Token      : {} bytes", resp.token.as_ref().map(|t| t.len()).unwrap_or(0));
                    if let Some(token) = &resp.token {
                        if let Ok(results) =
                            cms::verify_with_content_type(token, None, &[], Some(tsp::OID_TST_INFO))
                        {
                            for r in results {
                                println!("TSA signer : {}", r.signer_subject);
                                println!("TSA serial : {}", r.signer_serial);
                            }
                        }
                    }
                }
                return Ok(());
            }
            let req = tsp::TspRequest::from_der(&data)
                .map_err(|e| format!("not a TimeStampResp or TimeStampReq: {}", e))?;
            println!("Time-stamp request: {}", file.display());
            println!("Version    : {}", req.version);
            println!("Hash alg   : {}", req.hash_oid);
            println!("Digest     : {}", hex::encode_upper(&req.hashed_message));
            if let Some(p) = &req.policy {
                println!("Policy     : {}", p);
            }
            if let Some(n) = &req.nonce {
                println!("Nonce      : {}", hex::encode_upper(n));
            }
            println!("certReq    : {}", req.cert_req);
            Ok(())
        }
        TspCmd::Verify {
            response,
            ca,
            file,
            digest,
            alg,
            nonce,
        } => {
            let data = pem::der_or_pem(&read(&response)?)?;
            let resp = tsp::TspResponse::from_der(&data)?;
            let ca_certs: Vec<Certificate> = ca
                .iter()
                .map(|p| load_cert(p))
                .collect::<Result<Vec<_>, _>>()?;
            let expected = if file.is_some() || digest.is_some() {
                let (alg, d) = digest_from_args(&file, &digest, &alg)?;
                Some((alg, d))
            } else {
                None
            };
            let expected_nonce = match &nonce {
                Some(n) => {
                    let clean: String = n
                        .trim()
                        .trim_start_matches("0x")
                        .chars()
                        .filter(|c| c.is_ascii_hexdigit())
                        .collect();
                    Some(hex::decode(&clean).map_err(|e| format!("bad nonce hex: {}", e))?)
                }
                None => None,
            };
            let verified = tsp::verify_token(
                &resp,
                &ca_certs,
                expected.as_ref().map(|(a, d)| (*a, d.as_slice())),
                expected_nonce.as_deref(),
            )?;
            println!("Status     : {} ({})", resp.status, resp.status_name());
            println!("Policy     : {}", verified.token_info.policy);
            println!(
                "Message imprint: {} ({})",
                hex::encode_upper(&verified.token_info.hashed_message),
                verified
                    .token_info
                    .hash_alg()
                    .map(|a| a.name())
                    .unwrap_or("unknown")
            );
            println!("Serial     : {}", verified.token_info.serial_hex());
            println!("Gen time   : {}", tsp::format_time(verified.token_info.gen_time));
            if let Some(n) = &verified.token_info.nonce {
                println!("Nonce      : {}", hex::encode_upper(n));
            }
            println!("Token sign : OK ({})", verified.signer.subject.to_string_ldap());
            if !ca_certs.is_empty() {
                x509::verify_chain(&verified.signer, &ca_certs, &[])?;
                println!("Chain      : OK (trusted TSA)");
            } else {
                println!("Chain      : not checked (no --ca given)");
            }
            if expected.is_some() {
                println!("Imprint    : matches the supplied data");
            }
            Ok(())
        }
        TspCmd::Issue {
            request,
            digest,
            alg,
            policy,
            nonce,
            tsa_cert,
            tsa_key,
            serial,
            no_certs,
            out,
            force,
        } => {
            let req = match (&request, &digest) {
                (Some(path), None) => {
                    let data = pem::der_or_pem(&read(path)?)?;
                    tsp::TspRequest::from_der(&data)?
                }
                (None, Some(_)) => {
                    let (alg, digest_bytes) = digest_from_args(&None, &digest, &alg)?;
                    let nonce_bytes = match &nonce {
                        Some(n) => {
                            let clean: String = n
                                .trim()
                                .trim_start_matches("0x")
                                .chars()
                                .filter(|c| c.is_ascii_hexdigit())
                                .collect();
                            Some(hex::decode(&clean).map_err(|e| format!("bad nonce hex: {}", e))?)
                        }
                        None => None,
                    };
                    let der = tsp::build_request(alg, &digest_bytes, None, nonce_bytes.as_deref(), false)?;
                    tsp::TspRequest::from_der(&der)?
                }
                _ => return Err("specify exactly one of --request or --digest".into()),
            };
            let cert = load_cert(&tsa_cert)?;
            let key = load_key(&tsa_key, password)?;
            let serial_bytes = match &serial {
                Some(s) => parse_serial_arg(s)?,
                None => {
                    let mut s = [0u8; 8];
                    getrandom::fill(&mut s).map_err(|e| e.to_string())?;
                    s[0] &= 0x7f;
                    if s.iter().all(|&b| b == 0) {
                        s[7] = 1;
                    }
                    s.to_vec()
                }
            };
            let now = der::now_unix();
            let der = tsp::create_response(
                &key,
                &cert,
                &req,
                policy.as_deref(),
                &serial_bytes,
                now,
                !no_certs,
            )?;
            write(&out, &der, force)?;
            let resp = tsp::TspResponse::from_der(&der)?;
            let info = resp.token_info.as_ref().unwrap();
            println!("Time-stamp response created: {}", out.display());
            println!("Policy     : {}", info.policy);
            println!("Message imprint: {}", hex::encode_upper(&info.hashed_message));
            println!("Serial     : {}", info.serial_hex());
            println!("Gen time   : {}", tsp::format_time(info.gen_time));
            if let Some(n) = &info.nonce {
                println!("Nonce      : {}", hex::encode_upper(n));
            }
            println!("TSA        : {}", cert.subject.to_string_ldap());
            Ok(())
        }
    }
}

fn run_crl(cmd: CrlCmd, password: Option<&str>) -> Result<(), String> {
    match cmd {
        CrlCmd::Info { file, entries } => {
            let c = crl::load_crl(&read(&file)?)?;
            println!("CRL: {}", file.display());
            println!("Version     : v{}", c.version);
            println!("Issuer      : {}", c.issuer.to_string_ldap());
            println!("This update : {}", c.this_update_str);
            println!(
                "Next update : {}",
                c.next_update_str.as_deref().unwrap_or("(not set)")
            );
            println!(
                "CRL number  : {}",
                c.crl_number_hex().unwrap_or_else(|| "(none)".to_string())
            );
            if let Some(aki) = &c.aki {
                println!("AKI         : {}", hex::encode_upper(aki));
            }
            println!("Delta CRL   : {}", c.is_delta);
            println!("Revoked     : {} entries", c.entries.len());
            println!(
                "Signature   : {} ({})",
                c.signature_alg,
                sig_alg_name(&c.signature_alg)
            );
            if let Some(n) = entries {
                for e in c.entries.iter().take(n) {
                    println!(
                        "  serial={} revoked_at={}{}",
                        hex::encode_upper(&e.serial),
                        e.revocation_time_str,
                        e.reason
                            .map(|r| format!(" reason={}", r))
                            .unwrap_or_default()
                    );
                }
            }
            Ok(())
        }
        CrlCmd::Verify {
            crl: crl_file,
            issuer,
            ignore_expiry,
        } => {
            let c = crl::load_crl(&read(&crl_file)?)?;
            let issuer_cert = load_cert(&issuer)?;
            println!("CRL issuer  : {}", c.issuer.to_string_ldap());
            println!("Issuer cert : {}", issuer_cert.subject.to_string_ldap());
            c.verify_signature(&issuer_cert)
                .map_err(|e| format!("CRL signature verification failed: {}", e))?;
            println!("Signature   : OK");
            let now = der::now_unix();
            if c.is_valid_at(now) {
                println!(
                    "Validity    : OK ({} .. {})",
                    c.this_update_str,
                    c.next_update_str.as_deref().unwrap_or("no nextUpdate")
                );
            } else if ignore_expiry {
                println!(
                    "Validity    : EXPIRED or not yet valid ({} .. {}), ignored",
                    c.this_update_str,
                    c.next_update_str.as_deref().unwrap_or("no nextUpdate")
                );
            } else {
                return Err(format!(
                    "CRL is outside its validity period ({} .. {})",
                    c.this_update_str,
                    c.next_update_str.as_deref().unwrap_or("no nextUpdate")
                ));
            }
            println!("Revoked     : {} entries", c.entries.len());
            Ok(())
        }
        CrlCmd::Issue {
            ca_cert,
            ca_key,
            revoke,
            days,
            crl_number,
            out,
            der,
            force,
        } => {
            let ca = load_cert(&ca_cert)?;
            if !ca.is_ca {
                return Err("issuer certificate is not a CA (basicConstraints CA:FALSE)".into());
            }
            let key = load_key(&ca_key, password)?;
            if ca.public_key != key.public_key() {
                return Err("CA certificate does not match CA private key".into());
            }
            let now = der::now_unix();
            let mut revoked = Vec::new();
            for s in &revoke {
                let clean: String = s
                    .trim()
                    .trim_start_matches("0x")
                    .chars()
                    .filter(|c| c.is_ascii_hexdigit())
                    .collect();
                if clean.is_empty() || clean.len() % 2 != 0 {
                    return Err(format!(
                        "invalid serial number '{}' (expected even-length hex)",
                        s
                    ));
                }
                let serial =
                    hex::decode(&clean).map_err(|e| format!("invalid serial '{}': {}", s, e))?;
                revoked.push(crl::CrlRevoked {
                    serial,
                    revocation_time: now - 60,
                    reason: None,
                });
            }
            let crl_der = crl::create_crl(
                &key,
                &ca,
                now - 300,
                now + days as i64 * 86400,
                &revoked,
                crl_number,
            )?;
            if der {
                write(&out, &crl_der, force)?;
            } else {
                write(&out, pem::encode("X509 CRL", &crl_der).as_bytes(), force)?;
            }
            let c = crl::Crl::from_der(&crl_der)?;
            println!("CRL created: {}", out.display());
            println!("Issuer     : {}", c.issuer.to_string_ldap());
            println!(
                "CRL number : {}",
                c.crl_number_hex().unwrap_or_else(|| "-".to_string())
            );
            println!("Revoked    : {} entries", c.entries.len());
            println!(
                "Valid      : {} .. {}",
                c.this_update_str,
                c.next_update_str.as_deref().unwrap_or("-")
            );
            Ok(())
        }
    }
}

fn run_key(cmd: KeyCmd, password: Option<&str>) -> Result<(), String> {
    match cmd {
        KeyCmd::Protect {
            key,
            out,
            iterations,
            force,
        } => {
            let pw = password.ok_or("key protect needs a password: provide --password or GOSTCP_PASSWORD")?;
            let key_obj = load_key(&key, password)?;
            let text = pkcs8::key_to_pem_protected(&key_obj, Some(pw), iterations)?;
            write(&out, text.as_bytes(), force)?;
            println!("Protected key saved: {}", out.display());
            println!(
                "Protection: PBES2, Kuznyechik CTR-ACPKM-OMAC, PBKDF2-HMAC-Streebog-512 ({} iterations)",
                iterations
            );
            Ok(())
        }
        KeyCmd::Unprotect { key, out, force } => {
            let key_obj = load_key(&key, password)?;
            let text = pkcs8::key_to_pem(&key_obj);
            write(&out, text.as_bytes(), force)?;
            println!("Unprotected key saved: {}", out.display());
            println!("Warning: the output file is NOT encrypted; protect it with file permissions");
            Ok(())
        }
    }
}

fn print_pubkey_xy(pk: &gostcp::gost::PublicKey) {
    println!("  X = {}", pk.point.x.to_str_radix(16));
    println!("  Y = {}", pk.point.y.to_str_radix(16));
}

fn run_cert(cmd: CertCmd, password: Option<&str>) -> Result<(), String> {
    match cmd {
        CertCmd::SelfSigned {
            key,
            dn,
            days,
            ca,
            out,
            der,
            force,
        } => {
            let key = load_key(&key, password)?;
            let cert = x509::create_self_signed(&key, &dn, days, ca)?;
            if der {
                write(&out, &cert, force)?;
            } else {
                write(&out, pem::encode("CERTIFICATE", &cert).as_bytes(), force)?;
            }
            let parsed = Certificate::from_der(&cert)?;
            println!("Created self-signed certificate: {}", out.display());
            println!("Subject : {}", parsed.subject.to_string_ldap());
            println!("Serial  : {}", parsed.serial_hex());
            println!(
                "Valid   : {} .. {}",
                parsed.not_before_str, parsed.not_after_str
            );
            Ok(())
        }
        CertCmd::Issue {
            ca_cert,
            ca_key,
            subject_key,
            dn,
            days,
            ca,
            eku,
            out,
            der,
            force,
        } => {
            let eku_oids: Vec<&str> = eku
                .iter()
                .map(|e| eku_oid(e))
                .collect::<Result<Vec<_>, _>>()?;
            let ca_cert_obj = load_cert(&ca_cert)?;
            let ca_key_obj = load_key(&ca_key, password)?;
            if !ca_cert_obj.is_ca {
                return Err("issuer certificate is not a CA (basicConstraints CA:FALSE)".into());
            }
            if ca_cert_obj.public_key != ca_key_obj.public_key() {
                return Err("CA certificate does not match CA private key".into());
            }
            let subject_key_obj = load_key(&subject_key, password)?;
            let subject_pub = subject_key_obj.public_key();
            let subject_name = Name::from_string(&dn)?;
            let mut serial = [0u8; 16];
            getrandom::fill(&mut serial).map_err(|e| e.to_string())?;
            serial[0] &= 0x7f;
            if serial.iter().all(|&b| b == 0) {
                serial[15] = 1;
            }
            let now = der::now_unix();
            let spec = x509::CertSpec {
                subject: &subject_name,
                subject_key: &subject_pub,
                issuer: &ca_cert_obj.subject,
                issuer_key: &ca_key_obj,
                issuer_ski: ca_cert_obj.ski.as_deref(),
                serial: serial.to_vec(),
                not_before: now - 600,
                not_after: now + days as i64 * 86400,
                is_ca: ca,
                key_usage: if ca {
                    x509::KU_KEY_CERT_SIGN | x509::KU_CRL_SIGN
                } else {
                    x509::KU_DIGITAL_SIGNATURE | x509::KU_KEY_ENCIPHERMENT | x509::KU_KEY_AGREEMENT
                },
                ext_key_usage: if eku_oids.is_empty() {
                    None
                } else {
                    Some(eku_oids.as_slice())
                },
            };
            let cert_der = x509::build_certificate(&spec)?;
            if der {
                write(&out, &cert_der, force)?;
            } else {
                write(&out, pem::encode("CERTIFICATE", &cert_der).as_bytes(), force)?;
            }
            let parsed = Certificate::from_der(&cert_der)?;
            println!("Issued certificate: {}", out.display());
            println!("Subject : {}", parsed.subject.to_string_ldap());
            println!("Issuer  : {}", parsed.issuer.to_string_ldap());
            println!("Serial  : {}", parsed.serial_hex());
            println!(
                "Valid   : {} .. {}",
                parsed.not_before_str, parsed.not_after_str
            );
            Ok(())
        }
        CertCmd::Csr {
            key,
            dn,
            out,
            der,
            force,
        } => {
            let key = load_key(&key, password)?;
            let csr = x509::create_csr(&key, &dn)?;
            if der {
                write(&out, &csr, force)?;
            } else {
                write(&out, pem::encode("CERTIFICATE REQUEST", &csr).as_bytes(), force)?;
            }
            println!("Created certificate request: {}", out.display());
            println!("Subject : {}", Name::from_string(&dn)?.to_string_ldap());
            println!(
                "Key     : GOST R 34.10-2012 ({}), curve {}",
                curve_name(key.curve),
                key.curve.tc26_param_oid()
            );
            Ok(())
        }
        CertCmd::Info { cert } => {
            let cert = load_cert(&cert)?;
            println!("Version        : v{}", cert.version);
            println!("Subject        : {}", cert.subject.to_string_ldap());
            println!("Issuer         : {}", cert.issuer.to_string_ldap());
            println!("Serial         : {}", cert.serial_hex());
            println!("Not before     : {}", cert.not_before_str);
            println!("Not after      : {}", cert.not_after_str);
            println!(
                "Public key     : GOST R 34.10-2012 ({} bit), curve {} ({})",
                cert.public_key.curve.size() * 8,
                curve_name(cert.public_key.curve),
                cert.public_key.curve.tc26_param_oid()
            );
            print_pubkey_xy(&cert.public_key);
            println!(
                "Signature alg  : {} ({})",
                cert.signature_alg,
                sig_alg_name(&cert.signature_alg)
            );
            if let Some(ski) = &cert.ski {
                println!("SKI            : {}", hex::encode_upper(ski));
            }
            if let Some(aki) = &cert.aki {
                println!("AKI            : {}", hex::encode_upper(aki));
            }
            println!("CA             : {}", cert.is_ca);
            if let Some(ku) = cert.key_usage {
                println!("Key usage      : {}", x509::key_usage_string(ku));
            }
            if !cert.extensions.is_empty() {
                let oids: Vec<&str> = cert.extensions.iter().map(|e| e.oid.as_str()).collect();
                println!("Extensions     : {}", oids.join(", "));
            }
            Ok(())
        }
        CertCmd::Verify {
            cert,
            issuer,
            crl: crl_file,
            ocsp: ocsp_file,
            responder,
            ignore_expiry,
        } => {
            let cert = load_cert(&cert)?;
            let issuer_cert = match &issuer {
                Some(p) => load_cert(p)?,
                None => cert.clone(),
            };
            println!("Certificate : {}", cert.subject.to_string_ldap());
            println!("Issuer      : {}", cert.issuer.to_string_ldap());
            cert.verify_issued_by(&issuer_cert)
                .map_err(|e| format!("certificate signature verification failed: {}", e))?;
            println!("Signature   : OK");
            let now = der::now_unix();
            if cert.is_valid_at(now) {
                println!(
                    "Validity    : OK ({} .. {})",
                    cert.not_before_str, cert.not_after_str
                );
            } else if ignore_expiry {
                println!(
                    "Validity    : EXPIRED or not yet valid ({} .. {}), ignored",
                    cert.not_before_str, cert.not_after_str
                );
            } else {
                println!(
                    "Validity    : certificate is expired or not yet valid ({} .. {})",
                    cert.not_before_str, cert.not_after_str
                );
                return Err("certificate is outside its validity period".into());
            }
            if let Some(crl_path) = &crl_file {
                let c = crl::load_crl(&read(crl_path)?)?;
                c.verify_signature(&issuer_cert)
                    .map_err(|e| format!("CRL verification failed: {}", e))?;
                if !c.is_valid_at(now) && !ignore_expiry {
                    return Err("CRL is outside its validity period".into());
                }
                if let Some(e) = c.is_revoked(&cert.serial) {
                    println!(
                        "Revocation  : REVOKED at {} (reason {:?})",
                        e.revocation_time_str, e.reason
                    );
                    return Err(format!(
                        "certificate is revoked (revocation date {})",
                        e.revocation_time_str
                    ));
                }
                println!(
                    "Revocation  : OK (not in CRL; {} entries, CRL number {})",
                    c.entries.len(),
                    c.crl_number_hex().unwrap_or_else(|| "-".to_string())
                );
            }
            if let Some(ocsp_path) = &ocsp_file {
                let resp_cert = match &responder {
                    Some(p) => Some(load_cert(p)?),
                    None => None,
                };
                let resp = load_ocsp_response(ocsp_path)?;
                let basic = resp.verify(&issuer_cert, resp_cert.as_ref())?;
                let sr = basic.find_status(&issuer_cert, &cert.serial).ok_or(
                    "OCSP response contains no entry for this certificate (issuer/serial mismatch)",
                )?;
                match sr.status {
                    ocsp::CertStatus::Good => {
                        if !sr.is_valid_at(now) && !ignore_expiry {
                            return Err(format!(
                                "OCSP response is outside its validity period ({} .. {})",
                                ocsp::format_time(sr.this_update),
                                sr.next_update
                                    .map(ocsp::format_time)
                                    .unwrap_or_else(|| "no nextUpdate".to_string())
                            ));
                        }
                        println!("Revocation  : OK (OCSP good)");
                    }
                    ocsp::CertStatus::Revoked => {
                        println!(
                            "Revocation  : REVOKED via OCSP at {} (reason {:?})",
                            sr.revocation_time
                                .map(ocsp::format_time)
                                .unwrap_or_else(|| "-".to_string()),
                            sr.revocation_reason
                        );
                        return Err("certificate is revoked (OCSP)".into());
                    }
                    ocsp::CertStatus::Unknown => {
                        println!("Revocation  : UNKNOWN (OCSP)");
                        return Err("OCSP responder reports certificate status unknown".into());
                    }
                }
            }
            Ok(())
        }
    }
}

fn parse_serial_arg(s: &str) -> Result<Vec<u8>, String> {
    let clean: String = s
        .trim()
        .trim_start_matches("0x")
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();
    if clean.is_empty() || clean.len() % 2 != 0 {
        return Err(format!(
            "invalid serial number '{}' (expected even-length hex)",
            s
        ));
    }
    hex::decode(&clean).map_err(|e| format!("invalid serial '{}': {}", s, e))
}

fn load_ocsp_response(path: &PathBuf) -> Result<ocsp::OcspResponse, String> {
    let data = pem::der_or_pem(&read(path)?)?;
    ocsp::OcspResponse::from_der(&data)
}

fn run_ocsp(cmd: OcspCmd, password: Option<&str>) -> Result<(), String> {
    match cmd {
        OcspCmd::Request {
            issuer,
            serial,
            out,
            force,
        } => {
            let ca = load_cert(&issuer)?;
            let serial = parse_serial_arg(&serial)?;
            let der = ocsp::build_request(&ca, &serial)?;
            write(&out, &der, force)?;
            let req = ocsp::OcspRequest::from_der(&der)?;
            println!("OCSP request created: {}", out.display());
            println!("Issuer      : {}", ca.subject.to_string_ldap());
            println!("Serial      : {}", hex::encode_upper(&req.serial));
            println!("Hash OID    : {}", req.hash_oid);
            println!(
                "Name hash   : {}",
                hex::encode_upper(&req.issuer_name_hash)
            );
            println!(
                "Key hash    : {}",
                hex::encode_upper(&req.issuer_key_hash)
            );
            Ok(())
        }
        OcspCmd::Info { file } => {
            let data = pem::der_or_pem(&read(&file)?)?;
            if let Ok(resp) = ocsp::OcspResponse::from_der(&data) {
                println!("OCSP response: {}", file.display());
                println!(
                    "Status      : {} ({})",
                    resp.status,
                    resp.status_name()
                );
                if let Some(t) = &resp.response_type {
                    println!("Type        : {}", t);
                }
                if let Some(basic) = &resp.basic {
                    println!("Responder   : {}", basic.responder_id.display());
                    println!(
                        "Produced at : {}",
                        ocsp::format_time(basic.produced_at)
                    );
                    println!("Signature   : {}", basic.signature_alg);
                    println!("Responses   : {} entries", basic.responses.len());
                    for r in &basic.responses {
                        print_single_response(r, "  ");
                    }
                    if !basic.certs.is_empty() {
                        println!("Embedded certs: {}", basic.certs.len());
                        for c in &basic.certs {
                            println!("  - {}", c.subject.to_string_ldap());
                        }
                    }
                }
                return Ok(());
            }
            let req = ocsp::OcspRequest::from_der(&data)
                .map_err(|e| format!("not an OCSP response or request: {}", e))?;
            println!("OCSP request: {}", file.display());
            println!("Serial      : {}", hex::encode_upper(&req.serial));
            println!("Hash OID    : {}", req.hash_oid);
            println!(
                "Name hash   : {}",
                hex::encode_upper(&req.issuer_name_hash)
            );
            println!(
                "Key hash    : {}",
                hex::encode_upper(&req.issuer_key_hash)
            );
            Ok(())
        }
        OcspCmd::Verify {
            response,
            issuer,
            responder,
            serial,
            ignore_expiry,
        } => {
            let resp = load_ocsp_response(&response)?;
            let issuer_cert = load_cert(&issuer)?;
            let responder_cert = match &responder {
                Some(p) => Some(load_cert(p)?),
                None => None,
            };
            let basic = resp.verify(&issuer_cert, responder_cert.as_ref())?;
            println!("Response status : {} ({})", resp.status, resp.status_name());
            println!("Responder       : {}", basic.responder_id.display());
            println!(
                "Produced at     : {}",
                ocsp::format_time(basic.produced_at)
            );
            println!(
                "Signature       : OK ({}, {} entries)",
                basic.signature_alg,
                basic.responses.len()
            );
            let now = der::now_unix();
            if let Some(serial) = &serial {
                let serial = parse_serial_arg(serial)?;
                let sr = basic
                    .find_status(&issuer_cert, &serial)
                    .ok_or("OCSP response contains no entry for this certificate serial")?;
                println!(
                    "Certificate     : serial {} -> {}",
                    sr.serial_hex(),
                    sr.status.name()
                );
                println!(
                    "Validity        : {} .. {}",
                    ocsp::format_time(sr.this_update),
                    sr.next_update
                        .map(ocsp::format_time)
                        .unwrap_or_else(|| "no nextUpdate".to_string())
                );
                if !sr.is_valid_at(now) {
                    if !ignore_expiry {
                        return Err(format!(
                            "OCSP response is outside its validity period ({} .. {})",
                            ocsp::format_time(sr.this_update),
                            sr.next_update
                                .map(ocsp::format_time)
                                .unwrap_or_else(|| "no nextUpdate".to_string())
                        ));
                    }
                    println!("Validity        : outside current time (ignored)");
                }
                match sr.status {
                    ocsp::CertStatus::Revoked => {
                        println!(
                            "Revocation      : {} (reason {:?})",
                            sr.revocation_time
                                .map(ocsp::format_time)
                                .unwrap_or_else(|| "-".to_string()),
                            sr.revocation_reason
                        );
                    }
                    _ => {}
                }
            }
            Ok(())
        }
        OcspCmd::Issue {
            issuer_cert,
            issuer_key,
            serial,
            status,
            revocation_reason,
            days,
            responder_cert,
            responder_key,
            no_certs,
            out,
            force,
        } => {
            if serial.is_empty() {
                return Err("at least one --serial is required".into());
            }
            let ca = load_cert(&issuer_cert)?;
            let ca_key = load_key(&issuer_key, password)?;
            if ca.public_key != ca_key.public_key() {
                return Err("issuer certificate does not match issuer private key".into());
            }
            let (signer_cert, signer_key) = match (&responder_cert, &responder_key) {
                (Some(c), Some(k)) => {
                    let rc = load_cert(c)?;
                    let rk = load_key(k, password)?;
                    if rc.public_key != rk.public_key() {
                        return Err("responder certificate does not match responder private key".into());
                    }
                    (rc, rk)
                }
                (None, None) => (ca.clone(), ca_key),
                _ => {
                    return Err(
                        "--responder-cert and --responder-key must be specified together".into(),
                    )
                }
            };
            let status = match status.to_ascii_lowercase().as_str() {
                "good" => ocsp::CertStatus::Good,
                "revoked" => ocsp::CertStatus::Revoked,
                "unknown" => ocsp::CertStatus::Unknown,
                other => {
                    return Err(format!(
                        "unknown OCSP status '{}' (use good, revoked or unknown)",
                        other
                    ))
                }
            };
            let now = der::now_unix();
            let mut items = Vec::new();
            for s in &serial {
                let serial_bytes = parse_serial_arg(s)?;
                items.push(ocsp::OcspItem {
                    serial: serial_bytes,
                    status: status.clone(),
                    revocation_time: if status == ocsp::CertStatus::Revoked {
                        Some(now - 60)
                    } else {
                        None
                    },
                    revocation_reason,
                    this_update: None,
                    next_update: None,
                });
            }
            let der = ocsp::create_response(
                &ca,
                &signer_key,
                &signer_cert,
                &items,
                now,
                Some(now + days as i64 * 86400),
                !no_certs,
            )?;
            write(&out, &der, force)?;
            let resp = ocsp::OcspResponse::from_der(&der)?;
            println!("OCSP response created: {}", out.display());
            println!("Responder   : {}", signer_cert.subject.to_string_ldap());
            println!("Signature   : {}", signer_key.curve.sig_oid());
            println!(
                "Entries     : {} ({})",
                items.len(),
                status.name()
            );
            println!(
                "Valid       : {} .. {}",
                ocsp::format_time(resp.basic.as_ref().unwrap().responses[0].this_update),
                ocsp::format_time(now + days as i64 * 86400)
            );
            Ok(())
        }
    }
}

fn print_single_response(r: &ocsp::SingleResponse, prefix: &str) {
    let mut extra = String::new();
    if let Some(rt) = r.revocation_time {
        extra.push_str(&format!(" revoked_at={}", ocsp::format_time(rt)));
    }
    if let Some(reason) = r.revocation_reason {
        extra.push_str(&format!(" reason={}", reason));
    }
    println!(
        "{}serial={} status={}{} thisUpdate={} nextUpdate={}",
        prefix,
        r.serial_hex(),
        r.status.name(),
        extra,
        ocsp::format_time(r.this_update),
        r.next_update
            .map(ocsp::format_time)
            .unwrap_or_else(|| "-".to_string())
    );
}

fn eku_oid(value: &str) -> Result<&'static str, String> {
    let v = value.trim();
    let oid: &'static str = match v.to_ascii_lowercase().as_str() {
        "ocspsigning" | "ocsp-signing" | "ocsp" => "1.3.6.1.5.5.7.3.9",
        "serverauth" | "server-auth" => "1.3.6.1.5.5.7.3.1",
        "clientauth" | "client-auth" => "1.3.6.1.5.5.7.3.2",
        "codesigning" | "code-signing" => "1.3.6.1.5.5.7.3.3",
        "emailprotection" | "email-protection" => "1.3.6.1.5.5.7.3.4",
        "timestamping" | "time-stamping" => "1.3.6.1.5.5.7.3.8",
        _ => return Err(format!("unknown EKU '{}' (use ocspsigning, serverauth, clientauth, codesigning, emailprotection, timestamping or dotted OID)", value)),
    };
    Ok(oid)
}

fn resolve_curve(curve: Option<&str>, alg512: bool) -> Result<Curve, String> {
    match curve {
        Some(name) => Curve::from_name(name).ok_or_else(|| {
            format!(
                "unknown curve '{}' (use 256a, 256ed, 512a, 512b, 512c, 256a2001)",
                name
            )
        }),
        None if alg512 => Ok(Curve::P512A),
        None => Ok(Curve::P256A),
    }
}

fn curve_name(c: Curve) -> &'static str {
    match c {
        Curve::P256A => "256-bit, CryptoPro-A",
        Curve::P256Ed => "256-bit, TC26 paramSetA",
        Curve::P256B2012 => "256-bit, TC26 paramSetB",
        Curve::P256C2012 => "256-bit, TC26 paramSetC",
        Curve::P256D2012 => "256-bit, TC26 paramSetD",
        Curve::P512A => "512-bit, paramSetA",
        Curve::P512B => "512-bit, paramSetB",
        Curve::P512C => "512-bit, paramSetC",
        Curve::P256A2001 => "256-bit, CryptoPro-A (GOST R 34.10-2001)",
        Curve::P256B2001 => "256-bit, CryptoPro-B (GOST R 34.10-2001)",
        Curve::P256C2001 => "256-bit, CryptoPro-C (GOST R 34.10-2001)",
    }
}

fn sig_alg_name(oid: &str) -> &'static str {
    match oid {
        "1.2.643.7.1.1.3.2" => "GOST R 34.10-2012 256 + Streebog-256",
        "1.2.643.7.1.1.3.3" => "GOST R 34.10-2012 512 + Streebog-512",
        "1.2.643.7.1.1.1.1" => "GOST R 34.10-2012 256 (TC26 CMS key algorithm)",
        "1.2.643.7.1.1.1.2" => "GOST R 34.10-2012 512 (TC26 CMS key algorithm)",
        "1.2.643.2.2.3" => "GOST R 34.10-2001 + GOST R 34.11-94",
        "1.2.643.2.2.19" => "GOST R 34.10-2001 (legacy key algorithm)",
        _ => "unknown",
    }
}

fn run_cms(cmd: CmsCmd, password: Option<&str>) -> Result<(), String> {
    match cmd {
        CmsCmd::Sign {
            file,
            key,
            cert,
            out,
            detached,
            no_certs,
            no_attrs,
            no_signing_time,
            no_signing_cert,
            cades_strict,
            tsa_cert,
            tsa_key,
            pem,
            signing_time,
            force,
        } => {
            if tsa_cert.is_some() != tsa_key.is_some() {
                return Err("--tsa-cert and --tsa-key must be specified together".into());
            }
            if tsa_cert.is_some() && no_attrs {
                return Err("CAdES-T timestamp requires signedAttrs (do not combine with --no-attrs)".into());
            }
            let key = load_key(&key, password)?;
            let cert = load_cert(&cert)?;
            let data = read(&file)?;
            let opts = SignOptions {
                detached,
                include_cert: !no_certs,
                no_attrs,
                include_signing_time: !no_signing_time,
                include_signing_cert_v2: !no_signing_cert,
                cades_strict,
                signing_time,
            };
            let mut cms = cms::sign(&key, &cert, &data, &opts)?;
            let mut cades_t = false;
            if let (Some(tc), Some(tk)) = (&tsa_cert, &tsa_key) {
                let tsa_cert_obj = load_cert(tc)?;
                let tsa_key_obj = load_key(tk, password)?;
                cms = cms::add_signature_timestamp(&cms, &tsa_key_obj, &tsa_cert_obj)?;
                cades_t = true;
            }
            if pem {
                write(&out, pem::encode("CMS", &cms).as_bytes(), force)?;
            } else {
                write(&out, &cms, force)?;
            }
            println!("Signed: {}", file.display());
            println!("Signer: {}", cert.subject.to_string_ldap());
            println!(
                "Format: CMS SignedData ({}, {}{})",
                curve_name(key.curve),
                if no_attrs {
                    "no signedAttrs"
                } else if cades_t {
                    "CAdES-T"
                } else {
                    "CAdES-BES"
                },
                if detached { ", detached" } else { ", attached" }
            );
            println!("Output: {}", out.display());
            Ok(())
        }
        CmsCmd::Encrypt {
            file,
            recipient,
            tc26,
            tc26_kari,
            out,
            pem,
            force,
        } => {
            if tc26_kari && tc26.is_none() {
                return Err("--tc26-kari requires --tc26 kuznyechik|magma".into());
            }
            let mut certs = Vec::new();
            for p in &recipient {
                certs.push(load_cert(p)?);
            }
            let data = read(&file)?;
            let cms = match tc26.as_deref() {
                Some("kuznyechik") => cms::encrypt_tc26_mode(
                    &certs,
                    &data,
                    cms::Tc26Cipher::Kuznyechik,
                    tc26_kari,
                )?,
                Some("magma") => cms::encrypt_tc26_mode(
                    &certs,
                    &data,
                    cms::Tc26Cipher::Magma,
                    tc26_kari,
                )?,
                Some(other) => {
                    return Err(format!(
                        "unknown --tc26 value '{}' (use kuznyechik or magma)",
                        other
                    ))
                }
                None => cms::encrypt_for_recipients(&certs, &data)?,
            };
            if pem {
                write(&out, pem::encode("CMS", &cms).as_bytes(), force)?;
            } else {
                write(&out, &cms, force)?;
            }
            println!("Encrypted: {}", file.display());
            for cert in &certs {
                println!("Recipient: {}", cert.subject.to_string_ldap());
            }
            println!(
                "Algorithm: CMS EnvelopedData, GOST 28147-89 CFB (CryptoPro-A), CryptoPro key transport"
            );
            println!("Output   : {}", out.display());
            Ok(())
        }
        CmsCmd::Decrypt {
            file,
            key,
            originator,
            out,
            force,
        } => {
            let key = load_key(&key, password)?;
            let cms_data = pem::der_or_pem(&read(&file)?)?;
            let originator_cert = match &originator {
                Some(p) => Some(load_cert(p)?),
                None => None,
            };
            let plaintext =
                cms::decrypt_with_originator(&key, &cms_data, originator_cert.as_ref())?;
            write(&out, &plaintext, force)?;
            println!("Decrypted {} bytes -> {}", plaintext.len(), out.display());
            Ok(())
        }
        CmsCmd::DecryptData {
            file,
            content_key,
            out,
            force,
        } => {
            let clean: String = content_key
                .trim()
                .trim_start_matches("0x")
                .chars()
                .filter(|c| c.is_ascii_hexdigit())
                .collect();
            let bytes = hex::decode(&clean).map_err(|e| format!("bad content key hex: {}", e))?;
            if bytes.len() != 32 {
                return Err(format!(
                    "content key must be 32 bytes (got {})",
                    bytes.len()
                ));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            let cms_data = pem::der_or_pem(&read(&file)?)?;
            let plaintext = cms::decrypt_encrypted_data(&cms_data, &key)?;
            write(&out, &plaintext, force)?;
            println!("Decrypted {} bytes -> {}", plaintext.len(), out.display());
            Ok(())
        }
        CmsCmd::Digest {
            file,
            alg,
            detached,
            out,
            force,
        } => {
            let alg = parse_hash_alg(&alg)?;
            if alg == HashAlg::Gost94 {
                return Err("DigestedData supports streebog256 or streebog512".into());
            }
            let data = read(&file)?;
            let der_bytes = cms::create_digested_data(&data, alg, detached)?;
            write(&out, &der_bytes, force)?;
            println!("DigestedData created: {}", out.display());
            println!("Hash alg  : {} ({})", alg.name(), alg.oid());
            println!("Content   : {} bytes{}", data.len(), if detached { " (detached)" } else { "" });
            Ok(())
        }
        CmsCmd::DigestVerify { file, detached } => {
            let cms_data = pem::der_or_pem(&read(&file)?)?;
            let det = match &detached {
                Some(p) => Some(read(p)?),
                None => None,
            };
            let content = cms::verify_digested_data(&cms_data, det.as_deref())?;
            println!("Digest    : OK");
            println!("Content   : {} bytes", content.len());
            Ok(())
        }
        CmsCmd::AddValidation {
            signature,
            cert,
            crl: crl_files,
            ocsp: ocsp_files,
            cades_x_type1,
            cades_x_type2,
            cades_a,
            tsa_cert,
            tsa_key,
            detached,
            out,
            pem,
            force,
        } => {
            let cms_data = pem::der_or_pem(&read(&signature)?)?;
            let mut certs = Vec::new();
            for p in &cert {
                let c = load_cert(p)?;
                if !certs.iter().any(|e: &Certificate| e.raw == c.raw) {
                    certs.push(c);
                }
            }
            let mut crl_ders = Vec::new();
            for p in &crl_files {
                let der = pem::der_or_pem(&read(p)?)?;
                crl::Crl::from_der(&der)?;
                crl_ders.push(der);
            }
            let mut ocsp_basic = Vec::new();
            for p in &ocsp_files {
                let resp = load_ocsp_response(p)?;
                let basic = resp
                    .basic_der
                    .ok_or_else(|| format!("{}: no BasicOCSPResponse in OCSP response", p.display()))?;
                ocsp_basic.push(basic);
            }
            let has_values = !certs.is_empty() || !crl_ders.is_empty() || !ocsp_basic.is_empty();
            let has_ts = cades_x_type1 || cades_x_type2 || cades_a;
            if !has_values && !has_ts {
                return Err(
                    "CAdES: nothing to add (give --cert/--crl/--ocsp and/or --cades-x-type1/--cades-x-type2/--cades-a)"
                        .into(),
                );
            }
            if has_ts && (tsa_cert.is_none() || tsa_key.is_none()) {
                return Err(
                    "CAdES: --tsa-cert and --tsa-key are required for CAdES-X / CAdES-A timestamps"
                        .into(),
                );
            }
            if !has_ts && (tsa_cert.is_some() || tsa_key.is_some()) {
                return Err(
                    "CAdES: --tsa-cert/--tsa-key require --cades-x-type1, --cades-x-type2 or --cades-a"
                        .into(),
                );
            }
            let mut der_bytes = cms_data;
            if has_values {
                der_bytes =
                    cades::add_validation_values(&der_bytes, &certs, &crl_ders, &ocsp_basic)?;
            }
            if has_ts {
                let tsa_cert_obj = load_cert(tsa_cert.as_ref().unwrap())?;
                let tsa_key_obj = load_key(tsa_key.as_ref().unwrap(), password)?;
                if cades_x_type1 {
                    der_bytes = cades::add_x_timestamp(
                        &der_bytes,
                        &tsa_key_obj,
                        &tsa_cert_obj,
                        cades::XTimestampKind::Type1,
                    )?;
                }
                if cades_x_type2 {
                    der_bytes = cades::add_x_timestamp(
                        &der_bytes,
                        &tsa_key_obj,
                        &tsa_cert_obj,
                        cades::XTimestampKind::Type2,
                    )?;
                }
                if cades_a {
                    let detached_data = match &detached {
                        Some(p) => Some(read(p)?),
                        None => None,
                    };
                    der_bytes = cades::add_archive_timestamp(
                        &der_bytes,
                        &tsa_key_obj,
                        &tsa_cert_obj,
                        detached_data.as_deref(),
                    )?;
                }
            }
            if pem {
                write(&out, pem::encode("CMS", &der_bytes).as_bytes(), force)?;
            } else {
                write(&out, &der_bytes, force)?;
            }
            println!("CAdES data added: {}", out.display());
            println!(
                "Embedded  : {} certificate(s), {} CRL(s), {} OCSP response(s)",
                certs.len(),
                crl_ders.len(),
                ocsp_basic.len()
            );
            if cades_x_type1 {
                println!("Timestamp : CAdES-X Type 1 (escTimeStamp)");
            }
            if cades_x_type2 {
                println!("Timestamp : CAdES-X Type 2 (certCRLTimestamp)");
            }
            if cades_a {
                println!("Timestamp : CAdES-A (archive timestamp)");
            }
            Ok(())
        }
        CmsCmd::Verify {
            signature,
            detached,
            ca,
            cert,
            crl: crl_files,
            ocsp: ocsp_files,
            responder,
            ignore_expiry,
            content_out,
            quiet,
        } => {
            let cms_data = pem::der_or_pem(&read(&signature)?)?;
            let embedded = cades::extract_validation_values(&cms_data)?;
            let mut crl_list: Vec<crl::Crl> = crl_files
                .iter()
                .map(|p| crl::load_crl(&read(p)?))
                .collect::<Result<Vec<_>, _>>()?;
            let mut ocsp_list: Vec<ocsp::OcspResponse> = ocsp_files
                .iter()
                .map(|p| load_ocsp_response(p))
                .collect::<Result<Vec<_>, _>>()?;
            crl_list.extend(embedded.crls.iter().cloned());
            ocsp_list.extend(embedded.ocsps.iter().cloned());
            let responder_certs: Vec<Certificate> = responder
                .iter()
                .map(|p| load_cert(p))
                .collect::<Result<Vec<_>, _>>()?;
            let detached_data = match &detached {
                Some(p) => Some(read(p)?),
                None => None,
            };
            if let Some(p) = &content_out {
                let content = cms::extract_content(&cms_data, detached_data.as_deref())?;
                write(p, &content, true)?;
                if !quiet {
                    println!("Content saved: {} ({} bytes)", p.display(), content.len());
                }
            }
            let mut extra_certs = Vec::new();
            for p in &cert {
                extra_certs.push(load_cert(p)?);
            }
            for c in &embedded.certificates {
                if !extra_certs.iter().any(|e| e.raw == c.raw) {
                    extra_certs.push(c.clone());
                }
            }
            let ca_certs: Vec<Certificate> = ca
                .iter()
                .map(|p| load_cert(p))
                .collect::<Result<Vec<_>, _>>()?;
            let results = cms::verify(&cms_data, detached_data.as_deref(), &extra_certs)?;
            cades::verify_timestamps(&cms_data, detached_data.as_deref())?;

            for r in &results {
                let signer_cert = r.signer_cert.as_ref().unwrap();
                let now = der::now_unix();
                if let Some(ca_list) = if ca_certs.is_empty() {
                    None
                } else {
                    Some(&ca_certs)
                } {
                    x509::verify_chain(signer_cert, ca_list, &extra_certs)?;
                }
                if !ignore_expiry && !signer_cert.is_valid_at(now) {
                    return Err(format!(
                        "signer certificate is outside its validity period ({} .. {})",
                        signer_cert.not_before_str, signer_cert.not_after_str
                    ));
                }
                let mut revocation_checked = false;
                if !crl_list.is_empty() {
                    'crl_search: for c in &crl_list {
                        let candidates = ca_certs
                            .iter()
                            .chain(extra_certs.iter())
                            .chain(std::iter::once(signer_cert));
                        for cand in candidates {
                            if c.issuer.raw == cand.subject.raw
                                && signer_cert.issuer.raw == c.issuer.raw
                                && c.verify_signature(cand).is_ok()
                            {
                                if !ignore_expiry && !c.is_valid_at(now) {
                                    return Err(format!(
                                        "CRL is outside its validity period ({} .. {})",
                                        c.this_update_str,
                                        c.next_update_str.as_deref().unwrap_or("no nextUpdate")
                                    ));
                                }
                                if let Some(e) = c.is_revoked(&signer_cert.serial) {
                                    return Err(format!(
                                        "signer certificate is REVOKED (revocation date {}, reason {:?})",
                                        e.revocation_time_str, e.reason
                                    ));
                                }
                                revocation_checked = true;
                                break 'crl_search;
                            }
                        }
                    }
                    if !revocation_checked {
                        return Err(format!(
                            "no valid CRL from the signer certificate issuer ('{}') was provided",
                            signer_cert.issuer.to_string_ldap()
                        ));
                    }
                }
                let mut ocsp_checked = false;
                if !ocsp_list.is_empty() {
                    'ocsp_search: for resp in &ocsp_list {
                        let candidates = ca_certs
                            .iter()
                            .chain(extra_certs.iter())
                            .chain(std::iter::once(signer_cert));
                        for cand in candidates {
                            let responder_opts: Vec<Option<&Certificate>> = std::iter::once(None)
                                .chain(responder_certs.iter().map(Some))
                                .collect();
                            for resp_opt in responder_opts {
                                let Ok(basic) = resp.verify(cand, resp_opt) else {
                                    continue;
                                };
                                let Some(sr) = basic.find_status(cand, &signer_cert.serial) else {
                                    continue;
                                };
                                if !sr.is_valid_at(now) && !ignore_expiry {
                                    return Err(format!(
                                        "OCSP response is outside its validity period ({} .. {})",
                                        ocsp::format_time(sr.this_update),
                                        sr.next_update
                                            .map(ocsp::format_time)
                                            .unwrap_or_else(|| "no nextUpdate".to_string())
                                    ));
                                }
                                match sr.status {
                                    ocsp::CertStatus::Good => {
                                        ocsp_checked = true;
                                        break 'ocsp_search;
                                    }
                                    ocsp::CertStatus::Revoked => {
                                        return Err(format!(
                                            "signer certificate is REVOKED (OCSP, revocation date {}, reason {:?})",
                                            sr.revocation_time
                                                .map(ocsp::format_time)
                                                .unwrap_or_else(|| "-".to_string()),
                                            sr.revocation_reason
                                        ));
                                    }
                                    ocsp::CertStatus::Unknown => {
                                        return Err(
                                            "OCSP responder reports signer certificate status unknown"
                                                .into(),
                                        );
                                    }
                                }
                            }
                        }
                    }
                    if !ocsp_checked {
                        return Err(format!(
                            "no valid OCSP response from the signer certificate issuer ('{}') was provided",
                            signer_cert.issuer.to_string_ldap()
                        ));
                    }
                }
                if quiet {
                    println!("OK");
                } else {
                    println!("Signature : OK");
                    println!("Signer    : {}", r.signer_subject);
                    println!("Serial    : {}", r.signer_serial);
                    println!("Digest    : {}", r.digest_algorithm);
                    if let Some(t) = &r.signing_time {
                        println!("Signed at : {}", t);
                    }
                    println!(
                        "Content   : {}",
                        if r.inside_content {
                            "embedded in CMS"
                        } else {
                            "detached (external file)"
                        }
                    );
                    if r.has_signed_attrs {
                        println!("SignedAttrs: present (CAdES-BES)");
                    } else {
                        println!("SignedAttrs: absent (plain PKCS#7)");
                    }
                    if let Some(ts) = &r.timestamp {
                        println!(
                            "Timestamp : {} (TSA: {}, policy {}, serial {})",
                            ts.gen_time_str, ts.tsa_subject, ts.policy, ts.serial
                        );
                        println!("Profile   : CAdES-T (signature timestamp present)");
                    }
                    let has_validation_data = !embedded.certificates.is_empty()
                        || !embedded.crls.is_empty()
                        || !embedded.ocsps.is_empty()
                        || embedded.has_cert_refs
                        || embedded.has_revocation_refs;
                    if has_validation_data {
                        println!(
                            "Validation: embedded {} certificate(s), {} CRL(s), {} OCSP response(s); refs: {} cert, {} rev",
                            embedded.certificates.len(),
                            embedded.crls.len(),
                            embedded.ocsps.len(),
                            embedded.cert_refs_count,
                            embedded.revocation_refs_count
                        );
                    }
                    if embedded.has_esc_timestamp {
                        println!("X-Type    : CAdES-X Type 1 (escTimeStamp present)");
                    }
                    if embedded.has_cert_crl_timestamp {
                        println!("X-Type    : CAdES-X Type 2 (certCRLTimestamp present)");
                    }
                    if embedded.archive_timestamp_count > 0 {
                        println!(
                            "Archive   : CAdES-A ({} archive timestamp(s))",
                            embedded.archive_timestamp_count
                        );
                    }
                    if !ca_certs.is_empty() {
                        println!("Chain     : OK (trusted CA)");
                    } else {
                        println!("Chain     : not checked (no --ca given)");
                    }
                    if revocation_checked && ocsp_checked {
                        println!("Revocation: OK (not revoked, CRL and OCSP checked)");
                    } else if revocation_checked {
                        println!("Revocation: OK (not revoked, CRL checked)");
                    } else if ocsp_checked {
                        println!("Revocation: OK (not revoked, OCSP checked)");
                    } else {
                        println!("Revocation: not checked (no --crl/--ocsp given)");
                    }
                }
            }
            Ok(())
        }
    }
}

fn run_pfx(cmd: PfxCmd, password: Option<&str>) -> Result<(), String> {
    match cmd {
        PfxCmd::Info { file } => {
            let pw = password.ok_or("PFX is password-protected: provide --password or GOSTCP_PASSWORD")?;
            let contents = pkcs12::parse_pfx(&read(&file)?, pw)?;
            println!("PFX: {}", file.display());
            println!("Certificates: {}", contents.certs.len());
            for (i, c) in contents.certs.iter().enumerate() {
                match Certificate::from_der(c) {
                    Ok(cert) => println!(
                        "  [{}] {} (serial {}, {} bytes)",
                        i + 1,
                        cert.subject.to_string_ldap(),
                        cert.serial_hex(),
                        c.len()
                    ),
                    Err(_) => println!("  [{}] non-GOST / unparsed certificate ({} bytes)", i + 1, c.len()),
                }
            }
            println!("Private keys: {}", contents.keys.len());
            for (i, k) in contents.keys.iter().enumerate() {
                println!(
                    "  [{}] GOST R 34.10-2012 ({}-bit, curve {})",
                    i + 1,
                    k.curve.size() * 8,
                    k.curve.tc26_param_oid()
                );
            }
            Ok(())
        }
        PfxCmd::Extract {
            file,
            key_out,
            cert_out,
            der,
            force,
        } => {
            if key_out.is_none() && cert_out.is_none() {
                return Err("nothing to extract: pass --key-out and/or --cert-out".into());
            }
            let pw = password.ok_or("PFX is password-protected: provide --password or GOSTCP_PASSWORD")?;
            let contents = pkcs12::parse_pfx(&read(&file)?, pw)?;
            if let Some(kout) = &key_out {
                let key = contents
                    .keys
                    .first()
                    .ok_or("PFX contains no private key")?;
                let text = pkcs8::key_to_pem(key);
                write(kout, text.as_bytes(), force)?;
                println!(
                    "Private key saved: {} ({} bit, curve {})",
                    kout.display(),
                    key.curve.size() * 8,
                    key.curve.tc26_param_oid()
                );
                if contents.keys.len() > 1 {
                    println!(
                        "Note: PFX contains {} keys; the first one was written",
                        contents.keys.len()
                    );
                }
            }
            if let Some(cout) = &cert_out {
                if contents.certs.is_empty() {
                    return Err("PFX contains no certificates".into());
                }
                if der {
                    write(cout, &contents.certs[0], force)?;
                    println!("Certificate saved: {} (DER)", cout.display());
                } else {
                    let mut bundle = String::new();
                    for c in &contents.certs {
                        bundle.push_str(&pem::encode("CERTIFICATE", c));
                    }
                    write(cout, bundle.as_bytes(), force)?;
                    println!(
                        "Certificates saved: {} ({} in PEM)",
                        cout.display(),
                        contents.certs.len()
                    );
                }
            }
            println!("Contains {} certificate(s), {} private key(s)", contents.certs.len(), contents.keys.len());
            Ok(())
        }
        PfxCmd::Export {
            key,
            cert,
            out,
            iterations,
            encrypt_certs,
            force,
        } => {
            let pw = password.ok_or("PFX export needs a password: provide --password or GOSTCP_PASSWORD")?;
            let key_obj = match &key {
                Some(p) => Some(load_key(p, password)?),
                None => None,
            };
            let mut certs = Vec::new();
            for p in &cert {
                certs.push(load_cert_der_any(p)?);
            }
            let pfx = pkcs12::create_pfx_opts(key_obj.as_ref(), &certs, pw, iterations, encrypt_certs)?;
            write(&out, &pfx, force)?;
            println!("PFX created: {}", out.display());
            println!(
                "Contents  : {} certificate(s), {} private key(s)",
                certs.len(),
                if key_obj.is_some() { 1 } else { 0 }
            );
            println!(
                "Protection: PBES2, Kuznyechik CTR-ACPKM-OMAC, PBKDF2-HMAC-Streebog-512 ({} iterations), HMAC-Streebog-512 MAC",
                iterations
            );
            println!(
                "Certificates: {}",
                if encrypt_certs { "encrypted (PBES2, EncryptedData)" } else { "unencrypted (Data)" }
            );
            Ok(())
        }
    }
}

fn run_tls(cmd: TlsCmd, password: Option<&str>) -> Result<(), String> {
    match cmd {
        TlsCmd::Client {
            connect,
            ca,
            insecure,
            cert,
            key,
            data,
            out,
            magma,
            kuznyechik,
            cnt_imit,
            verbose,
        } => {
            let chosen = magma as u8 + kuznyechik as u8 + cnt_imit as u8;
            if chosen > 1 {
                return Err(
                    "TLS: choose at most one of --magma, --kuznyechik, --cnt-imit".into(),
                );
            }
            let suites: Vec<tls::TlsSuite> = if magma {
                vec![tls::TlsSuite::MagmaCtrOmac]
            } else if kuznyechik {
                vec![tls::TlsSuite::KuznyechikCtrOmac]
            } else if cnt_imit {
                vec![tls::TlsSuite::CntImit28147]
            } else {
                tls::TlsSuite::ALL.to_vec()
            };
            let ca_certs: Vec<Certificate> = ca
                .iter()
                .map(|p| load_cert(p))
                .collect::<Result<Vec<_>, _>>()?;
            if !insecure && ca_certs.is_empty() {
                return Err("TLS: provide --ca <cert> or use --insecure".into());
            }
            let client_identity = match (&cert, &key) {
                (Some(c), Some(k)) => {
                    let cert_obj = load_cert(c)?;
                    let key_obj = load_key(k, password)?;
                    if cert_obj.public_key != key_obj.public_key() {
                        return Err("TLS: client certificate does not match private key".into());
                    }
                    Some((key_obj, cert_obj))
                }
                (None, None) => None,
                _ => return Err("TLS: --cert and --key must be given together".into()),
            };
            let stream = std::net::TcpStream::connect(&connect)
                .map_err(|e| format!("TLS: connect {}: {}", connect, e))?;
            let ident_ref = client_identity.as_ref().map(|(k, c)| (k, c));
            let mut conn =
                tls::client_handshake_with_suites(stream, &ca_certs, insecure, ident_ref, &suites)?;
            if verbose {
                eprintln!("TLS version : 1.2");
                eprintln!(
                    "Cipher suite: {} (0x{:04x})",
                    conn.suite.name(),
                    conn.suite.id()
                );
                eprintln!("EMS         : {}", if conn.ems { "yes" } else { "no" });
                if let Some(c) = &conn.peer_cert {
                    eprintln!("Server cert : {}", c.subject.to_string_ldap());
                }
            }
            let payload = match &data {
                Some(p) => read(p)?,
                None => {
                    let mut b = Vec::new();
                    std::io::Read::read_to_end(&mut std::io::stdin(), &mut b)
                        .map_err(|e| e.to_string())?;
                    b
                }
            };
            if !payload.is_empty() {
                conn.write_all(&payload)?;
            }
            conn.send_close_notify()?;
            let mut response = Vec::new();
            while let Some(chunk) = conn.read_record()? {
                response.extend_from_slice(&chunk);
            }
            match &out {
                Some(p) => {
                    write(p, &response, true)?;
                    if verbose {
                        eprintln!("Saved {} bytes to {}", response.len(), p.display());
                    }
                }
                None => {
                    std::io::Write::write_all(&mut std::io::stdout(), &response)
                        .map_err(|e| e.to_string())?;
                    std::io::Write::flush(&mut std::io::stdout()).map_err(|e| e.to_string())?;
                }
            }
            Ok(())
        }
        TlsCmd::Server {
            bind,
            cert,
            key,
            chain,
            client_ca,
            timeout,
        } => {
            let cert_obj = load_cert(&cert)?;
            let key_obj = load_key(&key, password)?;
            if cert_obj.public_key != key_obj.public_key() {
                return Err("TLS: server certificate does not match private key".into());
            }
            let chain_certs: Vec<Certificate> = chain
                .iter()
                .map(|p| load_cert(p))
                .collect::<Result<Vec<_>, _>>()?;
            let client_ca_certs: Vec<Certificate> = client_ca
                .iter()
                .map(|p| load_cert(p))
                .collect::<Result<Vec<_>, _>>()?;
            let listener = std::net::TcpListener::bind(&bind)
                .map_err(|e| format!("TLS: bind {}: {}", bind, e))?;
            let local = listener.local_addr().map_err(|e| e.to_string())?;
            eprintln!("TLS server listening on {}", local);
            let (stream, peer) = listener
                .accept()
                .map_err(|e| format!("TLS: accept: {}", e))?;
            let dur = if timeout == 0 {
                None
            } else {
                Some(std::time::Duration::from_secs(timeout))
            };
            stream.set_read_timeout(dur).ok();
            stream.set_write_timeout(dur).ok();
            let mut conn =
                tls::server_handshake(stream, &key_obj, &cert_obj, &chain_certs, &client_ca_certs)?;
            eprintln!("TLS client  : {}", peer);
            eprintln!(
                "Cipher suite: {} (0x{:04x})",
                conn.suite.name(),
                conn.suite.id()
            );
            eprintln!("EMS         : {}", if conn.ems { "yes" } else { "no" });
            if let Some(c) = &conn.peer_cert {
                eprintln!("Client cert : {}", c.subject.to_string_ldap());
            }
            loop {
                match conn.read_record()? {
                    Some(data) => conn.write_all(&data)?,
                    None => {
                        conn.send_close_notify()?;
                        break;
                    }
                }
            }
            Ok(())
        }
    }
}

#[derive(Subcommand)]
enum CpstoreCmd {
    /// List CryptoPro containers on disk, in the registry and on tokens
    List {
        /// Additional folder(s) to scan for disk containers
        #[arg(long = "dir")]
        dirs: Vec<PathBuf>,
        /// Scan only disk containers (default `%LOCALAPPDATA%\Crypto Pro` plus --dir)
        #[arg(long)]
        disk: bool,
        /// Scan only registry containers
        #[arg(long)]
        registry: bool,
        /// Scan only token containers (PC/SC)
        #[arg(long)]
        token: bool,
        /// Scan certificates from the Windows "Personal" store (CurrentUser\My)
        #[arg(long)]
        windows: bool,
        /// Token PIN (used only if token file ACL requires it; never guessed)
        #[arg(long)]
        pin: Option<String>,
    },
    /// Export the certificate embedded in a CryptoPro container
    ExportCert {
        /// Container ID from `gostcp cpstore list`
        #[arg(long)]
        id: String,
        #[arg(short, long)]
        out: PathBuf,
        /// Write raw DER instead of PEM
        #[arg(long)]
        der: bool,
        /// Token PIN (used only if required by the token)
        #[arg(long)]
        pin: Option<String>,
        #[arg(short, long)]
        force: bool,
    },
    /// Save a container's six files from disk/registry/token into a folder
    ExportContainer {
        /// Container ID from `gostcp cpstore list`
        #[arg(long)]
        id: String,
        #[arg(short, long)]
        out: PathBuf,
        /// Token PIN (used only if required by the token)
        #[arg(long)]
        pin: Option<String>,
        #[arg(short, long)]
        force: bool,
    },
    /// Import a container into the registry (CryptoPro user container branch)
    ImportRegistry {
        /// Source container ID from `gostcp cpstore list`
        #[arg(long)]
        id: String,
        /// Registry key name under ...\Crypto Pro\Settings\Users\<SID>\Keys
        #[arg(long)]
        name: String,
        /// Token PIN (used only if the source is a token)
        #[arg(long)]
        pin: Option<String>,
        #[arg(short, long)]
        force: bool,
    },
    /// Delete a container from the CryptoPro registry branch (requires --yes)
    DeleteRegistry {
        /// Registry container key name
        #[arg(long)]
        name: String,
        /// Confirm deletion
        #[arg(long)]
        yes: bool,
    },
    /// Sign a file with the key from a CryptoPro container (CAdES-BES)
    Sign {
        /// Container ID from `gostcp cpstore list`
        #[arg(long)]
        id: String,
        file: PathBuf,
        #[arg(short, long, default_value = "signature.p7s")]
        out: PathBuf,
        /// Detached signature (content is not embedded)
        #[arg(long)]
        detached: bool,
        /// Write PEM ("CMS") instead of DER
        #[arg(long)]
        pem: bool,
        /// Token PIN (used only if required by the token)
        #[arg(long)]
        pin: Option<String>,
        #[arg(short, long)]
        force: bool,
    },
}

fn run_cpstore(cmd: CpstoreCmd) -> Result<(), String> {
    match cmd {
        CpstoreCmd::List {
            dirs,
            disk,
            registry,
            token,
            windows,
            pin,
        } => {
            let explicit = disk || registry || token || windows || !dirs.is_empty();
            let do_disk = disk || !dirs.is_empty() || !explicit;
            let do_reg = registry || !explicit;
            let do_tok = token || !explicit;
            let do_win = windows;
            let mut entries = Vec::new();
            if do_disk {
                let mut roots = cpstore::default_disk_roots();
                roots.extend(dirs.iter().cloned());
                entries.extend(cpstore::scan_disk(&roots));
            }
            if do_reg {
                entries.extend(cpstore::scan_registry());
            }
            if do_tok {
                match cpstore::scan_tokens(pin.as_deref()) {
                    Ok(v) => entries.extend(v),
                    Err(e) => eprintln!("Токен: {}", e),
                }
            }
            if do_win {
                match cpstore::scan_windows_certs(&dirs, pin.as_deref()) {
                    Ok(v) => entries.extend(v),
                    Err(e) => eprintln!("Windows: {}", e),
                }
            }
            if entries.is_empty() {
                println!("Контейнеры CryptoPro не найдены");
                return Ok(());
            }
            println!("Контейнеры CryptoPro: {}", entries.len());
            for e in &entries {
                println!();
                println!("[{}] {}", e.carrier.label(), e.info.name);
                println!("  Источник : {}", e.location);
                println!("  ID       : {}", e.id);
                if let Some(cert) = &e.info.certificate {
                    println!("  Субъект  : {}", cert.subject.to_string_ldap());
                    println!("  Издатель : {}", cert.issuer.to_string_ldap());
                    println!(
                        "  Серийный : {}   Кривая: {}   Тип ключа: {}",
                        cert.serial_hex(),
                        cert.public_key.curve.short_name(),
                        e.info.key_kind.label()
                    );
                } else {
                    println!("  Сертификат: нет в header.key");
                }
                if let Some(err) = &e.key_error {
                    println!("  Ключ     : недоступен ({})", err);
                }
            }
            Ok(())
        }
        CpstoreCmd::ExportCert {
            id,
            out,
            der,
            pin,
            force,
        } => {
            let (source_name, cert, cert_der) = if let Some(thumb) = id.strip_prefix("windows:") {
                let der_bytes = cpstore::windows_cert_der(thumb)?;
                let cert = Certificate::from_der(&der_bytes)?;
                ("Windows MY".to_string(), cert, der_bytes)
            } else {
                let raw = cpstore::load_by_id(&id, pin.as_deref())?;
                let info = raw.info()?;
                let cert = info
                    .certificate
                    .ok_or_else(|| "в контейнере нет сертификата X.509".to_string())?;
                let cert_der = info.cert_der.unwrap_or_else(|| cert.raw.clone());
                (info.name, cert, cert_der)
            };
            let bytes = if der {
                cert_der
            } else {
                pem::encode("CERTIFICATE", &cert_der).into_bytes()
            };
            write(&out, &bytes, force)?;
            println!("Источник  : {}", source_name);
            println!("Субъект   : {}", cert.subject.to_string_ldap());
            println!("Сохранено : {}", out.display());
            Ok(())
        }
        CpstoreCmd::ExportContainer {
            id,
            out,
            pin,
            force,
        } => {
            let raw = cpstore::load_by_id(&id, pin.as_deref())?;
            let info = raw.info()?;
            cpstore::export_container_to_dir(&raw, &out, force)?;
            println!("Контейнер : {}", info.name);
            println!("Файлов    : {}", if raw.masks2.is_some() { 6 } else { 4 });
            println!("Сохранено : {}", out.display());
            Ok(())
        }
        CpstoreCmd::ImportRegistry {
            id,
            name,
            pin,
            force,
        } => {
            let raw = cpstore::load_by_id(&id, pin.as_deref())?;
            let info = raw.info()?;
            let path = cpstore::save_registry_container(&name, &raw, force)?;
            println!("Контейнер : {}", info.name);
            println!("Реестр    : {}", path);
            Ok(())
        }
        CpstoreCmd::DeleteRegistry { name, yes } => {
            if !yes {
                return Err("для удаления контейнера из реестра укажите --yes".into());
            }
            cpstore::delete_registry_container(&name)?;
            println!("Удалён контейнер реестра: {}", name);
            Ok(())
        }
        CpstoreCmd::Sign {
            id,
            file,
            out,
            detached,
            pem,
            pin,
            force,
        } => {
            let raw = cpstore::load_by_id(&id, pin.as_deref())?;
            let info = raw.info()?;
            let cert = info
                .certificate
                .clone()
                .ok_or_else(|| "в контейнере нет сертификата X.509".to_string())?;
            let key = raw.decrypt_private_key("")?;
            if cert.public_key != key.public_key() {
                return Err("открытый ключ контейнера не совпадает с сертификатом".into());
            }
            let data = read(&file)?;
            let opts = SignOptions {
                detached,
                include_cert: true,
                no_attrs: false,
                include_signing_time: true,
                include_signing_cert_v2: true,
                cades_strict: false,
                signing_time: None,
            };
            let cms_data = cms::sign(&key, &cert, &data, &opts)?;
            let bytes = if pem {
                pem::encode("CMS", &cms_data).into_bytes()
            } else {
                cms_data
            };
            write(&out, &bytes, force)?;
            println!("Подписан  : {}", file.display());
            println!("Контейнер : {}", info.name);
            println!(
                "Тип ключа : {}{}",
                info.key_kind.label(),
                if info.key_kind == KeyKind::Exchange {
                    " (CryptoPro CSP не подписывает таким ключом)"
                } else {
                    ""
                }
            );
            println!("Субъект   : {}", cert.subject.to_string_ldap());
            println!(
                "Формат    : CAdES-BES ({}), {}",
                curve_name(key.curve),
                if detached { "detached" } else { "attached" }
            );
            println!("Выход     : {}", out.display());
            Ok(())
        }
    }
}

fn run_pkcs11(cmd: Pkcs11Cmd) -> Result<(), String> {
    match cmd {
        Pkcs11Cmd::Slots {
            module,
            present_only,
        } => {
            let module = pkcs11::Module::load(&module)?;
            let info = module.info()?;
            println!("Module    : {} {}", info.manufacturer, info.description);
            println!("Cryptoki  : {}", info.cryptoki_version);
            let slots = module.slots(present_only)?;
            if slots.is_empty() {
                println!("No slots found");
                return Ok(());
            }
            for s in &slots {
                println!("Slot {}  : {} ({})", s.id, s.description, s.manufacturer);
                match &s.token {
                    Some(t) => {
                        println!(
                            "  Token   : label='{}' serial='{}' model='{}' manufacturer='{}'",
                            t.label, t.serial, t.model, t.manufacturer
                        );
                        println!("  Flags   : 0x{:x} ({})", t.flags, t.flags_text);
                        println!("  PIN len : {}..{}", t.min_pin_len, t.max_pin_len);
                        if s.mechanisms.is_empty() {
                            println!("  Mechanisms: none reported");
                        } else {
                            println!("  Mechanisms ({}):", s.mechanisms.len());
                            for m in &s.mechanisms {
                                println!(
                                    "    0x{:08x} {:<42} keys {}-{} flags {} (0x{:x})",
                                    m.code,
                                    m.name,
                                    m.min_key_size,
                                    m.max_key_size,
                                    m.flags_text,
                                    m.flags
                                );
                            }
                        }
                    }
                    None => println!("  Token   : not present"),
                }
            }
            Ok(())
        }
        Pkcs11Cmd::Certs {
            module,
            slot,
            pin,
            out,
            der,
            force,
        } => {
            let module = pkcs11::Module::load(&module)?;
            let mut session = module.open_session(slot, true)?;
            if let Some(pin) = pin.as_deref() {
                session.login_user(pin)?;
            }
            let certs = session.list_certificates()?;
            println!("Certificates on slot {}: {}", slot, certs.len());
            if let Some(dir) = &out {
                std::fs::create_dir_all(dir)
                    .map_err(|e| format!("{}: {}", dir.display(), e))?;
            }
            for (i, c) in certs.iter().enumerate() {
                let id_hex = if c.id.is_empty() {
                    "-".to_string()
                } else {
                    hex::encode_upper(&c.id)
                };
                println!();
                println!("Certificate #{}", i + 1);
                println!("  ID     : {}", id_hex);
                println!("  Label  : {}", if c.label.is_empty() { "-" } else { &c.label });
                if let Some(cert) = &c.certificate {
                    println!("  Subject: {}", cert.subject.to_string_ldap());
                    println!("  Issuer : {}", cert.issuer.to_string_ldap());
                    println!("  Serial : {}", cert.serial_hex());
                    println!("  Curve  : {}", cert.public_key.curve.short_name());
                } else {
                    println!("  X.509  : not parsed ({} raw bytes)", c.der.len());
                }
                if let Some(dir) = &out {
                    let safe_id = if c.id.is_empty() {
                        format!("{}", i + 1)
                    } else {
                        hex::encode(&c.id)
                    };
                    let ext = if der { "der" } else { "pem" };
                    let path = dir.join(format!("cert-{}-{}.{}", i + 1, safe_id, ext));
                    let bytes = if der {
                        c.der.clone()
                    } else {
                        pem::encode("CERTIFICATE", &c.der).into_bytes()
                    };
                    write(&path, &bytes, force)?;
                    println!("  Saved  : {}", path.display());
                }
            }
            Ok(())
        }
        Pkcs11Cmd::SetPin {
            module,
            slot,
            old_pin,
            new_pin,
        } => {
            let module = pkcs11::Module::load(&module)?;
            let session = module.open_session(slot, false)?;
            session.set_pin(&old_pin, &new_pin)?;
            println!("PIN изменён на слоте {}", slot);
            Ok(())
        }
        Pkcs11Cmd::InstallCert {
            module,
            slot,
            pin,
            cert,
            id,
            label,
        } => {
            let cert_obj = load_cert(&cert)?;
            let der = cert_obj.raw.clone();
            let id_bytes = match &id {
                Some(s) => Some(
                    hex::decode(s.replace([' ', ':', '-'], ""))
                        .map_err(|e| format!("неверный --id (hex): {}", e))?,
                ),
                None => None,
            };
            let module = pkcs11::Module::load(&module)?;
            let handle = module.import_certificate(
                slot,
                pin.as_deref().unwrap_or(""),
                &cert_obj,
                &der,
                id_bytes.as_deref(),
                label.as_deref(),
            )?;
            println!("Сертификат установлен на токен (объект {})", handle);
            println!("Субъект: {}", cert_obj.subject.to_string_ldap());
            Ok(())
        }
        Pkcs11Cmd::Sign {
            module,
            slot,
            pin,
            id,
            label,
            data,
            digest,
            mechanism,
            out,
            force,
        } => {
            let mech = match mechanism.to_ascii_lowercase().replace('_', "-").as_str() {
                "gost256" | "gost3410" | "gost3410-256" => (
                    pkcs11::CKM_GOSTR3410,
                    Some(32usize),
                    "CKM_GOSTR3410",
                ),
                "gost512" | "gost3410-512" => (
                    pkcs11::CKM_GOSTR3410_512,
                    Some(64usize),
                    "CKM_GOSTR3410_512",
                ),
                "gost256-hash" | "gost3410-with-gost3411-2012-256" => (
                    pkcs11::CKM_GOSTR3410_WITH_GOSTR3411_12_256,
                    None,
                    "CKM_GOSTR3410_WITH_GOSTR3411_2012_256",
                ),
                "gost512-hash" | "gost3410-with-gost3411-2012-512" => (
                    pkcs11::CKM_GOSTR3410_WITH_GOSTR3411_12_512,
                    None,
                    "CKM_GOSTR3410_WITH_GOSTR3411_2012_512",
                ),
                _ => {
                    return Err(
                        "PKCS#11: unknown mechanism (use gost256, gost512, gost256-hash, gost512-hash)"
                            .into(),
                    )
                }
            };
            let payload = match (data, digest) {
                (Some(p), None) => {
                    let b = read(&p)?;
                    if let Some(exp) = mech.1 {
                        if b.len() != exp {
                            return Err(format!(
                                "PKCS#11: {} requires a {}-byte digest (got {})",
                                mech.2,
                                exp,
                                b.len()
                            ));
                        }
                    }
                    b
                }
                (None, Some(d)) => {
                    let Some(exp) = mech.1 else {
                        return Err(
                            "PKCS#11: --digest is only for raw mechanisms gost256/gost512; use --data with hash mechanisms"
                                .into(),
                        );
                    };
                    let clean: String = d.chars().filter(|c| !c.is_whitespace()).collect();
                    let b = hex::decode(&clean).map_err(|e| format!("bad --digest hex: {}", e))?;
                    if b.len() != exp {
                        return Err(format!(
                            "PKCS#11: {} requires a {}-byte digest (got {})",
                            mech.2,
                            exp,
                            b.len()
                        ));
                    }
                    b
                }
                (Some(_), Some(_)) => {
                    return Err("PKCS#11: use either --data or --digest, not both".into())
                }
                (None, None) => {
                    return Err("PKCS#11: --data <file> or --digest <hex> is required".into())
                }
            };
            let key_id = match id {
                Some(s) => Some(
                    hex::decode(s.trim()).map_err(|e| format!("bad --id hex: {}", e))?,
                ),
                None => None,
            };
            if key_id.is_none() && label.is_none() {
                return Err("PKCS#11: --id <hex> or --label <name> is required".into());
            }
            let module = pkcs11::Module::load(&module)?;
            let mut session = module.open_session(slot, true)?;
            if let Some(pin) = pin.as_deref() {
                session.login_user(pin)?;
            }
            let key = session
                .find_private_key(key_id.as_deref(), label.as_deref())
                .map_err(|e| {
                    if pin.is_none() {
                        format!(
                            "{} (PIN may be required: use --pin or GOSTCP_PKCS11_PIN)",
                            e
                        )
                    } else {
                        e
                    }
                })?;
            if let Some(false) = pkcs11::private_key_can_sign(&session, key) {
                return Err("PKCS#11: private key does not allow CKA_SIGN".into());
            }
            let sig = session.sign(key, mech.0, &payload)?;
            write(&out, &sig, force)?;
            println!("PKCS#11 signature: {}", out.display());
            println!("Mechanism : {} (0x{:08x})", mech.2, mech.0);
            println!("Key       : {}", key);
            println!("Signature : {} bytes", sig.len());
            if let Some(id) = &key_id {
                println!("Key ID    : {}", hex::encode_upper(id));
            }
            if let Some(l) = &label {
                println!("Key label : {}", l);
            }
            Ok(())
        }
    }
}

#[allow(dead_code)]
fn _unused(_: Name, _: HashAlg) {}
