// Trust anchors, pinned by the SHA-256 of each root's public key (its SubjectPublicKeyInfo).
// Pinning the key, not a certificate, keeps working when a root key is re-issued under a new certificate.

// Google hardware attestation roots, from https://developer.android.com/privacy-and-security/security-key-attestation
// (the RSA root key, re-issued 2016, 2019, 2021 and 2022 under the same key; and the EC "Key Attestation CA1" root, 2025).
// Google's post-quantum root (ML-DSA, 2026) cannot be checked with browser cryptography yet and is not listed.
export const GOOGLE_ATTESTATION_ROOTS = [
  'feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae',
  '3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec',
];

// Time-stamping: DigiCert Trusted Root G4 (the root of DigiCert's public RFC 3161 time-stamping service).
export const TIMESTAMP_ROOTS = [
  '59df317bfa9f4f0ab7ca514d7772296aa2c765b87664d08b96e57399e364729c',
];

// The genuine Provena Android app. Release signing digests are added when the release key exists;
// until then a matching package name is reported, and the signing digest is shown but not enforced.
export const PROVENA_APP = { packageName: 'io.github.shakhtarsankur.provena', signingDigests: [] };
