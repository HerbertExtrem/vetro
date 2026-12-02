'use strict';
// The public half of the key that signs the Apps2Samsung community catalog (PEM text, RSA 3072).
// The catalog's own spec asks for exactly this: "Build the key into your client. Never trust a key you download at run time."
// https://github.com/Apps2Samsung/tizen-community-packages/blob/main/docs/catalog.md#the-signed-snapshot
// Unlike update-key.js this key is not ours: it belongs to the Apps2Samsung catalog workflow, and a new one is announced on
// that repository before it is used. `fingerprint` is the SHA-256 of the DER public key, the value the same page publishes;
// app/tests/community-catalog.test.cjs recomputes it from this PEM, so a wrong copy here fails a test instead of a TV.
var PEM = "-----BEGIN PUBLIC KEY-----\nMIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAuSxPAaQONXHVJJ2gsndQ\nIHyTpG1CZP9lScSqCXFQad0h+m5xFtQ03mKGk67am7X5P7+SzOSPEBp+XIFjVOEe\nEfeLtm/+kX4M96CpgjtZLiuKa2EYd/1OFt9+ZYFaVUaJlprpQieLLFXpeENiG6MX\nAVbB8UCMkIGJz+eigeIkYU7HYO+9+HUS9oTvqeKoXZVUnDSNHYTCVWmzprIbXgLO\nva/bsHLXhGBl3IeNbfkC1nsHZjbcNxSFw6E+DLWv+2uZGM2Avx9vgYrMjgmbIyXc\nspu4wGJBs4p33lKCFltwXSuDrN8KBiLluK9pjXYLaOgzUhrKN0yzdAZewhXDD5tK\nzBUROgMjMDa+gc4CE0zmEfcbZ/mQU1FNt+y/TVig4tt86x7UoOyW+mLub58tOC/b\neLANPPgLtNE+IOKOaaY3Y/4u9epiwPbYZR6lXo2T5NvDQjwSrOQ9l+I8imhrhupy\nbY4CTb76QMVny2rt5cQXnHasIhZkf6oi5m8KrePWCGVHAgMBAAE=\n-----END PUBLIC KEY-----\n";
module.exports = {
    pem: PEM,
    fingerprint: 'b4def3a962e321e60663a96f6c31b21e29151dca4caf1e223193b9a005c0cbd6',
    // Where Vetro reads the signed snapshot; the catalog asks for no more than one fetch per 30 minutes.
    url: 'https://apps2samsung.com/catalog/resolved.json.signed',
    provider: 'tizen-community'
};
