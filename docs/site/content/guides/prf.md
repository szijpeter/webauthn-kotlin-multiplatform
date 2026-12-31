# PRF application crypto

The PRF extension can derive stable credential-bound output during an authentication ceremony. The optional `webauthn-client-prf-crypto` module turns that output into a short-lived AES-256 key session through HKDF-SHA256 and provides AES-GCM helpers.

## Ownership model

<!-- diagram: public-prf-ownership-1 -->
<a href="../../../diagrams/assets/public-prf-ownership-1-desktop-light.svg">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../../../diagrams/assets/public-prf-ownership-1-desktop-dark.svg">
  <img alt="PRF ownership. Local key derivation and server authentication have separate responsibilities." src="../../../diagrams/assets/public-prf-ownership-1-desktop-light.svg" width="640" loading="lazy">
</picture>
</a>
<details>
<summary>Diagram text: PRF ownership</summary>
<p>Phone view: <a href="../../../diagrams/assets/public-prf-ownership-1-mobile-light.svg">light</a> · <a href="../../../diagrams/assets/public-prf-ownership-1-mobile-dark.svg">dark</a>.</p>
<p>Local key derivation and server authentication have separate responsibilities.</p>
<p>Nodes: App-persisted salt; Passkey assertion with PRF; Credential-bound PRF output; HKDF with stable context; Short-lived crypto session; AES-GCM ciphertext package; Explicit key clear; App-owned durable storage.</p>
<p>1. App-persisted salt → Passkey assertion with PRF.</p>
<p>2. Passkey assertion with PRF → Credential-bound PRF output.</p>
<p>3. Credential-bound PRF output → HKDF with stable context.</p>
<p>4. HKDF with stable context → Short-lived crypto session.</p>
<p>5. Short-lived crypto session → AES-GCM ciphertext package.</p>
<p>6. Short-lived crypto session → Explicit key clear.</p>
<p>7. AES-GCM ciphertext package → App-owned durable storage.</p>
</details>
<!-- /diagram -->

The application owns salt generation and persistence, stable context naming, associated data, ciphertext storage, key/session lifetime, recovery, credential migration, and fallback behavior. The module does not provide account recovery or a secure enclave policy.

## Safe sequence

1. Probe `PasskeyCapability.Extension(WebAuthnExtension.Prf)` at runtime.
2. Load or generate a per-policy salt and persist it independently of the ephemeral session.
3. Authenticate with PRF evaluation requested. For local encryption, omit `prf.results` from the registration or authentication response before serialization or logging. The Kotlin response can still contain both PRF outputs. Preserve the signed fields unchanged.
4. Keep the returned crypto session provisional until the server verifies the assertion. Clear it on rejection, cancellation, or a stale completion.
5. Use a stable, versioned derivation context. Encrypt with meaningful associated data and persist the complete `PrfCiphertext` package.
6. Clear the session in `finally` and on logout, actual backgrounding, and host disposal as appropriate. Temporary inactivity while the OS presents authentication is a different lifecycle event.

## Migration and recovery

Version salts, contexts, and ciphertext formats. Decide how encrypted data migrates when a user adds, removes, or replaces passkeys. If the only usable credential disappears, derived data may be unrecoverable. A fallback that silently downgrades protection is not a recovery design.

## Platform limits

PRF requires runtime platform and authenticator support and can have a higher OS minimum than base passkey ceremonies. Check the generated [platform support matrix](../reference/platform-support.md) and test with the exact production provider and device mix.

The module's staged [artifact page](../reference/modules/webauthn-client-prf-crypto.md) contains a compile-checked end-to-end example.
