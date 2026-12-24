# PQ Secret Exchange

An experimental project for out-of-band key exchange using ML-KEM-1024 and
X25519. Participants exchange public bundles and ciphertexts, then compare a
short fingerprint over an independent channel. The project is intended for
exploration, not production use.

The [web application](web/README.md) is the only implementation so far.
Android is planned; interoperability must be established when it is
implemented. Public bundles currently have no version identifier, so both
participants need compatible application versions.

- [Stable web version](https://damien-sorin.github.io/pq-secret-exchange/stable/)
- [Current unstable web version](https://damien-sorin.github.io/pq-secret-exchange/unstable/)
- [Development web version](https://damien-sorin.github.io/pq-secret-exchange/dev/)
- [Releases](https://github.com/damien-sorin/pq-secret-exchange/releases)

## License

[MIT](LICENSE). Third-party licenses are included in the release ZIP.
